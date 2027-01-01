package route

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"github.com/shui1iao/Kat/internal/userio"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// source is one file-backed dataset (a rule set or the GeoIP database) with
// an optional remote https origin.
type source struct {
	updateOnce sync.Once
	updateSlot chan struct{}
	metaMu     sync.Mutex
	metadata   ResourceView
	inheritErr error
	value      any    // immutable parsed value, retained by resource-only generations
	format     string // rule-set presentation metadata
	behavior   string
	kind       string // "rule_set" | "geoip" | "geosite" | "asn"
	name       string // rule set name ("" for geoip)
	path       string
	url        string
	via        string
	maxBytes   int
	interval   time.Duration
	mtime      time.Time // of the local file when it loaded successfully
	stamp      string    // parse parameters, part of the parsed-data cache key

	parse func([]byte) (any, error)
	check func(any) error // called with Engine.mu held
	// refresh additionally guards the data already in use; nil accepts any.
	refresh func(any) error
	prior   int       // entries this source had in the engine it replaces
	swap    func(any) // called with Engine.mu held; emits the loaded event
}

// failure classes reported in *_update_failed events.
const (
	classMissing  = "missing"
	classRead     = "read"
	classTooLarge = "too_large"
	classParse    = "parse"
	classLimit    = "limit"
	classStatus   = "http_status"
	classDial     = "dial"
	classTLS      = "tls"
	classTimeout  = "timeout"
	classNetwork  = "network"
	classWrite    = "write"
	classUnsup    = "unsupported"
)

func (e *Engine) failed(s *source, class string) { e.failedDetail(s, class, nil) }

// failedDetail emits the *_update_failed event; unsupported content carries
// a detail (line or field and the unsupported rule type or option).
func (e *Engine) failedDetail(s *source, class string, err error) {
	s.metaMu.Lock()
	s.metadata.State, s.metadata.Code = "error", class
	if class == classMissing {
		s.metadata.State = "missing"
	}
	s.metaMu.Unlock()
	var kv []string
	if s.kind == "rule_set" {
		kv = append(kv, "name", s.name)
	}
	kv = append(kv, "class", class)
	var u *unsupportedError
	if errors.As(err, &u) {
		kv = append(kv, "detail", u.msg)
	}
	e.events.Emit(s.kind+"_update_failed", kv...)
}

func dataClass(err error) string {
	var u *unsupportedError
	switch {
	case errors.Is(err, errLimit):
		return classLimit
	case errors.Is(err, errTooLarge):
		return classTooLarge
	case errors.As(err, &u):
		return classUnsup
	}
	return classParse
}

func readLimited(path string, max int) ([]byte, os.FileInfo, error) {
	f, err := userio.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, errors.New("route: not a regular file")
	}
	if fi.Size() > int64(max) {
		return nil, nil, errTooLarge
	}
	// Stat is an allocation hint only; the same handle is still read to EOF
	// through the original limit+1 guard, even if the file grows or shrinks.
	hint := fi.Size()
	if hint < 0 {
		hint = 0
	}
	buf := bytes.NewBuffer(make([]byte, 0, int(hint)+bytes.MinRead))
	_, err = buf.ReadFrom(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, nil, err
	}
	b := buf.Bytes()
	if len(b) > max {
		return nil, nil, errTooLarge
	}
	// A raced size change may grow or leave a mostly empty hinted buffer.
	// Do not retain that spare allocation in an in-memory database reader.
	if cap(b)-len(b) > bytes.MinRead {
		compact := make([]byte, len(b))
		copy(compact, b)
		b = compact
	}
	return b, fi, nil
}

type preloadedSource struct {
	b        []byte
	size     int
	fi       os.FileInfo
	readErr  error
	key      string
	val      any
	parseErr error
}

func preloadLocal(s *source) preloadedSource {
	if fi, err := userio.Stat(s.path); err == nil && fi.Mode().IsRegular() && fi.Size() <= int64(s.maxBytes) {
		if v, key, size, ok := cacheGetStat(s.path, s, fi); ok && hasResourceContent(s, v) {
			return preloadedSource{size: size, fi: fi, key: key, val: v}
		}
		if v, fastHash, ok := tryLoadMmapIndex(s, fi); ok {
			key := s.kind + "|" + s.stamp + "|kidx|" + hex.EncodeToString(fastHash[:8])
			return preloadedSource{size: int(fi.Size()), fi: fi, key: key, val: v}
		}
	}
	b, fi, err := readLimited(s.path, s.maxBytes)
	if err != nil {
		return preloadedSource{readErr: err}
	}
	key := cacheKey(s, b)
	v := cacheGet(s.path, key)
	if v == nil || !hasResourceContent(s, v) {
		v, err = s.parse(b)
		if err != nil {
			return preloadedSource{b: b, size: len(b), fi: fi, key: key, parseErr: err}
		}
		// Compile & save zero-heap binary mmap index, then immediately remap so
		// even a cold startup releases Go heap tables cleanly on GC.
		v, key = promoteToMmap(s, fi, b, v)
	}
	return preloadedSource{b: b, size: len(b), fi: fi, key: key, val: v}
}

func (e *Engine) commitPreloaded(s *source, p preloadedSource) {
	if p.readErr != nil {
		switch {
		case errors.Is(p.readErr, fs.ErrNotExist):
			if s.url == "" {
				e.failed(s, classMissing)
			}
		case errors.Is(p.readErr, errTooLarge):
			e.failed(s, classTooLarge)
		default:
			e.failed(s, classRead)
		}
		return
	}
	if p.parseErr != nil {
		e.failedDetail(s, dataClass(p.parseErr), p.parseErr)
		return
	}
	if err := s.accept(p.val); err != nil {
		e.failedDetail(s, dataClass(err), err)
		return
	}
	cachePutWithStat(s.path, p.key, fileStatKey(s, p.fi), p.size, p.fi.ModTime(), p.val)
	s.mtime = p.fi.ModTime()
	s.swap(p.val)
	s.loaded(p.val, p.size, p.fi.ModTime())
}

// loadLocal loads the source's file at startup (Engine.mu held). A missing
// file is silent when a url will fetch it; every other failure is an event.
func (e *Engine) loadLocal(s *source) {
	e.commitPreloaded(s, preloadLocal(s))
}

// loadSources reads and parses independent local rule-set / GeoIP / ASN / geosite
// files concurrently across CPU cores, then validates limits and publishes in
// deterministic declaration order under Engine.mu.
func (e *Engine) loadSources(previous *Engine, kind, name string) {
	if len(e.sources) == 0 {
		return
	}
	var toLoad []int
	for i, s := range e.sources {
		n := s.name
		if n == "" {
			n = s.kind
		}
		if !(previous != nil && (s.kind != kind || n != name)) {
			toLoad = append(toLoad, i)
		}
	}
	preloaded := make([]preloadedSource, len(e.sources))
	if len(toLoad) <= 1 {
		for _, idx := range toLoad {
			preloaded[idx] = preloadLocal(e.sources[idx])
		}
	} else {
		workers := min(len(toLoad), max(1, min(runtime.GOMAXPROCS(0), 4)))
		jobs := make(chan int, len(toLoad))
		for _, idx := range toLoad {
			jobs <- idx
		}
		close(jobs)
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for idx := range jobs {
					preloaded[idx] = preloadLocal(e.sources[idx])
				}
			}()
		}
		wg.Wait()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, s := range e.sources {
		n := s.name
		if n == "" {
			n = s.kind
		}
		if previous != nil && (s.kind != kind || n != name) {
			if err := e.inheritResource(s, previous); err != nil {
				s.metaMu.Lock()
				s.inheritErr = err
				s.metaMu.Unlock()
				return
			}
		} else {
			e.commitPreloaded(s, preloaded[i])
		}
	}
}

// run refreshes one source until ctx ends: first after delay, then every
// interval after success; failures back off 1m, 2m, 4m... capped at interval.
func (e *Engine) run(ctx context.Context, s *source, delay time.Duration) {
	defer e.wg.Done()
	backoff := e.backoffBase
	for {
		if delay > 0 {
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
		if ctx.Err() != nil {
			return
		}
		if e.update(ctx, s) {
			delay, backoff = s.interval, e.backoffBase
			continue
		}
		if ctx.Err() != nil {
			return
		}
		delay = min(backoff, s.interval)
		backoff = min(backoff*2, s.interval)
	}
}

// update downloads, validates, atomically writes and then swaps the data.
// On any failure the previous data and file stay untouched.
func (e *Engine) update(ctx context.Context, s *source) bool {
	return e.updateWithCommit(ctx, s, nil)
}

func (e *Engine) updateWithCommit(ctx context.Context, s *source, commit func(func() error) error) bool {
	s.updateOnce.Do(func() { s.updateSlot = make(chan struct{}, 1) })
	select {
	case s.updateSlot <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	defer func() { <-s.updateSlot }()
	if ctx.Err() != nil {
		return false
	}
	b, class := e.download(ctx, s)
	if class != "" {
		if ctx.Err() == nil {
			e.failed(s, class)
		}
		return false
	}
	v, err := s.parse(b)
	if err != nil {
		e.failedDetail(s, dataClass(err), err)
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	if err := s.accept(v); err != nil {
		e.failedDetail(s, dataClass(err), err)
		return false
	}
	publish := func() error {
		if ctx.Err() != nil {
			return ErrResourceRefresh
		}
		if err := writeAtomic(s.path, b); err != nil {
			e.failed(s, classWrite)
			return ErrResourceRefresh
		}
		live := v
		key := cacheKey(s, b)
		var statKey string
		var mtime time.Time
		if fi, serr := userio.Stat(s.path); serr == nil && fi.Mode().IsRegular() {
			statKey = fileStatKey(s, fi)
			mtime = fi.ModTime()
			live, key = promoteToMmap(s, fi, b, v)
		}
		cachePutWithStat(s.path, key, statKey, len(b), mtime, live)
		e.swapResource(s, live)
		s.loaded(live, len(b), e.now())
		return nil
	}
	if commit != nil {
		return commit(publish) == nil
	}
	return publish() == nil
}

func writeAtomic(path string, b []byte) (err error) {
	if err = userio.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// A unique temporary name: an engine of a superseded generation may
	// still be finishing a download of the same source.
	f, err := userio.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err = f.Chmod(0o644); err != nil {
		f.Close()
		userio.Remove(tmp)
		return err
	}
	defer func() {
		if err != nil {
			userio.Remove(tmp)
		}
	}()
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return userio.Rename(tmp, path)
}

// download fetches the source over https through the via outbound with
// standard certificate verification. It returns the body or a failure class.
func (e *Engine) download(ctx context.Context, s *source) ([]byte, string) {
	dial, err := e.dial(s.via)
	if err != nil || dial == nil {
		return nil, classDial
	}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        &tls.Config{RootCAs: e.rootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    30 * time.Second,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   e.fetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil {
				return errors.New("route: redirect refused")
			}
			return nil
		},
	}
	ctx, cancel := context.WithTimeout(ctx, e.fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, classNetwork
	}
	req.Header.Set("User-Agent", "Kat")
	resp, err := client.Do(req)
	if err != nil {
		return nil, netClass(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, classStatus
	}
	if resp.ContentLength > int64(s.maxBytes) {
		return nil, classTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(s.maxBytes)+1))
	if err != nil {
		return nil, netClass(err)
	}
	if len(b) > s.maxBytes {
		return nil, classTooLarge
	}
	return b, ""
}

func netClass(err error) string {
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verify *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var ne net.Error
	switch {
	case errors.As(err, &unknown), errors.As(err, &host), errors.As(err, &invalid), errors.As(err, &verify), errors.As(err, &record):
		return classTLS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return classTimeout
	}
	return classNetwork
}

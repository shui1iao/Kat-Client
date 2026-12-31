package clientcore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shui1iao/Kat/internal/clientegress"
	"github.com/shui1iao/Kat/internal/kernel"
	"github.com/shui1iao/Kat/internal/provider"
	"github.com/shui1iao/Kat/internal/route"
	"github.com/shui1iao/Kat/internal/userio"
	"io"
	"mime"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

var resourceVersionName = regexp.MustCompile(`^subscription-(?:[0-9]+|[0-9a-f]{64})$`)

const acceptedResourceMarker = ".kat-accepted"
const resourceCacheState = "resource-cache-state.json"

type cacheState struct {
	Current  []string `json:"current"`
	Previous []string `json:"previous"`
}

func (h *Host) cacheFailure() {
	h.logs.record(kernel.ClientLogEvent{Time: time.Now(), Level: "warn", Event: "subscription_cache_cleanup_failed", Code: "FILE_IO"})
}
func (h *Host) resourceDir(path string) string {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return ""
	}
	rel, e := filepath.Rel(h.workspace, clean)
	if e != nil {
		return ""
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) < 1 || !resourceVersionName.MatchString(parts[0]) {
		return ""
	}
	return parts[0]
}
func (h *Host) resourceRefs(text string, format DocumentFormat) (map[string]bool, error) {
	if format != FormatJSON {
		b, e := yamlJSON([]byte(text))
		if e != nil {
			return nil, e
		}
		text = string(b)
	}
	var value any
	if e := json.Unmarshal([]byte(text), &value); e != nil {
		return nil, e
	}
	refs := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			if dir := h.resourceDir(x); dir != "" {
				refs[dir] = true
			}
		case []any:
			for _, v := range x {
				walk(v)
			}
		case map[string]any:
			for _, v := range x {
				walk(v)
			}
		}
	}
	walk(value)
	return refs, nil
}
func refNames(refs map[string]bool) []string {
	names := []string{}
	for n := range refs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
func sameNames(a, b []string) bool { return strings.Join(a, "\x00") == strings.Join(b, "\x00") }
func safeCacheDir(path string) error {
	st, e := userio.Lstat(path)
	if e != nil {
		return e
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("unsafe cache directory")
	}
	return rejectReparse(path)
}
func sameResourceData(dir string, data map[string][]byte) bool {
	if safeCacheDir(dir) != nil {
		return false
	}
	entries, e := userio.ReadDir(dir)
	if e != nil {
		return false
	}
	count := 0
	for _, entry := range entries {
		if entry.Name() == acceptedResourceMarker || entry.Name() == "snapshot.json" {
			continue
		}
		wanted, ok := data[entry.Name()]
		if !ok {
			return false
		}
		b, e := readPrivate(filepath.Join(dir, entry.Name()), 96<<20)
		if e != nil || sha256.Sum256(b) != sha256.Sum256(wanted) {
			return false
		}
		count++
	}
	return count == len(data)
}

func resourceVersionDigest(sums map[string][sha256.Size]byte) []byte {
	names := make([]string, 0, len(sums))
	for k := range sums {
		names = append(names, k)
	}
	sort.Strings(names)
	hash := sha256.New()
	for _, k := range names {
		sum := sums[k]
		hash.Write([]byte(k))
		hash.Write([]byte{0})
		hash.Write(sum[:])
	}
	return hash.Sum(nil)
}

// A damaged cache or another pending candidate can occupy the canonical
// directory. Duplicate URLs require a reproducible, still content-bound
// alternative, never a random name whose relationship to the files is lost.
func ruleSetVersionNames(digest []byte) []string {
	names := []string{"subscription-" + hex.EncodeToString(digest)}
	for i := range 16 {
		alt := sha256.Sum256(append(digest, byte(i)))
		names = append(names, "subscription-"+hex.EncodeToString(alt[:]))
	}
	return names
}

// Multiple rule sets can use one URL. The URL index proves only one file;
// for the others verify the original content-addressed version as a whole.
// Never infer that two responses from a shared URL had identical content.
func (h *Host) verifyRuleSetVersion(s *fullSubscription, sets []kernel.RuleSetConfig, verified map[string]bool) bool {
	return h.ruleSetVersionSums(context.Background(), s, sets, verified) != nil
}

// ruleSetVersionSums returns the digest of every rule set file of an intact
// version by path, or nil.
func (h *Host) ruleSetVersionSums(ctx context.Context, s *fullSubscription, sets []kernel.RuleSetConfig, verified map[string]bool) map[string][sha256.Size]byte {
	if s.SourceFile == nil {
		return nil
	}
	dir := filepath.Dir(s.SourceFile.Path)
	if h.resourceDir(s.SourceFile.Path) == "" || filepath.Dir(dir) != h.workspace || safeCacheDir(dir) != nil {
		return nil
	}
	source, err := hex.DecodeString(s.SourceFile.SHA256)
	if err != nil || len(source) != sha256.Size {
		return nil
	}
	sums := map[string][sha256.Size]byte{"source.raw": [sha256.Size]byte(source)}
	paths := map[string][sha256.Size]byte{}
	var total int
	for i, rs := range sets {
		if ctx.Err() != nil {
			return nil
		}
		name := "set-" + strconv.Itoa(i)
		path := filepath.Join(dir, name)
		// An independent, verified single-resource refresh may have moved
		// one declaration, but the old file is still part of the version.
		if !verified[rs.Path] && rs.Path != path {
			return nil
		}
		b, err := readSubscriptionResource(path, 16<<20)
		total += len(b)
		if err != nil || total > 96<<20 {
			return nil
		}
		sums[name] = sha256.Sum256(b)
		paths[path] = sums[name]
	}
	for _, name := range ruleSetVersionNames(resourceVersionDigest(sums)) {
		if name == filepath.Base(dir) {
			return paths
		}
	}
	return nil
}

// Reuse immutable, byte-identical accepted resources. Dir ownership is separate
// from their path: canceling a reused preview must never remove accepted bytes.
func (h *Host) stageResourceVersion(base document, data map[string][]byte) (dir, owned string, err error) {
	return h.stageResourceFiles(base, data, false)
}

func (h *Host) stageResourceFiles(base document, data map[string][]byte, duplicateURL bool) (dir, owned string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.resourceUsing == nil {
		h.resourceUsing = map[string]int{}
	}
	if len(data) == 0 {
		return "", "", nil
	}
	if !duplicateURL {
		refs, e := h.resourceRefs(base.text, base.format)
		if e != nil {
			return "", "", e
		}
		for _, name := range refNames(refs) {
			p := filepath.Join(h.workspace, name)
			if sameResourceData(p, data) {
				h.resourceUsing[p]++
				return p, "", nil
			}
		}
	}
	sums := make(map[string][sha256.Size]byte, len(data))
	for k, b := range data {
		sums[k] = sha256.Sum256(b)
	}
	digest := resourceVersionDigest(sums)
	names := []string{"subscription-" + hex.EncodeToString(digest)}
	if duplicateURL {
		names = ruleSetVersionNames(digest)
	}
	for _, name := range names {
		dir = filepath.Join(h.workspace, name)
		if _, e := userio.Lstat(dir); e != nil {
			break
		}
		if _, e := readPrivate(filepath.Join(dir, acceptedResourceMarker), 128); e == nil && sameResourceData(dir, data) {
			h.resourceUsing[dir]++
			return dir, "", nil
		}
		if !duplicateURL {
			unique := sha256.Sum256(append(digest, []byte(subscriptionID())...))
			dir = filepath.Join(h.workspace, "subscription-"+hex.EncodeToString(unique[:]))
		}
	}
	if e := userio.Mkdir(dir, 0700); e != nil {
		return "", "", e
	}
	h.resourceUsing[dir]++
	return dir, dir, nil
}

// Called only after successful document/kernel publication, under h.mu. Failures
// are maintenance-only and cannot roll back or change the publication result.
func (h *Host) collectResourceVersionsLocked(previous document, acceptedDir string) {
	current, e := h.resourceRefs(h.doc.text, h.doc.format)
	if e != nil {
		h.cacheFailure()
		return
	}
	before, e := h.resourceRefs(previous.text, previous.format)
	if e != nil {
		h.cacheFailure()
		return
	}
	state := cacheState{}
	p := filepath.Join(h.workspace, resourceCacheState)
	if len(current) == 0 && len(before) == 0 {
		if _, e := userio.Lstat(p); os.IsNotExist(e) {
			return
		}
	}
	if b, e := readPrivate(p, 1<<20); e == nil {
		if json.Unmarshal(b, &state) != nil {
			h.cacheFailure()
			return
		}
	} else if !os.IsNotExist(e) {
		h.cacheFailure()
		return
	}
	next := refNames(current)
	if !sameNames(next, state.Current) {
		state.Previous = refNames(before)
	}
	state.Current = next
	// Only known accepted directories acquire the marker. Legacy directories can
	// be adopted from document references; unproven orphan directories stay intact.
	for n := range current {
		d := filepath.Join(h.workspace, n)
		if safeCacheDir(d) != nil {
			h.cacheFailure()
			return
		}
		m := filepath.Join(d, acceptedResourceMarker)
		if _, e := userio.Lstat(m); os.IsNotExist(e) {
			if exclusiveDocumentWrite(m, []byte("Kat accepted resources\n")) != nil {
				h.cacheFailure()
				return
			}
		}
	}
	if acceptedDir != "" {
		if _, e := readPrivate(filepath.Join(acceptedDir, acceptedResourceMarker), 128); e != nil {
			h.cacheFailure()
			return
		}
	}
	bytes, _ := json.Marshal(state)
	if e := atomicWrite(p, bytes); e != nil {
		h.cacheFailure()
		return
	}
	for _, n := range state.Previous {
		if resourceVersionName.MatchString(n) {
			current[n] = true
		} else {
			h.cacheFailure()
			return
		}
	}
	for _, pending := range h.fullCandidates {
		refs, e := h.resourceRefs(pending.Text, pending.Format)
		if e != nil {
			h.cacheFailure()
			return
		}
		for n := range refs {
			current[n] = true
		}
		if n := h.resourceDir(pending.Dir); n != "" {
			current[n] = true
		}
	}
	for p := range h.resourceUsing {
		if n := h.resourceDir(p); n != "" {
			current[n] = true
		}
	}
	if h.server != nil {
		for _, p := range h.server.SubscriptionResourcePaths() {
			if n := h.resourceDir(p); n != "" {
				current[n] = true
			}
		}
	}
	backupDir := filepath.Join(h.workspace, "backups")
	if _, e := userio.Lstat(backupDir); e == nil {
		if safeCacheDir(backupDir) != nil {
			h.cacheFailure()
			return
		}
		entries, e := userio.ReadDir(backupDir)
		if e != nil {
			h.cacheFailure()
			return
		}
		// Never prune against a partial/unreadable backup set (including an in-flight
		// rotation). Read every retained backup, not just the most recent ten names.
		for _, entry := range entries {
			format, e := formatFromName(entry.Name())
			if e != nil {
				h.cacheFailure()
				return
			}
			b, e := readPrivate(filepath.Join(backupDir, entry.Name()), maxDocument)
			if e != nil {
				h.cacheFailure()
				return
			}
			refs, e := h.resourceRefs(string(b), format)
			if e != nil {
				h.cacheFailure()
				return
			}
			for n := range refs {
				current[n] = true
			}
		}
	} else if !os.IsNotExist(e) {
		h.cacheFailure()
		return
	}
	// The frozen pre-upgrade source is also a rollback root. Ordinary rotating
	// backups must not collect the resources needed by candidate 13's source.
	for _, format := range []DocumentFormat{FormatJSON, FormatYAML, FormatYML} {
		path := filepath.Join(h.workspace, "subscription-v1-before-upgrade."+string(format))
		b, e := readPrivate(path, maxDocument)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			h.cacheFailure()
			return
		}
		refs, e := h.resourceRefs(string(b), format)
		if e != nil {
			h.cacheFailure()
			return
		}
		for n := range refs {
			current[n] = true
		}
	}
	entries, e := userio.ReadDir(h.workspace)
	if e != nil {
		h.cacheFailure()
		return
	}
	for _, entry := range entries {
		n := entry.Name()
		if !resourceVersionName.MatchString(n) || current[n] {
			continue
		}
		dir := filepath.Join(h.workspace, n)
		if safeCacheDir(dir) != nil {
			continue
		}
		if _, e := readPrivate(filepath.Join(dir, acceptedResourceMarker), 128); e != nil {
			continue
		}
		if e := removeResourceVersion(h.workspace, n); e != nil {
			h.cacheFailure()
		}
	}
}
func formatFromName(name string) (DocumentFormat, error) {
	switch filepath.Ext(name) {
	case ".json":
		return FormatJSON, nil
	case ".yaml":
		return FormatYAML, nil
	case ".yml":
		return FormatYML, nil
	}
	return "", errors.New("unknown backup format")
}
func removeResourceVersion(root, name string) error {
	if !resourceVersionName.MatchString(name) {
		return errors.New("not a Kat resource version")
	}
	path := filepath.Join(root, name)
	// Reject every reparse point before deleting anything. OpenRoot then confines
	// deletion even if an entry is swapped after this check; RemoveAll never follows
	// symbolic links. Unknown trees are retained rather than traversed.
	if e := userio.WalkDir(path, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("cache link")
		}
		return rejectReparse(p)
	}); e != nil {
		return e
	}
	r, e := userio.OpenRoot(root)
	if e != nil {
		return e
	}
	defer r.Close()
	return r.RemoveAll(name)
}

// Metadata points only into an accepted immutable subscription directory. It
// does not grant arbitrary filesystem reads or change the ownership model.
type subscriptionLocal struct {
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Updated  int64  `json:"updated"`
	Interval int64  `json:"interval"`
}

func (h *Host) subscriptionLocalBytes(old *fullSubscription, url string, limit int64) ([]byte, int64) {
	if old == nil {
		return nil, 0
	}
	v := old.Resources[url]
	b := h.verifiedSubscriptionBytes(v, limit)
	if b == nil {
		return nil, 0
	}
	return b, v.Updated
}

func (h *Host) verifiedSubscriptionBytes(v subscriptionLocal, limit int64) []byte {
	if h.resourceDir(v.Path) == "" || safeCacheDir(filepath.Dir(v.Path)) != nil {
		return nil
	}
	b, e := readSubscriptionResource(v.Path, limit)
	if e != nil {
		return nil
	}
	hash := sha256.Sum256(b)
	if hex.EncodeToString(hash[:]) != v.SHA256 {
		return nil
	}
	return b
}

// Keep the legacy URL entry for the last declaration. Earlier declarations
// get independent timestamps and digests in the same map. A '#' cannot occur
// in an import URL. These keys are metadata only, never download addresses.
func sharedRuleSetKey(url string, index int) string {
	return url + "#kat-set-" + strconv.Itoa(index)
}

// Only a successful individual refresh can move an alias out of its
// original set-N slot. Missing source metadata is not proof of a move.
func needsSetVersion(key string, local subscriptionLocal) bool {
	if !strings.Contains(key, "#") {
		return false
	}
	file := filepath.Base(local.Path)
	if !strings.HasPrefix(file, "resource-") {
		return true
	}
	sum, err := hex.DecodeString(local.SHA256)
	if err != nil || len(sum) != sha256.Size {
		return true
	}
	// A new single-resource directory is content-addressed independently.
	digest := resourceVersionDigest(map[string][sha256.Size]byte{file: [sha256.Size]byte(sum)})
	return filepath.Base(filepath.Dir(local.Path)) != "subscription-"+hex.EncodeToString(digest)
}

// savedSets resolves by the accepted source name, not the new declaration
// order or a possibly colliding sanitized display name.
type savedSets struct {
	ctx    context.Context // of the one preview it serves
	h      *Host
	old    *fullSubscription
	sets   map[string]kernel.RuleSetConfig // by accepted internal name
	index  map[string]int                  // accepted order, before any rename/reorder
	legacy func() []route.RuleSetOptions
	own    map[string]subscriptionLocal // recorded digests by path
	sums   func() map[string][sha256.Size]byte
}

func (h *Host) savedSets(ctx context.Context, old *fullSubscription) *savedSets {
	s := &savedSets{ctx: ctx, h: h, old: old, sets: map[string]kernel.RuleSetConfig{}, index: map[string]int{}, own: map[string]subscriptionLocal{}}
	var sets []kernel.RuleSetConfig
	if old != nil {
		for i, raw := range old.Snapshot.RuleSets {
			var rs kernel.RuleSetConfig
			if json.Unmarshal(raw, &rs) == nil {
				s.index[rs.Name] = i
				s.sets[rs.Name] = rs
				sets = append(sets, rs)
			}
		}
		for key, local := range old.Resources {
			if !needsSetVersion(key, local) {
				s.own[local.Path] = local
			}
		}
	}
	// Only legacy aliases lack their own URL. Recover it from verified
	// source bytes, never from a sibling or from the incoming declaration.
	s.legacy = sync.OnceValue(func() []route.RuleSetOptions {
		if old == nil || old.SourceFile == nil || ctx.Err() != nil || filepath.Base(old.SourceFile.Path) != "source.raw" {
			return nil
		}
		b := h.verifiedSubscriptionBytes(*old.SourceFile, provider.MaxSize)
		if len(b) == 0 {
			return nil
		}
		f, err := provider.ParseFull(b, "")
		if err != nil || len(f.RuleSets) != len(old.Snapshot.RuleSets) {
			return nil
		}
		return f.RuleSets
	})
	// Reads the whole version, so at most once and only when needed.
	s.sums = sync.OnceValue(func() map[string][sha256.Size]byte {
		verified := map[string]bool{}
		for key, local := range old.Resources {
			if needsSetVersion(key, local) {
				continue // verify against the complete digests below, without rereading
			}
			if ctx.Err() != nil || len(h.verifiedSubscriptionBytes(local, 64<<20)) == 0 {
				return nil
			}
			verified[local.Path] = true
		}
		sums := h.ruleSetVersionSums(ctx, old, sets, verified)
		for key, local := range old.Resources {
			if needsSetVersion(key, local) {
				if sum, ok := sums[local.Path]; !ok || hex.EncodeToString(sum[:]) != local.SHA256 {
					return nil
				}
			}
		}
		return sums
	})
	return s
}

// accepted returns the accepted declaration of the set with this source name,
// and whether the subscription had such a set at all.
func (s *savedSets) accepted(origin, name string) (kernel.RuleSetConfig, bool) {
	if s.old == nil {
		return kernel.RuleSetConfig{}, false
	}
	was, known := s.old.SetNames[origin]
	if !known {
		was = name
	}
	set, declared := s.sets[was]
	if !known && !declared && len(s.old.SetNames) == 0 && len(s.sets) == 0 {
		known = len(s.old.Resources) > 0 // its declarations are gone: assume so
	}
	return set, known || declared
}

// A URL alone is not an identity. Only the old declaration's verified
// bytes are eligible for a TTL hit or an offline fallback. Missing proof
// means a fresh fetch is required, even if a sibling has a valid digest.
func (s *savedSets) cached(origin string, next route.RuleSetOptions) ([]byte, int64, bool) {
	if s.old == nil {
		return nil, 0, false
	}
	name, known := s.old.SetNames[origin]
	was, ok := s.sets[name]
	if !known || !ok || was.Path == "" || was.Format != next.Format || was.Behavior != next.Behavior {
		return nil, 0, false
	}
	local := s.old.Resources[next.URL]
	if local.Path == "" {
		return nil, 0, false
	}
	if local.Path == was.Path {
		return s.h.verifiedSubscriptionBytes(local, 16<<20), local.Updated, true
	}
	i := s.index[was.Name]
	key := sharedRuleSetKey(next.URL, i)
	if local, ok := s.old.Resources[key]; ok {
		if local.Path != was.Path {
			return nil, 0, false
		}
		if needsSetVersion(key, local) {
			return s.versionBytes(was.Path), local.Updated, false
		}
		return s.h.verifiedSubscriptionBytes(local, 16<<20), local.Updated, false
	}
	if _, indexed := s.own[was.Path]; indexed {
		return nil, 0, false
	}
	original := s.legacy()
	if i >= len(original) || original[i].Name != origin || original[i].URL != next.URL || original[i].Format != was.Format || original[i].Behavior != was.Behavior {
		return nil, 0, false
	}
	// There was no per-set timestamp in this file. Retry immediately, but
	// permit an offline fallback to the exact accepted version.
	return s.versionBytes(was.Path), 0, false
}

func (s *savedSets) versionBytes(path string) []byte {
	if sum, ok := s.sums()[path]; ok && s.ctx.Err() == nil {
		if b, err := readSubscriptionResource(path, 16<<20); err == nil && sha256.Sum256(b) == sum {
			return b
		}
	}
	return nil
}

// empty reports that replacing this set by an empty one loses nothing: it is
// new, or its accepted copy is intact and has no entry either.
func (s *savedSets) empty(origin, name string) bool {
	was, known := s.accepted(origin, name)
	if !known {
		return true
	}
	if was.Path == "" {
		return false
	}
	var b []byte
	if local, ok := s.own[was.Path]; ok {
		b = s.h.verifiedSubscriptionBytes(local, 16<<20)
	} else {
		b = s.versionBytes(was.Path)
	}
	return len(b) > 0 && s.ctx.Err() == nil && route.EmptySubscriptionSet(route.RuleSetOptions(was), b)
}

func (h *Host) subscriptionResource(ctx context.Context, old *fullSubscription, url string, ttl time.Duration, policy *clientegress.Policy, limit int64, empty func([]byte) bool) ([]byte, int64, error) {
	b, updated := h.subscriptionLocalBytes(old, url, limit)
	return h.fetchOrKeepResource(ctx, url, ttl, policy, limit, b, updated, empty)
}

func (h *Host) fetchOrKeepResource(ctx context.Context, url string, ttl time.Duration, policy *clientegress.Policy, limit int64, b []byte, updated int64, empty func([]byte) bool) ([]byte, int64, error) {
	if len(b) > 0 && updated > 0 && time.Now().Unix()-updated < int64(ttl/time.Second) {
		return b, updated, nil
	}
	fresh, e := h.fetchSubscriptionResource(ctx, url, policy, limit)
	if e != nil && len(b) > 0 {
		return b, updated, nil
	}
	if e != nil {
		return nil, 0, e
	}
	// Like a failed download: an empty answer must not end the rules of a set
	// that had some. The saved copy stays due for the next refresh. A larger
	// answer cannot be empty in practice and is parsed only once, later.
	if empty != nil && len(b) > 0 && len(fresh) <= 64<<10 && empty(fresh) && ctx.Err() == nil && !empty(b) {
		return b, updated, nil
	}
	return fresh, time.Now().Unix(), nil
}

// Only native supplies this optional static proxy. It never changes the saved
// route for the main subscription or enters the accepted document.
type resourceProxyKey struct{}
type ResourceAttempt struct {
	Route      string `json:"route"`
	Stage      string `json:"stage"`
	Category   string `json:"category"`
	HTTPStatus int    `json:"http_status,omitempty"`
}
type resourceAttemptsError struct {
	attempts []ResourceAttempt
	first    ResourceAttempt
	last     ResourceAttempt
	cause    error
}

func (e *resourceAttemptsError) Error() string { return "subscription resource routes exhausted" }
func (e *resourceAttemptsError) Unwrap() error { return e.cause }
func resourceRoute(ctx context.Context) string {
	if kernel, _ := ctx.Value(resourceKernelKey{}).(bool); kernel {
		return "kernel_rules"
	}
	if bootstrapFrom(ctx) != nil {
		return "windows_static_http"
	}
	return "direct"
}
func resourceAttempt(ctx context.Context, e error) ResourceAttempt {
	f := safeFailure(ctx, "connect", e).(*downloadFailure)
	return ResourceAttempt{Route: resourceRoute(ctx), Stage: f.stage, Category: f.category, HTTPStatus: f.status}
}
func (h *Host) fetchSubscriptionResource(ctx context.Context, url string, policy *clientegress.Policy, limit int64) ([]byte, error) {
	b, firstErr := h.fetchFull(ctx, url, policy, limit)
	if firstErr == nil {
		return b, nil
	}
	// Never resurrect a canceled preview, replaced egress or shutdown epoch.
	if ctx.Err() != nil || errors.Is(firstErr, context.Canceled) {
		return nil, firstErr
	}
	next := context.WithValue(ctx, resourceKernelKey{}, false)
	if kernel, _ := ctx.Value(resourceKernelKey{}).(bool); !kernel {
		// Stopped: saved route first; optional static HTTP proxy second. A saved
		// system-proxy route must not be redundantly retried as the same route.
		p, _ := ctx.Value(resourceProxyKey{}).(*bootstrapProxy)
		if bootstrapFrom(ctx) != nil || p == nil {
			return nil, firstErr
		}
		next = context.WithValue(next, bootstrapKey{}, p)
	}
	b, lastErr := h.fetchFull(next, url, policy, limit)
	if lastErr == nil {
		return b, nil
	}
	return nil, &resourceAttemptsError{first: resourceAttempt(ctx, firstErr), last: resourceAttempt(next, lastErr), cause: lastErr}
}

type subscriptionHeadersKey struct{}
type subscriptionHeaders struct {
	captured                 bool
	title, disposition       string
	userinfo, updateInterval string
}

func subscriptionName(ctx context.Context, raw string) string {
	clean := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" || len(s) > 128 || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
			return ""
		}
		return s
	}
	if h, ok := ctx.Value(subscriptionHeadersKey{}).(*subscriptionHeaders); ok {
		title := h.title
		if strings.HasPrefix(strings.ToLower(title), "base64:") {
			v := strings.TrimSpace(title[7:])
			for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
				if b, err := e.DecodeString(v); err == nil {
					title = string(b)
					break
				}
			}
		}
		if !strings.HasPrefix(strings.ToLower(h.title), "base64:") {
			for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
				if b, err := e.DecodeString(title); err == nil && clean(string(b)) != "" {
					title = string(b)
					break
				}
			}
		}
		if s := clean(title); s != "" {
			return s
		}
		if _, p, e := mime.ParseMediaType(h.disposition); e == nil {
			if s := clean(path.Base(p["filename"])); s != "" && s != "." {
				return s
			}
		}
	}
	u, e := url.Parse(raw)
	if e != nil {
		return ""
	}
	if s := clean(path.Base(strings.TrimRight(u.Path, "/"))); s != "" && s != "." && s != "/" {
		return s
	}
	return clean(u.Hostname())
}

// An absent/invalid field stays absent, never an invented zero allowance/date.
type subscriptionUserInfo struct {
	Upload   uint64  `json:"upload"`
	Download uint64  `json:"download"`
	Total    *uint64 `json:"total,omitempty"`
	Expire   *int64  `json:"expire,omitempty"`
}

func parseSubscriptionUserInfo(s string) *subscriptionUserInfo {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	values := map[string]uint64{}
	for _, part := range strings.Split(s, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			return nil
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		if key != "upload" && key != "download" && key != "total" && key != "expire" {
			continue
		}
		if _, ok := values[key]; ok {
			return nil
		}
		v, e := strconv.ParseUint(strings.TrimSpace(kv[1]), 10, 53)
		if e != nil {
			return nil
		}
		values[key] = v
	}
	up, u := values["upload"]
	down, d := values["download"]
	if !u || !d || up+down > 1<<53-1 {
		return nil
	}
	info := &subscriptionUserInfo{Upload: up, Download: down}
	if v, ok := values["total"]; ok && v > 0 {
		info.Total = &v
	}
	if v, ok := values["expire"]; ok && v > 0 {
		n := int64(v)
		info.Expire = &n
	}
	return info
}
func parseSubscriptionInterval(s string) int {
	hours, e := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	if e != nil || hours == 0 || hours > 720 {
		return 0
	}
	return int(hours) * 3600
}
func captureSubscriptionHeaders(ctx context.Context, header interface{ Get(string) string }) {
	if h, ok := ctx.Value(subscriptionHeadersKey{}).(*subscriptionHeaders); ok && !h.captured {
		h.captured = true
		h.title = header.Get("profile-title")
		h.disposition = header.Get("Content-Disposition")
		h.userinfo = header.Get("subscription-userinfo")
		h.updateInterval = header.Get("profile-update-interval")
	}
}

// Resources may be user-owned/shared paths, even when referenced by editable
// subscription metadata. Reading them must never chmod or rewrite their ACL.
// New subscription caches are protected separately when they are created.
func readSubscriptionResource(path string, limit int64) ([]byte, error) {
	b, _, err := readSubscriptionResourceStat(path, limit)
	return b, err
}

// statSubscriptionResource verifies regular-file, no-symlink/reparse, SameFile,
// and byte-limit invariants without reading file contents onto the Go heap.
func statSubscriptionResource(path string, limit int64) (os.FileInfo, error) {
	if limit <= 0 || limit > 64<<20 {
		return nil, errResourceLimit
	}
	before, err := userio.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errResourceShape
	}
	f, err := openSubscriptionResource(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(before, st) {
		return nil, errResourceShape
	}
	if st.Size() > limit {
		return nil, errResourceLimit
	}
	return st, nil
}

func readSubscriptionResourceStat(path string, limit int64) ([]byte, os.FileInfo, error) {
	if limit <= 0 || limit > 64<<20 {
		return nil, nil, errResourceLimit
	}
	before, err := userio.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, errResourceShape
	}
	// Open the leaf without following a symlink/reparse point. Check the opened
	// file, not only a prior pathname test (a replacement could race with Lstat).
	f, err := openSubscriptionResource(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(before, st) {
		return nil, nil, errResourceShape
	}
	if st.Size() > limit {
		return nil, nil, errResourceLimit
	}
	// Stat is an allocation hint only; the same handle is still read to EOF
	// through the original limit+1 guard, even if the file grows or shrinks.
	hint := st.Size()
	if hint < 0 {
		hint = 0
	}
	buf := bytes.NewBuffer(make([]byte, 0, int(hint)+bytes.MinRead))
	_, err = buf.ReadFrom(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, err
	}
	b := buf.Bytes()
	if int64(len(b)) > limit {
		return nil, nil, errResourceLimit
	}
	// A raced size change may grow or leave a mostly empty hinted buffer.
	// Do not retain that spare allocation in an in-memory database reader.
	if cap(b)-len(b) > bytes.MinRead {
		compact := make([]byte, len(b))
		copy(compact, b)
		b = compact
	}
	return b, st, nil
}

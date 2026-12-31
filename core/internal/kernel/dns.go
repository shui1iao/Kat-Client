package kernel

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"github.com/shui1iao/Kat/internal/outbound"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type dnsCacheEntry struct {
	ips     []netip.Addr
	expires time.Time
	server  string
	epoch   uint64
}
type dnsDial func(context.Context, string, string) (net.Conn, error)

type dnsFlightKey struct {
	name  string
	epoch uint64
	seq   uint64
}

type dnsFlight struct {
	done   chan struct{}
	ips    []netip.Addr
	server string
	err    error
	dnsWaiters
	canceled bool
	cancel   context.CancelFunc
	// Staged by the worker, published only while this flight owns the key.
	expires   time.Time
	cacheable bool
}

// Worker-local, one entry per configured step plus the optional system
// fallback. Zero means finished, -1 pending, otherwise the caller deadline
// under which that particular step ran out of time.
type dnsLookupSteps [maxDNSServers + 1]int64

const dnsStepPending = -1

func (steps *dnsLookupSteps) expirePending(deadline int64) {
	for i, state := range steps {
		if state == dnsStepPending {
			steps[i] = deadline
		}
	}
}

func (steps *dnsLookupSteps) extend(deadline int64) bool {
	retry := false
	for i, state := range steps {
		if state > 0 && state < deadline {
			steps[i] = dnsStepPending
			retry = true
		}
	}
	return retry
}

type dnsWaiters struct {
	waiters int // resolver.mu; zero means draining, not joinable
	// The latest live caller drives the split between upstreams. Remove
	// canceled deadlines as well so they cannot starve later upstreams.
	deadlines map[int64]int // resolver.mu; lazily allocated on the first join
	latest    atomic.Int64
	// The earliest live caller; a wire query keeps later upstreams within reach of it.
	first   atomic.Int64
	refresh func() // resolver.mu; re-arm the split if the budget shrinks
}

func (f *dnsWaiters) joinLocked(dl int64) {
	current := f.latest.Load()
	if f.deadlines == nil {
		f.deadlines = map[int64]int{current: 1}
	}
	f.waiters++
	f.deadlines[dl]++
	if dl > current {
		f.latest.Store(dl)
	}
	if first := f.first.Load(); first != 0 && dl < first {
		f.first.Store(dl)
		if f.refresh != nil {
			f.refresh()
		}
	}
}

func (f *dnsWaiters) leaveLocked(dl int64) bool {
	f.waiters--
	if f.waiters == 0 {
		return true
	}
	f.deadlines[dl]--
	if f.deadlines[dl] == 0 {
		delete(f.deadlines, dl)
		if dl == f.first.Load() {
			next := int64(math.MaxInt64)
			for d := range f.deadlines {
				next = min(next, d)
			}
			f.first.Store(next) // later: a sleeping timer rechecks it
		}
		if dl == f.latest.Load() {
			var next int64
			for d := range f.deadlines {
				if d > next {
					next = d
				}
			}
			f.latest.Store(next)
			if f.refresh != nil {
				f.refresh()
			}
		}
	}
	return false
}

// Only one worker owns a flight. Its nested step and chain timers are
// installed and unwound in stack order. Guard changes with the same lock
// as waiter admission so a concurrent cancellation cannot miss a timer.
func (r *internalDNS) withDNSDeadline(parent context.Context, w *dnsWaiters, target func() time.Time) (context.Context, context.CancelFunc) {
	r.mu.Lock()
	ctx, stop, refresh := newDynamicDeadline(parent, target)
	outer := w.refresh
	w.refresh = func() {
		if outer != nil {
			outer()
		}
		refresh()
	}
	r.mu.Unlock()
	return ctx, func() {
		r.mu.Lock()
		w.refresh = outer
		r.mu.Unlock()
		stop()
	}
}

// Growing budgets are rechecked when the timer fires. A reduction must
// also wake a timer which is already sleeping on the old, later target.
func newDynamicDeadline(parent context.Context, targetFn func() time.Time) (context.Context, context.CancelFunc, func()) {
	sub, cancel := context.WithCancel(parent)
	rem := time.Until(targetFn())
	if rem <= 0 {
		cancel()
		return sub, cancel, func() {}
	}
	var mu sync.Mutex
	var tm *time.Timer
	var fire func()
	fire = func() {
		mu.Lock()
		defer mu.Unlock()
		if sub.Err() != nil {
			return
		}
		if wait := time.Until(targetFn()); wait > 0 {
			tm.Reset(wait)
			return
		}
		cancel()
	}
	mu.Lock()
	tm = time.AfterFunc(rem, fire)
	mu.Unlock()
	return sub, func() {
		mu.Lock()
		tm.Stop()
		cancel()
		mu.Unlock()
	}, fire
}

func (r *internalDNS) releaseFlightWaiter(fkey dnsFlightKey, fl *dnsFlight, deadline int64) {
	r.mu.Lock()
	stop := fl.leaveLocked(deadline) && !fl.canceled
	if stop {
		fl.canceled = true
		if r.inflight[fkey] == fl {
			delete(r.inflight, fkey)
		}
	}
	cancel := fl.cancel
	r.mu.Unlock()
	if stop {
		if cancel != nil {
			cancel()
		}
		<-fl.done
	}
}

type internalDNS struct {
	diagnostic   func(context.Context, outbound.Diagnostic)
	eventSink    func(DNSEvent)
	protected    bool
	respectRules bool
	endpointDial dnsDial
	ruleDial     dnsDial
	tlsRootCAs   *x509.CertPool
	local        *internalDNS
	disableIPv6  bool
	policyOnly   bool
	rules        []dnsPolicyRuntime
	hosts        map[string][]netip.Addr
	physical     []netip.Addr
	systemQuery  func(context.Context, []byte) ([]byte, error)
	dnsContext   func(context.Context) (context.Context, func(), uint64)
	wireCache    map[string]dnsWireEntry
	wireFlights  map[dnsWireFlightKey]*dnsWireFlight
	upstreams    []*dnsUpstream

	wireAvailable *dnsWireQueue // only while callers are waiting for admission
	wireWaking    int           // places reserved for notified groups (mu)
	// Instance-local I/O seam; production always uses the ordinary direct dialer.
	dial      func(context.Context, string, string) (net.Conn, error)
	capacity  int
	slots     chan struct{}
	mu        sync.Mutex
	clearSeq  uint64
	cache     map[string]dnsCacheEntry
	inflight  map[dnsFlightKey]*dnsFlight
	now       func() time.Time
	bootstrap func(context.Context, string, string) ([]netip.Addr, error)
	owner     *Server
}

type dnsUpstream struct {
	ep        dnsEndpoint
	resolver  *internalDNS
	transport *http.Transport
	client    *http.Client
}

func newInternalDNS(o *DNSOptions) (*internalDNS, error) {
	eps, e := dnsEndpoints(o)
	if e != nil {
		return nil, e
	}
	r := &internalDNS{capacity: 256, slots: make(chan struct{}, 64), cache: make(map[string]dnsCacheEntry), inflight: make(map[dnsFlightKey]*dnsFlight), now: time.Now, bootstrap: net.DefaultResolver.LookupNetIP, dial: (&net.Dialer{}).DialContext}
	if o != nil && o.CacheEntries != nil {
		r.capacity = *o.CacheEntries
	}
	if r.capacity < 0 || r.capacity > 4096 {
		return nil, errNetworkConfig
	}
	r.wireCache = map[string]dnsWireEntry{}
	r.hosts = map[string][]netip.Addr{}
	if err := validateDNSPolicy(o); err != nil {
		return nil, err
	}
	if o != nil {
		r.respectRules = o.RespectRules
		for name, addresses := range o.Hosts {
			for _, s := range addresses {
				ip, _ := netip.ParseAddr(s)
				key := strings.ToLower(strings.TrimSuffix(name, "."))
				r.hosts[key] = append(r.hosts[key], ip.Unmap())
			}
		}
		rules, _ := effectiveDNSRules(o)
		for _, rule := range rules {
			child, err := newInternalDNS(&DNSOptions{Servers: rule.Servers, CacheEntries: o.CacheEntries, RespectRules: o.RespectRules})
			if err != nil {
				return nil, err
			}
			child.policyOnly = true
			r.rules = append(r.rules, dnsPolicyRuntime{rule, child})
		}
	}
	for _, ep := range eps {
		u := &dnsUpstream{ep: ep, resolver: r}
		if ep.scheme == "https" {
			// No environment proxy or redirects; every endpoint owns its pool.
			u.transport = &http.Transport{MaxConnsPerHost: 64, MaxIdleConns: 8, MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 5 * time.Second, TLSHandshakeTimeout: 5 * time.Second, MaxResponseHeaderBytes: 8192, DisableCompression: true, ForceAttemptHTTP2: false}
			u.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) { return u.connect(ctx, "tcp") }
			u.client = &http.Client{Transport: u.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("DNS redirect rejected") }}
		}
		r.upstreams = append(r.upstreams, u)
	}
	return r, nil
}
func (r *internalDNS) beginHostScope(epoch uint64) dnsHostScope {
	if r == nil || r.owner == nil {
		return dnsHostScope{}
	}
	return r.owner.beginDNSHostScopeWithEpoch(epoch)
}

func (r *internalDNS) recordHosts(name string, ips []netip.Addr, ttl time.Duration, fromCache bool, scope dnsHostScope) {
	if r == nil || r.owner == nil || len(ips) == 0 {
		return
	}
	r.owner.recordDNSResolved(name, ips, ttl, fromCache, scope)
}

func (r *internalDNS) recordHostWire(wire []byte, rem time.Duration, fromCache bool, scope dnsHostScope) {
	if r == nil || r.owner == nil || len(wire) < 12 {
		return
	}
	r.owner.recordDNSWire(wire, rem, fromCache, scope)
}

func (r *internalDNS) close() {
	r.closeVisited(map[*internalDNS]bool{})
}
func (r *internalDNS) cached(name string) ([]netip.Addr, bool) {
	ips, _, ok := r.cachedAnswer(name)
	return ips, ok
}
func (r *internalDNS) cachedAnswer(name string) ([]netip.Addr, string, bool) {
	ips, srv, _, ok := r.cachedAnswerRem(name)
	return ips, srv, ok
}
func (r *internalDNS) cachedAnswerRem(name string) ([]netip.Addr, string, time.Duration, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.cache[name]
	if !ok {
		return nil, "", 0, false
	}
	now := r.now()
	if e.epoch != r.dnsEpoch() || !e.expires.After(now) {
		delete(r.cache, name)
		return nil, "", 0, false
	}
	return append([]netip.Addr(nil), e.ips...), e.server, e.expires.Sub(now), true
}
func (r *internalDNS) cachePut(name string, ips []netip.Addr, ttl time.Duration) {
	r.cachePutFrom(name, ips, ttl, "")
}
func (r *internalDNS) currentClearSeq() uint64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	seq := r.clearSeq
	r.mu.Unlock()
	return seq
}

func (r *internalDNS) cachePutFrom(name string, ips []netip.Addr, ttl time.Duration, server string, epoch ...uint64) {
	r.cachePutScoped(name, ips, ttl, server, r.currentClearSeq(), epoch...)
}

func (r *internalDNS) cachePutScoped(name string, ips []netip.Addr, ttl time.Duration, server string, expectedSeq uint64, epoch ...uint64) {
	wanted := r.dnsEpoch()
	if len(epoch) > 0 {
		wanted = epoch[0]
	}
	if r.capacity == 0 || ttl <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if wanted != r.dnsEpoch() || r.clearSeq != expectedSeq {
		return
	}
	now := r.now()
	r.storeAnswerLocked(name, ips, server, wanted, now, now.Add(ttl))
}

func (r *internalDNS) storeAnswerLocked(name string, ips []netip.Addr, server string, epoch uint64, now, expires time.Time) {
	if r.capacity == 0 || !expires.After(now) {
		return
	}
	// Reads and list snapshots already reject stale entries. As with the wire
	// cache, only a new key at capacity needs a sweep and possibly eviction.
	if _, ok := r.cache[name]; !ok && len(r.cache) >= r.capacity {
		var oldest string
		var earliest time.Time
		for k, e := range r.cache {
			if e.epoch != epoch || !e.expires.After(now) {
				delete(r.cache, k)
				continue
			}
			if earliest.IsZero() || e.expires.Before(earliest) {
				oldest, earliest = k, e.expires
			}
		}
		if len(r.cache) >= r.capacity {
			delete(r.cache, oldest)
		}
	}
	r.cache[name] = dnsCacheEntry{ips: append([]netip.Addr(nil), ips...), expires: expires, server: server, epoch: epoch}
}
func (r *internalDNS) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	ips, _, _, err := r.lookupAnswer(ctx, name)
	return ips, err
}
func (r *internalDNS) lookupAnswer(ctx context.Context, name string) (answer []netip.Addr, server string, cached bool, result error) {
	start := time.Now()
	mode := "custom"
	if len(r.upstreams) == 0 {
		mode = "system"
	}
	delegated := false
	defer func() {
		category, native := outbound.Category(result)
		hit := cached
		elapsed := time.Since(start).Milliseconds()
		if !delegated && result == nil && !isBootstrapDNS(ctx) && !isDNSNoProxy(ctx) {
			if hit {
				outbound.ObserveTiming(ctx, outbound.StageDNS, 0)
			} else {
				outbound.ObserveTiming(ctx, outbound.StageDNS, time.Since(start))
			}
		}
		r.observe(ctx, outbound.Diagnostic{Stage: "dns_lookup", Category: category, Protocol: mode, Native: native, ElapsedMS: outbound.Known(uint64(elapsed)), CacheHit: &hit})
		if !delegated && r.eventSink != nil && result != context.Canceled {
			outcome := "ok"
			if result != nil {
				outcome = "error"
			} else if len(answer) == 0 {
				outcome = "nodata"
			}
			addrs := make([]string, 0, len(answer))
			has4, has6 := false, false
			for _, ip := range answer {
				addrs = append(addrs, ip.String())
				if ip.Is4() {
					has4 = true
				} else {
					has6 = true
				}
			}
			qt := "A+AAAA"
			if r.disableIPv6 || (has4 && !has6) {
				qt = "A"
			} else if has6 && !has4 {
				qt = "AAAA"
			}
			srv := server
			if srv == "" && mode == "system" {
				srv = "system"
			}
			r.eventSink(DNSEvent{
				Time:       time.Now(),
				Name:       strings.ToLower(strings.TrimSuffix(name, ".")),
				QType:      qt,
				Addresses:  addrs,
				Server:     srv,
				Cached:     cached,
				DurationMS: elapsed,
				Outcome:    outcome,
				Source:     dnsSourceOf(ctx, "kernel"),
			})
		}
	}()
	ctx, cancel, epoch := r.dnsScope(ctx)
	defer cancel()
	hostScope := r.beginHostScope(epoch)
	startSeq := r.currentClearSeq()
	name, e := dnsName(name)
	if e != nil {
		return nil, "", false, errDNS
	}
	if ctx.Err() != nil {
		return nil, "", false, ctx.Err()
	}
	if ips, ok := r.host(name); ok {
		r.recordHosts(name, ips, time.Hour, false, hostScope)
		return ips, "hosts", false, nil
	}
	if p := r.policy(name); p != r {
		delegated = true
		return p.lookupAnswer(ctx, name)
	}
	if r.local != nil && localDNSName(name) {
		delegated = true
		return r.local.lookupAnswer(ctx, name)
	}
	if r.capacity > 0 {
		if ips, server, rem, ok := r.cachedAnswerRem(name); ok {
			if epoch != r.dnsEpoch() {
				return nil, "", false, context.Canceled
			}
			r.recordHosts(name, ips, rem, true, hostScope)
			return ips, server, true, nil
		}
	}
	if len(r.upstreams) > 0 {
		deadline, ok := ctx.Deadline()
		if !ok {
			return nil, "", false, errDNS
		}
		if time.Until(deadline) <= 0 {
			return nil, "", false, context.DeadlineExceeded
		}
	}
	var initDLNano int64
	if dl, ok := ctx.Deadline(); ok {
		initDLNano = dl.UnixNano()
	}
	fkey := dnsFlightKey{name: name, epoch: epoch, seq: startSeq}
	r.mu.Lock()
	if r.inflight == nil {
		r.inflight = make(map[dnsFlightKey]*dnsFlight)
	}
	if fl, exists := r.inflight[fkey]; exists && !fl.canceled {
		fl.joinLocked(initDLNano)
		r.mu.Unlock()
		select {
		case <-fl.done:
			if epoch != r.dnsEpoch() {
				return nil, "", false, context.Canceled
			}
			if fl.err != nil {
				if ctx.Err() != nil {
					return nil, "", false, ctx.Err()
				}
				return nil, "", false, fl.err
			}
			return append([]netip.Addr(nil), fl.ips...), fl.server, false, nil
		case <-ctx.Done():
			r.releaseFlightWaiter(fkey, fl, initDLNano)
			return nil, "", false, ctx.Err()
		}
	}
	baseCtx, cancelScope, scopeEpoch := r.dnsScope(context.WithoutCancel(ctx))
	if scopeEpoch != epoch {
		cancelScope()
		r.mu.Unlock()
		return nil, "", false, context.Canceled
	}
	var fctx context.Context
	var fcancel context.CancelFunc
	var systemEnd time.Time
	if dl, ok := ctx.Deadline(); ok && len(r.upstreams) > 0 {
		fctx, fcancel = context.WithTimeout(baseCtx, max(time.Until(dl), 5*time.Second))
	} else {
		fctx, fcancel = context.WithCancel(baseCtx)
		if ok {
			systemEnd = time.Now().Add(5 * time.Second)
			if dl.After(systemEnd) {
				systemEnd = dl
			}
		}
	}
	stopFlight := func() {
		fcancel()
		cancelScope()
	}
	fl := &dnsFlight{
		done:       make(chan struct{}),
		dnsWaiters: dnsWaiters{waiters: 1},
		cancel:     stopFlight,
	}
	fl.latest.Store(initDLNano)
	r.inflight[fkey] = fl
	r.mu.Unlock()

	go func() {
		defer stopFlight()
		var steps dnsLookupSteps
		for i := range r.upstreams {
			steps[i] = dnsStepPending
		}
		if !r.policyOnly {
			steps[len(r.upstreams)] = dnsStepPending
		}
		for {
			attempt, stop := fctx, func() {}
			if !systemEnd.IsZero() {
				attempt, stop = context.WithDeadline(fctx, systemEnd)
			}
			ips, srv, err := r.lookupCold(attempt, fl, name, epoch, &steps)
			systemExpired := !systemEnd.IsZero() && attempt.Err() == context.DeadlineExceeded
			stop()
			r.mu.Lock()
			curMaxDL := fl.latest.Load()
			// A later system caller can outlive the first work deadline. Keep
			// the same flight, cancellation, epoch and clear sequence: only the
			// expired attempt is replaced, never a quick resolver failure.
			if systemExpired && err != nil && !fl.canceled && fctx.Err() == nil && epoch == r.dnsEpoch() &&
				(fl.deadlines[0] > 0 || curMaxDL > time.Now().UnixNano()) {
				systemEnd = time.Time{}
				if fl.deadlines[0] == 0 {
					systemEnd = time.Unix(0, curMaxDL)
				}
				r.mu.Unlock()
				continue
			}
			if hard, ok := fctx.Deadline(); ok && curMaxDL > hard.UnixNano() {
				curMaxDL = hard.UnixNano()
			}
			// Only retry steps whose timer actually fired before the join.
			// Never replay quick failures or a completed fallback.
			if err != nil && fctx.Err() == nil && !fl.canceled && fl.waiters > 0 &&
				time.Now().UnixNano() < curMaxDL && steps.extend(curMaxDL) {
				r.mu.Unlock()
				continue
			}
			fl.ips = ips
			fl.server = srv
			fl.err = err
			// Serialize publication with the last waiter leaving. A replacement
			// can own the same name, epoch and clear sequence while we drain.
			publish := err == nil && len(ips) > 0 && r.inflight[fkey] == fl &&
				!fl.canceled && fl.waiters > 0 && fctx.Err() == nil &&
				r.clearSeq == startSeq && epoch == r.dnsEpoch()
			if publish && fl.cacheable {
				r.storeAnswerLocked(name, ips, srv, epoch, r.now(), fl.expires)
			}
			if r.inflight[fkey] == fl {
				delete(r.inflight, fkey)
			}
			r.mu.Unlock()
			if publish {
				r.recordHosts(name, ips, fl.expires.Sub(r.now()), false, hostScope)
			}
			close(fl.done)
			return
		}
	}()

	select {
	case <-fl.done:
		if epoch != r.dnsEpoch() {
			return nil, "", false, context.Canceled
		}
		if fl.err != nil {
			if ctx.Err() != nil {
				return nil, "", false, ctx.Err()
			}
			return nil, "", false, fl.err
		}
		return append([]netip.Addr(nil), fl.ips...), fl.server, false, nil
	case <-ctx.Done():
		r.releaseFlightWaiter(fkey, fl, initDLNano)
		return nil, "", false, ctx.Err()
	}
}

func (r *internalDNS) lookupCold(ctx context.Context, fl *dnsFlight, name string, epoch uint64, steps *dnsLookupSteps) ([]netip.Addr, string, error) {
	if len(r.upstreams) == 0 {
		ips, err := r.bootstrap(ctx, "ip", name)
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		if epoch != r.dnsEpoch() {
			return nil, "", context.Canceled
		}
		if err == nil && len(ips) > 0 {
			fl.expires, fl.cacheable = r.now().Add(45*time.Second), true
		}
		return ips, "system", err
	}
	// Acquire BEFORE spawning the two family workers. No unbounded per-query workers.
	select {
	case r.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
	defer func() { <-r.slots }()
	startedAt := time.Now()
	effectiveDL := func() (time.Time, bool) {
		if fl != nil {
			if ns := fl.latest.Load(); ns > 0 {
				dl := time.Unix(0, ns)
				if fdl, ok := ctx.Deadline(); ok && dl.After(fdl) {
					return fdl, true
				}
				return dl, true
			}
		}
		return ctx.Deadline()
	}
	initDL, ok := effectiveDL()
	if !ok {
		return nil, "", errDNS
	}
	if !initDL.After(startedAt) {
		steps.expirePending(initDL.UnixNano())
		return nil, "", context.DeadlineExceeded
	}
	// The complete chain (including system) gets half the remaining caller
	// budget, dynamically extended if a longer-deadline waiter joins fl.
	// Divide the current remainder equally among untried upstreams plus system,
	// reusing time saved by fast failures. Never reset dial_timeout.
	chainEnd := func(dl time.Time) time.Time {
		return startedAt.Add(dl.Sub(startedAt) / 2)
	}
	var timerDL atomic.Int64
	qctx, cancel := r.withDNSDeadline(ctx, &fl.dnsWaiters, func() time.Time {
		dl, _ := effectiveDL()
		timerDL.Store(dl.UnixNano())
		return chainEnd(dl)
	})
	defer cancel()
	chainError := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		dl, _ := effectiveDL()
		if qctx.Err() != nil || !time.Now().Before(chainEnd(dl)) {
			expired := dl.UnixNano()
			if qctx.Err() != nil {
				expired = timerDL.Load()
			}
			steps.expirePending(expired)
			return errDNS
		}
		return nil
	}
	left := 0
	for _, state := range steps {
		if state == dnsStepPending {
			left++
		}
	}
	if r.policyOnly {
		left++ // keep the existing policy-chain reserve
	}
	for i, u := range r.upstreams {
		if steps[i] != dnsStepPending {
			continue
		}
		if e := chainError(); e != nil {
			return nil, "", e
		}
		stepStart := time.Now()
		stepsLeft := time.Duration(left)
		left--
		var stepDL atomic.Int64
		uctx, stop := r.withDNSDeadline(qctx, &fl.dnsWaiters, func() time.Time {
			dl, _ := effectiveDL()
			stepDL.Store(dl.UnixNano())
			rem := chainEnd(dl).Sub(stepStart)
			if rem <= 0 {
				return stepStart
			}
			return stepStart.Add(rem / stepsLeft)
		})
		ips, expires, complete, terminal := u.lookup(uctx, name)
		stepExpired := uctx.Err() != nil
		stop()
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		if epoch != r.dnsEpoch() {
			return nil, "", context.Canceled
		}
		if len(ips) > 0 {
			fl.expires, fl.cacheable = expires, complete
			return ips, u.ep.label(), nil
		}
		if terminal {
			clear(steps[:]) // NXDOMAIN or complete NODATA ends the whole lookup
			return nil, "", errDNS
		}
		steps[i] = 0
		if stepExpired {
			steps[i] = stepDL.Load()
		}
	}
	if steps[len(r.upstreams)] != dnsStepPending {
		return nil, "", errDNS
	}
	if e := chainError(); e != nil {
		return nil, "", e
	}
	// System answers have no known TTL and must never enter our cache.
	ips, e := r.bootstrap(qctx, "ip", name)
	var negative *net.DNSError
	if errors.As(e, &negative) && negative.IsNotFound {
		clear(steps[:])
	}
	if e := chainError(); e != nil {
		return nil, "", e
	}
	steps[len(r.upstreams)] = 0
	if len(ips) > maxDNSAddresses {
		ips = ips[:maxDNSAddresses]
	}
	if e != nil {
		return nil, "", e
	}
	if len(ips) == 0 {
		return nil, "", errDNS
	}
	if epoch != r.dnsEpoch() {
		return nil, "", context.Canceled
	}
	fl.expires, fl.cacheable = r.now().Add(45*time.Second), false
	return ips, "system", nil
}

// Families run concurrently, but results from different upstreams never mix.
func (r *dnsUpstream) lookup(qctx context.Context, name string) (ips []netip.Addr, expires time.Time, complete, terminal bool) {
	type result struct {
		answer  dnsAnswer
		err     error
		expires time.Time
	}
	var results [2]result
	var wg sync.WaitGroup
	types := []dnsmessage.Type{dnsmessage.TypeA}
	if !r.resolver.disableIPv6 {
		types = append(types, dnsmessage.TypeAAAA)
	}
	for i, typ := range types {
		wg.Add(1)
		go func(i int, typ dnsmessage.Type) {
			defer wg.Done()
			v := &results[i]
			v.answer, v.err = r.query(qctx, name, typ)
			// Waiting for the other family must not restart this TTL.
			if v.err == nil {
				v.expires = r.resolver.now().Add(min(v.answer.ttl, 300*time.Second))
			}
		}(i, typ)
	}
	wg.Wait()
	seen := map[netip.Addr]bool{}
	complete = true
	nxdomain := false
	cacheable := true
	for _, v := range results[:len(types)] {
		if v.err != nil {
			complete = false
			continue
		}
		if v.answer.nxdomain {
			nxdomain = true
			complete = false
		}
		if len(v.answer.ips) == 0 && v.answer.ttl <= 0 {
			// The empty family is still terminal, just not cacheable.
			cacheable = false
		} else if expires.IsZero() || v.expires.Before(expires) {
			expires = v.expires
		}
		for _, ip := range v.answer.ips {
			ip = ip.Unmap()
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
				if len(ips) > maxDNSAddresses {
					return nil, time.Time{}, false, false
				}
			}
		}
	}
	if len(ips) > 0 {
		return ips, expires, complete && cacheable, false
	}
	// One valid NXDOMAIN is conclusive. NODATA is conclusive only if both
	// families are valid empty answers; empty + transient may still have IPs.
	return nil, time.Time{}, false, nxdomain || complete
}
func (r *internalDNS) lookupBootstrap(ctx context.Context, name string) ([]netip.Addr, error) {
	name, e := dnsName(name)
	if e != nil {
		return nil, errDNS
	}
	if ips, ok := r.host(name); ok {
		return ips, nil
	}
	return r.bootstrap(withDNSNoProxy(ctx), "ip", name)
}

func (r *dnsUpstream) connect(ctx context.Context, network string) (net.Conn, error) {
	if r.resolver.protected {
		if r.resolver.endpointDial == nil {
			return nil, errDNS
		}
		return r.resolver.endpointDial(ctx, network, net.JoinHostPort(r.ep.host, r.ep.port))
	}
	if r.resolver.respectRules && r.resolver.ruleDial != nil && !isDNSNoProxy(ctx) && !isBootstrapDNS(ctx) {
		c, e := r.resolver.ruleDial(withDNSNoProxy(ctx), network, net.JoinHostPort(r.ep.host, r.ep.port))
		r.resolver.observeError(ctx, "dns_connect", r.ep.scheme, e, time.Time{})
		if e != nil {
			return nil, errDNS
		}
		return c, nil
	}
	var ips []netip.Addr
	if ip, e := netip.ParseAddr(r.ep.host); e == nil {
		ips = []netip.Addr{ip}
	} else {
		var e error
		ips, e = r.resolver.bootstrap(withDNSNoProxy(ctx), "ip", r.ep.host)
		if e != nil {
			r.resolver.observeError(ctx, "dns_connect", r.ep.scheme, e, time.Time{})
			return nil, errDNS
		}
	}
	if len(ips) > 16 {
		ips = ips[:16]
	}
	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if r.resolver.disableIPv6 && ip.Unmap().Is6() {
			continue
		}
		c, e := r.resolver.dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), r.ep.port))
		r.resolver.observeError(ctx, "dns_connect", network, e, time.Time{})
		if e == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errDNS
}
func (r *dnsUpstream) query(ctx context.Context, name string, typ dnsmessage.Type) (answerResult dnsAnswer, result error) {
	start := time.Now()
	defer func() { r.resolver.observeError(ctx, "dns_exchange", r.ep.scheme, result, start) }()
	wire, q, e := dnsQuestion(name, typ)
	if e != nil {
		return dnsAnswer{}, errDNS
	}
	id := binary.BigEndian.Uint16(wire[:2])
	var answer []byte
	switch r.ep.scheme {
	case "udp", "tcp":
		answer, e = r.exchange(ctx, r.ep.scheme, wire)
	case "tls":
		answer, e = r.exchangeTLS(ctx, wire)
	case "https":
		req, er := http.NewRequestWithContext(ctx, http.MethodPost, r.ep.url, bytes.NewReader(wire))
		if er != nil {
			r.resolver.observeError(ctx, "dns_exchange", r.ep.scheme, er, start)
			return dnsAnswer{}, errDNS
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, er := r.client.Do(req)
		if er != nil {
			r.resolver.observeError(ctx, "dns_exchange", r.ep.scheme, er, start)
			return dnsAnswer{}, errDNS
		}
		defer resp.Body.Close()
		media, _, er := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if er != nil || media != "application/dns-message" || resp.StatusCode != http.StatusOK || resp.ContentLength > maxDNSMessage {
			return dnsAnswer{}, errDNS
		}
		answer, e = io.ReadAll(io.LimitReader(resp.Body, maxDNSMessage+1))
	default:
		return dnsAnswer{}, errDNS
	}
	if e != nil || len(answer) > maxDNSMessage {
		return dnsAnswer{}, errDNS
	}
	a, e := parseDNSAnswer(answer, id, q)
	if e != nil {
		return dnsAnswer{}, e
	}
	if a.truncated {
		r.resolver.observe(ctx, outbound.Diagnostic{Stage: "dns_fallback", Category: "truncated_tcp", Protocol: r.ep.scheme})
		if r.ep.scheme != "udp" {
			return dnsAnswer{}, errDNS
		}
		answer, e = r.exchange(ctx, "tcp", wire)
		if e != nil {
			return dnsAnswer{}, errDNS
		}
		a, e = parseDNSAnswer(answer, id, q)
		if e != nil || a.truncated {
			return dnsAnswer{}, errDNS
		}
	}
	category := "ok"
	if a.nxdomain {
		category = "nxdomain"
	} else if len(a.ips) == 0 {
		category = "nodata"
	}
	r.resolver.observe(ctx, outbound.Diagnostic{Stage: "dns_parse", Category: category, Protocol: r.ep.scheme, ElapsedMS: outbound.Known(uint64(time.Since(start).Milliseconds()))})
	return a, nil
}
func (r *dnsUpstream) exchangeFramed(ctx context.Context, c net.Conn, proto string, wire []byte) ([]byte, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	b := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
	b = append(b, wire...)
	if e := writeAll(c, b); e != nil {
		r.resolver.observeError(ctx, "dns_write", proto, e, time.Time{})
		return nil, errDNS
	}
	var size [2]byte
	if _, e := io.ReadFull(c, size[:]); e != nil {
		r.resolver.observeError(ctx, "dns_read", proto, e, time.Time{})
		return nil, errDNS
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < 12 || n > maxDNSMessage {
		return nil, errDNS
	}
	b = make([]byte, n)
	_, e := io.ReadFull(c, b)
	if e != nil {
		r.resolver.observeError(ctx, "dns_read", proto, e, time.Time{})
		return nil, errDNS
	}
	return b, nil
}

func (r *dnsUpstream) exchangeTLS(ctx context.Context, wire []byte) ([]byte, error) {
	raw, e := r.connect(ctx, "tcp")
	if e != nil {
		r.resolver.observeError(ctx, "dns_connect", "tls", e, time.Time{})
		return nil, errDNS
	}
	defer raw.Close()
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName: r.ep.host,
		MinVersion: tls.VersionTLS12,
		RootCAs:    r.resolver.tlsRootCAs,
	})
	if e = tlsConn.HandshakeContext(ctx); e != nil {
		r.resolver.observeError(ctx, "dns_tls", "tls", e, time.Time{})
		return nil, errDNS
	}
	return r.exchangeFramed(ctx, tlsConn, "tls", wire)
}

// A UDP answer may be any size, yet almost all fit in a few hundred bytes.
var dnsReadPool = sync.Pool{New: func() any { return new([maxDNSMessage + 1]byte) }}

func (r *dnsUpstream) exchange(ctx context.Context, network string, wire []byte) ([]byte, error) {
	c, e := r.connect(ctx, network)
	if e != nil {
		r.resolver.observeError(ctx, "dns_connect", network, e, time.Time{})
		return nil, errDNS
	}
	defer c.Close()
	if network == "tcp" {
		return r.exchangeFramed(ctx, c, "tcp", wire)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if _, e = c.Write(wire); e != nil {
		r.resolver.observeError(ctx, "dns_write", network, e, time.Time{})
		return nil, errDNS
	}
	b := dnsReadPool.Get().(*[maxDNSMessage + 1]byte)
	defer dnsReadPool.Put(b)
	n, e := c.Read(b[:])
	if e != nil || n > maxDNSMessage {
		r.resolver.observeError(ctx, "dns_read", network, e, time.Time{})
		return nil, errDNS
	}
	return bytes.Clone(b[:n]), nil
}

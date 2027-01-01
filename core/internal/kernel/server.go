package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/outbound/direct"
	"github.com/shui1iao/Kat/internal/outbound/group"
	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/route"
	"github.com/shui1iao/Kat/internal/stats"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

type acceptedState struct{ hand bool }

// core is the process-wide state shared by every configuration generation:
// budgets, connection registry, logging, statistics, management API and the
// inbound listening sockets. A reload replaces the generation, never the core.
type core struct {
	clientDiagnostics sync.Map // private loopback socket tuple -> *ClientDiagnostic
	domainStats       sync.Map // normalized domain -> *domainStat
	domainCount       atomic.Int64
	dnsHosts          *dnsHostMap

	failures                                  *failureLog
	events                                    *eventLog
	logicalSlots                              *slots
	logical                                   atomic.Int64
	ctx                                       context.Context
	cancel                                    context.CancelFunc
	nativeCancel                              context.CancelFunc
	nativeContext                             context.Context
	mu                                        sync.Mutex
	active                                    map[net.Conn]*acceptedState
	closing                                   bool
	wg                                        sync.WaitGroup
	accepts                                   sync.WaitGroup
	connSlots, handSlots, dialSlots, udpSlots *slots
	counters                                  Counters

	// 0.7.0 runtime: log sink, statistics, connection registry, management API.
	log                    *logger
	reg                    *stats.Registry
	started                time.Time
	detailsOn              atomic.Bool
	flowID                 atomic.Uint64
	flowMu                 sync.Mutex
	flows                  map[uint64]*flow
	closed                 [500]ClosedConn
	closedNext, closedSize int
	connectionSink         func(ConnectionEvent)
	dnsSink                func(DNSEvent)
	tcpFlows               atomic.Int64
	statsMu                sync.Mutex // guards statsPath/statsRelease/lockedFile/selPath
	statsPath              string     // persisted statistics file ("" = not persisted)
	lockedFile             string     // statistics file whose instance lock is held
	statsRelease           func()
	saveInterval           atomic.Int64
	saveMu                 sync.Mutex
	lastSave               atomic.Int64
	saveErrors             atomic.Int64
	bgStop                 chan struct{}
	bgDone                 chan struct{}
	stopOnce               sync.Once

	// 0.7.0 reload: generations and the listener registry.
	gen            atomic.Pointer[Server]
	genSeq         atomic.Uint64
	liveGens       atomic.Int64
	gensMu         sync.Mutex
	gens           map[uint64]*Server // live generations (current and retained)
	reloadMu       sync.Mutex         // serializes Reload, Select and Close's registry access
	bindMu         sync.RWMutex       // socket bindings: read per accepted connection, written by commit
	tcpEntries     map[string]*tcpEntry
	reloads        atomic.Int64
	reloadFailures atomic.Int64
	lastReload     atomic.Pointer[ReloadResult]
	loader         func() (Config, error)

	providers  map[string]*providerRT
	provMu     sync.Mutex
	providerWG sync.WaitGroup

	// select groups: runtime choices (persisted next to the statistics file).
	selMu      sync.Mutex
	selections map[string]selRecord
	selPath    string

	// Server certificates and inbound protection are process-owned.
	frags           fragmentPool
	runtimeDiagGate [64]runtimeDiagBucket
}

// Server is a process handle or, internally, a configuration generation.
// Exported methods use the shared core or resolve the running generation
// through current(). Connections hold the generation that accepted them
// until they end, even across a reload.
type Server struct {
	*core
	rt           *routingRuntime
	dns          *internalDNS
	directDNS    *internalDNS
	bootstrapDNS *internalDNS
	cfg          Config
	pool         *bufferPool
	keys         *statKeys
	listeners    []net.Listener
	byListen     map[string]int

	id           uint64
	refs         atomic.Int64 // live connections/associations; -1 once released
	superseded   atomic.Bool
	bgCancel     context.CancelFunc
	clientLife   context.Context
	clientCancel context.CancelFunc
	retireOnce   sync.Once
}
type Counters struct {
	Accepted   atomic.Int64
	Rejected   atomic.Int64
	Active     atomic.Int64
	Handshakes atomic.Int64
	Dials      atomic.Int64
	UDP        atomic.Int64
	Dropped    atomic.Int64
}
type Snapshot struct{ Accepted, Rejected, Active, Handshakes, Dials, UDP, Dropped int64 }

func (s *Server) Stats() Snapshot {
	c := &s.counters
	return Snapshot{c.Accepted.Load(), c.Rejected.Load(), c.Active.Load(), c.Handshakes.Load(), c.Dials.Load(), c.UDP.Load(), c.Dropped.Load()}
}

// newCore creates the shared state for configuration c (already validated).
func newCore(c *Config) (*core, error) {
	ctx, cancel := context.WithCancel(context.Background())
	l := c.Limits
	k := &core{ctx: ctx, cancel: cancel, active: map[net.Conn]*acceptedState{}, connSlots: newSlots(l.Connections), handSlots: newSlots(l.Handshakes), dialSlots: newSlots(l.Dials), udpSlots: newSlots(l.UDPAssociations), logicalSlots: newSlots(l.LogicalStreams), dnsHosts: newDNSHostMap()}
	lg, logErr := newClientLogger(c.Log, c.clientLog)
	if logErr != nil {
		cancel()
		return nil, errors.New("cannot open log file")
	}
	lg.kernelSink = c.clientKernelLog
	k.log = lg
	k.failures = &failureLog{write: func(b []byte) error { return lg.emit(levelWarn, b) }, allow: func() bool { return lg.enabled(levelWarn) }}
	k.events = &eventLog{write: func(b []byte) error { return lg.emit(eventLevel(b), b) }, allow: func(event string) bool { return lg.enabled(eventLevelOf(event)) }}
	k.started = time.Now()
	k.detailsOn.Store(c.connectionDetails())
	k.flows = map[uint64]*flow{}
	k.connectionSink = c.clientConnections
	k.dnsSink = c.clientDNSSink
	k.reg = stats.New(nil, nil, nil, nil, k.started)
	k.nativeContext, k.nativeCancel = context.WithCancel(ctx)
	k.tcpEntries = map[string]*tcpEntry{}
	k.providers = map[string]*providerRT{}
	k.selections = map[string]selRecord{}
	return k, nil
}

// shutdownCore releases the shared sinks after a failed Start.
func (k *core) shutdownCore() {
	k.cancel()
	k.events.shutdown()
	k.failures.shutdown()
	k.releaseStatsLock()
	k.log.shutdown()
}

func Start(c Config) (*Server, error) {
	c.DNS = cloneDNSOptions(c.DNS)
	// Embedders have no Load bytes: capture the unprepared configuration too.
	if len(c.raw) == 0 {
		b, e := json.Marshal(c)
		if e != nil {
			return nil, e
		}
		c.raw = b
	}
	if e := c.Validate(); e != nil {
		return nil, e
	}
	k, e := newCore(&c)
	if e != nil {
		return nil, e
	}
	// Statistics and select state are loaded before the first generation so
	// that persisted selections apply to it.
	k.openState(&c)
	k.reloadMu.Lock()
	hasDynamic := len(c.Providers) > 0
	if !hasDynamic {
		for _, g := range c.Groups {
			if group.Options(g).Dynamic() {
				hasDynamic = true
				break
			}
		}
	}
	prov := k.syncProviders(&c, true)
	notes, expandErr := expandProviders(&c, prov.next)
	if expandErr == nil {
		expandErr = prov.err
	}
	if expandErr != nil {
		k.reloadMu.Unlock()
		k.shutdownCore()
		return nil, expandErr
	}
	prov.notes = append(prov.notes, notes...)
	if hasDynamic {
		if e := c.Validate(); e != nil {
			k.reloadMu.Unlock()
			k.shutdownCore()
			return nil, e
		}
	}
	s, plan, e := k.prepare(c, nil)
	if e == nil {
		e = k.commit(s, plan)
	}
	if e != nil {
		k.reloadMu.Unlock()
		k.shutdownCore()
		return nil, startError(e)
	}
	k.installProviders(prov)
	k.startStats(&c)
	k.reloadMu.Unlock()
	// A long-lived caller must not pin the first generation's engine and
	// mapped rule data after its last connection drains.
	return &Server{core: k}, nil
}

// startError maps a preparation error to the 0.6.x startup errors.
func startError(e error) error {
	var pe *prepareError
	if errors.As(e, &pe) {
		switch pe.stage {
		case "bind_tcp":
			return errors.New("cannot bind inbound listener")
		case "routing":
			return errors.New("cannot build outbounds, groups or routing")
		}
		if pe.err != nil {
			return pe.err
		}
	}
	return e
}

// Addresses returns the TCP listening addresses of the current configuration,
// in inbound order.
func (s *Server) Addresses() []net.Addr {
	cur := s.current()
	a := make([]net.Addr, len(cur.listeners))
	for i, l := range cur.listeners {
		a[i] = l.Addr()
	}
	return a
}
func acquire(ch chan struct{}) bool {
	select {
	case ch <- struct{}{}:
		return true
	default:
		return false
	}
}

// acceptLoop serves one listening TCP socket across generations: every
// accepted connection is handled by the generation bound to the socket at
// that moment.
func (k *core) acceptLoop(e *tcpEntry) {
	defer k.accepts.Done()
	defer close(e.done)
	l := e.ln
	delay := time.Duration(0)
	for {
		c, err := l.Accept()
		if err != nil {
			k.mu.Lock()
			closed := k.closing
			k.mu.Unlock()
			if closed || e.closed.Load() {
				return
			}
			b := e.bind.Load()
			b.g.failure(failAccept, b.g.cfg.Inbounds[b.idx].Protocol, b.idx)
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else {
				delay = min(delay*2, time.Second)
			}
			select {
			case <-k.ctx.Done():
				return
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		g, idx := k.refEntry(e)
		if g == nil {
			c.Close()
			continue
		}
		in := g.cfg.Inbounds[idx]
		if !g.admit(c, in) {
			g.unref()
			continue
		}
		go g.handle(c, in)
	}
}

// admit applies the connection and handshake budgets and registers c.
// On false the connection has been closed.
func (s *Server) admit(c net.Conn, in Inbound) bool {
	refuse := func() {
		c.Close()
	}
	if !s.connSlots.try() {
		s.failure(failConnections, in.Protocol, in.logIndex)
		s.counters.Rejected.Add(1)
		refuse()
		return false
	}
	if !s.handSlots.try() {
		s.failure(failHandshakes, in.Protocol, in.logIndex)
		s.connSlots.release()
		s.counters.Rejected.Add(1)
		refuse()
		return false
	}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		s.connSlots.release()
		s.handSlots.release()
		refuse()
		return false
	}
	s.active[c] = &acceptedState{hand: true}
	s.wg.Add(1)
	s.mu.Unlock()
	s.counters.Accepted.Add(1)
	s.counters.Active.Add(1)
	s.counters.Handshakes.Add(1)
	return true
}
func (s *Server) handle(raw net.Conn, in Inbound) {
	if s.clientLife != nil {
		stop := context.AfterFunc(s.clientLife, func() { raw.Close() })
		defer stop()
	}
	hand := true
	pinned := true // the connection holds a reference on s
	releaseHand := func() {
		if hand {
			hand = false
			s.mu.Lock()
			if state := s.active[raw]; state != nil {
				state.hand = false
			}
			s.mu.Unlock()
			s.handSlots.release()
			s.counters.Handshakes.Add(-1)
		}
	}
	defer func() {
		releaseHand()
		raw.Close()
		s.mu.Lock()
		delete(s.active, raw)
		s.mu.Unlock()
		s.counters.Active.Add(-1)
		s.connSlots.release()
		if pinned {
			s.unref()
		}
		s.wg.Done()
	}()
	raw.SetDeadline(time.Now().Add(s.cfg.Limits.HandshakeTimeout.value()))
	var c net.Conn = raw
	// The client address travels in the context for src_ip_cidr routing and,
	// truncated, for the optional details/access log; the inbound index marks
	// client traffic for statistics and the destination guard.
	ctx := withInboundMeta(withInbound(withSource(s.trafficContext(), raw.RemoteAddr()), in.logIndex), &in, raw.LocalAddr(), raw.RemoteAddr())
	var req request
	var e error
	req, e = parseSOCKS(c, in)
	if e != nil {
		if !quietFailure(e) {
			s.failure(failHandshake, in.Protocol, in.logIndex)
		}
		return
	}
	releaseHand()
	if req.Stream != nil {
		c = req.Stream
	}
	c.SetDeadline(time.Time{})
	if req.Command == 1 {
		if req.publicTarget {
			ctx = outbound.WithPublicTarget(ctx)
		}
		// Sniffing (0.7.0): a SOCKS5 client waits for the reply before it
		// sends data, so it is answered first on sniffed ports.
		var early func() error
		if req.Mode == "socks5" {
			cc := c
			early = func() error { return req.respond(cc, nil, true) }
		}
		ctx = withOriginalTarget(ctx, req.Target)
		sctx, sc, first, responded, e := s.sniffTCP(ctx, c, req.Target, early)
		if e != nil {
			return
		}
		c = sc
		f, fctx := s.newFlow(sctx, "tcp", req.Target)
		out, e := s.dial(fctx, req.Target)
		if e != nil {
			f.end(dialResult(e))
			if !responded {
				req.respond(c, nil, false)
			}
			return
		}
		failureStage := "response"
		defer func() {
			if !quietFailure(e) && failureStage != "relay" {
				f.setError(e)
				f.connectionOutcome(e, failureStage)
			}
			f.end("ok")
		}()
		defer out.Close()
		if !responded {
			if e = req.respond(c, out.LocalAddr(), true); e != nil {
				s.tcpFailure(in.Protocol, in.logIndex, f, streamResult{err: e, direction: "response", op: "write"})
				return
			}
		}
		failureStage = "initial_write"
		if e = forwardSniffed(fctx, out, first); e != nil {
			return
		}
		failureStage = "relay"
		// fctx is s.ctx plus values (and, with details, a per-connection cancel).
		result := s.relayResult(fctx, c, out, s.cfg.Limits.TCPIdle.value())
		e = result.err
		// The outer e holds the successful SOCKS parse, not this relay's
		// result. Observe it in scope for the client only; ordinary servers
		// did not emit a warning for this branch.
		if s.cfg.clientLog != nil {
			s.tcpFailure(in.Protocol, in.logIndex, f, result)
		}
		return
	}
	if req.Context == nil {
		req.Context = ctx
	}
	if e = s.serveUDP(c, req); !quietFailure(e) {
		s.failure(failUDPIO, in.Protocol, in.logIndex)
	}
}
func (s *Server) dial(ctx context.Context, a Address) (conn net.Conn, err error) {
	observedStart := time.Now()
	ctx = s.diagnosticContext(ctx)
	defer func() { s.runtimeFailure(ctx, "connect", "unknown", err, observedStart) }()
	var chosen switchRoute
	defer func() {
		if f := flowOf(ctx); f != nil {
			if err == nil && chosen.head != "" {
				f.noteSwitchRoute(&chosen)
			}
			f.connectionOutcome(err)
		}
	}()
	if _, ok := ctx.Value(originalTargetKey{}).(Address); !ok {
		ctx = withOriginalTarget(ctx, a)
	}
	if ip, e := netip.ParseAddr(a.Host); e == nil && s.cfg.clientDNS != nil && ClientFakeIP(ip) {
		return nil, errFakeIP
	}
	if !outbound.PublicTargetOnly(ctx) && s.controlledDNS(a) {
		return s.dnsTCP(ctx), nil
	}
	if ip, e := netip.ParseAddr(a.Host); e == nil && s.cfg.IPv6Disabled() && ip.Unmap().Is6() {
		return nil, direct.ErrIPv6Disabled
	}
	start, parent := time.Now(), ctx
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Limits.DialTimeout.value())
	defer cancel()
	if a.Port == 0 {
		return nil, errors.New("zero destination port")
	}
	if e := s.dialSlots.acquire(ctx); e != nil {
		if s.ctx.Err() == nil {
			s.failure(failDialBudget, "outbound", -1)
		}
		return nil, e
	}
	s.counters.Dials.Add(1)
	defer func() { s.dialSlots.release(); s.counters.Dials.Add(-1) }()
	f := flowOf(parent)
	fast := !s.networkPolicy() && !outbound.PublicTargetOnly(ctx)
	if fast {
		// Preserve override_destination, but net.Dialer cannot apply Kat's
		// hosts or split DNS even when the default resolver is system.
		a = sniffTarget(parent, a)
		fast = !s.dns.overridesSystemName(a.Host)
	}
	if fast {
		f.route(0, []string{"direct"})
		dialStart := time.Now()
		c, e := s.directDialer().DialContext(ctx, "tcp", a.String())
		if e == nil {
			f.setDialMs(nonNegMS(time.Since(dialStart)))
			f.dialIPs(nil, procattr.Addr(c.RemoteAddr()).Addr())
		}
		if blockedError(e) {
			s.failure(failBlocked, "outbound", -1)
			return nil, errBlocked
		}
		s.outboundFailure(e)
		return c, e
	}
	d, host, e := s.decide(ctx, "tcp", a, sourceOf(parent), &chosen)
	if e == nil || errors.Is(e, errRouteReject) {
		f.route(d.Rule, []string{decisionHead(d)})
	}
	if e != nil {
		s.resolutionFailure(e)
		return nil, e
	}
	if d.Kind == route.Proxy {
		proxyCtx := parent
		orig := originalTarget(parent, a)
		if origIP, err := netip.ParseAddr(orig.Host); err == nil && !origIP.Unmap().IsLoopback() && host != origIP.Unmap().String() {
			proxyCtx = withSniffOrigTarget(parent, host, outbound.Addr{Host: origIP.Unmap().String(), Port: a.Port})
		}
		proxyCtx = withDirectLeafCandidates(proxyCtx, host, d)
		return s.dialProxy(proxyCtx, start, d.Outbound, host, a.Port)
	}
	if !outbound.PublicTargetCandidatesOK(ctx, d.Candidates) {
		return nil, errBlocked
	}
	f.dialIPs(d.Candidates, netip.Addr{})
	// Race only the direct addresses retained by this routing decision.
	// Keep the resolver's order for diagnostics, including on fast fallback.
	allowed := d.Candidates[:0:0]
	for _, ip := range d.Candidates {
		if !s.cfg.blockedDestination(ip) && !(s.cfg.IPv6Disabled() && ip.Is6()) {
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		s.failure(failBlocked, "outbound", -1)
		return nil, errBlocked
	}
	dialStart := time.Now()
	// Use the same complete socket admission as the built-in direct hop.
	// Control alone cannot register a connection for later revocation.
	dial := s.plainDialer().DialContext
	if eg := s.cfg.clientEgress; eg != nil && eg.DialContext != nil {
		dial = eg.DialContext
	}
	c, ip, e := direct.DialCandidates(ctx, allowed, a.Port, dial, nil, nil)
	if e == nil {
		f.setDialMs(nonNegMS(time.Since(dialStart)))
		f.dialIPs(d.Candidates, ip)
		return c, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.failure(failDial, "outbound", -1)
	return nil, e
}

// decisionHead is the first element of the outbound chain of a decision.
func decisionHead(d route.Decision) string {
	switch d.Kind {
	case route.Proxy:
		return d.Outbound
	case route.Reject:
		return "reject"
	}
	return "direct"
}

// dialResult classifies a dial error for the access log.
func dialResult(e error) string {
	var dns *net.DNSError
	switch {
	case errors.Is(e, direct.ErrIPv6Disabled):
		return "ipv6_disabled"
	case blockedError(e):
		return "blocked"
	case errors.Is(e, errRouteReject), errors.Is(e, outbound.ErrRejected):
		return "rejected"
	case errors.Is(e, errDNS), errors.As(e, &dns):
		return "dns_failed"
	case errors.Is(e, context.Canceled):
		return "canceled"
	}
	return "dial_failed"
}

// Close stops admission, permits bounded draining, then forcibly cancels all streams.
// Concurrent calls are safe; callers should supply the desired overall drain deadline.
func (s *Server) Close(ctx context.Context) error {
	k := s.core
	k.reloadMu.Lock()
	k.mu.Lock()
	k.closing = true
	k.mu.Unlock()
	for _, e := range k.tcpEntries {
		e.closed.Store(true)
		e.ln.Close()
	}
	k.reloadMu.Unlock()
	k.stopProviders()
	k.nativeCancel()
	if cur := k.gen.Load(); cur != nil {
		if cur.bgCancel != nil {
			cur.bgCancel()
		}
		if cur.clientCancel != nil {
			cur.clientCancel()
		}
	}
	k.gensMu.Lock()
	for _, g := range k.gens {
		if g.bgCancel != nil {
			g.bgCancel()
		}
		if g.clientCancel != nil {
			g.clientCancel()
		}
	}
	k.gensMu.Unlock()
	k.accepts.Wait()
	done := make(chan struct{})
	go func() { k.wg.Wait(); close(done) }()
	var result error
	select {
	case <-done:
	case <-ctx.Done():
		result = ctx.Err()
		k.cancel()
		k.flowMu.Lock()
		for _, f := range k.flows {
			if f.cancel != nil {
				f.cancel()
			}
		}
		k.flowMu.Unlock()
		k.mu.Lock()
		var toClose []net.Conn
		for c := range k.active {
			toClose = append(toClose, c)
		}
		k.mu.Unlock()
		for _, c := range toClose {
			c.Close()
		}
		<-done
	}
	// Sockets are closed and every reader/association has finished.
	k.cancel()
	k.providerWG.Wait()
	// Every connection has ended: the current generation is the last one.
	if cur := k.gen.Load(); cur != nil {
		cur.supersede()
	}
	k.gensMu.Lock()
	var restGens []*Server
	for _, g := range k.gens {
		restGens = append(restGens, g)
	}
	k.gensMu.Unlock()
	for _, g := range restGens {
		g.supersede()
	}
	k.events.shutdown()
	k.failures.shutdown()
	// Every flow has ended: the final save sees all transferred bytes.
	k.stopStats()
	k.log.shutdown()
	k.flowMu.Lock()
	k.closed = [500]ClosedConn{}
	k.closedSize, k.closedNext = 0, 0
	k.flowMu.Unlock()
	return result
}

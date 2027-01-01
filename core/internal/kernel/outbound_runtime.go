package kernel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/outbound/anytls"
	"github.com/shui1iao/Kat/internal/outbound/direct"
	"github.com/shui1iao/Kat/internal/outbound/group"
	"github.com/shui1iao/Kat/internal/outbound/socks5"
	"github.com/shui1iao/Kat/internal/outbound/ss"
	"github.com/shui1iao/Kat/internal/outbound/trojan"
	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/route"
)

var errUnknownOutbound = errors.New("routing selected an unknown outbound")

type sniffOrigTargetKey struct{}

type sniffOrigTarget struct {
	overrideHost string
	origAddr     outbound.Addr
}

func withSniffOrigTarget(ctx context.Context, overrideHost string, orig outbound.Addr) context.Context {
	return context.WithValue(ctx, sniffOrigTargetKey{}, sniffOrigTarget{overrideHost: overrideHost, origAddr: orig})
}

// sniffDirectLeaf preserves the original resolved IP when a strategy group
// selects the built-in direct leaf for a sniff-overridden TCP connection.
type sniffDirectLeaf struct{ outbound.Outbound }

func (d sniffDirectLeaf) DialTCP(ctx context.Context, a outbound.Addr) (net.Conn, error) {
	if orig, ok := ctx.Value(sniffOrigTargetKey{}).(sniffOrigTarget); ok &&
		orig.overrideHost != "" && a.Port == orig.origAddr.Port && strings.EqualFold(a.Host, orig.overrideHost) {
		return d.Outbound.DialTCP(ctx, orig.origAddr)
	}
	return d.Outbound.DialTCP(ctx, a)
}

// rejectOutbound is the built-in "reject" member (select groups may use it).
type rejectOutbound struct{}

func (rejectOutbound) Name() string { return "reject" }
func (rejectOutbound) Type() string { return "reject" }
func (rejectOutbound) UDP() bool    { return true }
func (rejectOutbound) Close() error { return nil }
func (rejectOutbound) DialTCP(context.Context, outbound.Addr) (net.Conn, error) {
	return nil, outbound.ErrRejected
}
func (rejectOutbound) ListenPacket(context.Context) (outbound.PacketConn, error) {
	return nil, outbound.ErrRejected
}

// routingRuntime owns every outbound, group and the rule engine of a Server.
type routingRuntime struct {
	probeDeps *probeDependencies           // immutable graph and in-flight work for this routing generation
	nodes     map[string]outbound.Outbound // includes built-in direct and reject
	outbounds []outbound.Outbound          // protocol outbounds, dependency order
	groups    []group.Group                // dependency order
	engine    *route.Engine
	icmp      *icmpRuntime
	proxies   int // configured outbounds + groups: per-association UDP session cap
}

func newProtocolOutbound(o outbound.Options, under outbound.Dialer) (outbound.Outbound, error) {
	switch o.Type {
	case "socks5":
		return socks5.New(o, under)
	case "shadowsocks":
		return ss.New(o, under)
	case "trojan":
		return trojan.New(o, under)
	case "anytls":
		if o.IdleSessions == 0 {
			o.IdleSessions = 12
		}
		if o.MinIdleSessions == 0 {
			o.MinIdleSessions = 8
		}
		if o.MinIdleSessions > o.IdleSessions {
			o.MinIdleSessions = o.IdleSessions
		}
		return anytls.New(o, under)
	}
	return nil, fmt.Errorf("outbound %q: unsupported type", o.Name)
}

// A relay borrows its final clone; routingRuntime owns and closes every clone.
type relayOutbound struct {
	outbound.Outbound
	name string
}

func (r relayOutbound) Name() string { return r.name }
func (r relayOutbound) Type() string { return group.TypeRelay }
func (r relayOutbound) Close() error { return nil }

// lookup is the resolver for Decide and for the direct first hop: Kat's dns
// settings (system or the configured upstream).
func (s *Server) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if isDNSNoProxy(ctx) || isBootstrapDNS(ctx) {
		return s.bootstrapLookupNoProxy(ctx, host)
	}
	if s.dns == nil {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	ips, e := s.dns.lookup(ctx, host)
	return s.realDNSAnswer(ips, e)
}

// buildRouting constructs direct, reject, every outbound and group in
// dependency order and the rule engine. It performs no network I/O (the
// engine only reads local rule-set/GeoIP files).
func (s *Server) buildRouting() (*routingRuntime, error) {
	c := &s.cfg
	rt := &routingRuntime{nodes: map[string]outbound.Outbound{}, proxies: len(c.Outbounds) + len(c.Groups)}
	if c.clientEgress != nil {
		rt.proxies++
	} // controlled direct owns a UDP proxy session too
	var b4, b6 netip.Addr
	if c.UDPBindIPv4 != "" {
		b4, _ = netip.ParseAddr(c.UDPBindIPv4)
	}
	if c.UDPBindIPv6 != "" {
		b6, _ = netip.ParseAddr(c.UDPBindIPv6)
	}
	do := direct.Options{BlockTCP: s.blockOwnCarrier, DisableIPv6: c.IPv6Disabled(), Resolve: s.directLookup, BindIPv4: b4.Unmap(), BindIPv6: b6, Timeout: c.Limits.DialTimeout.value()}
	if s.guardActive() {
		do.Guard = s.directGuard
	}
	if s.directTFO() {
		do.Control = tfoDialControl
	}
	if c.clientEgress != nil {
		do.DialContext = c.clientEgress.DialContext
		do.PacketRelease = c.clientEgress.PacketRelease
		do.Control = c.clientEgress.Control
		do.PacketSource = c.clientEgress.PacketSource
		do.PacketControl = c.clientEgress.PacketControl
		// Policy.Control marks unsafe bind failures itself; a missing address
		// family or ordinary UDP socket budget failure is not a global lease loss.
	}
	rt.nodes["direct"] = sniffDirectLeaf{Outbound: direct.New(do)}
	if c.clientDNS != nil && c.clientEgress != nil {
		boot := do
		boot.Resolve = s.bootstrapLookup
		rt.nodes["direct"] = clientDirect{Outbound: rt.nodes["direct"], bootstrap: direct.New(boot)}
	}
	rt.nodes["reject"] = rejectOutbound{}
	outs := map[string]outbound.Options{}
	for _, o := range c.Outbounds {
		outs[o.Name] = outbound.Options(o)
	}
	groups := map[string]group.Options{}
	for _, g := range c.Groups {
		groups[g.Name] = group.Options(g)
	}
	rt.probeDeps = newProbeDependencies(outs, groups)
	for _, name := range c.topoOrder() {
		if o, ok := outs[name]; ok {
			via := o.Via
			if via == "" {
				via = "direct"
			}
			// The server dial of an outbound is not client traffic: no guard, no hop.
			ob, e := newProtocolOutbound(o, underlay{rt.nodes[via]})
			if e != nil {
				rt.close()
				return nil, e
			}
			rt.nodes[name] = ob
			rt.outbounds = append(rt.outbounds, ob)
			continue
		}
		g := groups[name]
		if g.Type == group.TypeRelay {
			prev := rt.nodes[g.Members[0]]
			for _, m := range g.Members[1:] {
				ob, e := newProtocolOutbound(outs[m], underlay{prev})
				if e != nil {
					rt.close()
					return nil, e
				}
				rt.outbounds = append(rt.outbounds, ob)
				prev = ob
			}
			rt.nodes[name] = relayOutbound{Outbound: prev, name: name}
			continue
		}
		members := make([]outbound.Outbound, len(g.Members))
		for i, m := range g.Members {
			members[i] = member{rt.nodes[m]}
		}
		if g.Probe != nil {
			p := *g.Probe
			p.Prepare = func(ctx context.Context, name string) error {
				return s.prepareProbeDependencies(ctx, rt, name, true)
			}
			if c.clientProbe != nil {
				p.ClientHead = true
				p.ClientUnified = *c.clientProbe
			}
			g.Probe = &p
		}
		gr, e := group.New(g, members, s.event)
		if e != nil {
			rt.close()
			return nil, e
		}
		rt.nodes[name] = gr
		rt.groups = append(rt.groups, gr)
	}
	makeEngine := func() (*route.Engine, error) {
		if check := c.resourceChange; check != nil {
			return route.NewResourceEngine(c.route, rt.dialVia, s.event, check.previous, check.kind, check.name)
		}
		return route.NewEngine(c.route, rt.dialVia, s.event)
	}
	engine, e := makeEngine()
	if e != nil {
		rt.close()
		return nil, e
	}
	rt.engine = engine
	rt.icmp = newICMPRuntime(c.Outbounds)
	return rt, nil
}

// dialVia maps a rule-set/GeoIP "via" name to a DialContext over that
// outbound or group (default direct).
func (rt *routingRuntime) dialVia(via string) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	if via == "" {
		via = "direct"
	}
	ob := rt.nodes[via]
	if ob == nil || via == "reject" {
		return nil, errUnknownOutbound
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, errors.New("unsupported network")
		}
		host, port, e := net.SplitHostPort(addr)
		if e != nil {
			return nil, e
		}
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 {
			return nil, errors.New("invalid port")
		}
		if ip, e := netip.ParseAddr(host); e == nil {
			host = ip.Unmap().String()
		} else {
			host = strings.ToLower(strings.TrimSuffix(host, "."))
		}
		return ob.DialTCP(ctx, outbound.Addr{Host: host, Port: uint16(n)})
	}, nil
}

func (rt *routingRuntime) start(ctx context.Context) {
	for _, g := range rt.groups {
		g.Start(ctx)
	}
	rt.engine.Start(ctx)
}

// close stops groups (probes), then outbounds (session pools), then the engine
// (background downloads). Each Close waits for its own workers.
func (rt *routingRuntime) close() {
	if rt == nil {
		return
	}
	for i := len(rt.groups) - 1; i >= 0; i-- {
		rt.groups[i].Close()
	}
	for i := len(rt.outbounds) - 1; i >= 0; i-- {
		rt.outbounds[i].Close()
	}
	if rt.icmp != nil {
		rt.icmp.close()
	}
	if rt.engine != nil {
		rt.engine.Close()
	}
}

// ---- client source address (for src_ip_cidr) ----

// withSource attaches the client address to ctx unless one is already set.
// It is used only for routing decisions and never logged.
func withSource(ctx context.Context, a net.Addr) context.Context {
	if outbound.SourceFrom(ctx).IsValid() {
		return ctx
	}
	ip := addrIP(a)
	if !ip.IsValid() {
		return ctx
	}
	return outbound.WithSource(ctx, ip)
}
func addrIP(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.TCPAddr:
		if v == nil {
			return netip.Addr{}
		}
		return v.AddrPort().Addr().WithZone("").Unmap()
	case *net.UDPAddr:
		if v == nil {
			return netip.Addr{}
		}
		return v.AddrPort().Addr().WithZone("").Unmap()
	case nil:
		return netip.Addr{}
	}
	ap, e := netip.ParseAddrPort(a.String())
	if e != nil {
		return netip.Addr{}
	}
	return ap.Addr().WithZone("").Unmap()
}
func sourceOf(ctx context.Context) netip.Addr { return outbound.SourceFrom(ctx) }

// ---- routing decisions ----

// router returns the Start-built engine. Servers assembled by hand in unit
// fixtures (no Start) get a transient rules-only engine for the current cfg.
func (s *Server) router() (*route.Engine, error) {
	if s.rt != nil {
		return s.rt.engine, nil
	}
	o := s.cfg.routeOptions()
	if e := o.Validate(); e != nil {
		return nil, errNetworkConfig
	}
	return route.NewEngine(o, nil, nil)
}

// decide applies the existing destination checks (zero port, DNS name
// syntax) and then the rule engine. Reject is returned as errRouteReject;
// Direct carries the dialable candidates; host is the normalized target host.
func (s *Server) decide(ctx context.Context, network string, a Address, src netip.Addr, capture ...*switchRoute) (d route.Decision, host string, err error) {
	original := a
	if a.Port == 0 {
		return d, "", errors.New("zero destination port")
	}
	if ip, e := netip.ParseAddr(a.Host); e == nil && s.cfg.IPv6Disabled() && ip.Unmap().Is6() {
		return d, "", direct.ErrIPv6Disabled
	}
	lookup, cause, evidence := processAttributionDetails(ctx, network, a)
	m := route.Metadata{Network: network, Port: a.Port, Source: src, ProcessLookup: lookup, ProcessCause: cause}
	if _, tun := tunFlowOf(ctx); tun || runtime.GOOS == "windows" && s.cfg.clientIPv6 != nil {
		m.SkipUnavailableProcess = true
		m.ProcessSkipped = func(a route.ProcessUnavailableError) {
			a.Cause = procattr.SafeCause(a.Cause)
			k := skipEventKey{rule: a.Rule, reason: a.Status, cause: a.Cause, win32: a.Win32}
			if s.cfg.clientLog != nil {
				k.detail.Stage, k.detail.Method = evidence()
				k.detail.Network = network
				if network != "tcp" && network != "udp" {
					k.detail.Network = "unknown"
				}
				s.events.emitWithSkip(time.Now(), "process_rule_skipped", &k, a.ElapsedMS)
				return
			}
			s.event("process_rule_skipped", k.fields(a.ElapsedMS)...)
		}
	}
	if im := inboundMetaOf(ctx); im != nil {
		m.SrcPort, m.InPort, m.InName, m.InType = im.srcPort, im.port, im.name, im.typ
	}
	var sn *sniffResult
	var proxyOverrideHost string
	if sn = sniffOf(ctx); sn != nil {
		m.Protocol = sn.proto
		if sn.host != "" {
			m.SniffHost = sn.host
		}
		overridden := sniffTarget(ctx, a)
		if overridden != a {
			if origIP, err := netip.ParseAddr(a.Host); err == nil && !origIP.Unmap().IsLoopback() {
				// Preserve already-resolved public IPs during route evaluation and direct
				// dialing to avoid redundant DNS queries and overseas DoH IP replacement;
				// apply the sniffed domain when forwarding to a proxy outbound.
				proxyOverrideHost = overridden.Host
			} else {
				a = overridden
			}
		}
	}
	if ip, e := netip.ParseAddr(a.Host); e == nil {
		m.IP = ip.Unmap()
		if s.cfg.IPv6Disabled() && m.IP.Is6() {
			return d, "", direct.ErrIPv6Disabled
		}
		host = ip.Unmap().String()
		if m.SniffHost == "" && (sn == nil || !sn.skipFallback) && !isLANTargetIP(m.IP) {
			if mapped := s.lookupDNSHost(m.IP); mapped != "" {
				m.SniffHost = mapped
			}
		}
	} else {
		name, e := dnsName(a.Host)
		if e != nil {
			return d, "", errDNS
		}
		m.Host, host = name, name
	}
	// Only a trusted embedder may bind an already-open loopback socket to a group.
	// There is no SOCKS header, HTTP header or public override route.
	if im := inboundMetaOf(ctx); im != nil {
		if v, ok := s.clientDiagnostics.Load(im.remote); ok {
			if name := v.(*ClientDiagnostic).group; name != "" {
				if s.rt == nil || s.rt.nodes[name] == nil {
					return d, host, errUnknownOutbound
				}
				if proxyOverrideHost != "" {
					if dn, err := dnsName(proxyOverrideHost); err == nil {
						host = dn
					}
				}
				return route.Decision{Kind: route.Proxy, Outbound: name}, host, nil
			}
		}
	}
	if s.cfg.clientEgress.originalResolver(m.IP, a.Port) {
		return route.Decision{Kind: route.Direct, Candidates: []netip.Addr{m.IP.Unmap()}}, host, nil
	}
	r, e := s.router()
	if e != nil {
		return d, "", e
	}
	var revision uint64
	var proof switchProcess
	record := len(capture) > 0 && capture[0] != nil && s.connectionSink != nil
	if record {
		// Observe only a lookup the router actually asks for. The independent
		// best-effort display worker may be saturated or still running.
		revision = r.ResourceRevision()
		m.ProcessLookup = func() (string, string) {
			name, status := lookup()
			proof.queried = true
			if status == "known" {
				proof.name = name
			}
			return name, status
		}
	}
	if s.tunDNSActive() {
		d, e = r.DecideClientDNS(ctx, m, s.lookup, s.directLookup, s.strictRuleDNS(host))
	} else {
		d, e = r.Decide(ctx, m, s.lookup)
	}
	var attribution *route.ProcessUnavailableError
	if errors.As(e, &attribution) {
		fields := []string{"reason", attribution.Status, "rule", strconv.Itoa(attribution.Rule), "cause", procattr.SafeCause(attribution.Cause)}
		if attribution.Win32 != 0 {
			fields = append(fields, "win32", strconv.FormatUint(uint64(attribution.Win32), 10))
		}
		s.event("process_attribution_failed", fields...)
	}
	if s.rt == nil {
		r.Close()
	}
	if e != nil {
		return d, host, e
	}
	switch d.Kind {
	case route.Reject:
		return d, host, errRouteReject
	case route.Direct:
		if len(d.Candidates) == 0 {
			return d, host, errRouteReject
		}
	case route.Proxy:
		if s.rt == nil || s.rt.nodes[d.Outbound] == nil {
			return d, host, errUnknownOutbound
		}
		if proxyOverrideHost != "" {
			if name, err := dnsName(proxyOverrideHost); err == nil {
				host = name
			}
		}
	}
	if record {
		// Only normal router decisions reach here (not DNS or a diagnostic
		// override). Never retain contexts, lookup closures or event hooks.
		m.ProcessLookup, m.ProcessCause, m.ProcessSkipped = nil, nil, nil
		m.SkipUnavailableProcess = false
		*capture[0] = switchRoute{target: original, meta: m, head: decisionHead(d), revision: revision, process: proof}
	}
	return d, host, nil
}

// dialProxy dials through the selected outbound/group. The whole budget
// (dial_timeout + handshake_timeout) is measured from the dial start and
// covers the proxy chain handshakes; the caller still holds its dialSlots slot.
func (s *Server) dialProxy(parent context.Context, start time.Time, name string, host string, port uint16) (net.Conn, error) {
	l := s.cfg.Limits
	ctx, cancel := context.WithDeadline(parent, start.Add(l.DialTimeout.value()+l.HandshakeTimeout.value()))
	defer cancel()
	h := &hops{}
	ctx = withHops(ctx, h)
	c, e := s.rt.nodes[name].DialTCP(ctx, outbound.Addr{Host: host, Port: port})
	if f := flowOf(parent); f != nil {
		chain := h.chain(name)
		f.mu.Lock()
		f.chain = chain
		f.details.RemoteDNS = isProxyRemoteDNSTarget(chain, host)
		f.mu.Unlock()
		if e == nil {
			// Only the head was metered by route(); add the chosen members.
			f.meters = append(f.meters, s.chainCounters(f.chain[1:])...)
			if len(f.chain) > 0 && f.chain[len(f.chain)-1] == "direct" && f.domMeterIdx >= 0 && f.domMeterIdx < len(f.meters) {
				if dm := f.domainMeter(true); dm != nil {
					f.meters[f.domMeterIdx] = dm
				}
			}
		}
	}
	if e != nil {
		switch {
		case errors.Is(e, outbound.ErrRejected):
			s.failure(failRoute, "outbound", -1)
		case blockedError(e):
			s.failure(failBlocked, "outbound", -1)
		case parent.Err() != nil:
		default:
			s.failure(failOutboundDial, "outbound", -1)
		}
		return nil, e
	}
	return c, nil
}

// ---- events ----

// Event lines: "kat event=NAME key=value ... suppressed=N". Only names,
// counts and classes are ever passed by the emitters (EventSink contract);
// values are additionally sanitized to one bounded token each.
var knownEvents = map[string]int{"group_switch": 0, "rule_set_loaded": 1, "rule_set_update_failed": 2, "geoip_loaded": 3, "geoip_update_failed": 4,
	// 0.7.0: geosite and ASN databases
	"geosite_loaded": 5, "geosite_update_failed": 6, "geosite_category_missing": 7, "asn_loaded": 8, "asn_update_failed": 9, "process_attribution_failed": 10, "process_rule_skipped": 11}

const (
	eventWindow = 10 * time.Second
	eventBurst  = 10
)

// Match the diagnostic ring's identity, not just the coarse burst bucket.
// Elapsed time varies per lookup and is not part of the aggregation key.
type skipEventKey struct {
	rule          int
	reason, cause string
	win32         uint32
	detail        AttributionEvidence
}

func (k skipEventKey) fields(elapsed uint64) []string {
	fields := []string{"reason", k.reason, "rule", strconv.Itoa(k.rule), "cause", k.cause, "elapsed_ms", strconv.FormatUint(elapsed, 10)}
	if k.win32 != 0 {
		fields = append(fields, "win32", strconv.FormatUint(uint64(k.win32), 10))
	}
	if k.detail.Network != "" {
		fields = append(fields, "network", k.detail.Network, "stage", k.detail.Stage, "method", k.detail.Method)
	}
	return fields
}

type eventLog struct {
	mu      sync.Mutex
	skips   map[skipEventKey]uint64
	write   func([]byte) error
	allow   func(event string) bool // nil = every event; else the log level gate
	closed  bool
	buckets [36]struct { // knownEvents + "other"
		start      time.Time
		count      int
		suppressed uint64
	}
}

func eventToken(s string, max int) string {
	var b strings.Builder
	for _, c := range s {
		if b.Len() >= max {
			break
		}
		if c == utf8.RuneError || unicode.IsControl(c) || unicode.IsSpace(c) || c == '=' || c == '"' {
			c = '_'
		}
		b.WriteRune(c)
	}
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}

func (l *eventLog) emit(now time.Time, event string, fields ...string) {
	l.emitWithSkip(now, event, nil, 0, fields...)
}

// Called with l.mu held. An overflow may undercount an observation, but
// must never charge another rule or transport for the missing records.
func (l *eventLog) suppressSkip(k skipEventKey, n uint64) {
	if l.skips == nil {
		l.skips = make(map[skipEventKey]uint64)
	}
	if len(l.skips) < 128 || l.skips[k] != 0 {
		l.skips[k] += n
	}
}

func (l *eventLog) emitWithSkip(now time.Time, event string, skip *skipEventKey, elapsed uint64, fields ...string) {
	if l == nil || l.write == nil {
		return
	}
	idx, ok := knownEvents[event]
	if !ok {
		idx, event = len(knownEvents), "other"
		fields = nil
	}
	if event == "process_rule_skipped" {
		causes := []string{"local_denied", "not_bridged", "pin", "scm", "pipe_open", "pipe_identity", "session_hello", "session_timeout", "session_closed", "session_backoff", "service:FLOW_NOT_ACTIVE", "service:FLOW_QUERY", "service:FLOW_UNAVAILABLE", "service:LEASE_CHANGED", "service:CALLER_DENIED", "service:INSTALL_RELAUNCH_REQUIRED", "process:denied", "process:closed", "process:changed", "process:ambiguous", "process:unknown", "process:unsupported"}
		var cause string
		if skip != nil {
			cause = skip.cause
		} else {
			for i := 0; i+1 < len(fields); i += 2 {
				if fields[i] == "cause" {
					cause = fields[i+1]
				}
			}
		}
		for j, c := range causes {
			if c == cause {
				idx = 13 + j
				break
			}
		}
	}
	if l.allow != nil && !l.allow(event) {
		return
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	b := &l.buckets[idx]
	if now.Sub(b.start) >= eventWindow || now.Before(b.start) {
		b.start, b.count = now, 0
	}
	if b.count >= eventBurst {
		if skip != nil {
			l.suppressSkip(*skip, 1)
		} else {
			b.suppressed++
		}
		l.mu.Unlock()
		return
	}
	b.count++
	var suppressed uint64
	if skip != nil {
		suppressed = l.skips[*skip]
		delete(l.skips, *skip)
	} else {
		suppressed, b.suppressed = b.suppressed, 0
	}
	l.mu.Unlock()
	if skip != nil {
		fields = skip.fields(elapsed)
	}
	line := make([]byte, 0, 160)
	line = append(line, "kat event="...)
	line = append(line, event...)
	for i := 0; i+1 < len(fields) && i < 16; i += 2 {
		line = append(line, ' ')
		line = append(line, eventToken(fields[i], 24)...)
		line = append(line, '=')
		line = append(line, eventToken(fields[i+1], 64)...)
	}
	line = append(line, " suppressed="...)
	line = strconv.AppendUint(line, suppressed, 10)
	line = append(line, '\n')
	// The write happens under the lock so that shutdown (which closes the
	// shared stderr duplicate) can never race with an in-flight write.
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	if e := l.write(line); e != nil {
		if skip != nil {
			l.suppressSkip(*skip, suppressed+1)
		} else {
			b.suppressed += suppressed + 1
		}
	}
}

// shutdown stops all further event writes; call before the sink is closed.
func (l *eventLog) shutdown() {
	if l != nil {
		l.mu.Lock()
		l.closed = true
		l.mu.Unlock()
	}
}

// eventLevelOf: update failures are warnings, every other event is info.
func eventLevelOf(event string) logLevel {
	if event == "process_rule_skipped" {
		return levelInfo
	}
	if strings.HasSuffix(event, "_failed") {
		return levelWarn
	}
	return levelInfo
}

// eventLevel extracts the event name of a "kat event=NAME ..." line.
func eventLevel(line []byte) logLevel {
	s, _ := strings.CutPrefix(string(line), "kat event=")
	if i := strings.IndexAny(s, " \n"); i >= 0 {
		s = s[:i]
	}
	return eventLevelOf(s)
}

// event is the outbound.EventSink handed to groups and the rule engine.
func (s *Server) event(event string, fields ...string) {
	if strings.HasSuffix(event, "_update_failed") {
		s.failure(failRuleData, "outbound", -1)
	}
	if event == "group_switch" {
		if s.cfg.clientLog != nil {
			fields = privateSwitchFields(fields)
		} else if len(fields) > 6 {
			// Preserve the original group/from/to line for non-client sinks.
			fields = fields[:6]
		}
	}
	s.events.emit(time.Now(), event, fields...)
}

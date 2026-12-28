package kernel

import (
	"context"
	"errors"
	"fmt"
	"github.com/shui1iao/Kat/internal/flowstats"
	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/tunstack"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// The source lives in tunstack. A key NEVER contains the remote endpoint.
// Distinct rule/policy and physical safety epochs cannot share a PacketConn.
type tunNATKey struct {
	name    string
	rule    int
	epoch   uint64
	binding string
}
type tunUDPState struct {
	a             *udpAssociation
	c             net.Conn
	t             tunstack.Flow
	owner         procattr.Identity
	refresh       procattr.UDPRefreshGate
	replyDeadline func(netip.AddrPort, procattr.Identity) time.Time // Windows tuple cache only
	ownerUntil    time.Time                                         // written under both mu and proofMu; either suffices for reads
	dnsBusy       atomic.Bool
	mu            sync.Mutex
	proofMu       sync.RWMutex // only owner proofs fence device submissions, not table lookups
	sessions      map[tunNATKey]*tunNATSession
	pcWG          sync.WaitGroup
}
type tunNATSession struct {
	u           *tunUDPState
	key         tunNATKey
	pc          outbound.PacketConn
	chain       []string
	f           *flow
	defaultRt   *udpRoute
	assocID     string
	policyStr   string
	lastDecided Address
	metaDone    bool
	metaShared  bool
	metaPeer    netip.AddrPort
	metaUnvis   bool
	last        activityClock
	closed      atomic.Bool
	closeOnce   sync.Once
	replyMu     sync.Mutex // serializes revocation with one non-waiting device submission
	ownerLocked bool       // under replyMu, from a successful BeginWrite to EndWrite
	revoked     chan struct{}
	sendMu      sync.Mutex // terminal record waits for the one sender's accounting
	endCode     string     // routeMu protects the first failure; later success cannot erase it
	shared      bool
	firstPeer   netip.AddrPort
	replyPeer   netip.AddrPort
	unvisited   bool
	routeMu     sync.Mutex
	routes      map[netip.AddrPort]tunPeerRoute
}

// Route accounting is independent of the association-level display fields.
// If multiple domains use the very same peer, replies cannot identify a domain.
type tunPeerRoute struct {
	host, member string
	rt           *udpRoute
	ambiguous    bool
}

func (v *tunNATSession) meters(host, member string) *udpRoute {
	if host == "" && member == "" {
		return v.defaultRt
	}
	chain := v.chain
	if member != "" {
		chain = append(append([]string(nil), chain...), member)
	}
	return v.f.udpRouteFor(v.key.rule, chain, normalizeDomainKey(host))
}

// The writer publishes immutable meters before WriteTo, so immediate replies
// are charged to the peer rather than whichever target was visited last.
func (v *tunNATSession) rememberPeer(peer netip.AddrPort, host, member string) (*udpRoute, bool) {
	v.routeMu.Lock()
	defer v.routeMu.Unlock()
	if !peer.IsValid() {
		return v.meters(host, member), v.shared
	}
	prev, ok := v.routes[peer]
	if ok && prev.host == host && prev.member == member {
		return prev.rt, v.shared
	}
	if !ok && len(v.routes) >= 4096 {
		clear(v.routes)
	}
	ambiguous := prev.ambiguous || ok && prev.host != host
	rt := v.meters(host, member)
	v.routes[peer] = tunPeerRoute{host: host, member: member, rt: rt, ambiguous: ambiguous}
	if !v.firstPeer.IsValid() {
		v.firstPeer = peer
	} else if peer != v.firstPeer || ambiguous {
		v.shared = true
	}
	return rt, v.shared
}

func (s *Server) tunUDP(ctx context.Context, t tunstack.Flow, c net.Conn) (result error) {
	ctx, cancel := context.WithCancel(ctx)
	a := &udpAssociation{server: s, ctx: ctx, cancel: cancel, source: t.Source.Addr(), queue: make(chan queuedPacket, s.cfg.Limits.UDPQueue)}
	u := &tunUDPState{a: a, c: c, t: t, sessions: map[tunNATKey]*tunNATSession{}}
	if runtime.GOOS == "windows" {
		u.replyDeadline = procattr.UDPReplyDeadline
	}
	a.tunSend = u.send
	maxActivity(a)
	// Only this sender can create sessions. Cancellation interrupts ingress;
	// after sendLoop exits this owner closes and joins every external reader.
	ioStopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(ioStopped); _ = c.Close() })
	defer func() {
		cancel()
		_ = c.Close()
		if !stop() {
			<-ioStopped
		}
		u.closePC()
		u.pcWG.Wait() // no Add remains possible: the sole sender has returned
		a.drainQueue()
	}()
	reader := make(chan error, 1)
	go func() {
		idle := s.cfg.Limits.UDPIdle.value()
		b := make([]byte, 65535)
		for {
			deadline := a.activity.deadline(idle)
			if u.dnsBusy.Load() || len(a.queue) > 0 {
				deadline = time.Now().Add(idle)
			}
			_ = c.SetReadDeadline(deadline)
			var n int
			var dst netip.AddrPort
			var e error
			if dc, ok := c.(tunstack.DatagramConn); ok {
				n, dst, e = dc.ReadDatagram(b)
			} else {
				n, e = c.Read(b)
				dst = t.Destination
			}
			if e != nil {
				if timeoutError(e) && (a.activity.active(idle) || u.dnsBusy.Load() || len(a.queue) > 0) && ctx.Err() == nil {
					continue
				}
				reader <- e
				cancel()
				return
			}
			if n > u.maxPayload() || !dst.IsValid() {
				s.counters.Dropped.Add(1)
				continue
			}
			maxActivity(a)
			payload := acquireUDPPayload(n)
			copy(payload, b[:n])
			a.enqueue(packet{Address{dst.Addr().String(), dst.Port()}, payload})
		}
	}()
	a.sendLoop()
	result = <-reader
	if errors.Is(result, net.ErrClosed) || errors.Is(result, context.Canceled) || errors.Is(result, io.EOF) || timeoutError(result) {
		return nil
	}
	return result
}
func (u *tunUDPState) closePC() {
	u.mu.Lock()
	list := make([]*tunNATSession, 0, len(u.sessions))
	for _, v := range u.sessions {
		list = append(list, v)
	}
	u.mu.Unlock()
	for _, v := range list {
		v.close()
	}
}

// ReplyGuard is scoped to this mapping, not the source shared with its
// successor. A ring or fragment wait must hold neither replyMu nor u.mu.
func (v *tunNATSession) Revoked() <-chan struct{} {
	v.replyMu.Lock()
	defer v.replyMu.Unlock()
	if v.revoked == nil {
		v.revoked = make(chan struct{})
		if v.closed.Load() {
			close(v.revoked)
		}
	}
	return v.revoked
}

func (v *tunNATSession) BeginWrite() bool {
	v.replyMu.Lock()
	if v.closed.Load() {
		v.replyMu.Unlock()
		return false
	}
	// Admission preceded encoding and possibly a ring wait. Recheck at
	// every probe, including retries and later fragments. Never wait for
	// a proof under the device writer: revocation takes proofMu first.
	if v.u != nil {
		v.ownerLocked = v.u.proofMu.TryRLock()
		if v.ownerLocked && !v.u.proofLive() {
			v.EndWrite()
			return false
		}
		if !v.ownerLocked && !v.u.refresh.PermitReply() {
			v.replyMu.Unlock()
			return false
		}
	}
	return true
}

// WaitWrite runs only after a refused probe, outside the device writer.
// Completion of the bounded owner proof is not itself a grant: re-run
// BeginWrite on every attempt, even if the previous owner was unchanged.
func (v *tunNATSession) WaitWrite() bool {
	if v.closed.Load() || v.u == nil {
		return false
	}
	return v.replyCurrent()
}

func (v *tunNATSession) EndWrite() {
	if v.ownerLocked {
		v.u.proofMu.RUnlock()
		v.ownerLocked = false
	}
	v.replyMu.Unlock()
}

func (v *tunNATSession) revoke() bool {
	v.replyMu.Lock()
	defer v.replyMu.Unlock()
	if v.closed.Swap(true) {
		return false
	}
	if v.revoked != nil {
		close(v.revoked)
	}
	return true
}

func (v *tunNATSession) close() {
	v.closeOnce.Do(func() { v.revoke(); _ = v.pc.Close() })
}
func (u *tunUDPState) maxPayload() int {
	if u.t.Source.Addr().Is6() {
		return 65527
	}
	return 65507
}

// Identity is a source boundary, not merely display metadata. Losing evidence
// retires the old known owner's mappings; unknown traffic still follows the
// existing skip-unavailable-process-rule semantics, in a fresh association.
func (u *tunUDPState) identity(id procattr.Identity) {
	u.checkOwner(func() procattr.Identity { return id })
}

func (u *tunUDPState) checkOwner(lookup func() procattr.Identity) {
	// Mandatory proofs, retries and revocations fence replies. An early scan
	// may overlap a live positive only until lookup closes its refresh gate.
	// Mark revoked mappings before releasing readers; never close/join under mu.
	u.mu.Lock()
	u.proofMu.Lock()
	old, id := u.owner, lookup()
	u.owner = id
	if u.replyDeadline != nil {
		u.ownerUntil = u.replyDeadline(u.t.Source, id)
	}
	if old.Status == "" || sameUDPOwner(old, id) {
		u.proofMu.Unlock()
		u.mu.Unlock()
		return
	}
	u.retireLocked(id)
	u.proofMu.Unlock()
	u.mu.Unlock()
	u.closePC()
	u.pcWG.Wait() // called by the only session creator, never its readers
}

func sameUDPOwner(old, id procattr.Identity) bool {
	return old.Status == id.Status && old.PID == id.PID && old.Stamp == id.Stamp
}

func (u *tunUDPState) retireLocked(id procattr.Identity) {
	flowstats.OwnerChange.Add(1)
	revoked := id
	if id.Status == "known" {
		revoked = procattr.Identity{Status: "changed"}
	}
	for _, v := range u.sessions {
		if v.revoke() {
			flowstats.OwnerRetire.Add(1)
		}
		v.f.tunIdentity(revoked)
	}
}

func (v *tunNATSession) failure(target Address, code string, e error) {
	v.routeMu.Lock()
	if v.endCode == "" {
		v.endCode = code
	}
	v.routeMu.Unlock()
	if target.Port == 0 {
		v.f.setError(e)
		_, rule := v.u.a.server.ruleCounter(v.key.rule)
		v.f.emitConnection(v.f.info(time.Now()).Target, rule, v.chain, "error", code)
	} else {
		v.f.udpFailure(target, v.key.rule, v.chain, code, e)
	}
}
func (u *tunUDPState) packetContext(ctx context.Context, p packet) context.Context {
	t := u.t
	if ip, e := netip.ParseAddr(p.target.Host); e == nil {
		t.Destination = netip.AddrPortFrom(ip.Unmap(), p.target.Port)
		// A TUN sourceConn retains the first destination as its LocalAddr.
		// Project this datagram's original tuple, not a sniffed target, into in_port.
		if im := inboundMetaOf(ctx); im != nil && im.typ == "tun" && im.local != t.Destination {
			m := *im
			m.local, m.port = t.Destination, t.Destination.Port()
			ctx = context.WithValue(ctx, inMetaKey{}, &m)
		}
	}
	ctx = context.WithValue(ctx, tunFlowKey{}, t)
	return context.WithValue(withOriginalTarget(ctx, p.target), packetProcessKey{}, &packetProcess{})
}
func (u *tunUDPState) failure(ctx context.Context, p packet, rule int, chain []string, code string, e error) {
	f, _ := u.a.server.newFlow(ctx, "udp", p.target)
	f.tunProcess(ctx, p.target)
	f.udpFailure(p.target, rule, chain, code, e)
	f.end(code)
	u.a.server.counters.Dropped.Add(1)
}
func (u *tunUDPState) output(b []byte, peer netip.AddrPort, guard tunstack.ReplyGuard) error {
	if u.a.ctx.Err() != nil {
		return u.a.ctx.Err()
	}
	if u.a.server.cfg.IPv6Disabled() && peer.Addr().Is6() {
		return errors.New("ipv6_disabled")
	}
	var n int
	var e error
	if dc, ok := u.c.(interface {
		WriteFromGuarded([]byte, netip.AddrPort, tunstack.ReplyGuard) (int, error)
	}); ok && guard != nil {
		n, e = dc.WriteFromGuarded(b, peer, guard)
	} else if dc, ok := u.c.(tunstack.DatagramConn); ok {
		n, e = dc.WriteFrom(b, peer)
	} else {
		if peer != u.t.Destination {
			return errors.New("TUN_UDP_INJECTION_UNSUPPORTED")
		}
		n, e = u.c.Write(b)
	}
	if e == nil && n != len(b) {
		e = io.ErrShortWrite
	}
	return e
}
func (u *tunUDPState) send(ctx context.Context, p packet, idle time.Duration) {
	a, s := u.a, u.a.server
	if c, ok := u.c.(interface{ DatagramCurrent() bool }); ctx.Err() != nil || ok && !c.DatagramCurrent() {
		s.counters.Dropped.Add(1)
		return
	}
	u.dnsBusy.Store(true)
	maxActivity(a)
	if idle > 0 {
		_ = u.c.SetReadDeadline(time.Now().Add(idle))
	}
	defer func() {
		maxActivity(a)
		if idle > 0 {
			_ = u.c.SetReadDeadline(a.activity.deadline(idle))
		}
		u.dnsBusy.Store(false)
	}()
	ctx = u.packetContext(ctx, p)
	// Even an unknown owner can have a live mapping. Fence its replies
	// before querying, including when the next occupant sends only DNS.
	u.checkOwner(func() procattr.Identity {
		if p.target.Port == 53 && len(u.sessions) == 0 {
			return u.owner // DNS alone never creates an outbound mapping
		}
		if runtime.GOOS == "windows" && u.owner.Status == "known" {
			for _, v := range u.sessions {
				if !v.closed.Load() {
					proof := ctx.Value(packetProcessKey{}).(*packetProcess)
					proof.activeUDP, proof.refresh = u.owner.UDPContinuity(), &u.refresh
					break
				}
			}
		}
		return processIdentity(ctx, "udp", p.target)()
	})
	if p.target.Port == 53 {
		// One real query is one DNS activity/record. No empty association row.
		f, fctx := s.newFlow(ctx, "udp", Address{})
		tunDNSMeta(f, p.target)
		e := s.tunDNSQuery(fctx, f, p.target, p.payload, false, func(b []byte) error {
			return u.output(b, netip.AddrPortFrom(netip.MustParseAddr(p.target.Host), p.target.Port), nil)
		})
		if e != nil {
			f.end("dns_query_failed")
		} else {
			f.end("ok")
		}
		return
	}
	candidates, name, host, rule, e := s.routeUDP(ctx, p.target, a.source)
	if e != nil {
		u.failure(ctx, p, rule, nil, dialResult(e), e)
		return
	}
	if name == "" {
		name = "direct"
	}
	epoch, binding, e := u.binding(name)
	if e != nil {
		u.failure(ctx, p, rule, []string{name}, "udp_setup_failed", e)
		return
	}
	dst := Address{host, p.target.Port}
	if name == "direct" && len(candidates) > 0 {
		dst = Address{candidates[0].Addr().String(), candidates[0].Port()}
	}
	if dst.Host == "" || sniffOf(ctx).target(p.target) != p.target {
		dst = p.target
	}
	key := tunNATKey{name, rule, epoch, binding}
	v, e := u.session(ctx, key, p.target)
	if e != nil {
		code := "udp_setup_failed"
		if errors.Is(e, outbound.ErrUDPUnsupported) {
			code = "udp_unsupported"
		}
		u.failure(ctx, p, rule, []string{name}, code, e)
		return
	}
	v.sendMu.Lock()
	defer v.sendMu.Unlock()
	if v.closed.Load() {
		u.failure(ctx, p, rule, v.chain, "udp_send_failed", net.ErrClosed)
		return
	}
	v.f.tunProcess(ctx, p.target)
	firstWrite := v.f.up.Load() == 0
	var peer netip.AddrPort
	if ip, pe := netip.ParseAddr(dst.Host); pe == nil {
		peer = netip.AddrPortFrom(ip.Unmap(), dst.Port)
	}
	var member string
	if pc, ok := v.pc.(interface{ MemberFor(outbound.Addr) string }); ok {
		member = pc.MemberFor(outbound.Addr(dst))
	}
	accountHost := v.f.sniffHost(ctx, p.target)
	rt, isShared := v.rememberPeer(peer, accountHost, member)
	if isShared {
		v.f.clearSharedUDPTarget()
	}
	v.f.setRemoteDNS(v.chain, dst.Host)
	if e = u.bindingCurrent(key); e != nil {
		v.failure(p.target, "udp_setup_failed", e)
		v.close()
		return
	}
	_ = v.pc.SetWriteDeadline(time.Now().Add(s.cfg.Limits.DialTimeout.value()))
	n, e := v.pc.WriteTo(p.payload, outbound.Addr{Host: dst.Host, Port: dst.Port})
	if e == nil && n != len(p.payload) {
		e = io.ErrShortWrite
	}
	if e != nil {
		v.failure(p.target, "udp_send_failed", e)
		s.counters.Dropped.Add(1)
		v.close()
		return
	}
	if pc, ok := v.pc.(interface{ WriteMember() string }); ok {
		if actual := pc.WriteMember(); actual != "" && actual != member {
			rt, _ = v.rememberPeer(peer, accountHost, actual)
			member = actual
		}
	}
	if member != "" {
		v.f.setRemoteDNS([]string{member}, dst.Host)
	}
	v.f.udpUp(rt, n)
	// ListenPacket can create its physical socket lazily on the first write.
	// A reconcile during creation may never leave a new socket under an old key.
	if firstWrite {
		if e = u.bindingCurrent(key); e != nil {
			v.failure(p.target, "udp_setup_failed", e)
			v.close()
			return
		}
	}
	v.touch()
	maxActivity(a)
	newTarget := v.lastDecided != p.target
	if newTarget {
		v.lastDecided = p.target
		v.f.noteUDPDecision(p.target, rule, v.chain)
	}
	// Load balancing can open an additional UDP socket for a new peer.
	v.metadataForce(firstWrite || newTarget && member != "")
	// No credit for an unresolved, redirected, cross-family, DNS or proxy
	// send. These may still depend on the other family's physical owner.
	if name == "direct" && dst == p.target && peer.IsValid() && peer.Addr().Is6() == u.t.Source.Addr().Is6() {
		if c, ok := u.c.(interface{ DirectDatagramDone() }); ok {
			c.DirectDatagramDone()
		}
	}
}
func (u *tunUDPState) binding(name string) (uint64, string, error) {
	epoch, binding, err := u.currentBinding(name)
	if err == nil && epoch != u.t.Epoch {
		c, ok := u.c.(interface{ AdmittedUDPEpoch(uint64) bool })
		if !ok || !c.AdmittedUDPEpoch(epoch) {
			return 0, "", errors.New("TUN UDP ingress epoch superseded")
		}
	}
	return epoch, binding, err
}
func (u *tunUDPState) currentBinding(name string) (uint64, string, error) {
	e := u.a.server.cfg.clientEgress
	if e != nil {
		if name != "direct" && e.UDPAssociationBinding != nil {
			return e.UDPAssociationBinding()
		}
		if e.UDPBinding != nil {
			return e.UDPBinding(u.t.Source.Addr().Is6())
		}
	}
	return u.t.Epoch, "standalone", nil
}
func (u *tunUDPState) bindingCurrent(key tunNATKey) error {
	epoch, binding, err := u.binding(key.name)
	if err != nil {
		return err
	}
	if epoch != key.epoch || binding != key.binding {
		return errors.New("physical UDP binding superseded")
	}
	return nil
}
func (u *tunUDPState) session(ctx context.Context, key tunNATKey, target Address) (*tunNATSession, error) {
	u.mu.Lock()
	old := u.sessions[key]
	// binding() has already checked re-admission of this exact idle source.
	// Keep a surviving direct mapping's creation key across even repeated
	// handovers. New mappings and both bindingCurrent checks always use the
	// real current epoch. No queued traffic is re-tagged here.
	if old == nil && key.name == "direct" && key.epoch != u.t.Epoch {
		for k, candidate := range u.sessions {
			if k.name == key.name && k.rule == key.rule && k.binding == key.binding && !candidate.closed.Load() {
				old = candidate
				break
			}
		}
	}
	u.mu.Unlock()
	if old != nil && !old.closed.Load() {
		return old, nil
	}
	s := u.a.server
	putSlot, ok := claimTUNMapping(ctx, s.udpSlots)
	if !ok {
		return nil, errors.New("TUN_UDP_ASSOCIATION_LIMIT")
	}
	release := true
	defer func() {
		if release {
			putSlot()
		}
	}()
	if s.rt == nil || s.rt.nodes[key.name] == nil {
		return nil, errUnknownOutbound
	}
	ob := s.rt.nodes[key.name]
	if !ob.UDP() {
		return nil, outbound.ErrUDPUnsupported
	}
	h := &hops{}
	qctx, cancel := context.WithTimeout(withHops(outbound.WithEndpointIndependent(ctx, true), h), s.cfg.Limits.DialTimeout.value()+s.cfg.Limits.HandshakeTimeout.value())
	pc, e := ob.ListenPacket(qctx)
	cancel()
	if e != nil {
		return nil, e
	}
	f, fctx := s.newFlow(ctx, "udp", target)
	assocID := ""
	if f != nil {
		assocID = fmt.Sprintf("%d:%d", s.started.UnixNano(), f.id)
	}
	chain := h.chain(key.name)
	v := &tunNATSession{u: u, key: key, pc: pc, chain: chain, f: f, assocID: assocID, policyStr: fmt.Sprintf("rule:%d", key.rule), routes: map[netip.AddrPort]tunPeerRoute{}, defaultRt: f.udpRouteFor(key.rule, chain, "")}
	v.touch()
	v.metadataForce(true)
	u.mu.Lock()
	if u.a.ctx.Err() != nil {
		u.mu.Unlock()
		_ = pc.Close()
		f.end("idle")
		return nil, u.a.ctx.Err()
	}
	u.sessions[key] = v
	flowstats.MappingOpen.Add(1)
	u.pcWG.Add(1)
	u.mu.Unlock()
	release = false
	go func() {
		defer u.pcWG.Done()
		defer putSlot()
		stop := context.AfterFunc(fctx, v.close)
		defer stop()
		defer v.close()
		defer func() {
			u.mu.Lock()
			if u.sessions[key] == v {
				delete(u.sessions, key)
			}
			u.mu.Unlock()
		}()
		reason := v.read()
		v.close() // fence reuse BEFORE terminal accounting, including fatal reads
		v.sendMu.Lock()
		if v.f.up.Load() == 0 && v.f.down.Load() == 0 {
			reason = "idle"
		}
		v.routeMu.Lock()
		if v.endCode != "" {
			reason = v.endCode
		}
		v.routeMu.Unlock()
		f.end(reason)
		v.sendMu.Unlock()
	}()
	return v, nil
}
func (v *tunNATSession) touch()    { v.last.touch(time.Now()) }
func (v *tunNATSession) metadata() { v.metadataForce(false) }

func (v *tunNATSession) metadataForce(force bool) {
	if v.f == nil {
		return
	}
	v.routeMu.Lock()
	shared, peer, unvisited := v.shared, v.replyPeer, v.unvisited
	changed := force || !v.metaDone || v.metaShared != shared || v.metaPeer != peer || v.metaUnvis != unvisited
	if changed {
		v.metaDone, v.metaShared, v.metaPeer, v.metaUnvis = true, shared, peer, unvisited
	}
	v.routeMu.Unlock()
	if !changed {
		return
	}
	locals := outbound.LocalEndpoints(v.pc)
	id := v.assocID
	if id == "" {
		id = fmt.Sprintf("%d:%d", v.f.s.started.UnixNano(), v.f.id)
	}
	policy := v.policyStr
	if policy == "" {
		policy = fmt.Sprintf("rule:%d", v.key.rule)
	}
	info := &UDPAssociationInfo{ID: id, Policy: policy, Outbound: v.key.name, Epoch: v.key.epoch, Binding: v.key.binding, LocalEndpoints: locals, Shared: shared, UnmatchedPeer: unvisited}
	if peer.IsValid() {
		info.ReplyPeer = peer.String()
	}
	v.f.mu.Lock()
	v.f.details.UDPAssociation = info
	if shared {
		// Payload totals belong to this mapping, NOT the last visited target.
		v.f.target = "udp-association"
		v.f.host = ""
		v.f.details.DestIP, v.f.details.DestHost = "", ""
		v.f.details.Sniffed = false
	}
	v.f.mu.Unlock()
}

func (u *tunUDPState) proofLive() bool {
	if u.replyDeadline == nil {
		return true
	}
	now := time.Now()
	return now.Before(u.ownerUntil) && now.UnixNano() < u.ownerUntil.UnixNano()
}

// Only an early scan of this source's still-live positive can bypass the
// sender. Downlink traffic can keep a mapping alive indefinitely even if
// the new local occupant never sends. Reprove expiry outside the writer.
func (v *tunNATSession) replyCurrent() bool {
	u := v.u
	if u.refresh.PermitReply() {
		return !v.closed.Load()
	}
	u.mu.Lock()
	if v.closed.Load() || u.proofLive() {
		u.mu.Unlock()
		return !v.closed.Load()
	}
	u.proofMu.Lock()
	// Only the original trusted tuple is evidence. An EIF peer cannot
	// supply an owner, and a reply never changes the sender's rule identity.
	q := procattr.Query{Network: "udp", Source: u.t.Source, Destination: u.t.Destination, Target: u.t.Destination, ActiveUDP: u.owner.UDPContinuity()}
	id := lookupTUNApplication(u.a.ctx, q)
	if sameUDPOwner(u.owner, id) {
		u.ownerUntil = u.replyDeadline(q.Source, id)
		// An ordinary owner-match miss has its own bounded cache lifetime.
		// A busy/late lookup can also return unknown/0/0 but grants none.
		if u.proofLive() {
			u.proofMu.Unlock()
			u.mu.Unlock()
			return !v.closed.Load()
		}
	}
	if id.Undetermined() {
		// The owner table was busy. Without a proof this reply must not pass,
		// but the mapping stays: the next reply or datagram asks again.
		u.proofMu.Unlock()
		u.mu.Unlock()
		return false
	}
	u.retireLocked(id)
	// A reader cannot join itself. Close exactly the retired snapshot,
	// not mappings a later sender may register once mu is released.
	retired := make([]*tunNATSession, 0, len(u.sessions))
	for _, s := range u.sessions {
		retired = append(retired, s)
	}
	u.proofMu.Unlock()
	u.mu.Unlock()
	for _, s := range retired {
		s.close()
	}
	return false
}

func (v *tunNATSession) read() string {
	a := v.u.a
	s := a.server
	idle := s.cfg.Limits.UDPIdle.value()
	b := make([]byte, 65535)
	var armedDeadline time.Time
	for {
		targetDeadline := v.last.deadline(idle)
		if armedDeadline.IsZero() || targetDeadline.Sub(armedDeadline) > idle/4 || time.Until(armedDeadline) < idle/4 {
			armedDeadline = targetDeadline
			_ = v.pc.SetReadDeadline(armedDeadline)
		}
		n, src, e := v.pc.ReadFrom(b)
		if e != nil {
			if timeoutError(e) {
				// Expiry cannot race an in-flight send or its activity refresh.
				v.sendMu.Lock()
				active := v.last.active(idle) && !v.closed.Load() && a.ctx.Err() == nil
				if !active {
					v.close()
				}
				v.sendMu.Unlock()
				if active {
					continue
				}
				return "idle"
			}
			if !v.closed.Load() && a.ctx.Err() == nil {
				v.failure(Address{}, "udp_receive_failed", e)
				return "udp_receive_failed"
			}
			return "ok"
		}
		ip, e := netip.ParseAddr(src.Host)
		if e != nil || src.Port == 0 || n > v.u.maxPayload() || ip.Unmap().Is4() != v.u.t.Source.Addr().Is4() {
			s.counters.Dropped.Add(1)
			continue
		}
		peer := netip.AddrPortFrom(ip.Unmap(), src.Port)
		// One decision per reply: a later proof must not admit what an
		// earlier one refused. The device writer revalidates on its own.
		if !v.replyCurrent() {
			if v.closed.Load() {
				return "ok"
			}
			s.counters.Dropped.Add(1) // unproven for now; the mapping is kept
			continue
		}
		// EIF: there is intentionally NO previously-sent peer allowlist here.
		// EIF also admits unsolicited replies. Only a peer used by this
		// mapping may establish a CID, before the client sees the reply.
		if sn := a.replySniffer; sn != nil && n > 0 && b[0]&0xc0 == 0xc0 {
			v.routeMu.Lock()
			_, visited := v.routes[peer]
			v.routeMu.Unlock()
			if visited {
				sn.observeReply(Address{peer.Addr().String(), peer.Port()}, b[:n], idle)
			}
		}
		if e = v.u.output(b[:n], peer, v); e != nil {
			if v.closed.Load() {
				return "ok" // revoked during a device wait, not a network failure
			}
			// A mapping kept across an egress change pauses with the device.
			// That drops this reply; it does not end or fail the mapping.
			if a.ctx.Err() == nil && !errors.Is(e, net.ErrClosed) {
				v.failure(Address{src.Host, src.Port}, "udp_response_failed", e)
			}
			s.counters.Dropped.Add(1)
			continue
		}
		v.routeMu.Lock()
		record, visited := v.routes[peer]
		unvisited := !visited
		if unvisited {
			v.shared = true
		}
		v.replyPeer, v.unvisited = peer, unvisited
		v.routeMu.Unlock()
		rt := record.rt
		if unvisited || record.ambiguous {
			// EIF permits unvisited peers, but no visited domain owns those bytes.
			rt = v.defaultRt
			record.host, record.member = "", ""
		}
		if m, ok := v.pc.(interface{ ReadMember() string }); ok {
			if actual := m.ReadMember(); actual != "" && actual != record.member {
				rt = v.meters(record.host, actual)
			}
		}
		v.f.udpDown(rt, n)
		v.metadata()
		if unvisited {
			_, rule := s.ruleCounter(v.key.rule)
			v.f.emitConnection(peer.String(), rule, v.chain, "ok", "udp_eif_reply")
		}
		v.touch()
		maxActivity(a)
	}
}

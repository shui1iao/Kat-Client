package kernel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/udpmmsg"
)

// proxySession is one association's datagram channel through one outbound or
// group. It is created on the first datagram routed there, read by exactly one
// goroutine, recycled after udp_idle without traffic in either direction and
// closed when the association ends.
type proxySession struct {
	name          string
	pc            outbound.PacketConn
	last          activityClock
	lastWDeadline time.Time // sendLoop owns all writes
	chain         []string  // outbound chain chosen at creation (name, group members)
	hops          *hops     // includes lazy group members opened after session setup
	base          *udpRoute // the known chain, even when the reply target is unknown
	routeMu       sync.Mutex
	routes        map[Address]*udpRoute
	reverse       map[Address]Address // controlled direct only; immutable per wire peer
	plainOverflow bool                // a plain wire peer did not fit in routes; never relabel it
	isolated      directReplyKey      // nonzero only for an extra conflict socket
}

// Reply keys are wire peers, not the original target, display host, or
// most recent member. Normalize without changing the SOCKS address on output.
func udpPeerHosts(host string) (wire, key string) {
	if ip, err := netip.ParseAddr(host); err == nil {
		canonical := ip.WithZone("").Unmap().String()
		return canonical, canonical
	}
	return host, strings.ToLower(strings.TrimSuffix(host, "."))
}

// A wire peer cannot distinguish a delayed plain reply from a reply to a
// sniffed override. Keep one immutable reply address per socket and peer.
// The zero original denotes ordinary delivery of the wire address.
type directReplyKey struct{ wire, original Address }

// Only sendLoop creates channels and publishes routes. A channel retained
// by its reader may outlive the original primary, so check it first.
func (a *udpAssociation) directReplySession(primary *proxySession, key directReplyKey, target Address, rule int) *proxySession {
	a.mu.Lock()
	existing, count := a.directConflicts[key], len(a.directConflicts)
	a.mu.Unlock()
	if existing != nil {
		return existing
	}
	primary.routeMu.Lock()
	prior := primary.reverse[key.wire]
	_, seen := primary.routes[key.wire]
	untracked := primary.plainOverflow
	count += len(primary.reverse)
	primary.routeMu.Unlock()
	if prior == key.original {
		return primary
	}
	s := a.server
	// Share one override/isolation budget across all direct channels. Ordinary
	// destinations, even after the metering table fills, use no reverse slot.
	if count >= s.cfg.Limits.UDPTargets {
		s.counters.Dropped.Add(1)
		s.failure(failUDPTargets, "udp", -1)
		a.flow.udpFailure(target, rule, primary.chain, "udp_targets_limit")
		return nil
	}
	if prior.Port == 0 && !seen && !untracked {
		return primary
	}
	// A new socket is a real UDP resource, not a free outbound alias. Its
	// reader releases the global slot after shutdown, including on idle exit.
	if !s.udpSlots.try() {
		s.counters.Dropped.Add(1)
		s.failure(failUDPBudget, "udp", -1)
		a.flow.udpFailure(target, rule, primary.chain, "udp_setup_failed")
		return nil
	}
	ses := a.openProxy("direct", key)
	if ses == nil {
		s.udpSlots.release()
		a.flow.udpFailure(target, rule, primary.chain, "udp_setup_failed")
	}
	return ses
}

// Publish before WriteTo: a reply, including one via a fallback member, can
// arrive before the write returns. Never evict and relabel a delayed reply.
func (ses *proxySession) remember(a *udpAssociation, dst Address, chain []string, member string, rt *udpRoute, reverse Address) {
	_, dst.Host = udpPeerHosts(dst.Host)
	ses.routeMu.Lock()
	defer ses.routeMu.Unlock()
	if reverse.Port != 0 {
		if ses.reverse == nil {
			ses.reverse = make(map[Address]Address)
		}
		ses.reverse[dst] = reverse
	}
	if rt != nil {
		rt.member = member
	} else if ses.name != "direct" {
		return
	}
	prev, seen := ses.routes[dst]
	if !seen && len(ses.routes) >= a.server.cfg.Limits.UDPTargets {
		if ses.name == "direct" && reverse.Port == 0 {
			ses.plainOverflow = true
		}
		return // excess targets still forward and count toward the session
	}
	if ses.routes == nil {
		ses.routes = make(map[Address]*udpRoute)
	}
	if rt == nil {
		// Without flow accounting we still need bounded plain-peer history.
		if !seen {
			ses.routes[dst] = nil
		}
		return
	}
	ses.routes[dst] = a.flow.commonUDPRoute(prev, rt, chain)
}

func (ses *proxySession) replyRoute(f *flow, source, key Address, actual string) (Address, *udpRoute) {
	ses.routeMu.Lock()
	rt := ses.routes[key]
	if reverse := ses.reverse[key]; reverse.Port != 0 {
		source = reverse
	}
	ses.routeMu.Unlock()
	if f == nil {
		return source, nil
	}
	if rt == nil {
		rt = ses.base
	}
	if actual != "" && actual != rt.member {
		chain := append(append([]string(nil), ses.chain...), actual)
		return source, f.udpRouteFor(rt.rule, chain, rt.domain)
	}
	return source, rt
}

func udpUnavailable(e error) bool {
	return errors.Is(e, outbound.ErrUDPUnsupported) || errors.Is(e, outbound.ErrNoMember)
}

// A cached route belongs to an existing channel. Only sendLoop creates
// sessions; if the reader retired this one, redo the normal routing path.
func (a *udpAssociation) cachedProxy(name string) *proxySession {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.proxies[name]
}

// Both fast paths report whether they consumed the input (including a
// failed write). A cache miss must not create a channel with stale meters.
func (a *udpAssociation) sendProxyFast(name string, dst Address, payload []byte, target Address, rule int, rt *udpRoute) bool {
	s := a.server
	ses := a.cachedProxy(name)
	if ses == nil {
		return false
	}
	now := time.Now()
	ses.last.touch(now)
	refreshUDPWriteDeadline(ses.pc, &ses.lastWDeadline, now, s.cfg.Limits.DialTimeout.value())
	if _, e := ses.pc.WriteTo(payload, outbound.Addr{Host: dst.Host, Port: dst.Port}); e != nil {
		a.rcValid = false
		a.flow.udpFailure(target, rule, ses.chain, dialResult(e), e)
		s.counters.Dropped.Add(1)
		switch {
		case blockedError(e):
			s.failure(failBlocked, "udp", -1)
			return true
		case udpUnavailable(e):
			s.failure(failOutboundUDP, "udp", -1)
		case !quietFailure(e):
			s.failure(failUDPIO, "udp", -1)
		}
		a.dropProxy(ses)
		return true
	}
	a.flow.udpUp(rt, len(payload))
	a.touchActivity(now)
	return true
}

func (a *udpAssociation) sendProxyFastBatch(name string, dst Address, payloads [][]byte, target Address, rule int, rt *udpRoute) bool {
	s := a.server
	ses := a.cachedProxy(name)
	if ses == nil {
		return false
	}
	bw, ok := ses.pc.(outbound.BatchPacketWriter)
	if !ok {
		return false
	}
	now := time.Now()
	ses.last.touch(now)
	refreshUDPWriteDeadline(ses.pc, &ses.lastWDeadline, now, s.cfg.Limits.DialTimeout.value())
	sent, e := bw.WriteBatch(payloads, outbound.Addr{Host: dst.Host, Port: dst.Port})
	for i := 0; i < sent; i++ {
		a.flow.udpUp(rt, len(payloads[i]))
	}
	if sent > 0 {
		a.touchActivity(now)
	}
	if e != nil {
		a.rcValid = false
		a.flow.udpFailure(target, rule, ses.chain, dialResult(e), e)
		s.counters.Dropped.Add(int64(len(payloads) - sent))
		switch {
		case blockedError(e):
			s.failure(failBlocked, "udp", -1)
			return true
		case udpUnavailable(e):
			s.failure(failOutboundUDP, "udp", -1)
		case !quietFailure(e):
			s.failure(failUDPIO, "udp", -1)
		}
		a.dropProxy(ses)
	}
	return true
}

func (a *udpAssociation) sendProxy(name string, dst Address, payload []byte, target Address, rule int, allowed []netip.AddrPort, overridden bool) (*udpRoute, bool) {
	s := a.server
	ses := a.proxySessionFor(name)
	if ses == nil {
		if a.flow != nil {
			a.flow.udpFailure(target, rule, []string{name}, "udp_setup_failed")
		}
		return nil, false
	}
	var reverse Address
	if name == "direct" {
		// The router already evaluated each resolved IP. Never pass the domain
		// to the session's independent resolver/cache, including on sniff override.
		selector, ok := ses.pc.(interface {
			SelectCandidate([]netip.AddrPort) (netip.AddrPort, error)
		})
		if !ok {
			a.flow.udpFailure(target, rule, []string{name}, "udp_setup_failed")
			s.counters.Dropped.Add(1)
			return nil, false
		}
		ap, e := selector.SelectCandidate(allowed)
		if e != nil {
			a.flow.udpFailure(target, rule, []string{name}, dialResult(e), e)
			s.counters.Dropped.Add(1)
			return nil, false
		}
		dst = Address{ap.Addr().Unmap().String(), ap.Port()}
		if overridden {
			ip, err := netip.ParseAddr(target.Host)
			if err != nil || ip.Unmap() != ap.Addr().Unmap() || target.Port != ap.Port() {
				reverse = target
			}
		}
		ses = a.directReplySession(ses, directReplyKey{dst, reverse}, target, rule)
		if ses == nil {
			return nil, false
		}
	}
	chain := ses.chain
	memberName := ""
	memberPC, hasMember := ses.pc.(interface{ MemberFor(outbound.Addr) string })
	if hasMember {
		memberName = memberPC.MemberFor(outbound.Addr{Host: dst.Host, Port: dst.Port})
		if memberName != "" {
			chain = append(append([]string(nil), chain...), memberName)
		}
	}
	a.flow.setRemoteDNS(chain, dst.Host)
	rt := a.flow.udpDecided(target, rule, chain)
	ses.remember(a, dst, chain, memberName, rt, reverse)
	now := time.Now()
	ses.last.touch(now)
	refreshUDPWriteDeadline(ses.pc, &ses.lastWDeadline, now, s.cfg.Limits.DialTimeout.value())
	if _, e := ses.pc.WriteTo(payload, outbound.Addr{Host: dst.Host, Port: dst.Port}); e != nil {
		a.flow.udpFailure(target, rule, chain, dialResult(e), e)
		s.counters.Dropped.Add(1)
		switch {
		case blockedError(e):
			// Only this destination is refused; the session itself is fine.
			s.failure(failBlocked, "udp", -1)
			return nil, false
		case udpUnavailable(e):
			s.failure(failOutboundUDP, "udp", -1)
		case !quietFailure(e):
			s.failure(failUDPIO, "udp", -1)
		}
		// A broken session (e.g. its UoT stream died) is replaced on the next datagram.
		a.dropProxy(ses)
		return nil, false
	}
	if pc, ok := ses.pc.(interface{ WriteMember() string }); ok {
		if actual := pc.WriteMember(); actual != "" && actual != memberName {
			chain = append(append([]string(nil), ses.chain...), actual)
			a.flow.setRemoteDNS(chain, dst.Host)
			rt = a.flow.udpDecided(target, rule, chain)
			ses.remember(a, dst, chain, actual, rt, reverse)
		}
	}
	a.flow.udpUp(rt, len(payload))
	a.touchActivity(now)
	return rt, !hasMember && name != "direct"
}

func (a *udpAssociation) proxySessionFor(name string) *proxySession {
	s := a.server
	a.mu.Lock()
	ses, closed := a.proxies[name], a.proxyClosed
	count := len(a.proxies)
	a.mu.Unlock()
	if ses != nil {
		return ses
	}
	if closed || a.ctx.Err() != nil {
		s.counters.Dropped.Add(1)
		return nil
	}
	if s.rt != nil && count >= s.rt.proxies {
		s.counters.Dropped.Add(1)
		s.failure(failUDPTargets, "udp", -1)
		return nil
	}
	return a.openProxy(name, directReplyKey{})
}

func (a *udpAssociation) openProxy(name string, isolated directReplyKey) *proxySession {
	s := a.server
	if a.ctx.Err() != nil {
		s.counters.Dropped.Add(1)
		return nil
	}
	var ob outbound.Outbound
	if s.rt != nil {
		ob = s.rt.nodes[name]
	}
	if ob == nil {
		s.counters.Dropped.Add(1)
		s.failure(failUDPTargets, "udp", -1)
		return nil
	}
	if !ob.UDP() {
		s.counters.Dropped.Add(1)
		s.failure(failOutboundUDP, "udp", -1)
		return nil
	}
	l := s.cfg.Limits
	ctx, cancel := context.WithTimeout(a.ctx, l.DialTimeout.value()+l.HandshakeTimeout.value())
	h := &hops{udpSession: true}
	pc, e := ob.ListenPacket(context.WithValue(ctx, hopsKey{}, h))
	cancel()
	if e != nil {
		a.flow.setError(e)
		s.counters.Dropped.Add(1)
		switch {
		case udpUnavailable(e):
			s.failure(failOutboundUDP, "udp", -1)
		case errors.Is(e, outbound.ErrRejected):
			s.failure(failRoute, "outbound", -1)
		case a.ctx.Err() != nil:
		default:
			s.failure(failOutboundDial, "udp", -1)
		}
		return nil
	}
	ses := &proxySession{name: name, pc: pc, chain: h.chain(name), hops: h, isolated: isolated}
	if a.flow != nil {
		ses.base = a.flow.udpRouteFor(-1, ses.chain, "")
	}
	ses.last.touch(time.Now())
	a.mu.Lock()
	if a.proxyClosed {
		a.mu.Unlock()
		pc.Close()
		s.counters.Dropped.Add(1)
		return nil
	}
	if isolated.wire.Port != 0 {
		if a.directConflicts == nil {
			a.directConflicts = make(map[directReplyKey]*proxySession)
		}
		a.directConflicts[isolated] = ses
	} else {
		if a.proxies == nil {
			a.proxies = map[string]*proxySession{}
		}
		a.proxies[name] = ses
	}
	// The sender itself holds a wg count, so this Add never races a Wait at zero.
	a.wg.Add(1)
	a.mu.Unlock()
	go func() {
		defer a.wg.Done()
		if isolated.wire.Port != 0 {
			defer s.udpSlots.release()
		}
		a.proxyReturnLoop(ses)
	}()
	return ses
}

// proxyReturnLoop delivers replies of one proxy session to the client via the
// association's normal output path. Replies come only from the session the
// association created, so each one renews both the session and the
// association (the same rule as an accepted direct reply).
func (a *udpAssociation) proxyReturnLoop(ses *proxySession) {
	defer a.dropProxy(ses)
	idle := a.server.cfg.Limits.UDPIdle.value()
	b := make([]byte, 65535)
	var (
		lastDeadlineSet     int64
		forceDeadline       = true
		cachedClient        netip.AddrPort
		lastHostRaw         string
		lastHostClean       string
		lastHostKey         string
		pktSeen             int
		batchReader, _      = ses.pc.(outbound.BatchPacketReader)
		memberPC, hasMember = ses.pc.(interface{ ReadMember() string })
		rb                  *udpmmsg.RecvBatch
		batchSrcs           [udpmmsg.BatchSize]outbound.Addr
		outAddrs            [udpmmsg.BatchSize]Address
		outPays             [udpmmsg.BatchSize][]byte
		outRoutes           [udpmmsg.BatchSize]*udpRoute
	)
	// Only the address spelling is cacheable across reads: a later send
	// may have made the route for this very peer ambiguous.
	peer := func(src outbound.Addr) (source, key Address) {
		if lastHostRaw != src.Host {
			lastHostRaw = src.Host
			lastHostClean, lastHostKey = udpPeerHosts(src.Host)
		}
		return Address{lastHostClean, src.Port}, Address{lastHostKey, src.Port}
	}
	defer func() {
		if rb != nil {
			udpmmsg.ReleaseRecvBatch(rb)
		}
	}()
	for {
		lastAct := ses.last.ticks.Load()
		if forceDeadline || lastAct-lastDeadlineSet >= int64(time.Second) {
			ses.pc.SetReadDeadline(ses.last.deadline(idle))
			lastDeadlineSet = lastAct
			forceDeadline = false
		}
		if rb != nil {
			cnt, e := batchReader.ReadBatch(rb.Bufs[:], rb.Lens[:], batchSrcs[:])
			if e != nil {
				var ne net.Error
				if (errors.Is(e, os.ErrDeadlineExceeded) || errors.As(e, &ne) && ne.Timeout()) && ses.last.active(idle) && a.ctx.Err() == nil {
					forceDeadline = true
					continue
				}
				return
			}
			now := time.Now()
			ses.last.touch(now)
			a.touchActivity(now)
			client := cachedClient
			if client.Port() == 0 {
				a.mu.Lock()
				client = a.client
				a.mu.Unlock()
				if client.Port() != 0 {
					cachedClient = client
				}
			}
			valid := 0
			for i := 0; i < cnt; i++ {
				n := rb.Lens[i]
				if n > maxDatagram {
					a.server.counters.Dropped.Add(1)
					a.server.failure(failUDPInvalid, "udp", -1)
					continue
				}
				source, key := peer(batchSrcs[i])
				outAddrs[valid] = source
				outPays[valid] = rb.Bufs[i][:n]
				if ses.name != "direct" && valid > 0 && outAddrs[valid] == outAddrs[valid-1] {
					outRoutes[valid] = outRoutes[valid-1]
				} else {
					outAddrs[valid], outRoutes[valid] = ses.replyRoute(a.flow, source, key, "")
				}
				valid++
			}
			if valid == 0 {
				continue
			}
			if e = a.outputBatch(client, outAddrs[:valid], outPays[:valid], idle, outRoutes[:valid]...); e != nil {
				a.cancel()
				return
			}
			continue
		}
		n, src, e := ses.pc.ReadFrom(b)
		if e != nil {
			var ne net.Error
			if (errors.Is(e, os.ErrDeadlineExceeded) || errors.As(e, &ne) && ne.Timeout()) && ses.last.active(idle) && a.ctx.Err() == nil {
				forceDeadline = true
				continue
			}
			return
		}
		if n > maxDatagram {
			a.server.counters.Dropped.Add(1)
			a.server.failure(failUDPInvalid, "udp", -1)
			continue
		}
		now := time.Now()
		ses.last.touch(now)
		a.touchActivity(now)
		client := cachedClient
		if client.Port() == 0 {
			a.mu.Lock()
			client = a.client
			a.mu.Unlock()
			if client.Port() != 0 {
				cachedClient = client
			}
		}
		source, key := peer(src)
		var actual string
		if hasMember {
			actual = memberPC.ReadMember()
		}
		source, rt := ses.replyRoute(a.flow, source, key, actual)
		if e = a.output(client, source, b[:n], idle, rt); e != nil {
			// Same as a direct reply write failure: the client side is gone.
			a.cancel()
			return
		}
		pktSeen++
		if pktSeen == udpmmsg.UpgradeCnt && batchReader != nil && !hasMember && a.native != nil && a.rawNative != nil {
			rb = udpmmsg.AcquireRecvBatch()
			b = nil
		}
	}
}

func (a *udpAssociation) dropProxy(ses *proxySession) {
	a.mu.Lock()
	if a.directConflicts[ses.isolated] == ses {
		delete(a.directConflicts, ses.isolated)
	}
	if a.proxies[ses.name] == ses {
		// A replacement channel on this association is not the one captured.
		a.flow.noteSwitchRoute(nil)
		delete(a.proxies, ses.name)
	}
	a.mu.Unlock()
	ses.pc.Close()
}

// closeProxies closes every proxy session and refuses new ones; their readers
// then exit and are joined through the association's wait group.
func (a *udpAssociation) closeProxies() {
	a.mu.Lock()
	a.proxyClosed = true
	list, conflicts := a.proxies, a.directConflicts
	a.proxies, a.directConflicts = nil, nil
	a.mu.Unlock()
	for _, ses := range conflicts {
		ses.pc.Close()
	}
	for _, ses := range list {
		ses.pc.Close()
	}
}

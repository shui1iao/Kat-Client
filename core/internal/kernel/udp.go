package kernel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
	"github.com/shui1iao/Kat/internal/udpmmsg"
	"golang.org/x/net/dns/dnsmessage"
)

const maxDatagram = 65507

const udpPayloadPoolCap = 2048

var udpPayloadPool = sync.Pool{
	New: func() any { return new([udpPayloadPoolCap]byte) },
}

func acquireUDPPayload(n int) []byte {
	if n <= udpPayloadPoolCap {
		return udpPayloadPool.Get().(*[udpPayloadPoolCap]byte)[:n]
	}
	return make([]byte, n)
}

func releaseUDPPayload(b []byte) {
	if cap(b) == udpPayloadPoolCap {
		udpPayloadPool.Put((*[udpPayloadPoolCap]byte)(b[:udpPayloadPoolCap]))
	}
}

type packet struct {
	target  Address
	payload []byte
}

// Only the TUN sender timestamps the second queue. Keep this metadata out
// of packet, which is also used for sniffing, reuse and batched forwarding.
type queuedPacket struct {
	packet
	queuedAt time.Duration
}

type udpAssociation struct {
	// TUN uses the existing bounded queue/sniffer, never its proxy codec/socket lifecycle.
	tunSend func(context.Context, packet, time.Duration)
	// The sender must retire ambiguous peer-only visits even if a datagram
	// is held for reassembly or dropped before invoking tunSend.
	tunState *tunUDPState

	server                       *Server
	ctx                          context.Context
	cancel                       context.CancelFunc
	stream                       net.Conn
	outbound4, outbound6, native *net.UDPConn
	rawNative                    syscall.RawConn
	v6Native                     bool
	activity                     activityClock
	receivedDatagram             atomic.Bool
	queuedBytes                  atomic.Int64
	outputMu                     sync.Mutex
	req                          request
	queue                        chan queuedPacket
	mu                           sync.Mutex
	client                       netip.AddrPort
	allowed                      map[netip.AddrPort]time.Time
	wg                           sync.WaitGroup
	// Routing: client address (src_ip_cidr only, never logged) and the lazily
	// created per-outbound proxy sessions (guarded by mu).
	source          netip.Addr
	proxies         map[string]*proxySession
	directConflicts map[directReplyKey]*proxySession // separately budgeted, guarded by mu
	proxyClosed     bool
	// Statistics: the association's flow and the route of each direct
	// target (same lifetime as allowed, guarded by mu) for reply metering.
	flow   *flow
	routes map[netip.AddrPort]*udpRoute
	// Sniffing (0.7.0): with override_destination a direct reply from the
	// resolved address is reported from the client's original target.
	reverse map[netip.AddrPort]Address
	// Hot-path buffers & caches (outBuf/lastNativeWDeadline under outputMu; rc* owned by sendLoop).
	replySniffer        *udpSniffer // published under outputMu before the first send
	outBuf              []byte
	lastNativeWDeadline time.Time
	rcTarget            Address
	rcProxy             string
	rcDst               Address
	rcRule              int
	rcRoute             *udpRoute
	rcValid             bool
	rcSniff             *sniffResult // immutable result owned by one QUIC connection; nil for plain UDP
}

// Only the socket's serialized writer calls this. Never reuse a deadline past
// half the timeout, and give subsecond writes the entire configured budget.
func refreshUDPWriteDeadline(w interface{ SetWriteDeadline(time.Time) error }, last *time.Time, now time.Time, timeout time.Duration) {
	if timeout > time.Second && now.Sub(*last) < min(timeout/2, time.Second) {
		return
	}
	if w.SetWriteDeadline(now.Add(timeout)) == nil {
		*last = now
	}
}

func (s *Server) resolve(ctx context.Context, a Address) (netip.AddrPort, error) {
	if a.Port == 0 {
		return netip.AddrPort{}, errors.New("zero destination port")
	}
	if ip, e := netip.ParseAddr(a.Host); e == nil {
		return netip.AddrPortFrom(ip.Unmap(), a.Port), nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Limits.DialTimeout.value())
	defer cancel()
	if e := s.dialSlots.acquire(ctx); e != nil {
		return netip.AddrPort{}, e
	}
	s.counters.Dials.Add(1)
	defer func() { s.dialSlots.release(); s.counters.Dials.Add(-1) }()
	ips, e := s.lookup(ctx, a.Host)
	if e != nil {
		return netip.AddrPort{}, e
	}
	if len(ips) == 0 {
		return netip.AddrPort{}, errors.New("no address")
	}
	return netip.AddrPortFrom(ips[0].Unmap(), a.Port), nil
}
func (s *Server) serveUDP(c net.Conn, r request) (retErr error) {
	if !s.udpSlots.try() {
		s.failure(failUDPBudget, "udp", -1)
		_ = r.respond(c, nil, false)
		return errors.New("UDP association limit")
	}
	s.counters.UDP.Add(1)
	defer func() { s.udpSlots.release(); s.counters.UDP.Add(-1) }()
	parent := s.ctx
	if r.Context != nil {
		parent = r.Context
	}
	f, fparent := s.newFlow(parent, "udp", Address{})
	ctx, cancel := context.WithCancel(fparent)
	a := &udpAssociation{server: s, ctx: ctx, cancel: cancel, stream: c, req: r, queue: make(chan queuedPacket, s.cfg.Limits.UDPQueue), allowed: make(map[netip.AddrPort]time.Time), flow: f}
	if f != nil {
		f.mu.Lock()
		f.socksUDP = a
		f.mu.Unlock()
	}
	a.source = sourceOf(parent)
	if !a.source.IsValid() {
		a.source = addrIP(c.RemoteAddr())
	}
	f.setSource(a.source)
	established := false
	defer func() {
		result := "ok"
		if retErr != nil && (!established || !(errors.Is(retErr, io.EOF) || errors.Is(retErr, net.ErrClosed) || errors.Is(retErr, context.Canceled) || errors.Is(retErr, io.ErrClosedPipe))) {
			result = "udp_association_failed"
			if f != nil {
				f.mu.Lock()
				failureRecorded := f.lastOutcome == "error" || f.lastOutcome == "rejected"
				f.mu.Unlock()
				if !failureRecorded {
					f.setError(retErr)
				}
			}
		} else if established && !a.receivedDatagram.Load() {
			// An accepted control association is not a transmitted UDP datagram.
			result = "idle"
		}
		f.end(result)
	}()
	defer cancel()
	var e error
	a.outbound4, e = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(s.cfg.UDPBindIPv4)})
	if e != nil {
		return e
	}
	defer a.outbound4.Close()
	if !s.cfg.IPv6Disabled() {
		a.outbound6, e = net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP(s.cfg.UDPBindIPv6)})
	}
	if e != nil && s.cfg.UDPBindIPv6 != "" {
		return e
	}
	if a.outbound6 != nil {
		defer a.outbound6.Close()
	}
	if r.Mode == "socks5" {
		peer := c.RemoteAddr().(*net.TCPAddr).AddrPort()
		peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
		ip, err := netip.ParseAddr(r.Target.Host)
		if err != nil {
			v, err := s.resolve(ctx, Address{r.Target.Host, 1})
			if err != nil {
				return err
			}
			ip = v.Addr()
		}
		if !ip.IsUnspecified() && ip.Unmap() != peer.Addr() {
			_ = r.respond(c, nil, false)
			return errors.New("UDP client address must match TCP peer")
		}
		a.client = netip.AddrPortFrom(peer.Addr(), r.Target.Port)
		local := c.LocalAddr().(*net.TCPAddr)
		a.native, e = net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
		if e != nil {
			return e
		}
		a.rawNative, _ = a.native.SyscallConn()
		a.v6Native = udpmmsg.IsIPv6Socket(a.native)
		defer a.native.Close()
	}
	var bound net.Addr
	if a.native != nil {
		bound = a.native.LocalAddr()
	}
	if e = r.respond(c, bound, true); e != nil {
		return e
	}
	established = true
	a.touchActivity(time.Now())
	// One cancellation watcher, sender and return reader per association; never per packet.
	a.wg.Add(2)
	go func() {
		defer a.wg.Done()
		<-ctx.Done()
		c.Close()
		a.outbound4.Close()
		if a.outbound6 != nil {
			a.outbound6.Close()
		}
		if a.native != nil {
			a.native.Close()
		}
	}()
	go func() { defer a.wg.Done(); defer cancel(); a.sendLoop() }()
	for _, socket := range []*net.UDPConn{a.outbound4, a.outbound6} {
		if socket == nil {
			continue
		}
		a.wg.Add(1)
		go func() { defer a.wg.Done(); defer cancel(); a.returnLoop(socket) }()
	}
	if a.native != nil {
		a.wg.Add(1)
		go func() { defer a.wg.Done(); defer cancel(); var b [1]byte; _, _ = c.Read(b[:]) }()
		e = a.nativeLoop()
	} else {
		e = errors.New("missing local SOCKS5 UDP socket")
	}
	cancel()
	a.wg.Wait()
	a.drainQueue()
	return e
}

// The receiver and sender have both exited.
func (a *udpAssociation) drainQueue() {
	for {
		select {
		case p := <-a.queue:
			a.queuedBytes.Add(-int64(len(p.payload)))
			releaseUDPPayload(p.payload)
		default:
			return
		}
	}
}
func (a *udpAssociation) enqueue(p packet) {
	a.receivedDatagram.Store(true)
	n := int64(len(p.payload))
	limit := int64(a.server.cfg.Limits.UDPQueueBytes)
	// A zero limit only exists in isolated unit fixtures; validated servers always set it.
	if limit == 0 {
		limit = int64(a.server.cfg.Limits.UDPQueue * maxDatagram)
	}
	if a.ctx.Err() != nil {
		releaseUDPPayload(p.payload)
		return
	}
	for {
		old := a.queuedBytes.Load()
		if n > limit-old {
			if a.tunSend != nil {
				flowstats.SendDrop.Add(1)
			}
			a.server.counters.Dropped.Add(1)
			a.server.failure(failUDPQueue, "udp", -1)
			releaseUDPPayload(p.payload)
			return
		}
		if a.queuedBytes.CompareAndSwap(old, old+n) {
			break
		}
	}
	q := queuedPacket{packet: p}
	if a.tunSend != nil {
		q.queuedAt = flowstats.Stamp()
	}
	select {
	case <-a.ctx.Done():
		a.queuedBytes.Add(-n)
		releaseUDPPayload(p.payload)
	case a.queue <- q:
	default:
		if a.tunSend != nil {
			flowstats.SendDrop.Add(1)
		}
		a.queuedBytes.Add(-n)
		a.server.counters.Dropped.Add(1)
		a.server.failure(failUDPQueue, "udp", -1)
		releaseUDPPayload(p.payload)
	}
}
func (a *udpAssociation) nativeLoop() error {
	b := make([]byte, 65535)
	var frags *reassembly // created by the first fragment (FRAG != 0)
	defer func() {
		if frags != nil {
			frags.close()
		}
	}()
	var (
		cachedClient netip.AddrPort
		cacheIP4     [4]byte
		cacheStr     string
		cacheInit    bool
	)
	var rb *udpmmsg.RecvBatch
	pktSeen := 0
	defer func() {
		if rb != nil {
			udpmmsg.ReleaseRecvBatch(rb)
		}
	}()
	handleDatagram := func(pkt []byte, src netip.AddrPort) {
		n := len(pkt)
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		client := cachedClient
		if client.Port() == 0 {
			a.mu.Lock()
			client = a.client
			a.mu.Unlock()
			if client.Port() != 0 {
				cachedClient = client
			}
		}
		if src.Addr() != client.Addr() || (client.Port() != 0 && src.Port() != client.Port()) {
			a.server.counters.Dropped.Add(1)
			a.server.failure(failUDPInvalid, "udp", -1)
			return
		}
		if n < 4 || pkt[0] != 0 || pkt[1] != 0 {
			a.server.counters.Dropped.Add(1)
			a.server.failure(failUDPInvalid, "udp", -1)
			return
		}
		target, consumed, e := parseAddressBytes(pkt[3:n], &cacheIP4, &cacheStr, &cacheInit)
		payOff := 3 + consumed
		if e != nil || n-payOff > maxDatagram || target.Port == 0 {
			a.server.counters.Dropped.Add(1)
			a.server.failure(failUDPInvalid, "udp", -1)
			return
		}
		if cachedClient.Port() == 0 {
			a.mu.Lock()
			if a.client.Port() == 0 {
				a.client = src
			}
			cachedClient = a.client
			a.mu.Unlock()
		}
		if pkt[2] != 0 {
			payload := append([]byte(nil), pkt[payOff:n]...)
			if frags == nil {
				frags = a.newReassembly()
			}
			if frags == nil {
				a.server.frags.dropped.Add(1)
				return
			}
			var ok bool
			if target, payload, ok = frags.add(pkt[2], target, payload); !ok {
				return
			}
			a.enqueue(packet{target: target, payload: payload})
			return
		}
		payload := acquireUDPPayload(n - payOff)
		copy(payload, pkt[payOff:n])
		a.enqueue(packet{target: target, payload: payload})
	}
	for {
		if rb == nil {
			n, src, e := a.native.ReadFromUDPAddrPort(b)
			if e != nil {
				return e
			}
			handleDatagram(b[:n], src)
			pktSeen++
			if pktSeen == udpmmsg.UpgradeCnt && a.rawNative != nil {
				rb = udpmmsg.AcquireRecvBatch()
				b = nil
			}
			continue
		}
		cnt, e := udpmmsg.ReadBatch(a.native, a.rawNative, rb)
		if e != nil {
			return e
		}
		for i := 0; i < cnt; i++ {
			if rb.Addrs[i].IsValid() {
				handleDatagram(rb.Bufs[i][:rb.Lens[i]], rb.Addrs[i])
			}
		}
	}
}
func (a *udpAssociation) sendLoop() {
	idle := a.server.cfg.Limits.UDPIdle.value()
	// Proxy sessions never outlive the association's sender.
	defer a.closeProxies()
	sn := a.newUDPSniffer()
	if sn == nil && a.tunSend != nil {
		// Even when initially disabled, publish one stable CID table before
		// starting any mapping readers. Only the sender changes policy.
		sn = &udpSniffer{}
	}
	if sn != nil {
		a.outputMu.Lock()
		a.replySniffer = sn
		a.outputMu.Unlock()
		defer sn.close()
	}
	var batch [udpmmsg.BatchSize]packet
	var payBatch [udpmmsg.BatchSize][]byte
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-sn.timerC():
			sn.expire(a, time.Now(), idle)
		case q := <-a.queue:
			if a.tunSend != nil {
				flowstats.SendQueue.Observe(flowstats.Stamp() - q.queuedAt)
			}
			p := q.packet
			batch[0] = p
			n := 1
			drainedBytes := int64(len(p.payload))
			if sn == nil && a.tunSend == nil {
				for n < udpmmsg.BatchSize {
					select {
					case p2 := <-a.queue:
						batch[n] = p2.packet
						drainedBytes += int64(len(p2.payload))
						n++
					default:
						goto drained
					}
				}
			}
		drained:
			a.queuedBytes.Add(-drainedBytes)
			if n > 1 && a.rcValid {
				allSame := true
				for i := 0; i < n; i++ {
					if batch[i].target != a.rcTarget {
						allSame = false
						break
					}
					payBatch[i] = batch[i].payload
				}
				if allSame && a.sendProxyFastBatch(a.rcProxy, a.rcDst, payBatch[:n], a.rcTarget, a.rcRule, a.rcRoute) {
					for i := 0; i < n; i++ {
						releaseUDPPayload(batch[i].payload)
						batch[i] = packet{}
						payBatch[i] = nil
					}
					continue
				}
			}
			for i := 0; i < n; i++ {
				a.sendOwned(a.ctx, batch[i], idle)
				batch[i] = packet{}
			}
		}
	}
}

// sendOwned transfers a queued payload to the sniffer or directly to the writer.
func (a *udpAssociation) sendOwned(ctx context.Context, p packet, idle time.Duration) {
	sn := a.replySniffer
	if sn == nil && a.tunSend != nil {
		// No running sender: a synchronous send cannot leave a timer or
		// publish a new reply table behind already-running readers.
		sn = &udpSniffer{}
		defer sn.close()
	}
	if sn != nil && sniffOf(ctx) == nil {
		sn.packet(a, p, idle)
		return
	}
	a.forwardOwned(ctx, p, idle)
}

// forwardOwned consumes exactly one payload, including a released hold.
func (a *udpAssociation) forwardOwned(ctx context.Context, p packet, idle time.Duration) {
	a.send(ctx, p, idle)
	releaseUDPPayload(p.payload)
}

// send routes and forwards one datagram (ctx may carry a sniff result).
func (a *udpAssociation) send(ctx context.Context, p packet, idle time.Duration) {
	if a.tunSend != nil {
		a.tunSend(ctx, p, idle)
		return
	}
	if a.rcValid && p.target == a.rcTarget && sniffOf(ctx) == a.rcSniff &&
		a.sendProxyFast(a.rcProxy, a.rcDst, p.payload, p.target, a.rcRule, a.rcRoute) {
		return
	}
	a.rcValid = false
	if a.native != nil {
		a.mu.Lock()
		source := a.client
		a.mu.Unlock()
		ctx = context.WithValue(ctx, udpProcessKey{}, udpProcessTuple{source: source, destination: addrPort(a.native.LocalAddr())})
	}
	ctx = withOriginalTarget(ctx, p.target)
	if ip, e := netip.ParseAddr(p.target.Host); e == nil && a.server.cfg.clientDNS != nil && ClientFakeIP(ip) {
		a.server.counters.Dropped.Add(1)
		a.flow.setError(errFakeIP)
		return
	}
	if a.server.controlledDNS(p.target) {
		a.flow.noteSwitchRoute(nil)
		a.sendDNS(ctx, p, idle)
		return
	}
	a.flow.scheduleDetails(ctx, p.target)
	a.flow.sniffHost(ctx, p.target)
	var chosen switchRoute
	candidates, proxy, host, rule, e := a.server.routeUDP(ctx, p.target, a.source, &chosen)
	if e != nil {
		if errors.Is(e, errRouteReject) {
			a.flow.udpDecided(p.target, rule, []string{"reject"})
		} else if a.flow != nil {
			a.flow.setError(e)
			a.flow.emitConnection(p.target.String(), "", nil, "error", dialResult(e))
		}
		a.server.counters.Dropped.Add(1)
		a.server.resolutionFailure(e)
		return
	}
	a.flow.noteSwitchRoute(&chosen)
	overridden := sniffOf(ctx).target(p.target) != p.target
	if proxy != "" {
		dst := Address{host, p.target.Port}
		if overridden {
			// Replies through a proxy cannot be mapped back reliably:
			// the outbound gets the original target.
			dst = p.target
		}
		rt, cacheable := a.sendProxy(proxy, dst, p.payload, p.target, rule, candidates, overridden)
		if cacheable && !overridden && proxy != "direct" {
			a.rcTarget = p.target
			a.rcProxy = proxy
			a.rcDst = dst
			a.rcRule = rule
			a.rcRoute = rt
			a.rcSniff = sniffOf(ctx)
			a.rcValid = true
		}
		return
	}
	var target netip.AddrPort
	var socket *net.UDPConn
	blocked := false
	for _, ip := range candidates {
		if a.server.cfg.blockedDestination(ip.Addr()) {
			blocked = true
			if a.flow != nil {
				a.flow.emitConnection(p.target.String(), "", []string{"direct"}, "rejected", "blocked")
			}
			return
		}
		sock := a.outbound4
		if ip.Addr().Is6() {
			sock = a.outbound6
		}
		if sock != nil {
			target, socket = ip, sock
			break
		}
	}
	if socket == nil {
		a.flow.udpFailure(p.target, rule, []string{"direct"}, "udp_socket_failed")
		a.server.counters.Dropped.Add(1)
		if blocked {
			a.server.failure(failBlocked, "udp", -1)
		} else {
			a.server.failure(failUDPInvalid, "udp", -1)
		}
		return
	}
	a.flow.setRemoteDNS([]string{"direct"}, "")
	rt := a.flow.udpDecided(p.target, rule, []string{"direct"})
	now := time.Now()
	a.mu.Lock()
	for k, t := range a.allowed {
		if now.Sub(t) > idle {
			delete(a.allowed, k)
			delete(a.routes, k)
			delete(a.reverse, k)
		}
	}
	_, exists := a.allowed[target]
	if !exists && len(a.allowed) >= a.server.cfg.Limits.UDPTargets {
		a.mu.Unlock()
		a.server.counters.Dropped.Add(1)
		a.server.failure(failUDPTargets, "udp", -1)
		a.flow.udpFailure(p.target, rule, []string{"direct"}, "udp_targets_limit")
		return
	}
	a.allowed[target] = now
	if overridden {
		if a.reverse == nil {
			a.reverse = map[netip.AddrPort]Address{}
		}
		a.reverse[target] = p.target
	} else {
		// A plain send supersedes any earlier sniff override for this peer.
		delete(a.reverse, target)
	}
	if rt != nil {
		if a.routes == nil {
			a.routes = map[netip.AddrPort]*udpRoute{}
		}
		a.routes[target] = a.flow.commonUDPRoute(a.routes[target], rt, []string{"direct"})
	}
	a.mu.Unlock()
	socket.SetWriteDeadline(now.Add(a.server.cfg.Limits.DialTimeout.value()))
	if _, e = socket.WriteToUDPAddrPort(p.payload, target); e != nil {
		a.flow.udpFailure(p.target, rule, []string{"direct"}, "udp_send_failed", e)
		a.server.counters.Dropped.Add(1)
		a.server.failure(failUDPIO, "udp", -1)
		return
	}
	ips := make([]netip.Addr, 0, len(candidates))
	for _, v := range candidates {
		ips = append(ips, v.Addr())
	}
	a.flow.dialIPs(ips, target.Addr())
	a.flow.udpUp(rt, len(p.payload))
	a.touchActivity(time.Now())
}

// sendDNS accounts only the client DNS payload, not upstream attempts/cache
// traffic. The target is the requested DNS endpoint, never the question name.
func (a *udpAssociation) sendDNS(ctx context.Context, p packet, idle time.Duration) {
	a.touchDNSActivity(idle)
	a.flow.udpUp(nil, len(p.payload))
	a.flow.udpDNS(p.target, "", nil)
	qctx, cancel := context.WithTimeout(ctx, a.server.cfg.Limits.DialTimeout.value())
	reply, e := a.server.answerDNS(qctx, p.payload, false)
	cancel()
	if e != nil {
		a.flow.udpDNS(p.target, "dns_query_failed", e)
		a.server.counters.Dropped.Add(1)
		return
	}
	// The gateway deliberately returns a wire SERVFAIL when all upstreams fail.
	// Deliver that response unchanged, but do not describe the query as ok.
	var parser dnsmessage.Parser
	header, e := parser.Start(reply)
	if e != nil || !header.Response || (header.RCode != dnsmessage.RCodeSuccess && header.RCode != dnsmessage.RCodeNameError) {
		a.flow.udpDNS(p.target, "dns_query_failed", errors.New("DNS upstream returned a failure response"))
	}
	a.mu.Lock()
	client := a.client
	a.mu.Unlock()
	if e = a.output(client, p.target, reply, idle, nil); e != nil {
		a.flow.udpDNS(p.target, "dns_response_failed", e)
		a.server.counters.Dropped.Add(1)
		return
	}
	a.touchDNSActivity(idle)
}

// DNS-only associations have unused outbound readers too. Renew both their
// blocking read deadlines and the timestamp checked after a raced timeout.
func (a *udpAssociation) touchDNSActivity(idle time.Duration) {
	a.touchActivity(time.Now())
	deadline := a.activity.deadline(idle)
	for _, socket := range []*net.UDPConn{a.outbound4, a.outbound6} {
		if socket != nil {
			_ = socket.SetReadDeadline(deadline)
		}
	}
}

func (a *udpAssociation) returnLoop(socket *net.UDPConn) {
	b := make([]byte, 65535)
	idle := a.server.cfg.Limits.UDPIdle.value()
	for {
		socket.SetReadDeadline(a.activity.deadline(idle))
		n, src, e := socket.ReadFromUDPAddrPort(b)
		if e != nil {
			if timeout, ok := e.(net.Error); ok && timeout.Timeout() && a.activity.active(idle) {
				continue
			}
			return
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		client, source, rt, ok := a.acceptReturn(src, n, time.Now(), idle)
		if !ok {
			a.server.counters.Dropped.Add(1)
			a.server.failure(failUDPSource, "udp", -1)
			continue
		}
		if source.Port == 0 {
			source = Address{src.Addr().String(), src.Port()}
		}
		if e = a.output(client, source, b[:n], idle, rt); e != nil {
			return
		}
	}
}

// Meter only payload actually written to the client, never dropped SOCKS
// frames. An explicit nil route accounts totals only (controlled DNS).
func (a *udpAssociation) output(client netip.AddrPort, source Address, payload []byte, idle time.Duration, route ...*udpRoute) error {
	var e error
	a.outputMu.Lock()
	defer a.outputMu.Unlock()
	if a.native != nil {
		if client.Port() == 0 {
			return nil
		}
		out := append(a.outBuf[:0], 0, 0, 0)
		out = appendAddress(out, source)
		out = append(out, payload...)
		a.outBuf = out
		if len(out) > maxDatagram {
			a.server.counters.Dropped.Add(1)
			a.server.failure(failUDPInvalid, "udp", -1)
			return nil
		}
		a.replySniffer.observeReply(source, payload, idle)
		refreshUDPWriteDeadline(a.native, &a.lastNativeWDeadline, time.Now(), a.server.cfg.Limits.DialTimeout.value())
		_, e = a.native.WriteToUDPAddrPort(out, client)
		if e == nil && len(route) != 0 {
			a.flow.udpDown(route[0], len(payload))
		}
	}
	return e
}

// Authorize and snapshot a direct peer's reply address and meters together,
// before an expiry or a later send can replace them.
func (a *udpAssociation) acceptReturn(src netip.AddrPort, n int, now time.Time, idle time.Duration) (netip.AddrPort, Address, *udpRoute, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	last, ok := a.allowed[src]
	if !ok || now.Sub(last) > idle || n > maxDatagram {
		return netip.AddrPort{}, Address{}, nil, false
	}
	a.touchActivity(now)
	return a.client, a.reverse[src], a.routes[src], true
}

// Keep only elapsed nanoseconds, never Unix time. Send and return workers
// can finish out of order; neither may move the last activity backwards.
var activityStart = time.Now()

type activityClock struct{ ticks atomic.Int64 }

func (a *udpAssociation) touchActivity(now time.Time) { a.activity.touch(now) }

func (a *activityClock) touch(now time.Time) {
	n := int64(now.Sub(activityStart))
	for old := a.ticks.Load(); old == 0 || n > old; old = a.ticks.Load() {
		if a.ticks.CompareAndSwap(old, n) {
			return
		}
	}
}

func (a *activityClock) active(idle time.Duration) bool {
	return time.Since(activityStart)-time.Duration(a.ticks.Load()) < idle
}

func (a *activityClock) deadline(idle time.Duration) time.Time {
	last := time.Duration(a.ticks.Load())
	now := time.Now()
	return now.Add(idle - (now.Sub(activityStart) - last))
}

func (a *udpAssociation) outputBatch(client netip.AddrPort, sources []Address, payloads [][]byte, idle time.Duration, routes ...*udpRoute) error {
	if len(payloads) == 0 {
		return nil
	}
	if len(payloads) == 1 || a.native == nil || a.rawNative == nil || client.Port() == 0 {
		for i := range payloads {
			var route []*udpRoute
			if len(routes) != 0 {
				route = routes[i : i+1]
			}
			if e := a.output(client, sources[i], payloads[i], idle, route...); e != nil {
				return e
			}
		}
		return nil
	}
	a.outputMu.Lock()
	defer a.outputMu.Unlock()
	var (
		pkts    [udpmmsg.BatchSize][]byte
		addrs   [udpmmsg.BatchSize]netip.AddrPort
		indices [udpmmsg.BatchSize]int
		sb      udpmmsg.SendBatch
		n       int
	)
	// Reuse a.outBuf as contiguous scratch for all SOCKS5 UDP frames in this batch.
	totalEst := 0
	for i := range payloads {
		totalEst += 24 + len(sources[i].Host) + len(payloads[i])
	}
	if cap(a.outBuf) < totalEst {
		a.outBuf = make([]byte, 0, totalEst)
	}
	buf := a.outBuf[:0]
	for i := range payloads {
		start := len(buf)
		buf = append(buf, 0, 0, 0)
		buf = appendAddress(buf, sources[i])
		buf = append(buf, payloads[i]...)
		frame := buf[start:]
		if len(frame) > maxDatagram {
			buf = buf[:start]
			a.server.counters.Dropped.Add(1)
			a.server.failure(failUDPInvalid, "udp", -1)
			continue
		}
		a.replySniffer.observeReply(sources[i], payloads[i], idle)
		indices[n] = i
		pkts[n] = frame
		addrs[n] = client
		n++
	}
	a.outBuf = buf[:0]
	if n == 0 {
		return nil
	}
	refreshUDPWriteDeadline(a.native, &a.lastNativeWDeadline, time.Now(), a.server.cfg.Limits.DialTimeout.value())
	sent, e := udpmmsg.WriteBatch(a.native, a.rawNative, a.v6Native, &sb, pkts[:n], addrs[:n])
	// Account even a partial write, combining runs of the same peer.
	for i := 0; i < sent && len(routes) != 0; {
		rt, size := routes[indices[i]], 0
		for i < sent && routes[indices[i]] == rt {
			size += len(payloads[indices[i]])
			i++
		}
		a.flow.udpDown(rt, size)
	}
	return e
}

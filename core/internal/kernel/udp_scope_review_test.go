package kernel

import (
	"context"
	"errors"
	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/outbound/direct"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestReviewUDPUsesAuthorizedCandidateWithoutSecondLookup(t *testing.T) {
	ctx := context.Background()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	aPort := c.LocalAddr().(*net.UDPAddr).AddrPort()
	pc, e := direct.New(direct.Options{Resolve: func(context.Context, string) ([]netip.Addr, error) {
		t.Error("unexpected unpinned DNS lookup")
		return nil, net.ErrClosed
	}}).ListenPacket(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer pc.Close()
	s := &Server{core: &core{}}
	s.cfg.Limits.DialTimeout = Duration(time.Second)
	a := &udpAssociation{ctx: ctx, server: s, proxies: map[string]*proxySession{"direct": {name: "direct", pc: clientDirectPacket{pc}, chain: []string{"direct"}}}}
	d := Address{"node.test", aPort.Port()}
	a.sendProxy("direct", d, []byte("ok"), d, 0, []netip.AddrPort{aPort}, false)
	if m, ok := a.proxies["direct"].pc.(interface{ LocalEndpoints() []string }); !ok || len(m.LocalEndpoints()) == 0 {
		t.Fatal("direct wrapper lost local socket metadata")
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	var b [8]byte
	n, _, e := c.ReadFrom(b[:])
	if e != nil || string(b[:n]) != "ok" {
		t.Fatalf("approved address not reached: %v", e)
	}
}
func TestReviewOnlyOwnedCarrierEndpointRefused(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	s := &Server{listeners: []net.Listener{l}}
	port := l.Addr().(*net.TCPAddr).AddrPort().Port()
	c0 := context.Background()
	a := netip.MustParseAddr("127.0.0.1")
	other := netip.MustParseAddr("127.0.0.2")
	if s.blockOwnCarrier(c0, netip.AddrPortFrom(a, port)) {
		t.Fatal("regular traffic treated as carrier")
	}
	called := 0
	probeErr := errors.New("fake dial")
	d := direct.New(direct.Options{BlockTCP: s.blockOwnCarrier, Resolve: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{a, other}, nil }, DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
		called++
		if addr != netip.AddrPortFrom(other, port).String() {
			t.Errorf("unexpected dial %s", addr)
		}
		return nil, probeErr
	}})
	_, e = (underlay{d}).DialTCP(c0, outbound.Addr{Host: "local.test", Port: port})
	if !errors.Is(e, probeErr) || called != 1 {
		t.Fatal(e, called)
	}
}
func TestReviewQUICTargetConnectionIdentity(t *testing.T) {
	now := time.Now()
	peer := Address{"192.0.2.1", 443}
	first := &udpSniffState{key: quicConnectionID{1, "aaaa", "s1"}, last: now, res: &sniffResult{host: "a.example"}}
	other := &udpSniffState{key: quicConnectionID{1, "bbbb", "s2"}, last: now, res: &sniffResult{host: "b.example"}}
	u := udpSniffer{targets: map[Address][]*udpSniffState{peer: {first, other}}, count: 2}
	cid, v := quicIDs([]byte{0xc0, 0, 0, 0, 1, 4, 'c', 'c', 'c', 'c', 2, 's', '3'})
	if !v || u.connection(peer, nil, cid, true, true, now, time.Minute) != nil {
		t.Fatal("new Initial inherited a peer's prior SNI")
	}
	next := quicConnectionID{1, "zzzz", "s2"}
	if u.connection(peer, nil, next, true, false, now, time.Minute) != other || u.connection(peer, []byte("@zzzz-data"), quicConnectionID{}, false, false, now, time.Minute) != other {
		t.Fatal("same connection not attributed")
	}
	first.serverCID = other.serverCID
	if u.connection(peer, []byte("@zzzz-data"), quicConnectionID{}, false, false, now, time.Minute) != nil {
		t.Fatal("ambiguous short header inherited SNI")
	}
	if u.connection(peer, []byte("plain-udp"), quicConnectionID{}, false, false, now, time.Minute) != nil {
		t.Fatal("non-QUIC inherited SNI")
	}
}

func TestSOCKSUDPQUICRoutesDistinctConnectionsToSameAddress(t *testing.T) {
	s := c50Server(t, nil, func(c *Config) {
		c.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: "443"}
		c.Outbounds = []OutboundConfig{{Name: "one", Type: "socks5", Server: "127.0.0.1", Port: 1080}, {Name: "two", Type: "socks5", Server: "127.0.0.1", Port: 1081}}
		c.Routing = &RoutingOptions{Rules: []RouteRule{{DomainSuffix: "a.example", Outbound: "one"}, {DomainSuffix: "b.example", Outbound: "two"}}, Final: "reject"}
	})
	a, b := newRecordUDPPacketConn(), newRecordUDPPacketConn()
	s.rt.nodes["one"] = recordUDPOutbound{s.rt.nodes["one"], a}
	s.rt.nodes["two"] = recordUDPOutbound{s.rt.nodes["two"], b}
	pc, err := socksClient(t, s).ListenPacket(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := outbound.Addr{Host: "203.0.113.11", Port: 443}
	first := buildQUICInitialForID(t, "a.example", []byte("client-a"))
	second := buildQUICInitialForID(t, "b.example", []byte("client-b"))
	for i, p := range [][]byte{first, second, first, second, second} {
		if _, err := pc.WriteTo(p, dst); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { return len(a.snapshot())+len(b.snapshot()) == i+1 })
	}
	if len(a.snapshot()) != 2 || len(b.snapshot()) != 3 {
		t.Fatalf("SNI routed by peer instead of connection: one=%v two=%v", a.snapshot(), b.snapshot())
	}
}

func TestSOCKSUDPQUICServerCIDContinuity(t *testing.T) {
	s := c50Server(t, nil, func(c *Config) {
		c.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: "443", OverrideDestination: false}
		c.Outbounds = []OutboundConfig{{Name: "one", Type: "socks5", Server: "127.0.0.1", Port: 1080}}
		c.Routing = &RoutingOptions{Rules: []RouteRule{{DomainSuffix: "a.example", Outbound: "one"}}, Final: "reject"}
	})
	proxy := &tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 1)}
	s.rt.nodes["one"] = tunMeterOutbound{s.rt.nodes["one"], proxy}
	pc, err := socksClient(t, s).ListenPacket(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := outbound.Addr{Host: "203.0.113.11", Port: 443}
	send := func(data []byte) {
		t.Helper()
		if _, err := pc.WriteTo(data, dst); err != nil {
			t.Fatal(err)
		}
	}
	send(buildQUICInitialForID(t, "a.example", []byte("client-a")))
	waitFor(t, func() bool { return len(proxy.snapshot()) == 1 })

	// The client chose a zero-length SCID. The server's Initial therefore
	// has an empty DCID, and supplies the CID for the next client flight.
	reply := append([]byte{0xc0, 0, 0, 0, 1, 0, 8}, "server-b"...)
	reply = append(reply, 0, 20)
	reply = append(reply, make([]byte, 20)...)
	proxy.replies <- packet{Address(dst), reply}
	var buf [128]byte
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, src, err := pc.ReadFrom(buf[:]); err != nil || src != dst || string(buf[:n]) != string(reply) {
		t.Fatalf("server Initial: src=%v n=%d err=%v", src, n, err)
	}
	handshake := append([]byte{0xe0, 0, 0, 0, 1, 8}, "server-b"...)
	handshake = append(handshake, 0, 20)
	send(append(handshake, make([]byte, 20)...))
	send(append([]byte("@server-b"), make([]byte, 20)...))
	waitFor(t, func() bool { return len(proxy.snapshot())+int(s.counters.Dropped.Load()) == 3 })
	if got := proxy.snapshot(); len(got) != 3 || got[1] != got[0] || got[2] != got[0] {
		t.Fatalf("Initial, Handshake and short header should all use the proxy; got %v, dropped=%d", got, s.counters.Dropped.Load())
	}
}

func TestUDPQUICServerCIDRequiresUniqueConnection(t *testing.T) {
	peer := Address{"203.0.113.11", 443}
	o := &SniffOptions{Enabled: true, UDPPorts: "443"}
	if err := o.normalize(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a := &udpSniffState{key: quicConnectionID{1, "client-a", ""}, last: now, res: &sniffResult{proto: "quic", host: "a.example"}}
	b := &udpSniffState{key: quicConnectionID{1, "client-b", ""}, last: now, res: &sniffResult{proto: "quic", host: "b.example"}}
	u := &udpSniffer{opt: o, targets: map[Address][]*udpSniffState{peer: {a, b}}, count: 2}
	reply := []byte{0xe0, 0, 0, 0, 1, 0, 4, 'c', 'i', 'd', '1'}
	u.observeReply(peer, reply, time.Minute)
	if a.serverCID != "" || b.serverCID != "" {
		t.Fatal("ambiguous reply attributed by peer alone")
	}
	b.last = now.Add(-2 * time.Minute)
	u.observeReply(Address{"203.0.113.12", 443}, reply, time.Minute)
	u.observeReply(peer, []byte{0xe0, 0, 0, 0, 1, 1, 's', 1, 'x'}, time.Minute)
	u.observeReply(peer, []byte{0xe0, 0, 0, 0, 2, 0, 1, 'x'}, time.Minute)
	if a.serverCID != "" || b.serverCID != "" {
		t.Fatal("mismatched peer, client CID or version accepted")
	}
	u.observeReply(peer, reply, time.Minute)
	reply[len(reply)-1] = '2'
	u.observeReply(peer, reply, time.Minute)
	if a.serverCID != "cid1" || b.serverCID != "" {
		t.Fatalf("expected a single stable CID, got %q, %q", a.serverCID, b.serverCID)
	}
}

func TestUDPSubsecondDeadlines(t *testing.T) {
	const timeout = 50 * time.Millisecond
	rx, tx := stage4Socket(t, "udp4", "127.0.0.1"), stage4Socket(t, "udp4", "127.0.0.1")
	dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()
	pc, err := direct.New(direct.Options{}).ListenPacket(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s := &Server{core: &core{}}
	s.cfg.Limits.DialTimeout = Duration(timeout)
	a := &udpAssociation{ctx: t.Context(), server: s, native: tx, proxies: map[string]*proxySession{"proxy": {name: "proxy", pc: pc}}}
	a.rawNative, _ = tx.SyscallConn()
	target := Address{dst.Addr().String(), dst.Port()}
	data := []byte("ping")
	a.sendProxy("proxy", target, data, target, 0, nil, false)
	if err := a.output(dst, target, data, time.Second); err != nil {
		t.Fatal(err)
	}
	time.Sleep(timeout * 2)
	a.sendProxyFast("proxy", target, data, target, 0, nil)
	if err := a.outputBatch(dst, []Address{target, target}, [][]byte{data, data}, time.Second); err != nil {
		t.Fatal(err)
	}
	time.Sleep(timeout * 2)
	a.sendProxyFastBatch("proxy", target, [][]byte{data, data}, target, 0, nil)
	if err := a.output(dst, target, data, time.Second); err != nil {
		t.Fatal(err)
	}
	time.Sleep(timeout * 2)
	if _, ok := a.sendProxy("proxy", target, data, target, 0, nil, false); !ok || s.counters.Dropped.Load() != 0 {
		t.Fatalf("stale write deadlines dropped %d datagrams", s.counters.Dropped.Load())
	}
}

func BenchmarkUDPQueuePayload(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		buf := acquireUDPPayload(1200)
		releaseUDPPayload(buf)
	}
}

type tunMeterConn struct{ net.Conn }

func (c tunMeterConn) ReadDatagram(b []byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, net.ErrClosed
}
func (c tunMeterConn) WriteFrom(b []byte, _ netip.AddrPort) (int, error) { return len(b), nil }

type tunMeterPacket struct {
	*recordUDPPacketConn
	replies chan packet
}

func (p *tunMeterPacket) ReadFrom(b []byte) (int, outbound.Addr, error) {
	select {
	case r := <-p.replies:
		return copy(b, r.payload), outbound.Addr(r.target), nil
	case <-p.closed:
		return 0, outbound.Addr{}, net.ErrClosed
	}
}

type tunMeterOutbound struct {
	outbound.Outbound
	pc outbound.PacketConn
}

func (o tunMeterOutbound) ListenPacket(context.Context) (outbound.PacketConn, error) {
	return o.pc, nil
}

func TestTUNUDPSharedMappingMetersEachPeer(t *testing.T) {
	s := c50Server(t, nil, nil)
	u := m2State(t, s)
	u.c = tunMeterConn{u.c}
	pc := &tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 3)}
	s.rt.nodes["direct"] = tunMeterOutbound{s.rt.nodes["direct"], pc}
	a, b, c := Address{"203.0.113.11", 443}, Address{"203.0.113.12", 443}, Address{"203.0.113.13", 443}
	ctx := withSniff(u.a.ctx, &sniffResult{host: "a.example", proto: "quic"})
	u.send(ctx, packet{a, []byte("aa")}, time.Second)
	u.send(u.a.ctx, packet{b, []byte("bbb")}, time.Second)
	u.send(ctx, packet{a, []byte("a")}, time.Second)
	if len(pc.snapshot()) != 3 {
		t.Fatal(pc.snapshot())
	}
	pc.replies <- packet{b, []byte("bbbb")}
	pc.replies <- packet{a, []byte("aaaaa")}
	pc.replies <- packet{c, []byte("cccccc")}
	waitFor(t, func() bool { _, down := s.TrafficTotals(); return down == 15 })
	u.closePC()
	u.pcWG.Wait()
	got := s.DomainTraffic()
	if len(got) != 2 || got[0].Name != "a.example" || got[0].DirectUp != 3 || got[0].DirectDown != 5 || got[1].Name != b.Host || got[1].DirectUp != 3 || got[1].DirectDown != 4 {
		t.Fatalf("cross-peer charges or invented domain for EIF: %+v", got)
	}
	if total := s.reg.Outbound("direct").Load(); total.Up != 6 || total.Down != 15 {
		t.Fatalf("mapping totals %+v", total)
	}
}

func TestTUNUDPConfirmedCIDAcrossInitialAndHandshake(t *testing.T) {
	s := c50Server(t, nil, nil)
	u := m2State(t, s)
	u.c = tunMeterConn{u.c}
	pc := &tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 2)}
	s.rt.nodes["direct"] = tunMeterOutbound{s.rt.nodes["direct"], pc}
	peer := Address{"203.0.113.11", 443}
	other := Address{"203.0.113.12", 443}
	o := &SniffOptions{Enabled: true, UDPPorts: "443"}
	if err := o.normalize(); err != nil {
		t.Fatal(err)
	}
	state := func() *udpSniffState {
		return &udpSniffState{key: quicConnectionID{1, "client-a", ""}, last: time.Now(), res: &sniffResult{proto: "quic", host: "a.example"}}
	}
	seen, unseen := state(), state()
	sn := &udpSniffer{opt: o, targets: map[Address][]*udpSniffState{peer: {seen}, other: {unseen}}, count: 2}
	u.a.replySniffer = sn
	u.send(withSniff(u.a.ctx, seen.res), packet{peer, []byte("a")}, time.Second)
	reply := append([]byte{0xc0, 0, 0, 0, 1, 0, 8}, "server-b"...)
	pc.replies <- packet{other, reply}
	pc.replies <- packet{peer, reply}
	waitFor(t, func() bool { _, down := s.TrafficTotals(); return down == uint64(2*len(reply)) })
	u.closePC()
	u.pcWG.Wait()
	if seen.serverCID != "server-b" || unseen.serverCID != "" {
		t.Errorf("CID learning visited=%q unvisited=%q", seen.serverCID, unseen.serverCID)
	}
}
func TestUDPConfirmedServerCIDDoesNotSplitOnInitialACK(t *testing.T) {
	peer := Address{"203.0.113.11", 443}
	now := time.Now()
	st := &udpSniffState{key: quicConnectionID{1, "client-a", ""}, serverCID: "server-b", last: now, res: &sniffResult{proto: "quic", host: "a.example"}}
	sn := &udpSniffer{opt: &SniffOptions{}, targets: map[Address][]*udpSniffState{peer: {st}}, count: 1}
	key := quicConnectionID{1, "server-b", ""}
	if got := sn.packetState(packet{target: peer}, key, true, true, now, time.Minute); got != st || sn.count != 1 {
		t.Fatal("Initial for confirmed server CID split the connection")
	}
	if sn.connection(peer, nil, key, true, false, now, time.Minute) != st || sn.connection(peer, []byte("@server-b"), quicConnectionID{}, false, false, now, time.Minute) != st {
		t.Fatal("lost follow-up packets")
	}
}

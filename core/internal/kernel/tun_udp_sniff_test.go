package kernel

import (
	"context"
	"testing"
	"time"
)

// Use the real queue, timer, sniffer, visit lookup, routing and packet writer.
// The callback only establishes when the sender has finished each decision.
func runTUNSniffSender(t *testing.T, u *tunUDPState, before func()) func(Address, []byte) *sniffResult {
	t.Helper()
	a := u.a
	a.ctx = withInboundMeta(a.ctx, &Inbound{Name: "tun", Protocol: "tun", Sniff: a.server.cfg.Inbounds[0].Sniff}, nil, nil)
	a.queue = make(chan queuedPacket, 4)
	decided := make(chan *sniffResult, 8)
	a.tunSend = func(ctx context.Context, p packet, idle time.Duration) {
		if before != nil {
			before()
		}
		u.send(ctx, p, idle)
		select {
		case decided <- sniffOf(ctx):
		case <-a.ctx.Done():
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); a.sendLoop() }()
	t.Cleanup(func() {
		a.cancel()
		<-done
		a.drainQueue()
		if n := a.queuedBytes.Load(); n != 0 {
			t.Errorf("queue leaked %d bytes", n)
		}
	})
	return func(dst Address, data []byte) *sniffResult {
		t.Helper()
		if data != nil {
			p := acquireUDPPayload(len(data))
			copy(p, data)
			a.enqueue(packet{dst, p})
		}
		select {
		case sn := <-decided:
			return sn
		case <-time.After(3 * time.Second):
			t.Fatal("sender did not finish datagram")
			return nil
		}
	}
}

func reloadTUNSniff(t *testing.T, s *Server, opt *SniffOptions, action, final string) *recordUDPPacketConn {
	t.Helper()
	c := socksCfg("127.0.0.1:0")
	c.Inbounds[0].Name, c.Inbounds[0].Sniff = "kat-client", opt
	c.Routing = &RoutingOptions{Rules: []RouteRule{{RouteRuleExt: RouteRuleExt{Protocol: "quic"}, Action: action}}, Final: final}
	if _, err := s.ApplyConfig(c); err != nil {
		t.Fatal(err)
	}
	g := s.current()
	pc := newRecordUDPPacketConn()
	g.rt.nodes["direct"] = recordUDPOutbound{g.rt.nodes["direct"], pc}
	return pc
}

func TestTUNUDPSendLoopSniffGeneration(t *testing.T) {
	s, u := switchTUNSource(t, func(c *Config) { c.Limits.UDPIdle = Duration(time.Minute) })
	old := newRecordUDPPacketConn()
	s.rt.nodes["direct"] = recordUDPOutbound{s.rt.nodes["direct"], old}
	send := runTUNSniffSender(t, u, nil)
	keep, peer := Address{"203.0.113.60", 4444}, Address{"203.0.113.77", 443}
	plain := []byte("plain")
	initial := buildQUICInitialForID(t, "test.example", []byte("client-a"))
	send(keep, plain)
	pc := reloadTUNSniff(t, s, &SniffOptions{Enabled: true, UDPPorts: "443"}, "reject", "direct")
	before := s.counters.Dropped.Load()
	send(peer, plain)
	send(peer, initial)
	send(peer, []byte("@client-a"))
	send(keep, plain)
	if got := pc.snapshot(); len(got) != 1 || got[0] != peer.String() || len(old.snapshot()) != 2 || s.counters.Dropped.Load() != before+2 {
		t.Fatalf("enabled sniff: old=%v current=%v drops=%d", old.snapshot(), got, s.counters.Dropped.Load()-before)
	}
	// The rejected CID was never a successful visit. Removing its port
	// must neither preserve stale QUIC metadata nor resurrect the plain visit.
	moved := reloadTUNSniff(t, s, &SniffOptions{Enabled: true, UDPPorts: "8443"}, "reject", "direct")
	other := Address{peer.Host, 8443}
	if sn := send(peer, []byte("@client-a")); sn != nil {
		t.Fatal("removed port still supplied QUIC metadata")
	}
	send(other, initial)
	if got := moved.snapshot(); len(got) != 1 || got[0] != peer.String() || len(pc.snapshot()) != 1 || s.counters.Dropped.Load() != before+3 {
		t.Fatalf("changed ports: previous=%v current=%v", pc.snapshot(), got)
	}
	off := reloadTUNSniff(t, s, nil, "reject", "direct")
	send(other, initial)
	send(Address{"203.0.113.78", 8443}, initial)
	if got := off.snapshot(); len(got) != 2 || s.counters.Dropped.Load() != before+3 {
		t.Fatalf("disabled sniff: writes=%v drops=%d", got, s.counters.Dropped.Load()-before)
	}
}

func TestTUNUDPSendLoopSniffRetainedCIDAndRebuild(t *testing.T) {
	enabled := func() *SniffOptions { return &SniffOptions{Enabled: true, UDPPorts: "443", OverrideDestination: true} }
	s, u := switchTUNSource(t, func(c *Config) {
		c.Limits.UDPIdle = Duration(time.Minute)
		c.Inbounds[0].Sniff = enabled()
		c.Routing = &RoutingOptions{Rules: []RouteRule{{DomainSuffix: "test.example", Action: "direct"}}, Final: "reject"}
	})
	u.c = tunMeterConn{u.c}
	old := &tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 1)}
	s.rt.nodes["direct"] = tunMeterOutbound{s.rt.nodes["direct"], old}
	send := runTUNSniffSender(t, u, nil)
	peer := Address{"203.0.113.77", 443}
	first := send(peer, buildQUICInitialForID(t, "test.example", []byte("client-a")))
	if first == nil || !first.override || len(old.snapshot()) != 1 {
		t.Fatal("fixture did not establish a sniffed QUIC visit")
	}
	reloadTUNSniff(t, s, enabled(), "reject", "direct")
	send(peer, []byte("@client-a"))
	if len(old.snapshot()) != 2 {
		t.Fatal("reload broke retained visit with identical sniff policy")
	}
	off := reloadTUNSniff(t, s, nil, "direct", "reject")
	send(Address{"203.0.113.78", 443}, []byte("plain")) // observe disabled policy before the reply
	reply := append([]byte{0xc0, 0, 0, 0, 1, 0, 8}, "server-b"...)
	old.replies <- packet{peer, reply}
	waitFor(t, func() bool { _, down := s.TrafficTotals(); return down == uint64(len(reply)) })
	short := []byte("@server-b")
	send(peer, short)
	if len(old.snapshot()) != 3 || len(off.snapshot()) != 0 {
		t.Fatal("disabled policy lost a live CID or the CID learned from its reply")
	}
	old.Close()
	u.pcWG.Wait()
	before := s.counters.Dropped.Load()
	if sn := send(peer, short); sn != nil || len(off.snapshot()) != 0 || s.counters.Dropped.Load() != before+1 {
		t.Fatal("rebuild under disabled sniff reused the old decision")
	}
	next := enabled()
	next.SkipDomain = []string{"test.example"}
	pc := reloadTUNSniff(t, s, next, "direct", "reject")
	sn := send(peer, short)
	if sn == nil || !sn.skipFallback || sn.override || !first.override || first.skipFallback || len(pc.snapshot()) != 1 {
		t.Fatal("rebuild did not apply current skip/override or mutated old identity")
	}
}

func TestTUNUDPSendLoopSniffPendingReload(t *testing.T) {
	s, u := switchTUNSource(t, func(c *Config) {
		c.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: "443", Timeout: Duration(2 * time.Second)}
	})
	old := newRecordUDPPacketConn()
	s.rt.nodes["direct"] = recordUDPOutbound{s.rt.nodes["direct"], old}
	send := runTUNSniffSender(t, u, nil)
	peer := Address{"203.0.113.77", 443}
	partial := append([]byte{0xc0, 0, 0, 0, 1, 8}, "client-a"...)
	partial = append(partial, 0)
	u.a.enqueue(packet{peer, partial})
	send(Address{peer.Host, 4444}, []byte("barrier"))
	if got := old.snapshot(); len(got) != 1 || got[0] != "203.0.113.77:4444" {
		t.Fatal("fixture did not hold the partial Initial", got)
	}
	before := s.counters.Dropped.Load()
	pc := reloadTUNSniff(t, s, nil, "reject", "direct")
	send(peer, buildQUICInitialForID(t, "test.example", []byte("client-a")))
	if got := pc.snapshot(); len(got) != 1 || s.counters.Dropped.Load() != before+1 {
		t.Fatalf("pending packet forwarded under disabled sniff: %v", got)
	}
}

func TestTUNUDPSendLoopSniffPublicationWindow(t *testing.T) {
	s, u := switchTUNSource(t, nil)
	entered, resume := make(chan struct{}, 1), make(chan struct{})
	send := runTUNSniffSender(t, u, func() {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-resume:
		case <-u.a.ctx.Done():
		}
	})
	peer := Address{"203.0.113.77", 443}
	initial := func() []byte { return buildQUICInitialRawSNI(t, "test.example") }
	u.a.enqueue(packet{peer, initial()})
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("sender did not reach the route decision")
	}
	before := s.counters.Dropped.Load()
	pc := reloadTUNSniff(t, s, &SniffOptions{Enabled: true}, "reject", "direct")
	close(resume)
	send(peer, nil) // wait for the old, unsniffed packet
	send(peer, initial())
	if len(pc.snapshot()) != 0 || s.counters.Dropped.Load() != before+2 {
		t.Fatal("cross-generation datagram borrowed another generation's routing")
	}
	send(peer, []byte("plain"))
	if len(pc.snapshot()) != 1 {
		t.Fatal("publication discarded subsequent allowed traffic")
	}
}

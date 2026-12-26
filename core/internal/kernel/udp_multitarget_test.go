package kernel

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/stats"
	"github.com/shui1iao/Kat/internal/udpmmsg"
)

func TestSOCKSUDPSwitchMatchesAllLiveSessions(t *testing.T) {
	portA, portB := rcEchoUDP(t), rcEchoUDP(t)
	s := c50Server(t, &c49DNSRecords{}, func(c *Config) {
		c.Groups = []GroupConfig{
			{Name: "A", Type: "select", Members: []string{"direct", "reject"}},
			{Name: "parent", Type: "select", Members: []string{"A"}},
			{Name: "B", Type: "select", Members: []string{"direct"}},
		}
		c.Routing = &RoutingOptions{Rules: []RouteRule{{DstPort: strconv.Itoa(int(portA)), Outbound: "parent"}}, Final: "B"}
	})
	open := func() outbound.PacketConn {
		t.Helper()
		pc, err := socksClient(t, s).ListenPacket(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		return pc
	}
	echo := func(pc outbound.PacketConn, port uint16) {
		t.Helper()
		dst := outbound.Addr{Host: "127.0.0.1", Port: port}
		if _, err := pc.WriteTo([]byte("x"), dst); err != nil {
			t.Fatal(err)
		}
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [8]byte
		if n, src, err := pc.ReadFrom(b[:]); err != nil || n != 1 || src != dst {
			t.Fatalf("echo %v: n=%d src=%v err=%v", dst, n, src, err)
		}
	}
	mixed, unrelated := open(), open()
	echo(mixed, portA)
	echo(mixed, portB)
	echo(unrelated, portB)
	if got := s.ClientGroupConnectionIDs(nil); len(got) != 0 {
		t.Fatal(got)
	}
	ids := s.ClientGroupConnectionIDs([]string{"A"})
	if len(ids) != 1 || len(s.ClientGroupConnectionIDs([]string{"parent", "A"})) != 1 || len(s.ClientGroupConnectionIDs([]string{"B"})) != 2 {
		t.Fatalf("earlier live nested session not captured exactly once: %v", ids)
	}
	selectA := func(member string) {
		t.Helper()
		if err := s.ClientApplySelections(t.Context(), []GroupConfig{{Name: "A", Type: "select", Selected: member}}); err != nil {
			t.Fatal(err)
		}
	}
	// Disabled close_on_switch: publishing a selection alone preserves old channels.
	selectA("reject")
	echo(mixed, portA)
	echo(mixed, portB)
	// Default: close only those captured before the commit, and only once.
	ids = s.ClientGroupConnectionIDs([]string{"A"})
	selectA("direct")
	fresh := open()
	echo(fresh, portA)
	if s.ClientCloseConnections(ids) != 1 || s.ClientCloseConnections(ids) != 0 {
		t.Fatal("incorrect switch cancellation count")
	}
	waitFor(t, func() bool { return len(s.ClientGroupConnectionIDs([]string{"B"})) == 1 && s.Stats().UDP == 2 })
	echo(unrelated, portB)
	echo(fresh, portA)
}

// No external traffic: exercise the real SOCKS ingress and asynchronous
// return loop with a controlled outbound that can reorder the replies.
func multiUDPServer(t *testing.T, pc outbound.PacketConn) (*Server, outbound.PacketConn) {
	t.Helper()
	s := c50Server(t, &c49DNSRecords{}, func(c *Config) {
		c.Outbounds = []OutboundConfig{{Name: "one", Type: "socks5", Server: "127.0.0.1", Port: 1080}, {Name: "two", Type: "socks5", Server: "127.0.0.1", Port: 1081}}
		c.Groups = []GroupConfig{{Name: "G", Type: "select", Members: []string{"one", "two"}}}
		c.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: "443"}
		c.Routing = &RoutingOptions{Rules: []RouteRule{{DstPort: "4444", Outbound: "G"}, {DomainSuffix: "a.example", Outbound: "G"}}, Final: "G"}
		c.Limits.UDPIdle = Duration(10 * time.Second)
		c.Limits.UDPTargets = 2
	})
	s.rt.nodes["G"] = tunMeterOutbound{s.rt.nodes["G"], pc}
	client, err := socksClient(t, s).ListenPacket(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return s, client
}

func multiUDPWrite(t *testing.T, pc outbound.PacketConn, target Address, size int) {
	t.Helper()
	if _, err := pc.WriteTo(make([]byte, size), outbound.Addr(target)); err != nil {
		t.Fatal(err)
	}
}

func multiUDPRead(t *testing.T, pc outbound.PacketConn, size int) {
	t.Helper()
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := pc.ReadFrom(make([]byte, 128)); err != nil || n != size {
		t.Fatalf("reply size=%d want=%d err=%v", n, size, err)
	}
}

func checkMultiUDP(t *testing.T, s *Server, client outbound.PacketConn, up, down, first, second uint64) {
	t.Helper()
	// Joining the association also waits for all asynchronous accounting.
	client.Close()
	waitFor(t, func() bool { return s.Stats().UDP == 0 })
	_, closed := s.ClientConnections(1)
	if len(closed) != 1 || closed[0].Up != up || closed[0].Down != down {
		t.Fatalf("flow totals: %+v", closed)
	}
	for _, total := range []stats.Traffic{s.reg.Total.Load(), s.reg.Group("G").Load(), s.keys.inbound[0].Load()} {
		if total.Up != up || total.Down != down {
			t.Fatalf("total/group/inbound = %+v want %d/%d", total, up, down)
		}
	}
	if a, b := s.keys.rules[1].Load(), s.keys.rules[0].Load(); a.Down != first || b.Down != second {
		t.Errorf("rule counters: first=%+v second=%+v", a, b)
	}
}

func TestSOCKSUDPDelayedPeerAndOverflow(t *testing.T) {
	pc := &tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 4)}
	s, client := multiUDPServer(t, pc)
	a, b, c := Address{"203.0.113.11", 4444}, Address{"203.0.113.12", 5555}, Address{"203.0.113.13", 5555}
	for i, dst := range []Address{a, b, c} {
		multiUDPWrite(t, client, dst, i+1)
	}
	waitFor(t, func() bool { return len(pc.snapshot()) == 3 })
	// C is beyond the accounting budget. Neither C nor an unvisited peer
	// can inherit the last route or evict the earlier peers.
	for i, dst := range []Address{c, {"203.0.113.14", 4444}, b, {"::ffff:203.0.113.11", 4444}} {
		pc.replies <- packet{dst, make([]byte, i+4)}
		multiUDPRead(t, client, i+4)
	}
	pc.Close()
	waitFor(t, func() bool { return len(s.ClientGroupConnectionIDs([]string{"G"})) == 0 && s.Stats().UDP == 1 })
	checkMultiUDP(t, s, client, 6, 22, 7, 6)
	domains := s.DomainTraffic()
	if len(domains) != 3 || domains[0].Name != a.Host || domains[0].ProxyUp != 1 || domains[0].ProxyDown != 7 || domains[1].Name != b.Host || domains[1].ProxyUp != 2 || domains[1].ProxyDown != 6 || domains[2].Name != c.Host || domains[2].ProxyDown != 0 {
		t.Errorf("per-packet host or delayed reply lost: %+v", domains)
	}
}

type multiMemberPacket struct {
	*tunMeterPacket
	release chan struct{}
}

func (p *multiMemberPacket) WriteTo(payload []byte, dst outbound.Addr) (int, error) {
	n, err := p.tunMeterPacket.WriteTo(payload, dst)
	if dst.Port == 5555 {
		select {
		case <-p.release:
		case <-p.closed:
		}
	}
	return n, err
}

func (*multiMemberPacket) MemberFor(outbound.Addr) string { return "one" }
func (*multiMemberPacket) WriteMember() string            { return "two" }
func (*multiMemberPacket) ReadMember() string             { return "two" }

func TestSOCKSUDPReadMemberRetainsDomain(t *testing.T) {
	pc := &multiMemberPacket{&tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 2)}, make(chan struct{}, 1)}
	defer close(pc.release)
	s, client := multiUDPServer(t, pc)
	a, b := Address{"a.example", 4444}, Address{"b.example", 5555}
	multiUDPWrite(t, client, a, 2)
	multiUDPWrite(t, client, b, 3)
	waitFor(t, func() bool { return len(pc.snapshot()) == 2 })
	// Both the delayed A and immediate B arrive while WriteTo(B) is blocked.
	pc.replies <- packet{Address{"A.Example.", 4444}, []byte("aaaa")}
	pc.replies <- packet{b, []byte("bbb")}
	multiUDPRead(t, client, 4)
	multiUDPRead(t, client, 3)
	pc.release <- struct{}{}
	checkMultiUDP(t, s, client, 5, 7, 4, 3)
	if one, two := s.reg.Outbound("one").Load(), s.reg.Outbound("two").Load(); one.Up != 0 || one.Down != 0 || two.Up != 5 || two.Down != 7 {
		t.Errorf("fallback member one=%+v two=%+v", one, two)
	}
	if got := s.DomainTraffic(); len(got) != 2 || got[0].Name != a.Host || got[0].ProxyDown != 4 || got[1].Name != b.Host || got[1].ProxyDown != 3 {
		t.Errorf("ReadMember lost per-peer domains: %+v", got)
	}
}

type multiBatchPacket struct {
	*tunMeterPacket
	batch chan []packet
}

func (p *multiBatchPacket) ReadBatch(bufs [][]byte, lens []int, srcs []outbound.Addr) (int, error) {
	select {
	case packets := <-p.batch:
		for i, r := range packets {
			lens[i] = copy(bufs[i], r.payload)
			srcs[i] = outbound.Addr(r.target)
		}
		return len(packets), nil
	case <-p.closed:
		return 0, net.ErrClosed
	}
}

func TestSOCKSUDPMixedBatchMetersOnlyDelivered(t *testing.T) {
	if len(udpmmsg.RecvBatch{}.Bufs) < 3 {
		t.Skip("no multi-datagram receive on this platform")
	}
	pc := &multiBatchPacket{&tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 4)}, make(chan []packet, 1)}
	s, client := multiUDPServer(t, pc)
	a, b := Address{"a.example", 4444}, Address{"b.example", 5555}
	multiUDPWrite(t, client, a, 2)
	multiUDPWrite(t, client, b, 3)
	waitFor(t, func() bool { return len(pc.snapshot()) == 2 })
	for i := 0; i < udpmmsg.UpgradeCnt; i++ {
		pc.replies <- packet{b, []byte("b")}
		multiUDPRead(t, client, 1)
	}
	pc.batch <- []packet{{a, []byte("aaa")}, {a, make([]byte, maxDatagram)}, {b, []byte("bb")}}
	multiUDPRead(t, client, 3)
	multiUDPRead(t, client, 2)
	checkMultiUDP(t, s, client, 5, udpmmsg.UpgradeCnt+5, 3, udpmmsg.UpgradeCnt+2)
	if s.Stats().Dropped != 1 {
		t.Fatal("oversize frame was not dropped")
	}
}

func TestSOCKSUDPSharedPeerDoesNotGuess(t *testing.T) {
	pc := &tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 2)}
	s, client := multiUDPServer(t, pc)
	dst := Address{"203.0.113.11", 443}
	a := buildQUICInitialForID(t, "a.example", []byte("client-a"))
	b := buildQUICInitialForID(t, "b.example", []byte("client-b"))
	for i, data := range [][]byte{a, b, a} {
		if _, err := client.WriteTo(data, outbound.Addr(dst)); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { return len(pc.snapshot()) == i+1 })
	}
	// Same peer, two domains and two rules. Reusing A must not erase the conflict.
	pc.replies <- packet{dst, []byte("reply")}
	multiUDPRead(t, client, 5)
	checkMultiUDP(t, s, client, uint64(2*len(a)+len(b)), 5, 0, 0)
	if got := s.DomainTraffic(); len(got) != 2 || got[0].Down != 0 || got[1].Down != 0 || s.keys.rules[2].Load().Down != 0 || s.keys.rules[2].Load().Up != uint64(2*len(a)) {
		t.Fatalf("ambiguous peer assigned to one target: %+v", got)
	}
}

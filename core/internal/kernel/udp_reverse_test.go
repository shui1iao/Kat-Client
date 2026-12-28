package kernel

import (
	"bytes"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func TestSOCKSUDPDirectClearsSniffedReplyAddress(t *testing.T) {
	testSOCKSUDPDirectReplyAddress(t, false)
}
func TestSOCKSUDPControlledDirectReplyAddress(t *testing.T) {
	testSOCKSUDPDirectReplyAddress(t, true)
}
func testSOCKSUDPDirectReplyAddress(t *testing.T, controlled bool) {
	port, dns := rcEchoUDP(t), rcDNS(t)
	s := startTest(t, Inbound{Protocol: "socks5", Sniff: &SniffOptions{Enabled: true, UDPPorts: strconv.Itoa(int(port)), OverrideDestination: true}}, func(c *Config) {
		if controlled {
			c.SetClientEgress(&ClientEgress{})
		}
		c.DNS = &DNSOptions{Server: "udp://" + dns.udp.LocalAddr().String()}
		c.Limits.UDPIdle = Duration(10 * time.Second)
	})
	pc, err := socksClient(t, s).ListenPacket(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	echo := func(host string, payload []byte) {
		t.Helper()
		dst := outbound.Addr{Host: host, Port: port}
		if _, err := pc.WriteTo(payload, dst); err != nil {
			t.Fatal(err)
		}
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 65535)
		n, src, err := pc.ReadFrom(b)
		if err != nil || src != dst || !bytes.Equal(b[:n], payload) {
			t.Fatalf("got %v, want %v, bytes=%d err=%v", src, dst, n, err)
		}
	}
	// Only 127.0.0.1 has a listener. Both requests hit the same wire peer.
	echo("127.0.0.2", buildQUICInitialForID(t, "x.sniff.test", []byte("client-a")))
	echo("127.0.0.1", []byte("plain"))
}

func TestControlledDirectDelayedConflict(t *testing.T) {
	for _, mode := range []string{"plain-first", "override-first", "slot-limit", "target-limit"} {
		t.Run(mode, func(t *testing.T) {
			wire, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer wire.Close()
			port, dns := wire.LocalAddr().(*net.UDPAddr).AddrPort().Port(), rcDNS(t)
			s := startTest(t, Inbound{Protocol: "socks5", Sniff: &SniffOptions{Enabled: true, UDPPorts: strconv.Itoa(int(port)), OverrideDestination: true}}, func(c *Config) {
				c.SetClientEgress(&ClientEgress{})
				c.DNS = &DNSOptions{Server: "udp://" + dns.udp.LocalAddr().String()}
				c.Limits.UDPIdle = Duration(10 * time.Second)
				c.Limits.UDPAssociations = 2
				c.Limits.UDPTargets = 2
				if mode == "slot-limit" {
					c.Limits.UDPAssociations = 1
				}
				if mode == "target-limit" {
					c.Limits.UDPTargets = 1
				}
			})
			pc, err := socksClient(t, s).ListenPacket(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			plain := outbound.Addr{Host: "127.0.0.1", Port: port}
			override := outbound.Addr{Host: "127.0.0.2", Port: port}
			first, second := plain, override
			if mode == "override-first" || mode == "target-limit" {
				first, second = second, first
			}
			send := func(dst outbound.Addr) {
				t.Helper()
				p := []byte("plain")
				if dst == override {
					p = buildQUICInitialForID(t, "x.sniff.test", []byte("client-a"))
				}
				if _, e := pc.WriteTo(p, dst); e != nil {
					t.Fatal(e)
				}
			}
			recv := func() netip.AddrPort {
				t.Helper()
				wire.SetReadDeadline(time.Now().Add(2 * time.Second))
				var b [4096]byte
				_, src, e := wire.ReadFromUDPAddrPort(b[:])
				if e != nil {
					t.Fatal(e)
				}
				return src
			}
			reply := func(src netip.AddrPort, want outbound.Addr, txt string) {
				t.Helper()
				if _, e := wire.WriteToUDPAddrPort([]byte(txt), src); e != nil {
					t.Fatal(e)
				}
				pc.SetReadDeadline(time.Now().Add(2 * time.Second))
				var b [128]byte
				n, got, e := pc.ReadFrom(b[:])
				if e != nil || got != want || string(b[:n]) != txt {
					t.Fatalf("%s got %v want %v payload=%q err=%v", txt, got, want, b[:n], e)
				}
			}
			send(first)
			src1 := recv()
			send(second)
			if mode == "slot-limit" || mode == "target-limit" {
				waitFor(t, func() bool { return s.counters.Dropped.Load() != 0 })
				if s.udpSlots.inUse() != 1 {
					t.Fatal("failed isolation held a slot")
				}
				reply(src1, first, "still first")
				send(first)
				if got := recv(); got != src1 {
					t.Fatal(got, src1)
				}
			} else {
				src2 := recv()
				reply(src1, first, "delayed first")
				reply(src2, second, "second")
				if src1 == src2 || s.udpSlots.inUse() != 2 {
					t.Fatalf("conflict isolation %v %v slots=%d", src1, src2, s.udpSlots.inUse())
				}
				send(second)
				if got := recv(); got != src2 {
					t.Fatal("changed second port", got, src2)
				}
				send(first)
				if got := recv(); got != src1 {
					t.Fatal("changed first port", got, src1)
				}
			}
			pc.Close()
			waitFor(t, func() bool { return s.udpSlots.inUse() == 0 })
		})
	}
}

type controlledDirectRecorder struct{ *recordUDPPacketConn }

func (controlledDirectRecorder) SelectCandidate(ips []netip.AddrPort) (netip.AddrPort, error) {
	return ips[0], nil
}
func TestControlledDirectUnchangedCandidates(t *testing.T) {
	pc := controlledDirectRecorder{newRecordUDPPacketConn()}
	defer pc.Close()
	ses := &proxySession{name: "direct", pc: pc, chain: []string{"direct"}}
	s := &Server{core: &core{udpSlots: newSlots(1)}}
	s.cfg.Limits.UDPTargets = 1
	a := &udpAssociation{server: s, ctx: t.Context(), proxies: map[string]*proxySession{"direct": ses}}
	for _, overridden := range []bool{true, false} {
		for _, host := range []string{"203.0.113.10", "203.0.113.11"} {
			target := Address{host, 443}
			candidate := netip.AddrPortFrom(netip.MustParseAddr(host), 443)
			a.sendProxy("direct", target, []byte("test"), target, 0, []netip.AddrPort{candidate}, overridden)
		}
	}
	if got := pc.snapshot(); len(got) != 4 || ses.reverse != nil || s.udpSlots.inUse() != 0 || s.counters.Dropped.Load() != 0 {
		t.Fatalf("writes=%v reverse=%v slots=%d drops=%v", got, ses.reverse, s.udpSlots.inUse(), s.counters.Dropped.Load())
	}
}

package kernel

import (
	"slices"
	"testing"
	"time"
)

func mixedPeerConfig(sniffPorts, route string) Config {
	c := socksCfg("127.0.0.1:0")
	c.SetClientIPv6(true)
	c.Limits.UDPIdle = Duration(time.Minute)
	c.Inbounds[0].Name = "kat-client"
	if sniffPorts != "" {
		c.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: sniffPorts}
	}
	on := true
	c.Outbounds = []OutboundConfig{{Name: "P", Type: "socks5", Server: "192.0.2.1", Port: 1080, UDP: &on}}
	rule := RouteRule{DstPort: "443"}
	if route == "P" {
		rule.Outbound = route
	} else {
		rule.Action = route
	}
	c.Routing = &RoutingOptions{Rules: []RouteRule{rule}, Final: "reject"}
	return c
}

type mixedPeerSniff struct {
	name, before, after string
	confirmed           bool
}

type mixedPeerPolicy struct{ first, second, third string }

func TestTUNUDPMixedPeerReload(t *testing.T) {
	for _, sniff := range []mixedPeerSniff{
		{"disable", "443", "", false},
		{"move-port", "443", "8443", false},
		{"always-off", "", "", false},
		{"enable", "", "443", false},
		{"always-on", "443", "443", true},
		{"disable-with-old-CID", "443", "", true},
	} {
		for _, policy := range []mixedPeerPolicy{
			{"direct", "P", "direct"},
			{"direct", "reject", "P"},
			{"P", "direct", "P"},
		} {
			t.Run(sniff.name+"/"+policy.first+"-to-"+policy.second, func(t *testing.T) {
				runMixedPeerCase(t, sniff, policy)
			})
		}
	}
}

func runMixedPeerCase(t *testing.T, sniff mixedPeerSniff, policy mixedPeerPolicy) {
	s, u := switchTUNSource(t, func(c *Config) {
		first := mixedPeerConfig(sniff.before, policy.first)
		c.Limits.UDPIdle = first.Limits.UDPIdle
		c.Inbounds[0].Sniff = first.Inbounds[0].Sniff
		c.Outbounds, c.Routing = first.Outbounds, first.Routing
	})
	u.c = tunMeterConn{u.c}
	// Record both possible exits of every generation. Even a write to
	// the right node in the wrong generation must be observable.
	exits := make(map[string]*tunMeterPacket)
	attach := func(gen string) {
		g := s.current()
		for _, node := range []string{"direct", "P"} {
			pc := &tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 1)}
			g.rt.nodes[node] = tunMeterOutbound{g.rt.nodes[node], pc}
			exits[gen+node] = pc
		}
	}
	reload := func(gen, route string) {
		t.Helper()
		next := mixedPeerConfig(sniff.after, route)
		next.SetConnectionSink((&c49DNSRecords{}).event)
		if _, err := s.ApplyConfig(next); err != nil {
			t.Fatal(err)
		}
		attach(gen)
	}
	attach("old/")
	send := runTUNSniffSender(t, u, nil)
	want := make(map[string][]string)
	check := func(step string, dst Address, payload []byte, exit string) {
		t.Helper()
		drops := s.counters.Dropped.Load()
		send(dst, payload)
		if exit == "reject" {
			drops++
		} else if exits[exit] == nil {
			t.Fatalf("%s: missing test exit %s", step, exit)
		} else {
			want[exit] = append(want[exit], dst.String())
		}
		for name, pc := range exits {
			if got := pc.snapshot(); !slices.Equal(got, want[name]) {
				t.Fatalf("%s: expected %s, %s writes = %v, want %v", step, exit, name, got, want[name])
			}
		}
		if got := s.counters.Dropped.Load(); got != drops {
			t.Fatalf("%s: drops = %d, want %d", step, got, drops)
		}
	}

	peer, keep := Address{"203.0.113.77", 443}, Address{"203.0.113.78", 443}
	plain := []byte("\x01ordinary UDP")
	initial := func(id string) []byte {
		return buildQUICInitialForID(t, id+".example", []byte("client-"+id))
	}
	// QUIC v1: the Initial fixture has an empty client SCID. Mirror
	// that in the reply DCID and the client's Handshake SCID. Only
	// the public headers matter here; the protected body is opaque.
	reply := func(exit, cid string) {
		t.Helper()
		b := append([]byte{0xc0, 0, 0, 0, 1, 0, byte(len(cid))}, cid...)
		b = append(b, 0, 32) // empty token, length
		b = append(b, make([]byte, 32)...)
		_, before := s.TrafficTotals()
		exits[exit].replies <- packet{peer, b}
		waitFor(t, func() bool { _, down := s.TrafficTotals(); return down == before+uint64(len(b)) })
	}
	long := func(cid string) []byte {
		b := append([]byte{0xe0, 0, 0, 0, 1, byte(len(cid))}, cid...)
		b = append(b, 0, 32) // empty SCID, length
		return append(b, make([]byte, 32)...)
	}
	short := func(cid string) []byte { return append([]byte("@"+cid), make([]byte, 32)...) }

	old := "old/" + policy.first
	check("ordinary peer", peer, plain, old)
	check("unrelated peer", keep, plain, old)
	if sniff.confirmed {
		check("A initial", peer, initial("a"), old)
		reply(old, "server-a")
		check("A established", peer, short("server-a"), old)
	}

	reload("next/", policy.second)
	next := "next/" + policy.second
	if policy.second == "reject" {
		next = "reject"
	}
	b := initial("b")
	check("B initial", peer, b, next)
	check("B retransmission", peer, b, next)
	if next == "reject" {
		// No reply can establish B. An unknown short header must not
		// fall back to the old ordinary visit on this rejected port.
		check("unknown short", peer, short("unknown1"), next)
	} else {
		reply(next, "server-b")
		check("B short after reply", peer, short("server-b"), next)
	}
	check("B handshake", peer, long("server-b"), next)
	if sniff.confirmed {
		check("retained A", peer, short("server-a"), old)
	}
	check("B short after handshake", peer, short("server-b"), next)
	check("unrelated after reload", keep, plain, old)

	reload("last/", policy.third)
	last := "last/" + policy.third
	// Unattributed traffic from a multiplexed peer must never mint a new
	// address-only grant. Verify this *before* the next Initial can help.
	check("unidentified after second reload", peer, short("unknown2"), last)
	if next != "reject" && sniff.after == "443" {
		check("confirmed B after second reload", peer, short("server-b"), next)
	}
	check("C initial", peer, initial("c"), last)
	reply(last, "server-c")
	check("C short", peer, short("server-c"), last)
	if sniff.confirmed {
		check("A after second reload", peer, short("server-a"), old)
	}
	check("unrelated after second reload", keep, plain, old)
}

func TestTUNUDPMixedPeerHeldOrFull(t *testing.T) {
	for _, mode := range []string{"held", "full"} {
		t.Run(mode, func(t *testing.T) {
			s, u := switchTUNSource(t, func(c *Config) {
				c.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: "443", Timeout: Duration(2 * time.Second)}
			})
			old := newRecordUDPPacketConn()
			s.rt.nodes["direct"] = recordUDPOutbound{s.rt.nodes["direct"], old}
			peer, keep := Address{"203.0.113.77", 443}, Address{"203.0.113.78", 443}
			a := u.a
			a.tunSend = u.send
			sn := a.newUDPSniffer()
			a.replySniffer = sn
			defer sn.close()
			send := func(dst Address, b []byte) { a.sendOwned(a.ctx, packet{dst, b}, time.Minute) }
			send(peer, []byte("plain"))
			send(keep, []byte("plain"))
			if mode == "full" {
				for i := 0; i < maxUDPSniffTargets; i++ {
					sn.targets[Address{peer.Host, uint16(2000 + i)}] = []*udpSniffState{{res: &sniffResult{proto: "quic"}, last: time.Now()}}
					sn.count++
				}
			}
			before := s.counters.Dropped.Load()
			header := append([]byte{0xc0, 0, 0, 0, 1, 8}, "client-a"...)
			send(peer, append(header, 0))
			if len(old.snapshot()) != 2 || (sn.held > 0) != (mode == "held") {
				t.Fatal("unexpected Initial admission")
			}
			if _, err := s.ApplyConfig(mixedPeerConfig("", "reject")); err != nil {
				t.Fatal(err)
			}
			send(peer, []byte("@unknown1"))
			send(keep, []byte("other"))
			if !slices.Equal(old.snapshot(), []string{peer.String(), keep.String(), keep.String()}) || s.counters.Dropped.Load() != before+2 || sn.held != 0 {
				t.Fatalf("stale peer after %s: %v", mode, old.snapshot())
			}
		})
	}
}

func TestTUNUDPMixedPeerBound(t *testing.T) {
	s, u := switchTUNSource(t, nil)
	pc := newRecordUDPPacketConn()
	s.rt.nodes["direct"] = recordUDPOutbound{s.rt.nodes["direct"], pc}
	peer := Address{"203.0.113.76", 443}
	keep := Address{peer.Host, 444}
	send := func(a Address) { u.send(u.a.ctx, packet{a, []byte("plain")}, time.Minute) }
	send(peer)
	send(keep)
	u.markMixed(peer)
	for i := 0; i < tunUDPHistoryLimit; i++ {
		u.markMixed(Address{peer.Host, uint16(10000 + i)})
	}
	if u.mixed[peer] != nil || len(u.mixed) != tunUDPHistoryLimit || u.mixedOrder.Len() != tunUDPHistoryLimit {
		t.Fatal("mixed history not bounded")
	}
	if _, err := s.ApplyConfig(mixedPeerConfig("", "reject")); err != nil {
		t.Fatal(err)
	}
	before := s.counters.Dropped.Load()
	send(peer)
	send(keep)
	if !slices.Equal(pc.snapshot(), []string{peer.String(), keep.String(), keep.String()}) || s.counters.Dropped.Load() != before+1 {
		t.Fatal("eviction resurrected the old route or damaged a neighbor")
	}
}

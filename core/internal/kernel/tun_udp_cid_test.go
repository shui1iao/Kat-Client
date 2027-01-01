package kernel

import (
	"testing"
	"time"
)

func TestTUNUDPCIDReloadIsolation(t *testing.T) {
	for _, withOld := range []bool{false, true} {
		label := "control"
		if withOld {
			label = "existing-CID"
		}
		t.Run(label, func(t *testing.T) {
			s, u := switchTUNSource(t, func(c *Config) {
				c.Limits.UDPIdle = Duration(time.Minute)
				c.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: "443"}
				c.Routing = &RoutingOptions{Rules: []RouteRule{{DomainSuffix: "old.example", Action: "direct"}}, Final: "reject"}
			})
			u.c = tunMeterConn{u.c}
			old := &tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 1)}
			s.rt.nodes["direct"] = tunMeterOutbound{s.rt.nodes["direct"], old}
			send := runTUNSniffSender(t, u, nil)
			peer := Address{"203.0.113.77", 443}
			if withOld {
				if send(peer, buildQUICInitialForID(t, "old.example", []byte("client-a"))) == nil || len(old.snapshot()) != 1 {
					t.Fatal("old connection not established")
				}
			}
			next := socksCfg("127.0.0.1:0")
			next.Inbounds[0].Name = "kat-client"
			on := true
			next.Outbounds = []OutboundConfig{{Name: "P", Type: "socks5", Server: "127.0.0.1", Port: 1080, UDP: &on}}
			next.Routing = &RoutingOptions{Final: "P"}
			if _, e := s.ApplyConfig(next); e != nil {
				t.Fatal(e)
			}
			g := s.current()
			proxy := &tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 1)}
			g.rt.nodes["P"] = tunMeterOutbound{g.rt.nodes["P"], proxy}
			send(peer, buildQUICInitialForID(t, "new.example", []byte("client-b")))
			if len(proxy.snapshot()) != 1 {
				t.Fatal("B initial did not take current proxy")
			}
			before := len(old.snapshot())
			reply := append([]byte{0xc0, 0, 0, 0, 1, 0, 8}, "server-b"...)
			proxy.replies <- packet{peer, reply}
			waitFor(t, func() bool { _, down := s.TrafficTotals(); return down == uint64(len(reply)) })
			send(peer, append([]byte("@server-b"), make([]byte, 48)...))
			t.Logf("B initial=proxy; B followup: direct=%d proxy=%d", len(old.snapshot())-before, len(proxy.snapshot())-1)
			if len(old.snapshot()) != before || len(proxy.snapshot()) != 2 {
				t.Error("B moved away from proxy after its own server reply")
			}
		})
	}
}

// When the client uses the same nonempty SCID twice, a long header
// alone cannot prove that a server CID belongs to the earlier visit.
func TestTUNUDPReusedClientCID(t *testing.T) {
	peer := Address{"203.0.113.77", 443}
	header := func(kind byte, dst, src string) []byte {
		b := append([]byte{kind, 0, 0, 0, 1, byte(len(dst))}, dst...)
		b = append(b, byte(len(src)))
		return append(b, src...)
	}
	for _, other := range []uint64{8, 9} {
		now := time.Now()
		a := &udpSniffState{key: quicConnectionID{1, "first", "same"}, res: &sniffResult{proto: "quic"}, last: now}
		sn := &udpSniffer{targets: map[Address][]*udpSniffState{peer: {a}}, count: 1}
		sn.bindTUNVisit(peer, a.res, 8)
		sn.noteUntrackedInitial(packet{peer, header(0xc0, "second", "same")}, other)
		sn.observeMappedReply(peer, header(0xc0, "same", "server-b"), time.Minute, other)
		if a.serverCID != "" {
			t.Fatal("new reply assigned to A")
		}
		handshake := quicConnectionID{1, "server-b", "same"}
		if sn.connection(peer, nil, handshake, true, false, now, time.Minute) != nil || a.serverCID != "" {
			t.Fatal("SCID-only match crossed visits")
		}
		if other != 8 {
			sn.observeMappedReply(peer, header(0xc0, "same", "server-a"), time.Minute, 8)
			if sn.connection(peer, []byte("@server-a"), quicConnectionID{}, false, false, now, time.Minute) != a {
				t.Fatal("old connection lost its own reply")
			}
		}
	}
}

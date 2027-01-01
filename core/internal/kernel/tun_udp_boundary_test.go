package kernel

import (
	"context"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/procattr"
)

func TestTUNUDPQueuedDecisionCannotMintOldVisit(t *testing.T) {
	for _, warm := range []bool{false, true} {
		label := "cold"
		if warm {
			label = "shared"
		}
		t.Run(label, func(t *testing.T) {
			s, u := switchTUNSource(t, func(c *Config) {
				c.Limits.Dials = 1
				c.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: "443"}
				c.Routing = &RoutingOptions{Rules: []RouteRule{{DstPort: "443", Action: "direct"}}, Final: "reject"}
			})
			old := newRecordUDPPacketConn()
			s.rt.nodes["direct"] = recordUDPOutbound{s.rt.nodes["direct"], old}
			send := runTUNSniffSender(t, u, nil)
			peer := Address{"203.0.113.77", 443}
			if warm {
				send(peer, []byte("plain"))
				if len(old.snapshot()) != 1 {
					t.Fatal("missing prewarm")
				}
			}
			n := len(old.snapshot())
			if !s.dialSlots.try() {
				t.Fatal("cannot occupy slot")
			}
			held := true
			defer func() {
				if held {
					s.dialSlots.release()
				}
			}()
			payload := buildQUICInitialForID(t, "b.example", []byte("client-b"))
			u.a.enqueue(packet{peer, append([]byte(nil), payload...)})
			waitFor(t, func() bool { s.dialSlots.mu.Lock(); defer s.dialSlots.mu.Unlock(); return s.dialSlots.freed != nil })
			next := mixedPeerConfig("", "reject")
			next.Limits.Dials = 1
			if _, err := s.ApplyConfig(next); err != nil {
				t.Fatal(err)
			}
			s.dialSlots.release()
			held = false
			send(peer, nil)
			send(peer, payload)
			send(peer, []byte("@client-b"))
			if got := len(old.snapshot()) - n; got != 0 {
				t.Fatalf("%d writes to retired policy after publication", got)
			}
		})
	}
}

func TestTUNUDPMixedPeerOwnerBoundary(t *testing.T) {
	s, u := switchTUNSource(t, nil)
	var pcs []*m2Packet
	s.rt.nodes["direct"] = m2Outbound{Outbound: s.rt.nodes["direct"], pcs: &pcs}
	peer := Address{"203.0.113.77", 443}
	send := runTUNSniffSender(t, u, nil)
	send(peer, buildQUICInitialForID(t, "a.example", []byte("client-a")))
	lookupTUNApplication = func(context.Context, procattr.Query) procattr.Identity {
		return procattr.Identity{Status: "known", PID: 21, Stamp: 44, Name: "other.exe"}
	}
	send(peer, []byte("ordinary"))
	if len(pcs) != 2 || pcs[0].closes.Load() != 1 {
		t.Fatal("owner change failed")
	}
	if _, err := s.ApplyConfig(mixedPeerConfig("", "reject")); err != nil {
		t.Fatal(err)
	}
	dropped := s.counters.Dropped.Load()
	send(peer, []byte("ordinary"))
	if len(pcs) != 2 || s.counters.Dropped.Load() != dropped {
		t.Fatal("new owner inherited previous owner's address ambiguity")
	}
}

func TestTUNUDPConfirmedCIDBeforeNewInitial(t *testing.T) {
	peer := Address{"203.0.113.77", 443}
	now := time.Now()
	o := &SniffOptions{Enabled: true, UDPPorts: "443"}
	if err := o.normalize(); err != nil {
		t.Fatal(err)
	}
	a := &udpSniffState{key: quicConnectionID{1, "client-a", "same"}, serverCID: "server-a", tunFlow: 8, last: now, res: &sniffResult{proto: "quic"}}
	sn := &udpSniffer{opt: o, tunContext: t.Context(), targets: map[Address][]*udpSniffState{peer: {a}}, count: 1}
	defer sn.close()
	key := quicConnectionID{1, "client-b", "same"}
	b := append([]byte{0xd0, 0, 0, 0, 1, 8}, "client-b"...)
	b = append(b, 4, 's', 'a', 'm', 'e')
	if st := sn.packetState(packet{peer, b}, key, true, false, now, time.Minute); st != nil || a.serverCID != "server-a" {
		t.Fatal("early data with reused SCID overwrote the confirmed server CID")
	}
	if st := sn.packetState(packet{peer, b}, key, true, true, now, time.Minute); st == nil || st == a {
		t.Fatal("new Initial inherited A")
	}
	if st := sn.connection(peer, nil, quicConnectionID{1, "server-a", "same"}, true, false, now, time.Minute); st != a {
		t.Fatal("weak match displaced exact Handshake")
	}
}

// A header from an earlier occupant and a queued flight are not evidence
// about the next one. A complete new Initial should work on the first try.
func TestTUNUDPNewOwnerSniffer(t *testing.T) {
	for _, mode := range []string{"held", "cached", "fresh"} {
		t.Run(mode, func(t *testing.T) {
			s, u := switchTUNSource(t, func(c *Config) {
				c.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: "443", Timeout: Duration(2 * time.Second)}
			})
			var pcs []*m2Packet
			s.rt.nodes["direct"] = m2Outbound{Outbound: s.rt.nodes["direct"], pcs: &pcs}
			a := u.a
			a.tunSend = u.send
			sn := a.newUDPSniffer()
			a.replySniffer = sn
			defer sn.close()
			peer := Address{"203.0.113.77", 443}
			send := func(b []byte) { a.sendOwned(a.ctx, packet{peer, b}, time.Minute) }
			send(buildQUICInitialForID(t, "old.example", []byte("client-a")))
			if len(pcs) != 1 {
				t.Fatal("no old mapping")
			}
			if mode == "held" {
				for _, id := range []string{"client-b", "client-b", "client-c"} {
					b := append([]byte{0xc0, 0, 0, 0, 1, 8}, id...)
					send(append(b, 0))
				}
				if sn.held == 0 {
					t.Fatal("no buffered data")
				}
			}
			lookupTUNApplication = func(context.Context, procattr.Query) procattr.Identity {
				return procattr.Identity{Status: "known", PID: 11, Stamp: 23, Name: "new.exe"}
			}
			before := s.counters.Dropped.Load()
			var drops int64
			switch mode {
			case "held":
				sn.expire(a, time.Now().Add(3*time.Second), time.Minute)
				drops = 3
			case "cached":
				send([]byte("@client-a"))
				drops = 1
			}
			if mode != "fresh" && (sn.held != 0 || sn.count != 0 || len(pcs) != 1) {
				t.Fatal("stale packets survived ownership change")
			}
			send(buildQUICInitialForID(t, "new.example", []byte("client-x")))
			if len(pcs) != 2 || pcs[0].closes.Load() != 1 || sn.count != 1 || sn.targets[peer][0].res.host != "new.example" || s.counters.Dropped.Load() != before+drops {
				t.Fatalf("owner reset: pcs=%d count=%d drops=%d", len(pcs), sn.count, s.counters.Dropped.Load()-before)
			}
		})
	}
}

type publicationWritePC struct {
	*recordUDPPacketConn
	inside           bool
	entered, release chan struct{}
}

func (c *publicationWritePC) gate() {
	select {
	case <-c.entered:
		return
	default:
		close(c.entered)
	}
	select {
	case <-c.release:
	case <-c.closed:
	}
}
func (c *publicationWritePC) SetWriteDeadline(time.Time) error {
	if !c.inside {
		c.gate()
	}
	return nil
}
func (c *publicationWritePC) WriteTo(b []byte, d outbound.Addr) (int, error) {
	if c.inside {
		c.gate()
	}
	return c.recordUDPPacketConn.WriteTo(b, d)
}
func TestTUNUDPWritePublicationBoundary(t *testing.T) {
	for _, stage := range []string{"deadline", "in-flight"} {
		t.Run(stage, func(t *testing.T) {
			s, u := switchTUNSource(t, func(c *Config) { c.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: "443"} })
			pc := &publicationWritePC{newRecordUDPPacketConn(), stage == "in-flight", make(chan struct{}), make(chan struct{})}
			s.rt.nodes["direct"] = tunMeterOutbound{s.rt.nodes["direct"], pc}
			send := runTUNSniffSender(t, u, nil)
			peer := Address{"203.0.113.77", 443}
			p := buildQUICInitialForID(t, "old.example", []byte("client-x"))
			u.a.enqueue(packet{peer, append([]byte(nil), p...)})
			select {
			case <-pc.entered:
			case <-time.After(3 * time.Second):
				close(pc.release)
				t.Fatal("no write")
			}
			_, err := s.ApplyConfig(mixedPeerConfig("", "reject"))
			close(pc.release)
			if err != nil {
				t.Fatal(err)
			}
			send(peer, nil)
			send(peer, p)
			send(peer, []byte("@client-x"))
			want := 0
			if pc.inside {
				want = 1
			}
			if got := len(pc.snapshot()); got != want {
				t.Fatalf("writes=%d want=%d", got, want)
			}
		})
	}
}

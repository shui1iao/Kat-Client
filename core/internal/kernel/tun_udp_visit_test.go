package kernel

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTUNUDPVisitResourceFence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		capture     bool
		processRule string
	}{
		{"replay_before_next_packet", true, ""},
		{"without_switch_capture", false, ""},
		{"unrelated_process", true, "PROCESS-NAME,other.exe\n"},
		{"matching_process", true, "PROCESS-NAME,game.exe\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "local.txt")
			if err := os.WriteFile(path, []byte("IP-CIDR,192.0.2.1/32\n"), 0600); err != nil {
				t.Fatal(err)
			}
			s, u := switchTUNSource(t, func(c *Config) {
				if !tc.capture {
					c.SetConnectionSink(nil)
				}
				c.RuleSets = []RuleSetConfig{{Name: "local", Format: "classical", Path: path}}
				c.Routing = &RoutingOptions{Rules: []RouteRule{{RuleSet: "local", Action: "reject"}}, Final: "direct"}
			})
			pc := newRecordUDPPacketConn()
			s.rt.nodes["direct"] = recordUDPOutbound{Outbound: s.rt.nodes["direct"], pc: pc}
			// A and B have distinct route inputs even at the same wire peer.
			a := tunUDPTarget{Address{"203.0.113.60", 443}, &sniffResult{proto: "quic", host: "blocked.example"}}
			b := tunUDPTarget{a.target, &sniffResult{proto: "quic", host: "allowed.example"}}
			c := tunUDPTarget{target: Address{"203.0.113.61", 443}}
			send := func(k tunUDPTarget) {
				u.send(withSniff(u.a.ctx, k.sniff), packet{k.target, []byte("x")}, time.Second)
			}
			visit := func(k tunUDPTarget) tunUDPVisit {
				u.mu.Lock()
				defer u.mu.Unlock()
				return u.visits[k]
			}
			send(a)
			send(b)
			send(c)
			shared := visit(b).v
			if shared == nil || visit(a).v != shared || visit(c).v != shared || len(pc.snapshot()) != 3 {
				t.Fatal("expected three successful visits on one mapping")
			}
			if tc.capture && (visit(b).input == nil || visit(b).input.process != "game.exe") {
				t.Fatal("initial IP-only rule lost the verified datagram owner")
			}
			if err := s.RefreshResourceWithReader(t.Context(), "rule_set", "local", func(string, int64) ([]byte, error) {
				return []byte("DOMAIN,blocked.example\nIP-CIDR,203.0.113.61/32\n" + tc.processRule), nil
			}, s.GenerationID()); err != nil {
				t.Fatal(err)
			}
			revision := s.rt.engine.ResourceRevision()
			send(c) // explicit rejection must unlink C before publication
			if visit(c).v != nil || visit(a).v != shared || visit(b).v != shared || len(pc.snapshot()) != 3 {
				t.Fatal("rejection did not remove exactly one visit")
			}
			if !tc.capture {
				send(b) // a new successful decision, independent of display capture
			}
			// Do not send A after refresh. With capture, B is also untouched;
			// publication alone (close_on_switch=false) must not migrate it.
			next := socksCfg("127.0.0.1:0")
			next.Routing = &RoutingOptions{Final: "reject"}
			if _, err := s.ApplyConfig(next); err != nil {
				t.Fatal(err)
			}
			before := len(pc.snapshot())
			dropped := s.counters.Dropped.Load()
			send(a)
			send(b)
			send(c)
			if tc.name == "matching_process" {
				if visit(a).v != nil || visit(b).v != nil || visit(c).v != nil || len(pc.snapshot()) != before || s.counters.Dropped.Load() != dropped+3 {
					t.Fatal("process match retained a rejected visit")
				}
				return
			}
			if visit(a).v != nil || visit(c).v != nil || visit(b).v != shared || visit(b).revision != revision || revision == 0 || len(pc.snapshot()) != before+1 || s.counters.Dropped.Load() != dropped+2 {
				t.Fatalf("stale grant or lost valid visit: writes=%v, B revision=%d want=%d", pc.snapshot(), visit(b).revision, revision)
			}
		})
	}
}

func TestTUNUDPVisitEvictsOneColdTarget(t *testing.T) {
	s, u := switchTUNSource(t, func(c *Config) { c.SetConnectionSink(nil) })
	var pcs []*m2Packet
	s.rt.nodes["direct"] = m2Outbound{Outbound: s.rt.nodes["direct"], pcs: &pcs}
	ip := netip.MustParseAddr("203.0.113.60")
	target := func(port uint16) tunUDPTarget {
		return tunUDPTarget{target: Address{ip.String(), port}}
	}
	send := func(port uint16) {
		u.send(u.a.ctx, packet{target(port).target, []byte("x")}, time.Second)
	}
	const hot, cold, newest = 10000, 10001, 10000 + 4096
	for port := uint16(hot); port < newest; port++ {
		send(port)
	}
	send(hot)
	send(newest)
	u.mu.Lock()
	v := u.visits[target(hot)].v
	bounded := len(u.visits) == 4096 && v != nil && v.visited.Len() == 4096 && u.visits[target(cold)].v == nil && u.visits[target(newest)].v == v
	u.mu.Unlock()
	if !bounded || len(pcs) != 1 {
		t.Fatal("the 4097th target must evict only the coldest visit on the same mapping")
	}
	v.routeMu.Lock()
	_, hotMeter := v.routes[netip.AddrPortFrom(ip, hot)]
	_, coldMeter := v.routes[netip.AddrPortFrom(ip, cold)]
	bounded = len(v.routes) == 4096 && v.peers.Len() == 4096 && hotMeter && !coldMeter
	v.routeMu.Unlock()
	if !bounded {
		t.Fatal("peer meter history was reset or unbounded")
	}
	next := socksCfg("127.0.0.1:0")
	next.Routing = &RoutingOptions{Final: "reject"}
	if _, err := s.ApplyConfig(next); err != nil {
		t.Fatal(err)
	}
	up, dropped := v.f.up.Load(), s.counters.Dropped.Load()
	send(hot)
	send(cold)
	send(cold + 1)
	if v.f.up.Load() != up+2 || s.counters.Dropped.Load() != dropped+1 {
		t.Fatal("old grants did not survive selectively across publication")
	}
	u.closePC()
	u.pcWG.Wait()
	if len(u.visits) != 0 || v.visited.Len() != 0 || s.udpSlots.inUse() != 0 {
		t.Fatal("mapping retirement retained visits or slots")
	}
}

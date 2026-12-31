package kernel

import (
	"context"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/route"
	"github.com/shui1iao/Kat/internal/stats"
)

func TestClientConnectionsConcurrentEndPartition(t *testing.T) {
	s := startTest(t, Inbound{Protocol: "socks5"}, func(c *Config) {
		c.SetConnectionSink(func(ConnectionEvent) {})
	})
	const batch = 128
	for round := range 30 {
		base := s.TotalConnections()
		flows := make([]*flow, batch)
		for i := range flows {
			flows[i], _ = s.newFlow(context.Background(), "tcp", Address{Host: "test.invalid", Port: 443})
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for _, f := range flows {
				f.end("ok")
			}
		}()
		active, closed := s.ClientConnections(batch)
		<-done

		// The ring can hold this entire batch, including across wraparound.
		// Each ID must occur exactly once even if it ended during formatting.
		seen := make(map[uint64]int, batch)
		for i, c := range active {
			if i > 0 && active[i-1].ID >= c.ID {
				t.Fatal("active IDs out of order")
			}
			seen[c.ID]++
		}
		for _, c := range closed {
			if c.ID > base {
				seen[c.ID]++
			}
		}
		for _, f := range flows {
			if seen[f.id] != 1 {
				t.Fatalf("round %d: flow %d occurs %d times in snapshot", round, f.id, seen[f.id])
			}
		}
	}
}

func TestClientConnectionsDetailsToggle(t *testing.T) {
	s := startTest(t, Inbound{Protocol: "socks5"}, nil)
	s.detailsOn.Store(true)
	tracked, ctx := s.newFlow(t.Context(), "tcp", Address{})
	s.detailsOn.Store(false)
	tracked.end("ok")
	if a, c := s.ClientConnections(1); len(a) != 0 || len(c) != 0 || ctx.Err() == nil {
		t.Fatal("disabling history must still unregister and cancel an active flow")
	}
	untracked, _ := s.newFlow(t.Context(), "udp", Address{})
	s.detailsOn.Store(true)
	untracked.end("idle")
	if a, c := s.ClientConnections(1); len(a) != 0 || len(c) != 1 || c[0].ID != untracked.id {
		t.Fatal("history must reflect tracking at end, even if disabled at start")
	}
}

func TestRuleTargetsGenerationSnapshot(t *testing.T) {
	s := startTest(t, Inbound{Protocol: "socks5"}, nil)
	empty := s.RuleTargets()
	wantEmpty := map[string]string{"final->direct": "direct"}
	if !maps.Equal(empty, wantEmpty) {
		t.Fatalf("default: %v", empty)
	}
	cfg := socksCfg("127.0.0.1:0")
	cfg.DNS = &DNSOptions{Server: "system"}
	cfg.Groups = []GroupConfig{{Name: "pick", Type: "select", Members: []string{"direct"}}}
	dup := RouteRule{Domain: "duplicate.invalid", Action: "reject"}
	cfg.Routing = &RoutingOptions{Final: "reject", Rules: []RouteRule{
		dup, dup, {Network: "tcp", Outbound: "pick"}, {Network: "udp", Action: "direct"},
	}}
	if _, err := s.ApplyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	keys := s.current().keys.ruleKey
	if len(keys) != 5 || keys[2] != keys[1]+"#2" {
		t.Fatalf("duplicate stats keys: %v", keys)
	}
	want := map[string]string{keys[0]: "reject", keys[1]: "reject", keys[2]: "reject", keys[3]: "pick", keys[4]: "direct"}
	targets := s.RuleTargets()
	if !maps.Equal(empty, wantEmpty) || !maps.Equal(targets, want) {
		t.Fatalf("first reload: old=%v new=%v", empty, targets)
	}
	cfg.Routing = nil
	if _, err := s.ApplyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if got := s.RuleTargets(); !maps.Equal(targets, want) || !maps.Equal(got, wantEmpty) {
		t.Fatalf("second reload: old=%v new=%v", targets, got)
	}
}

func BenchmarkRuleTargetsAggregate4096(b *testing.B) {
	s := &Server{core: &core{reg: stats.New(nil, nil, nil, nil, time.Now())}}
	s.refs.Store(1)
	for i := range 4096 {
		s.cfg.route.Rules = append(s.cfg.route.Rules, route.Rule{Domain: fmt.Sprintf("domain-%d.invalid", i), Action: "direct"})
	}
	s.setupStats()
	keys, _ := route.RuleKeys(s.cfg.route)
	b.ReportAllocs()
	for b.Loop() {
		targets := s.RuleTargets()
		byTarget := map[string]uint64{}
		for _, key := range keys {
			byTarget[targets[key]]++
		}
		if byTarget["direct"] != 4096 {
			b.Fatal("incomplete aggregation")
		}
	}
}

package kernel

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/route"
	"github.com/shui1iao/Kat/internal/tunstack"
)

// Register exactly the route observed by a live TCP flow, without starting a
// display worker or opening a socket. Pin the generation like a real ingress.
func switchTestFlow(t *testing.T, s *Server, ctx context.Context, target Address) *flow {
	t.Helper()
	if !s.tryRef() {
		t.Fatal("generation retired")
	}
	f, ctx := s.newFlow(ctx, "tcp", Address{})
	t.Cleanup(func() { f.end("ok"); s.unref() })
	var input switchRoute
	if _, _, err := s.decide(ctx, "tcp", target, netip.Addr{}, &input); err != nil || input.head == "" {
		t.Fatalf("route not captured: %v", err)
	}
	f.noteSwitchRoute(&input)
	return f
}

func TestSwitchProcessEvidenceWithoutDisplayWorker(t *testing.T) {
	old := lookupTUNApplication
	defer func() { lookupTUNApplication = old }()
	calls := 0
	lookupTUNApplication = func(context.Context, procattr.Query) procattr.Identity {
		calls++
		if calls == 1 {
			return procattr.Identity{Name: "app.exe", Status: "known"}
		}
		return procattr.Identity{Name: "app.exe", Status: "ambiguous"}
	}
	s := c50Server(t, &c49DNSRecords{}, func(c *Config) {
		c.Routing = &RoutingOptions{Rules: []RouteRule{{RouteRuleExt: RouteRuleExt{ProcessName: "other.exe"}, Action: "reject"}}}
	})
	open := func() *flow {
		return switchTestFlow(t, s, stage4ProcessContext(t.Context(), tunstack.TCP), Address{"203.0.113.1", 443})
	}
	known, unknown := open(), open()
	if calls != 2 || known.details.ProcessStatus != "" {
		t.Fatal("expected only router lookups and no display evidence")
	}
	capture := s.ClientCaptureRouteSwitch()
	next := socksCfg("127.0.0.1:0")
	next.Routing = &RoutingOptions{Rules: []RouteRule{{RouteRuleExt: RouteRuleExt{ProcessName: "app.exe"}, Action: "reject"}}}
	r, err := s.ApplyConfig(next)
	if err != nil {
		t.Fatal(err)
	}
	if n := capture.CloseChanged(r.Generation); n != 1 || !known.killed.Load() || unknown.killed.Load() || calls != 2 {
		t.Fatalf("wrong proof or live lookup: closed=%d lookups=%d", n, calls)
	}
}

func TestSwitchLocalRefreshAndPublicationFence(t *testing.T) {
	for _, when := range []string{"before_capture", "after_capture", "after_commit"} {
		t.Run(when, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "local.txt")
			if err := os.WriteFile(path, []byte("IP-CIDR,192.0.2.0/24\n"), 0600); err != nil {
				t.Fatal(err)
			}
			sets := []RuleSetConfig{{Name: "local", Format: "classical", Path: path}}
			s := c50Server(t, &c49DNSRecords{}, func(c *Config) {
				c.RuleSets = sets
				c.Routing = &RoutingOptions{Rules: []RouteRule{{RuleSet: "local", Action: "direct"}}, Final: "reject"}
			})
			stale := switchTestFlow(t, s, t.Context(), Address{"192.0.2.10", 443})
			valid := switchTestFlow(t, s, t.Context(), Address{"192.0.2.11", 443})
			refresh := func() {
				t.Helper()
				err := s.RefreshResourceWithReader(t.Context(), "rule_set", "local", func(string, int64) ([]byte, error) {
					return []byte("IP-CIDR,192.0.2.11/32\n"), nil
				}, s.GenerationID())
				if err != nil {
					t.Fatal(err)
				}
			}
			if when == "before_capture" {
				refresh()
			}
			capture := s.ClientCaptureRouteSwitch()
			if when == "after_capture" {
				refresh()
			}
			next := socksCfg("127.0.0.1:0")
			next.RuleSets = sets
			next.Routing = &RoutingOptions{Final: "reject"}
			r, err := s.ApplyConfig(next)
			if err != nil {
				t.Fatal(err)
			}
			if when == "after_commit" {
				refresh()
			}
			want := 0
			if when == "before_capture" {
				want = 1
			}
			if n := capture.CloseChanged(r.Generation); n != want || stale.killed.Load() || valid.killed.Load() != (want == 1) {
				t.Fatalf("attributed refresh to manual switch: closed=%d stale=%v valid=%v", n, stale.killed.Load(), valid.killed.Load())
			}
		})
	}
}

func TestSwitchCacheRespectsObservedSourcePort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.txt")
	if err := os.WriteFile(path, []byte("SRC-PORT,61000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s := c50Server(t, &c49DNSRecords{}, func(c *Config) {
		c.RuleSets = []RuleSetConfig{{Name: "ports", Format: "classical", Path: path}}
		c.Routing = &RoutingOptions{Rules: []RouteRule{
			{Domain: "site.example", Action: "direct"},
			{RouteRuleExt: RouteRuleExt{And: []route.Rule{{Network: "tcp"}, {RuleSet: "ports"}}}, Action: "reject"},
		}}
	})
	cache := switchHeads{}
	head := func(host string, port uint16) string {
		r := &switchRoute{target: Address{host, 443}, meta: route.Metadata{Network: "tcp", Host: host, Port: 443, SrcPort: port}}
		return cache.head(s, capturedSwitchFlow{input: r}).name
	}
	for port := uint16(60000); port <= 61000; port++ {
		if head("site.example", port) != "direct" {
			t.Fatal("early domain rule changed")
		}
	}
	if len(cache) != 1 {
		t.Fatal("replayed equivalent inputs per connection", len(cache))
	}
	if head("other.example", 0) != "direct" || head("other.example", 61000) != "reject" || head("other.example", 61001) != "direct" {
		t.Fatal("cached across a source-port condition")
	}
}

func TestSwitchGroupCaptureUsesOwningGeneration(t *testing.T) {
	s := c50Server(t, &c49DNSRecords{}, func(c *Config) {
		c.Outbounds = []OutboundConfig{{Name: "G", Type: "socks5", Server: "127.0.0.1", Port: 1080}}
		c.Routing = &RoutingOptions{Final: "G"}
	})
	target := Address{"192.0.2.7", 443}
	old := switchTestFlow(t, s, t.Context(), target)
	old.chain = []string{"G"}
	next := socksCfg("127.0.0.1:0")
	next.Groups = []GroupConfig{{Name: "G", Type: "select", Members: []string{"direct", "reject"}}, {Name: "parent", Type: "select", Members: []string{"G"}}}
	next.Routing = &RoutingOptions{Final: "parent"}
	if _, err := s.ApplyConfig(next); err != nil {
		t.Fatal(err)
	}
	open := func() *flow {
		f := switchTestFlow(t, s.current(), t.Context(), target)
		f.chain = []string{"parent", "G", "direct"}
		return f
	}
	group := open()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if s.ClientCaptureRouteSwitchContext(ctx) != nil || len(s.ClientGroupConnectionIDsContext(ctx, []string{"G"})) != 0 {
		t.Fatal("canceled capture returned candidates")
	}
	ids := s.ClientGroupConnectionIDs([]string{"G"})
	late := open()
	if len(ids) != 1 || ids[0] != group.id || s.ClientCloseConnections(ids) != 1 || old.killed.Load() || late.killed.Load() {
		t.Fatal("selected same-named node or a post-capture flow", ids)
	}
}

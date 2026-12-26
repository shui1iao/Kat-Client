package kernel

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"weak"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/route"
)

func TestReloadCollectsFirstGenerationAfterDrain(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KAT_ROUTE_INDEX_CACHE_DIR", filepath.Join(dir, "cache"))
	path := filepath.Join(dir, "shared.txt")
	if err := os.WriteFile(path, []byte("blocked.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config := func() Config {
		c := socksCfg("127.0.0.1:0")
		c.SetClientIPv6(true)
		c.RuleSets = []RuleSetConfig{{Name: "shared", Format: "domain", Path: path}}
		c.Routing = &RoutingOptions{Rules: []RouteRule{{RuleSet: "shared", Action: "reject"}}}
		return c
	}
	next := config()
	s := startReloadable(t, config(), &next)
	first := weak.Make(s.current())
	engine := weak.Make(s.current().rt.engine)
	target := echoTCP(t)
	c, err := socksClient(t, s).DialTCP(t.Context(), outbound.Addr{Host: target.Host, Port: target.Port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := s.ApplyConfig(next); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	if s.MemoryStats().LiveGenerations != 2 || first.Value() == nil || engine.Value() == nil || !echoOnce(c, "still live") {
		t.Fatal("reload retired an in-flight generation")
	}
	c.Close()
	waitFor(t, func() bool { return s.MemoryStats().LiveGenerations == 1 })
	waitFor(t, func() bool {
		runtime.GC()
		return first.Value() == nil && engine.Value() == nil
	})
	// Keep the original Start handle alive through GC and use the shared set
	// from the new generation after the first engine has disappeared.
	d, err := s.current().rt.engine.Decide(t.Context(), route.Metadata{Host: "blocked.example", Port: 443, Network: "tcp"}, nil)
	if err != nil || d.Kind != route.Reject || d.Rule != 1 {
		t.Fatalf("shared rule after drain: %+v, %v", d, err)
	}
	runtime.KeepAlive(s)
}

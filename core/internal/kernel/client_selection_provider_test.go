package kernel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/shui1iao/Kat/internal/outbound/group"
)

func TestClientSelectionsRaceProvider(t *testing.T) {
	file := filepath.Join(t.TempDir(), "nodes.txt")
	write := func(port int) {
		t.Helper()
		if err := os.WriteFile(file, []byte(providerURI("a", port)+providerURI("b", port)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(9)
	lazy := true
	c := socksCfg("127.0.0.1:0")
	c.Providers = []ProviderConfig{{Name: "p", Type: "file", Path: file}}
	c.Groups = []GroupConfig{
		{Name: "pick", Type: group.TypeSelect, Use: []string{"p"}, Selected: "a"},
		{Name: "auto", Type: group.TypeURLTest, Use: []string{"p"}, Fixed: "a", Lazy: &lazy, Probe: &group.ProbeOptions{URL: "http://127.0.0.1:9/"}},
	}
	s := groupsStart(t, c)
	switchTo := func(ctx context.Context, m string) error {
		return s.ClientApplySelections(ctx, []GroupConfig{{Name: "pick", Type: group.TypeSelect, Selected: m}, {Name: "auto", Type: group.TypeURLTest, Fixed: m}})
	}
	refresh := func() error {
		_, err := s.RefreshProvider(context.Background(), "p")
		return err
	}
	check := func(current, pref string) {
		t.Helper()
		if pick := s.SelectGroups()[0]; pick.Current != current || pick.Default != pref {
			t.Fatalf("select = %+v; want current %q, default %q", pick, current, pref)
		}
		for _, g := range s.GroupSnapshots() {
			if g.Name == "auto" && g.Fixed != pref {
				t.Fatalf("fixed = %q; want %q", g.Fixed, pref)
			}
		}
	}
	for i := 0; i < 15; i++ {
		want := []string{"b", "a"}[i%2]
		write(10 + i)
		gen := s.GenerationID()
		start := make(chan struct{})
		done := make(chan error, 2)
		go func() { <-start; done <- refresh() }()
		go func() { <-start; done <- switchTo(context.Background(), want) }()
		close(start)
		// Config readers are not serialized by reloadMu. The published raw
		// bytes and expanded groups must stay immutable during both writes.
		for range 10 {
			cfg := s.CurrentConfig()
			if len(cfg.raw) == 0 || cfg.Groups[0].Selected == "" || cfg.Groups[1].Fixed == "" {
				t.Error("incomplete source snapshot")
			}
			s.GroupSnapshots()
		}
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		if s.GenerationID() != gen+1 {
			t.Fatal("expected exactly one provider generation")
		}
		check(want, want)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := switchTo(ctx, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled switch: %v", err)
	}
	write(40)
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	check("b", "b")
	// Server.Select remains a runtime override, not a source edit.
	if err := s.Select("pick", "a"); err != nil {
		t.Fatal(err)
	}
	write(41)
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	check("a", "b")
	if _, err := s.ApplyConfig(c); err != nil {
		t.Fatal(err)
	}
	write(42)
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	check("a", "a")
}

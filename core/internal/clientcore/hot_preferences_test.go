package clientcore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shui1iao/Kat/internal/clientegress"
	"github.com/shui1iao/Kat/internal/kernel"
	"github.com/shui1iao/Kat/internal/tunstack"
)

func TestHotPreferencesLegacyProvider(t *testing.T) {
	h := newHost(t)
	file := filepath.Join(t.TempDir(), "nodes.txt")
	write := func(names ...string) {
		t.Helper()
		var body string
		for _, name := range names {
			body += "socks5://127.0.0.1:9#" + name + "\n"
		}
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("a", "b")
	initial := fixture(t, map[string]any{
		"providers": []any{map[string]any{"name": "local", "type": "file", "path": file}},
		"groups": []any{
			map[string]any{"name": "pick", "type": "select", "use": []string{"local"}, "filter": "^[abc]$", "selected": "a"},
			map[string]any{"name": "auto", "type": "fallback", "use": []string{"local"}, "filter": "^[abc]$", "fixed": "a", "lazy": true, "probe": map[string]any{"url": "http://127.0.0.1:9/"}},
		},
	})
	if _, e := applyLegacyFixture(h, initial); e != nil {
		t.Fatal(e)
	}
	if _, e := h.Start(); e != nil {
		t.Fatal(e)
	}
	s := h.server
	accepted := initial
	apply := func(text string) {
		t.Helper()
		gen := s.GenerationID()
		r, e := h.Apply(text)
		if e != nil || r.(map[string]any)["selection_only"] != true || s.GenerationID() != gen {
			t.Fatalf("not a hot switch: %v", e)
		}
		accepted = text
	}
	refresh := func(names ...string) {
		t.Helper()
		write(names...)
		gen := s.GenerationID()
		if _, err := s.RefreshProvider(context.Background(), "local"); err != nil || s.GenerationID() == gen {
			t.Fatalf("provider did not rebuild: %v", err)
		}
	}
	check := func(current, def, fixed string) {
		t.Helper()
		if got := s.SelectGroups()[0]; got.Current != current || got.Default != def {
			t.Fatalf("select = %+v; want current %q, default %q", got, current, def)
		}
		found := false
		for _, g := range s.GroupSnapshots() {
			if g.Name == "auto" {
				found = true
				if g.Fixed != fixed || (current == "" && g.Current != "") {
					t.Fatalf("auto = %+v; want fixed %q", g, fixed)
				}
			}
		}
		if !found {
			t.Fatal("automatic group missing")
		}
		if b, err := os.ReadFile(h.path); err != nil || string(b) != accepted || h.doc.text != accepted {
			t.Fatalf("accepted preferences changed on disk or in Host: %v", err)
		}
	}
	pinned := strings.NewReplacer(`"selected":"a"`, `"selected":"b"`, `"fixed":"a"`, `"fixed":"b"`).Replace(initial)
	apply(pinned)
	check("b", "b", "b")
	// The second edit is unavailable. Neither the first edit nor the saved
	// candidate can leak into the next provider generation.
	if _, e := h.Apply(strings.Replace(initial, `"fixed":"a"`, `"fixed":"missing"`, 1)); e == nil || e.Code != "apply_failed" {
		t.Fatalf("invalid batch not rejected: %v", e)
	}
	check("b", "b", "b")
	refresh("c", "b")
	check("b", "b", "b")
	refresh("c")
	check("c", "b", "b")
	refresh("filtered")
	check("", "b", "b")
	refresh("a", "b")
	check("b", "b", "b")
	refresh("filtered")
	apply(strings.NewReplacer(`"selected":"b",`, ``, `"fixed":"b",`, ``).Replace(pinned))
	check("", "", "")
	refresh("c", "b")
	check("c", "", "")
	refresh("b", "c")
	check("b", "", "")
}

func TestCandidateProbeURLForProxyICMP(t *testing.T) {
	paths := make(chan string, 3)
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probe.Close()
	h := newHost(t)
	k := settingsKernel(t) // real loopback SOCKS hop
	delete(k, "groups")
	k["routing"] = map[string]any{"final": "p"}
	old := settingsText(t, fixture(t, k), map[string]any{"probe_url": probe.URL + "/accepted"})
	if _, e := h.Apply(old); e != nil {
		t.Fatal(e)
	}
	next, e := parseDocument(settingsText(t, old, map[string]any{"probe_url": probe.URL + "/candidate"}), h.workspace)
	if e != nil {
		t.Fatal(e)
	}
	project := func(d document) kernel.Config {
		c := h.runtimeConfig(d)
		if !clientegress.Supported {
			// Exercise the Windows switch projection without physical adapters.
			c.SetClientEgress(h.switchHooks(d))
		}
		return c
	}
	s, err := kernel.Start(project(h.doc))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(context.Background())
	ingress, err := s.NewTUNIngress()
	if err != nil {
		t.Fatal(err)
	}
	check := func(path string) {
		t.Helper()
		_, ok := ingress.HandleICMP(context.Background(), tunstack.ICMPEchoRequest{Source: netip.MustParseAddr("10.50.0.2"), Destination: netip.MustParseAddr("203.0.113.50"), TTL: 43})
		if !ok {
			t.Fatal("no proxy ICMP reply")
		}
		select {
		case got := <-paths:
			if got != path {
				t.Fatalf("ICMP probed %q; want %q", got, path)
			}
		default:
			t.Fatal("proxy ICMP did not reach the local probe")
		}
	}
	check("/accepted")
	// Like Host.applyContext, project and install before changing h.doc,
	// then restore the accepted document on a later listener rollback.
	if _, err := s.ApplyConfig(project(next)); err != nil {
		t.Fatal(err)
	}
	check("/candidate")
	if _, err := s.ApplyConfig(project(h.doc)); err != nil {
		t.Fatal(err)
	}
	check("/accepted")
}

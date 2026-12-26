package clientcore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPolicyStatusSeparatesProbeURLAndExpectation(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	k := settingsKernel(t)
	policy := func(name, path, expected string) map[string]any {
		return map[string]any{"name": name, "type": "url-test", "lazy": true, "members": []string{"p"}, "probe": map[string]any{"url": target.URL + path, "expected_status": expected}}
	}
	k["groups"] = []any{policy("ok", "/ok", "204"), policy("wrong-url", "/other", "204"), policy("wrong-status", "/ok", "200")}
	h, _ := startSettings(t, k, map[string]any{"probe_url": target.URL + "/ok"})
	for _, g := range h.server.CurrentConfig().Groups {
		if _, e := h.probe(context.Background(), true, g.Name, g.Probe.URL); e != nil {
			t.Fatal(e)
		}
	}
	// An unqualified node probe must not clear either of the two failures.
	if _, e := h.probe(context.Background(), false, "p", ""); e != nil {
		t.Fatal(e)
	}
	status := h.Status().(map[string]any)
	if status["nodes"].([]any)[0].(map[string]any)["probe_ms"].(*float64) == nil {
		t.Fatal("latest real node measurement missing")
	}
	groups := status["groups"].([]any)
	if len(groups) != 3 {
		t.Fatal("missing groups")
	}
	for _, row := range groups {
		g := row.(map[string]any)
		m := g["members"].([]any)[0].(map[string]any)
		ok := g["name"] == "ok"
		if m["available"] != ok || (m["probe_ms"].(*float64) != nil) != ok || (m["probe_error"] == "") != ok {
			t.Fatalf("other criteria replaced %v's health or measurement: %v", g["name"], m)
		}
	}
}

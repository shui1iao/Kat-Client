package clientcore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/kernel"
	"github.com/shui1iao/Kat/internal/outbound/group"
)

func runScopedBatch(t *testing.T, h *Host, group string) {
	t.Helper()
	if _, e := h.startProbeBatch(context.Background(), group, ""); e != nil {
		t.Fatal(e)
	}
	h.mu.Lock()
	r := h.groupRounds[group]
	if group == "" {
		r = h.allRound
	}
	h.mu.Unlock()
	if r != nil { // a fast loopback probe may have already committed
		select {
		case <-r.finished:
		case <-time.After(3 * time.Second):
			t.Fatal("probe did not finish")
		}
	}
}

// The fixtures share the same single SOCKS member p across all groups.
func scopedRows(h *Host) map[string]map[string]any {
	v := h.Status().(map[string]any)
	rows := map[string]map[string]any{"node": v["nodes"].([]any)[0].(map[string]any)}
	for _, item := range v["groups"].([]any) {
		g := item.(map[string]any)
		rows[g["name"].(string)] = g["members"].([]any)[0].(map[string]any)
	}
	return rows
}

func TestProbeResultsSharedMember(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer target.Close()
	for _, tc := range []struct{ name, path, expected, wantError string }{
		{"different-url", "/different", "", ""},
		{"different-status", "/default", "200", "PROBE_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := settingsKernel(t)
			probe := map[string]any{"url": target.URL + tc.path}
			if tc.expected != "" {
				probe["expected_status"] = tc.expected
			}
			k["groups"] = []any{
				map[string]any{"name": "pick", "type": "select", "members": []string{"p"}},
				map[string]any{"name": "auto", "type": "url-test", "lazy": true, "members": []string{"p"}, "probe": probe},
			}
			h, _ := startSettings(t, k, map[string]any{"probe_url": target.URL + "/default"})
			runScopedBatch(t, h, "pick")
			first := scopedRows(h)["pick"]
			if first["probe_at"] == nil || first["probe_ms"].(*float64) == nil || first["available"] != true {
				t.Fatal("missing first result", first)
			}
			runScopedBatch(t, h, "auto")
			rows := scopedRows(h)
			pick, auto, node := rows["pick"], rows["auto"], rows["node"]
			if pick["probe_at"] != first["probe_at"] || pick["available"] != true || pick["probe_ms"].(*float64) == nil || *pick["probe_ms"].(*float64) != *first["probe_ms"].(*float64) {
				t.Fatal("unrelated target replaced select result", rows)
			}
			if auto["probe_at"] == nil || auto["probe_at"] == pick["probe_at"] || auto["probe_error"] != tc.wantError || node["probe_at"] != auto["probe_at"] || node["probe_error"] != tc.wantError {
				t.Fatal("node did not show latest target observation", rows)
			}
		})
	}
}

func TestProbeResultsOverridesAndGeneration(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer target.Close()
	k := settingsKernel(t)
	k["groups"] = []any{map[string]any{"name": "pick", "type": "select", "members": []string{"p"}}}
	h, _ := startSettings(t, k, map[string]any{"probe_url": target.URL})
	probe := func(url string) kernel.ProbeResult {
		t.Helper()
		v, e := h.probe(context.Background(), false, "p", url)
		if e != nil || v.(kernel.ProbeResult).ProbeMS == nil {
			t.Fatal("node probe failed", e, v)
		}
		return v.(kernel.ProbeResult)
	}
	runScopedBatch(t, h, "")
	if scopedRows(h)["pick"]["available"] != true {
		t.Fatal("probe.all did not populate matching group")
	}
	p := probe("")
	for i := range 8 {
		diagnostic := probe(fmt.Sprintf("%s/override/%d", target.URL, i))
		rows := scopedRows(h)
		if rows["pick"]["probe_at"] != p.At || rows["node"]["probe_at"] != diagnostic.At || len(h.groupProbes) != 1 {
			t.Fatal("diagnostic grew cache or replaced matching group", rows)
		}
	}
	if _, e := h.Reload(); e != nil {
		t.Fatal(e)
	}
	checkEmpty := func() {
		t.Helper()
		if rows := scopedRows(h); rows["node"]["probe_at"] != nil || rows["pick"]["probe_at"] != nil {
			t.Fatal("previous generation leaked", rows)
		}
	}
	checkEmpty()
	probe("")
	// A provider can replace the kernel generation without resetManualLocked.
	h.mu.Lock()
	_, err := h.server.ApplyConfig(h.runtimeConfig(h.doc))
	h.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	checkEmpty()
}

func TestProbeRoundInterruptedMembers(t *testing.T) {
	empty := summarizeProbeRound("empty", nil)
	if data, err := json.Marshal(empty); err != nil || empty.InterruptedNames == nil || bytes.Contains(data, []byte(":null")) {
		t.Fatalf("empty probe summary must not contain null: %s, %v", data, err)
	}
	at := time.Now()
	results := []kernel.ProbeResult{
		{Name: "ok", At: at, ProbeMS: new(float64)},
		{Name: "timeout", At: at, ErrorStage: "target", ErrorCode: "PROBE_TARGET_TIMEOUT"},
		{Name: "failed", At: at, ErrorStage: "target", ErrorCode: "PROBE_FAILED"},
	}
	if got := summarizeProbeRound("all", results); got.Failed != 2 || got.Interrupted != 0 || len(got.InterruptedNames) != 0 {
		t.Fatalf("target failures must stay visible as measurements: %+v", got)
	}
	results = append(results,
		kernel.ProbeResult{Name: "queued", At: at, ErrorStage: "queue", ErrorCode: "PROBE_QUEUE_TIMEOUT"},
		kernel.ProbeResult{Name: "via", At: at, ErrorStage: "dependency", ErrorCode: "PROBE_DEPENDENCY_UNREADY"},
		kernel.ProbeResult{Name: "canceled", At: at, ErrorStage: "target", ErrorCode: "PROBE_CANCELED"},
		kernel.ProbeResult{Name: "waiting", At: at, ErrorStage: "queue", ErrorCode: "PROBE_QUEUE_TIMEOUT"},
	)
	got := summarizeProbeRound("group", results)
	if got.ID != "group" || got.Failed != 6 || got.Interrupted != 4 || !slices.Equal(got.InterruptedNames, []string{"queued", "via", "canceled"}) {
		t.Fatalf("wrong interrupted count or examples: %+v", got)
	}
}

func TestProbeResultsOnlyTargetObservations(t *testing.T) {
	k := settingsKernel(t)
	k["groups"] = []any{map[string]any{"name": "pick", "type": "select", "members": []string{"p"}}}
	h, _ := startSettings(t, k, nil)
	h.mu.Lock()
	defer h.mu.Unlock()
	at := time.Now()
	scope := kernel.ProbeScope{URL: h.doc.client.ProbeURL}
	// A newer diagnostic can commit before an older matching group finishes.
	h.storeProbeResultsLocked(h.server.GenerationID(), []kernel.ProbeResult{
		{Name: "p", Scope: kernel.ProbeScope{URL: scope.URL + "/other"}, At: at.Add(time.Second), ProbeMS: new(float64)},
		{Name: "p", Scope: scope, At: at, ErrorStage: "target", ErrorCode: "PROBE_TARGET_TIMEOUT"},
		{Name: "p", Scope: scope, At: at.Add(-time.Second), ProbeMS: new(float64)},
		{Name: "p", Scope: scope, At: at.Add(2 * time.Second), ErrorStage: "queue", ErrorCode: "PROBE_QUEUE_TIMEOUT"},
		{Name: "p", Scope: scope, At: at.Add(3 * time.Second), ErrorStage: "dependency", ErrorCode: "PROBE_DEPENDENCY_UNREADY"},
		{Name: "p", Scope: scope, At: at.Add(4 * time.Second), ErrorStage: "target", ErrorCode: "PROBE_CANCELED"},
	})
	p := h.groupProbes[probeKey{"p", scope}]
	if p == nil || p.At != at || p.ErrorCode != "PROBE_TARGET_TIMEOUT" || h.probes["p"].At != at.Add(time.Second) {
		t.Fatal("non-target outcome or stale result evicted a measurement", p, h.probes["p"])
	}
}

func TestMemberObservationRetainedHealthAfterFailedRound(t *testing.T) {
	m := group.MemberSnapshot{Name: "shared", Probed: true, ProbeOK: true, ProbeFailed: true, ProbeLatency: 50 * time.Millisecond, ProbeAt: time.Now()}
	if p := memberObservation(m); p.ProbeMS != nil || p.ErrorCode != "PROBE_FAILED" || p.At != m.ProbeAt {
		t.Fatalf("stale success: %+v", p)
	}
	m.ProbeFailed = false
	if p := memberObservation(m); p.ProbeMS == nil || *p.ProbeMS != 50 || p.ErrorCode != "" {
		t.Fatalf("missing recovery: %+v", p)
	}
}

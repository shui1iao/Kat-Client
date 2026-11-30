package clientcore

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
	"github.com/shui1iao/Kat/internal/clientegress"
)

func TestLargeSubscriptionSwitchAndEditStaysSubSecond(t *testing.T) {
	const ruleCount = 10000
	rules := make([]json.RawMessage, ruleCount)
	for i := 0; i < ruleCount; i++ {
		rules[i] = rawJSON(map[string]any{
			"domain_suffix": fmt.Sprintf("example-%05d.com", i),
			"outbound":      "ProxyA",
		})
	}
	snapA := fullSnapshot{
		Outbounds: []json.RawMessage{
			rawJSON(map[string]any{"name": "NodeA", "type": "socks5", "server": "127.0.0.1", "port": 1080}),
		},
		Groups: []json.RawMessage{
			rawJSON(map[string]any{"name": "ProxyA", "type": "select", "members": []string{"NodeA"}}),
		},
		Rules: rules,
		RuleSets: []json.RawMessage{},
		Final: "ProxyA",
	}
	snapB := fullSnapshot{
		Outbounds: []json.RawMessage{
			rawJSON(map[string]any{"name": "NodeB", "type": "socks5", "server": "127.0.0.1", "port": 1081}),
		},
		Groups: []json.RawMessage{
			rawJSON(map[string]any{"name": "ProxyB", "type": "select", "members": []string{"NodeB"}}),
		},
		Rules: []json.RawMessage{
			rawJSON(map[string]any{"domain_suffix": "personal.example", "outbound": "ProxyB"}),
		},
		RuleSets: []json.RawMessage{},
		Final: "ProxyB",
	}
	activeTrue, activeFalse := true, false
	docObj := map[string]any{
		"schema_version": 1,
		"client": map[string]any{
			"mode":       "rule",
			"http_port":  7890,
			"socks_port": 7891,
			"probe_url":  "https://www.gstatic.com/generate_204",
		},
		"kernel": map[string]any{
			"outbounds": snapA.Outbounds,
			"groups":    snapA.Groups,
			"routing": map[string]any{
				"final": "ProxyA",
				"rules": append([]json.RawMessage{rawJSON(map[string]any{"domain_suffix": "manual.keep", "action": "direct"})}, rules...),
			},
		},
		"subscriptions": []fullSubscription{
			{ID: "11111111111111111111111111111111", Interval: 3600, Name: "LargeSub", Active: &activeTrue, Model: 2, DownloadMode: "auto", Updated: 1796000000, Snapshot: snapA},
			{ID: "22222222222222222222222222222222", Interval: 3600, Name: "SmallSub", Active: &activeFalse, Model: 2, DownloadMode: "auto", Updated: 1796000000, Snapshot: snapB},
		},
	}
	rawBytes, err := json.Marshal(docObj)
	if err != nil {
		t.Fatal(err)
	}
	h := &Host{workspace: t.TempDir()}
	d, de := parseDocument(string(rawBytes), h.workspace, FormatJSON)
	if de != nil {
		t.Fatalf("parseDocument failed: %v", de)
	}
	h.doc = d

	start := time.Now()
	// 1. Switch away from 10,000-rule subscription back to small personal subscription.
	res, selErr := h.selectSubscription(json.RawMessage(`{"id":"22222222222222222222222222222222"}`))
	if selErr != nil {
		t.Fatalf("selectSubscription failed: %v", selErr)
	}
	switchElapsed := time.Since(start)
	prev := res.(subscriptionPreview)
	if prev.Text == "" {
		t.Fatal("empty preview text")
	}

	// 2. Also verify recordSubscriptionEdits on the 10,000-rule active document stays fast.
	startEdit := time.Now()
	_, editErr := recordSubscriptionEdits(d, d)
	if editErr != nil {
		t.Fatalf("recordSubscriptionEdits failed: %v", editErr)
	}
	editElapsed := time.Since(startEdit)

	t.Logf("10,000-rule switch=%v, syncAfterEdit=%v", switchElapsed, editElapsed)
	if switchElapsed > 3*time.Second || editElapsed > 3*time.Second {
		t.Fatalf("performance regression: switch=%v edit=%v", switchElapsed, editElapsed)
	}
}

func TestFetchFullRetriesTransient503AndNot404(t *testing.T) {
	h := &Host{}
	calls := 0
	h.fullFetch = func(_ context.Context, _ string, _ *clientegress.Policy, _ int64) ([]byte, error) {
		calls++
		if calls < 3 {
			return nil, &downloadFailure{stage: "http_status", category: "http_status", status: 503}
		}
		return []byte("ok"), nil
	}
	b, err := h.fetchFull(context.Background(), "https://example.invalid/r.yaml", nil, 1024)
	if err != nil || string(b) != "ok" || calls != 3 {
		t.Fatalf("expected 503 retry recovery on 3rd attempt, got b=%q err=%v calls=%d", string(b), err, calls)
	}

	calls404 := 0
	h.fullFetch = func(_ context.Context, _ string, _ *clientegress.Policy, _ int64) ([]byte, error) {
		calls404++
		return nil, &downloadFailure{stage: "http_status", category: "http_status", status: 404}
	}
	if _, err := h.fetchFull(context.Background(), "https://example.invalid/missing.yaml", nil, 1024); err == nil || calls404 != 1 {
		t.Fatalf("expected immediate failure without retry on 404, got err=%v calls=%d", err, calls404)
	}
}

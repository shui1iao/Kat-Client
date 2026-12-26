package clientcore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func auditSubscriptionPair(t *testing.T) (*Host, string, string) {
	t.Helper()
	h := fullHost(t)
	first := fullPreview(t, h, fullFixture, "")
	bAccept(t, h, first)
	second := fullPreview(t, h, strings.ReplaceAll(fullFixture, "pick", "other"), "")
	bAccept(t, h, second)
	return h, first.ID, second.ID
}

func auditSubscriptionChange(t *testing.T, h *Host, id string, params map[string]any) {
	t.Helper()
	params["id"], params["edit_only"] = id, true
	v, e := h.selectSubscription(rawJSON(params))
	if e != nil {
		t.Fatal(e)
	}
	p := v.(subscriptionPreview)
	bAccept(t, h, &p)
}

func TestSubscriptionNativeReplacementKeepsArray(t *testing.T) {
	h := fullHost(t)
	bAccept(t, h, fullPreview(t, h, fullFixture, ""))
	if _, e := h.Apply(initialDocument); e != nil {
		t.Fatal(e)
	}
	b, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{h.doc.text, string(b)} {
		if string(rawObject([]byte(text))["subscriptions"]) != "[]" {
			t.Fatal("missing array after native replacement")
		}
	}
	root, _ := sourceJSON(h.doc)
	root["subscriptions"] = rawJSON(nil)
	if _, e := h.Apply(string(rawJSON(root))); e != nil {
		t.Fatal(e)
	}
	if string(rawObject([]byte(h.doc.text))["subscriptions"]) != "[]" {
		t.Fatal("legacy null was written back")
	}
}

func TestSubscriptionInactiveEditWithoutSelection(t *testing.T) {
	h, a, b := auditSubscriptionPair(t)
	auditSubscriptionChange(t, h, a, map[string]any{"delete_id": a})
	auditSubscriptionChange(t, h, b, map[string]any{"name": "renamed"})
	s := bSubs(t, h)[0]
	if subActive(s) || s.Name != "renamed" || len(h.doc.config.Groups) != 0 || len(h.doc.config.Outbounds) != 0 {
		t.Fatal("metadata edit activated an inactive profile")
	}
}

func TestSubscriptionActivationRequiresVerifiedSnapshot(t *testing.T) {
	h, _, b := auditSubscriptionPair(t)
	s := bSubs(t, h)[1]
	if s.SnapshotFile == nil || h.resourceDir(s.SnapshotFile.Path) == "" {
		t.Fatal("expected private snapshot")
	}
	path := s.SnapshotFile.Path
	if err := os.Rename(path, path+".hold"); err != nil {
		t.Fatal(err)
	}
	before := h.doc.text
	for _, state := range []string{"missing", "modified"} {
		if state == "modified" {
			if err := os.WriteFile(path, []byte(`{"final":"direct"}`), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, e := h.selectSubscription(rawJSON(map[string]string{"id": b})); e == nil || h.doc.text != before || h.fullPending != nil || !subActive(bSubs(t, h)[0]) {
			t.Fatalf("%s snapshot did not preserve active profile", state)
		}
	}
}

func TestSubscriptionActivationRejectsReplacedResource(t *testing.T) {
	h := fullHost(t)
	bAccept(t, h, fullPreview(t, h, fullFixture, ""))
	fixture, _ := cacheFixture(t, h)
	p := fullPreview(t, h, fixture, "")
	bAccept(t, h, p)
	s := bSubs(t, h)[1]
	path := s.Resources["https://example.invalid/set"].Path
	if h.resourceDir(path) == "" || filepath.Base(path) != "set-0" {
		t.Fatal("expected private rule set")
	}
	v, e := h.selectSubscription(rawJSON(map[string]string{"id": p.ID}))
	if e != nil {
		t.Fatal(e)
	}
	q := v.(subscriptionPreview)
	// Syntactically valid replacement, but not the version that was approved.
	if err := os.WriteFile(path, []byte("payload: ['DOMAIN,replaced.invalid']\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before := h.doc.text
	if _, e := h.Apply(q.Text, q.Format); e == nil || h.doc.text != before {
		t.Fatal("committed replaced rule set")
	}
	if _, e := h.selectSubscription(rawJSON(map[string]string{"id": p.ID})); e == nil || h.doc.text != before {
		t.Fatal("previewed replaced rule set")
	}
}

func TestSubscriptionOverlayIndexTargetsAcceptedOccurrence(t *testing.T) {
	for _, b := range []string{"b.invalid", "a.invalid"} {
		t.Run(b, func(t *testing.T) {
			h := fullHost(t)
			p := fullPreview(t, h, strings.Replace(fullFixture, "DOMAIN,example.org,pick", "DOMAIN,a.invalid,pick\n  - DOMAIN,"+b+",pick", 1), "")
			bAccept(t, h, p)
			for _, i := range []int{1, 0} {
				auditSubscriptionChange(t, h, p.ID, map[string]any{"edit_rule": i, "rule_value": map[string]string{"domain": []string{"my-a.invalid", "my-b.invalid"}[i], "action": "direct"}})
			}
			if patches := bSubs(t, h)[0].Overlay.Rules; len(patches) != 2 || patches[0].Position != 1 || patches[1].Position != 0 {
				t.Fatal("edits conflated remote occurrences")
			}
			auditSubscriptionChange(t, h, p.ID, map[string]any{"edit_local_rule": 0, "rule_value": map[string]string{"domain": "again.invalid", "action": "direct"}})
			auditSubscriptionChange(t, h, p.ID, map[string]any{"toggle_rule": 0})
			if rules := h.doc.config.Routing.Rules; len(rules) != 1 || !strings.Contains(string(rawJSON(rules[0])), "my-a.invalid") {
				t.Fatal("toggle disabled wrong rule")
			}
			auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rule": 0})
			rules := h.doc.config.Routing.Rules
			if len(rules) != 2 || !strings.Contains(string(rawJSON(rules[0])), "my-a.invalid") || !strings.Contains(string(rawJSON(rules[1])), b) {
				t.Fatal("restore discarded the wrong change")
			}
		})
	}
}

func TestSubscriptionDisabledLocalRuleSurvivesEdit(t *testing.T) {
	for _, where := range []string{"top", "end"} {
		t.Run(where, func(t *testing.T) {
			h := fullHost(t)
			p := fullPreview(t, h, fullFixture, "")
			bAccept(t, h, p)
			auditSubscriptionChange(t, h, p.ID, map[string]any{"add_rule": map[string]string{"domain": "new.invalid", "action": "direct"}, "rule_position": where})
			auditSubscriptionChange(t, h, p.ID, map[string]any{"toggle_rule": 0})
			bEdit(t, h, func(root map[string]json.RawMessage) {
				client := rawObject(root["client"])
				client["mode"] = rawJSON("direct")
				root["client"] = rawJSON(client)
			})
			// Direct mode bypasses the saved rules; inspect the original routing
			// projection, then switch back and check the actual runtime order.
			if rows := bSubs(t, h)[0].Overlay.Rules; len(rows) != 1 || !rows[0].Disabled || len(rows[0].Original) != 0 || h.doc.ruleRouting == nil || len(h.doc.ruleRouting.Rules) != 1 || len(h.doc.config.Routing.Rules) != 0 {
				t.Fatal("disabled addition lost")
			}
			auditSubscriptionChange(t, h, p.ID, map[string]any{"toggle_rule": 0})
			bEdit(t, h, func(root map[string]json.RawMessage) {
				client := rawObject(root["client"])
				client["mode"] = rawJSON("rule")
				root["client"] = rawJSON(client)
			})
			at := 0
			if where == "end" {
				at = 1
			}
			if rules := h.doc.config.Routing.Rules; len(rules) != 2 || !strings.Contains(string(rawJSON(rules[at])), "new.invalid") {
				t.Fatal("wrong order after re-enabling")
			}
		})
	}
}

func TestSubscriptionIdenticalRetryAndExpiry(t *testing.T) {
	h, _, b := auditSubscriptionPair(t)
	preview := func() subscriptionPreview {
		v, e := h.selectSubscription(rawJSON(map[string]string{"id": b}))
		if e != nil {
			t.Fatal(e)
		}
		return v.(subscriptionPreview)
	}
	first := preview()
	if _, e := h.cancelSubscription(rawJSON(map[string]string{"token": first.Token})); e != nil {
		t.Fatal(e)
	}
	if _, e := h.Apply(first.Text, first.Format); e == nil || e.Code != "candidate_expired" {
		t.Fatal("canceled preview reusable")
	}
	expired := preview()
	h.mu.Lock()
	h.fullPending.Created = time.Now().Add(-time.Hour)
	h.mu.Unlock()
	if _, e := h.Apply(expired.Text, expired.Format); e == nil || e.Code != "candidate_expired" {
		t.Fatal("expired preview reusable")
	}
	fresh := preview()
	if first.Token == fresh.Token || first.Text != fresh.Text {
		t.Fatal("expected identical bytes and a new token")
	}
	if _, e := h.cancelSubscription(rawJSON(map[string]string{"token": first.Token})); e != nil {
		t.Fatal(e)
	}
	bAccept(t, h, &fresh)
	if !subActive(bSubs(t, h)[1]) {
		t.Fatal("identical retry not accepted")
	}
	if _, e := h.Apply(first.Text, first.Format); e == nil || e.Code != "candidate_expired" {
		t.Fatal("old preview resurrected after one-shot retry")
	}
}

func TestSubscriptionRejectsStaleKernelButAllowsManualNode(t *testing.T) {
	h := fullHost(t)
	p := fullPreview(t, h, fullFixture, "")
	bAccept(t, h, p)
	old, _ := sourceJSON(h.doc)
	bAccept(t, h, fullPreview(t, h, strings.Replace(fullFixture, "server: example.org", "server: updated.invalid", 1), p.ID))
	before := h.doc.text
	now, _ := sourceJSON(h.doc)
	now["kernel"] = old["kernel"]
	client := rawObject(now["client"])
	client["mode"] = rawJSON("direct")
	now["client"] = rawJSON(client)
	if _, e := h.Apply(string(rawJSON(now)), FormatJSON); e == nil || e.Code != "subscription_conflict" || h.doc.text != before {
		t.Fatal("old draft overwrote accepted subscription node")
	}
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		k["outbounds"] = rawJSON(append(rawArray(k, "outbounds"), json.RawMessage(`{"name":"manual","type":"socks5","server":"manual.invalid","port":1080}`)))
		root["kernel"] = rawJSON(k)
	})
	auditSubscriptionChange(t, h, p.ID, map[string]any{"delete_id": p.ID})
	if nodes := h.doc.config.Outbounds; len(nodes) != 1 || nodes[0].Name != "manual" {
		t.Fatal("manual node lost")
	}
}

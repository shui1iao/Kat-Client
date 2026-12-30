package clientcore

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

const captureABC = "rules: ['DOMAIN,a.invalid,DIRECT','DOMAIN,b.invalid,DIRECT','DOMAIN,c.invalid,DIRECT','MATCH,DIRECT']"

func restoreCapturedRule(t *testing.T, h *Host, id, name string) {
	t.Helper()
	patches := rv17subOwner(t, h.doc, id).Overlay.Rules
	for i, p := range patches {
		if sameJSON(p.Original, projectionRow(name)) {
			auditSubscriptionChange(t, h, id, map[string]any{"restore_rule": i})
			return
		}
	}
	t.Fatalf("missing patch for %s: %s", name, rawJSON(patches))
}

func TestSubscriptionCaptureSequentialDeletes(t *testing.T) {
	h := rv17subHost(t)
	p := fullPreview(t, h, captureABC, "")
	bAccept(t, h, p)
	for range 2 {
		rv17subApplyDraft(t, h, rv17subDraft(t, h, rv17subRows(h.doc)[1:], ""))
	}
	if patches := bSubs(t, h)[0].Overlay.Rules; len(patches) != 2 || !patches[0].Deleted || !patches[1].Deleted {
		t.Errorf("expected only two deletes: %s", rawJSON(patches))
	}
	restoreCapturedRule(t, h, p.ID, "b")
	checkProjectionOrder(t, h, "b", "c")
	restoreCapturedRule(t, h, p.ID, "a")
	checkProjectionOrder(t, h, "a", "b", "c")
}

func TestSubscriptionCaptureTopAdditionAndDelete(t *testing.T) {
	h := rv17subHost(t)
	p := fullPreview(t, h, "rules: ['DOMAIN,a.invalid,DIRECT','MATCH,DIRECT']", "")
	bAccept(t, h, p)
	local := projectionRow("local")
	auditSubscriptionChange(t, h, p.ID, map[string]any{"add_rule": local, "rule_position": "top"})
	checkProjectionOrder(t, h, "local", "a")
	rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{local}, ""))
	if patches := bSubs(t, h)[0].Overlay.Rules; len(patches) != 2 {
		t.Errorf("addition absorbed by deletion: %s", rawJSON(patches))
	}
	restoreCapturedRule(t, h, p.ID, "a")
	checkProjectionOrder(t, h, "local", "a")
	auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rule": 0})
	checkProjectionOrder(t, h, "a")
}

func TestSubscriptionCaptureHiddenEditAndMove(t *testing.T) {
	h := rv17subHost(t)
	p := fullPreview(t, h, captureABC, "")
	bAccept(t, h, p)
	manual, local := projectionRow("manual"), projectionRow("local")
	rv17subApplyDraft(t, h, rv17subDraft(t, h, slices.Insert(rv17subRows(h.doc), 1, manual), ""))
	auditSubscriptionChange(t, h, p.ID, map[string]any{"disable_remote_rule": 0})
	auditSubscriptionChange(t, h, p.ID, map[string]any{"add_rule": local, "rule_position": "top"})
	edited := rv17subRule("b.invalid", "reject")
	rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{local, manual, edited, projectionRow("c")}, ""))
	patches := bSubs(t, h)[0].Overlay.Rules
	if len(patches) != 3 || !slices.ContainsFunc(patches, func(p subscriptionRulePatch) bool {
		return sameJSON(p.Original, projectionRow("b")) && sameJSON(p.Value, edited) && p.Position == 1
	}) {
		t.Fatalf("expected a single edit of B alongside local and disabled rules: %s", rawJSON(patches))
	}
	rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{local, manual, projectionRow("c"), edited}, ""))
	bAccept(t, h, fullPreview(t, h, captureABC, p.ID))
	restoreCapturedRule(t, h, p.ID, "a")
	rv17subRequireRows(t, h.doc, local, projectionRow("a"), manual, projectionRow("c"), edited)
}

func TestSubscriptionCaptureInvalidFinal(t *testing.T) {
	const withGroup = `proxies: [{name: n, type: socks5, server: example.org, port: 1080}]
proxy-groups: [{name: G, type: select, proxies: [n, DIRECT]}]
rules: ['DOMAIN,a.invalid,DIRECT','MATCH,DIRECT']`
	const withoutGroup = "rules: ['DOMAIN,a.invalid,DIRECT','MATCH,DIRECT']"
	for _, op := range []string{"capture", "same", "other", "clear", "restore", "edit"} {
		t.Run(op, func(t *testing.T) {
			h := rv17subHost(t)
			p := fullPreview(t, h, withGroup, "")
			bAccept(t, h, p)
			target := p.ID
			if op == "other" {
				q := fullPreview(t, h, captureABC, "")
				bAccept(t, h, q)
				target = q.ID
				auditSubscriptionChange(t, h, target, map[string]any{"edit_rule": 0, "rule_value": map[string]string{"domain": "x.invalid", "outbound": "missing"}})
			}
			rv17subApplyDraft(t, h, rv17subDraft(t, h, nil, "G"))
			if op == "same" {
				auditSubscriptionChange(t, h, p.ID, map[string]any{"edit_rule": 0, "rule_value": map[string]string{"domain": "a.invalid", "outbound": "G"}})
			}
			bAccept(t, h, fullPreview(t, h, withoutGroup, p.ID))
			checkFallback := func() {
				t.Helper()
				o := rv17subOwner(t, h.doc, p.ID).Overlay
				if o.Final == nil || *o.Final != "G" || !slices.Contains(o.Invalid, "final") || h.doc.config.Routing.Final != "direct" {
					t.Fatalf("lost invalid Final: overlay=%s runtime=%q", rawJSON(o), h.doc.config.Routing.Final)
				}
			}
			checkFallback()
			want := "G"
			switch op {
			case "capture":
				rv17subApplyDraft(t, h, rv17subDraft(t, h, append(rv17subRows(h.doc), projectionRow("manual")), ""))
			case "same", "other":
				if !slices.Contains(rv17subOwner(t, h.doc, target).Overlay.Invalid, "rule:0") {
					t.Fatal("expected an invalid rule on target")
				}
				auditSubscriptionChange(t, h, target, map[string]any{"remove_invalid": "rule:0"})
				if len(rv17subOwner(t, h.doc, target).Overlay.Rules) != 0 {
					t.Fatal("target rule not cleared")
				}
			case "clear":
				auditSubscriptionChange(t, h, p.ID, map[string]any{"remove_invalid": "final"})
				want = "direct"
			case "restore":
				auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rules": true})
				want = "direct"
			case "edit":
				rv17subApplyDraft(t, h, rv17subDraft(t, h, nil, "reject"))
				want = "reject"
			}
			if want == "G" {
				checkFallback()
			} else if slices.Contains(rv17subOwner(t, h.doc, p.ID).Overlay.Invalid, "final") {
				t.Fatal("resolved Final is still marked invalid")
			}
			bAccept(t, h, fullPreview(t, h, withGroup, p.ID))
			if got := h.doc.config.Routing.Final; got != want {
				t.Fatalf("after G returned: got %q, want %q", got, want)
			}
		})
	}
}

func TestSubscriptionCaptureMatchOnlyReorder(t *testing.T) {
	h := rv17subHost(t)
	const match = "rules: ['MATCH,DIRECT']"
	p := fullPreview(t, h, match, "")
	bAccept(t, h, p)
	for _, pos := range []string{"top", "end"} {
		auditSubscriptionChange(t, h, p.ID, map[string]any{"add_rule": projectionRow(pos), "rule_position": pos})
	}
	rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{projectionRow("end"), projectionRow("top")}, ""))
	bAccept(t, h, fullPreview(t, h, match, p.ID))
	checkProjectionOrder(t, h, "end", "top")
	bAccept(t, h, fullPreview(t, h, captureABC, p.ID))
	checkProjectionOrder(t, h, "end", "a", "b", "c", "top")
}

func TestSubscriptionCaptureMissingMatch(t *testing.T) {
	h := rv17subHost(t)
	p := fullPreview(t, h, captureABC, "")
	bAccept(t, h, p)
	rv17subApplyDraft(t, h, rv17subDraft(t, h, nil, "reject"))
	bAccept(t, h, fullPreview(t, h, "rules: ['DOMAIN,a.invalid,DIRECT']", p.ID))
	if got := h.doc.config.Routing.Final; got != "direct" {
		t.Fatalf("missing MATCH took ownership of manual Final: %q", got)
	}
	rv17subApplyDraft(t, h, rv17subDraft(t, h, append(rv17subRows(h.doc), projectionRow("manual")), ""))
	o := rv17subOwner(t, h.doc, p.ID).Overlay
	if o.Final == nil || *o.Final != "reject" || !slices.Contains(o.Invalid, "final") {
		t.Fatalf("lost inactive Final: %s", rawJSON(o))
	}
	bAccept(t, h, fullPreview(t, h, captureABC, p.ID))
	if got := h.doc.config.Routing.Final; got != "reject" {
		t.Fatalf("lost override after MATCH returned: %q", got)
	}
	auditSubscriptionChange(t, h, p.ID, map[string]any{"delete_id": p.ID})
	if got := h.doc.config.Routing.Final; got != "direct" {
		t.Fatalf("lost manual Final: %q", got)
	}
}

func TestSubscriptionCaptureDuplicateFieldEdit(t *testing.T) {
	h := rv17subHost(t)
	const duplicate = "rules: ['DOMAIN,a.invalid,DIRECT','DOMAIN,a.invalid,DIRECT','MATCH,DIRECT']"
	p := fullPreview(t, h, duplicate, "")
	bAccept(t, h, p)
	edited, original := rv17subRule("a.invalid", "reject"), projectionRow("a")
	rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{edited, original}, ""))
	patches := rv17subOwner(t, h.doc, p.ID).Overlay.Rules
	if len(patches) != 1 || !sameJSON(patches[0].Original, original) || !sameJSON(patches[0].Value, edited) || patches[0].Position != 0 {
		t.Fatalf("field edit lost occurrence: %s", rawJSON(patches))
	}
	bAccept(t, h, fullPreview(t, h, duplicate, p.ID))
	rv17subRequireRows(t, h.doc, edited, original)
	restoreCapturedRule(t, h, p.ID, "a")
	rv17subRequireRows(t, h.doc, original, original)
}

func TestSubscriptionCaptureRejectStaleCleanup(t *testing.T) {
	h := rv17subHost(t)
	p := fullPreview(t, h, captureABC, "")
	bAccept(t, h, p)
	auditSubscriptionChange(t, h, p.ID, map[string]any{"disable_remote_rule": 1})
	rv17subApplyDraft(t, h, rv17subDraft(t, h, nil, "reject"))
	before := h.doc.text
	for _, entry := range []string{"rule:0", "rule:0-old", "final"} {
		if _, e := h.selectSubscription(rawJSON(map[string]any{"id": p.ID, "edit_only": true, "remove_invalid": entry})); e == nil || h.doc.text != before || h.fullPending != nil {
			t.Fatalf("cleanup of %s could discard a valid edit", entry)
		}
	}
}

func TestSubscriptionCaptureManualDuplicateStaysManual(t *testing.T) {
	h := rv17subHost(t)
	p := fullPreview(t, h, captureABC, "")
	bAccept(t, h, p)
	rv17subApplyDraft(t, h, rv17subDraft(t, h, append(rv17subRows(h.doc), projectionRow("a")), ""))
	for _, final := range []string{"", "reject"} {
		if final != "" {
			rv17subApplyDraft(t, h, rv17subDraft(t, h, nil, final))
		}
		if rows := rv17subOwner(t, h.doc, p.ID).Overlay.Rules; len(rows) != 0 {
			t.Fatalf("manual duplicate absorbed by subscription: %s", rawJSON(rows))
		}
	}
	if _, e := h.selectSubscription(rawJSON(map[string]string{"id": p.ID, "delete_id": p.ID})); e == nil || e.Code != "subscription_conflict" {
		t.Fatalf("ambiguous deletion: %v", e)
	}
}

func TestSubscriptionCaptureOfflineCleanupNeedsSnapshot(t *testing.T) {
	h := rv17subHost(t)
	bAccept(t, h, fullPreview(t, h, captureABC, ""))
	p := fullPreview(t, h, captureABC, "")
	bAccept(t, h, p)
	auditSubscriptionChange(t, h, p.ID, map[string]any{"edit_rule": 0, "rule_value": map[string]string{"domain": "a.invalid", "outbound": "gone"}})
	s := rv17subOwner(t, h.doc, p.ID)
	if s.SnapshotFile == nil || !slices.Contains(s.Overlay.Invalid, "rule:0") {
		t.Fatal("expected an inactive profile with one invalid edit")
	}
	if err := os.Rename(s.SnapshotFile.Path, s.SnapshotFile.Path+".hold"); err != nil {
		t.Fatal(err)
	}
	before := h.doc.text
	if _, e := h.selectSubscription(rawJSON(map[string]any{"id": p.ID, "edit_only": true, "remove_invalid": "rule:0"})); e == nil || e.Code != "subscription_conflict" || h.doc.text != before || h.fullPending != nil {
		t.Fatalf("missing snapshot must preserve edits: %v", e)
	}
}

package clientcore

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

const recoveryWithoutMatch = "rules: ['DOMAIN,a.invalid,DIRECT']"
const recoveryPlain = "rules: ['DOMAIN,a.invalid,DIRECT','MATCH,DIRECT']"
const recoveryWithGroup = `proxies: [{name: n, type: socks5, server: example.org, port: 1080}]
proxy-groups: [{name: G, type: select, proxies: [n, DIRECT]}]
rules: ['DOMAIN,a.invalid,DIRECT','MATCH,DIRECT']`

// 0.8.52 kept projecting an available override after MATCH disappeared. Start
// from an accepted refresh and put exactly those two old fields back on disk.
func TestSubscriptionRecoveryLegacyFinal(t *testing.T) {
	for _, op := range []string{"delete", "rename", "refresh", "save", "manual", "dormant"} {
		t.Run(op, func(t *testing.T) {
			h := rv17subHost(t)
			p := fullPreview(t, h, recoveryPlain, "")
			bAccept(t, h, p)
			rv17subApplyDraft(t, h, rv17subDraft(t, h, nil, "reject"))
			bAccept(t, h, fullPreview(t, h, recoveryWithoutMatch, p.ID))
			root := rv17subRoot(t, h.doc)
			subs := bSubs(t, h)
			if subs[0].Snapshot.Final != "" || subs[0].PriorFinal != "direct" || subs[0].Overlay.Final == nil || *subs[0].Overlay.Final != "reject" {
				t.Fatalf("bad seed: %s", rawJSON(subs))
			}
			if op != "dormant" {
				subs[0].Overlay.Invalid = nil
			}
			root["subscriptions"] = rawJSON(subs)
			k := rawObject(root["kernel"])
			r := rawObject(k["routing"])
			r["final"] = rawJSON("reject")
			k["routing"] = rawJSON(r)
			root["kernel"] = rawJSON(k)
			if err := h.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(h.path, rawJSON(root), 0600); err != nil {
				t.Fatal(err)
			}
			h = rv17subOpen(t, h.workspace)
			if h.doc.config.Routing.Final != "reject" {
				t.Fatal("open changed source")
			}
			want := "direct"
			switch op {
			case "rename":
				auditSubscriptionChange(t, h, p.ID, map[string]any{"name": "renamed"})
			case "refresh":
				bAccept(t, h, fullPreview(t, h, recoveryWithoutMatch, p.ID))
			case "save":
				rv17subApplyDraft(t, h, rv17subDraft(t, h, append(rv17subRows(h.doc), projectionRow("manual")), ""))
				h = reopenProjection(t, h)
			case "manual":
				bEdit(t, h, func(root map[string]json.RawMessage) {
					k := rawObject(root["kernel"])
					k["groups"] = json.RawMessage(`[{"name":"M","type":"select","members":["direct"]}]`)
					r := rawObject(k["routing"])
					r["final"] = rawJSON("M")
					k["routing"] = rawJSON(r)
					root["kernel"] = rawJSON(k)
				})
				want = "M"
			case "dormant":
				want = "reject" // new manual choice identical to an inactive override
			}
			if op == "refresh" || op == "rename" {
				if h.doc.config.Routing.Final != "direct" {
					t.Errorf("manual baseline replaced: %s", h.doc.config.Routing.Final)
				}
				bAccept(t, h, fullPreview(t, h, recoveryPlain, p.ID))
				if h.doc.config.Routing.Final != "reject" {
					t.Error("MATCH did not resume override")
				}
			}
			auditSubscriptionChange(t, h, p.ID, map[string]any{"delete_id": p.ID})
			if got := h.doc.config.Routing.Final; got != want {
				t.Fatalf("after deletion: %q, want %q", got, want)
			}
		})
	}
}

func TestSubscriptionRecoveryManualGroup(t *testing.T) {
	for _, op := range []string{"replacement", "addition", "final", "combined", "explicit", "edit"} {
		t.Run(op, func(t *testing.T) {
			h := rv17subHost(t)
			p := fullPreview(t, h, recoveryWithGroup, "")
			bAccept(t, h, p)
			exit := json.RawMessage(`{"domain":"x.invalid","outbound":"G"}`)
			if op == "addition" {
				auditSubscriptionChange(t, h, p.ID, map[string]any{"add_rule": exit, "rule_position": "top"})
			} else if op != "final" {
				auditSubscriptionChange(t, h, p.ID, map[string]any{"edit_rule": 0, "rule_value": exit})
			}
			wantFinal := "direct"
			if op == "final" || op == "combined" || op == "explicit" {
				rv17subApplyDraft(t, h, rv17subDraft(t, h, nil, "G"))
				wantFinal = "G"
			}
			bAccept(t, h, fullPreview(t, h, recoveryPlain, p.ID))
			if len(bSubs(t, h)[0].Overlay.Invalid) == 0 {
				t.Fatal("missing invalid seed")
			}
			rv17subRequireRows(t, h.doc, projectionRow("a"))
			want := []json.RawMessage{exit}
			switch op {
			case "addition":
				want = append(want, projectionRow("a"))
			case "final":
				want = []json.RawMessage{projectionRow("a")}
			case "combined":
				want = append([]json.RawMessage{projectionRow("manual")}, want...)
			case "explicit":
				wantFinal = "reject"
			case "edit":
				want = []json.RawMessage{rv17subRule("a.invalid", "reject")}
			}
			bEdit(t, h, func(root map[string]json.RawMessage) {
				k := rawObject(root["kernel"])
				k["groups"] = json.RawMessage(`[{"name":"G","type":"select","members":["direct"]}]`)
				r := rawObject(k["routing"])
				if op == "combined" {
					r["rules"] = rawJSON([]json.RawMessage{projectionRow("manual"), projectionRow("a")})
				}
				if op == "explicit" {
					r["final"] = rawJSON("reject")
				}
				if op == "edit" {
					r["rules"] = rawJSON(want)
				}
				k["routing"] = rawJSON(r)
				root["kernel"] = rawJSON(k)
			})
			h = reopenProjection(t, h)
			check := func() {
				t.Helper()
				if o := bSubs(t, h)[0].Overlay; len(o.Invalid) != 0 || h.doc.config.Routing.Final != wantFinal || !sameSnapshotRules(rv17subRows(h.doc), want) {
					t.Errorf("after recovery: %s, overlay=%s", rawJSON(h.doc.config.Routing), rawJSON(o))
				}
			}
			check()
			for _, key := range []string{"rule:0", "final"} {
				if _, e := h.selectSubscription(rawJSON(map[string]any{"id": p.ID, "edit_only": true, "remove_invalid": key})); e == nil || e.Code != "invalid_params" {
					t.Fatalf("stale cleanup of %s: %v", key, e)
				}
			}
			auditSubscriptionChange(t, h, p.ID, map[string]any{"name": "renamed"})
			check()
			bAccept(t, h, fullPreview(t, h, recoveryPlain, p.ID))
			check()
			auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rules": true})
			if h.doc.config.Routing.Final != "direct" {
				t.Error("restore lost original Final")
			}
			auditSubscriptionChange(t, h, p.ID, map[string]any{"delete_id": p.ID})
			if len(h.doc.config.Groups) != 1 || h.doc.config.Groups[0].Name != "G" {
				t.Fatal("manual group removed")
			}
			if op == "combined" {
				rv17subRequireRows(t, h.doc, projectionRow("manual"))
			} else {
				rv17subRequireRows(t, h.doc)
			}
		})
	}
}

func TestSubscriptionRecoveryManualDuplicate(t *testing.T) {
	for name, pos := range map[string]int{"adjacent": 1, "tail": 3} {
		t.Run(name, func(t *testing.T) {
			h := rv17subHost(t)
			p := fullPreview(t, h, captureABC, "")
			bAccept(t, h, p)
			rows := slices.Insert(rv17subRows(h.doc), pos, projectionRow("a"))
			rv17subApplyDraft(t, h, rv17subDraft(t, h, rows, ""))
			h = reopenProjection(t, h)
			before := h.doc.text
			withoutB := slices.DeleteFunc(slices.Clone(rows), func(r json.RawMessage) bool { return sameJSON(r, projectionRow("b")) })
			d := rv17subDraft(t, h, withoutB, "")
			if _, e := h.Apply(d.text, d.format); e == nil || e.Code != "subscription_conflict" || h.doc.text != before {
				t.Fatalf("ambiguous deletion admitted: err=%v overlay=%s", e, rawJSON(bSubs(t, h)[0].Overlay))
			}
			h = reopenProjection(t, h)
			rv17subRequireRows(t, h.doc, rows...)
			// Disambiguate the manual row, then delete, refresh and restore B normally.
			rows[pos] = projectionRow("manual")
			rv17subApplyDraft(t, h, rv17subDraft(t, h, rows, ""))
			withoutB = slices.DeleteFunc(slices.Clone(rows), func(r json.RawMessage) bool { return sameJSON(r, projectionRow("b")) })
			rv17subApplyDraft(t, h, rv17subDraft(t, h, withoutB, ""))
			bAccept(t, h, fullPreview(t, h, captureABC, p.ID))
			rv17subRequireRows(t, h.doc, withoutB...)
			restoreCapturedRule(t, h, p.ID, "b")
			rv17subRequireRows(t, h.doc, rows...)
			auditSubscriptionChange(t, h, p.ID, map[string]any{"delete_id": p.ID})
			rv17subRequireRows(t, h.doc, projectionRow("manual"))
		})
	}
}

func TestSubscriptionRecoveryFinalConfirmation(t *testing.T) {
	h := rv17subHost(t)
	p := fullPreview(t, h, recoveryWithGroup, "")
	bAccept(t, h, p)
	rv17subApplyDraft(t, h, rv17subDraft(t, h, nil, "G"))
	for _, tc := range []struct {
		text, change string
		confirm      bool
	}{
		{recoveryWithGroup, "G → G", false},
		{recoveryPlain, "G → direct", true},
		{recoveryPlain, "direct → direct", false},
		{recoveryWithGroup, "direct → G", true},
		{recoveryWithoutMatch, "G → direct", true},
	} {
		q := fullPreview(t, h, tc.text, p.ID)
		if q.NeedsConfirmation != tc.confirm || !slices.Contains(q.Changes, "MATCH："+tc.change) {
			t.Errorf("expected %s (%t), got %v (%t)", tc.change, tc.confirm, q.Changes, q.NeedsConfirmation)
		}
		bAccept(t, h, q)
	}
}

func TestSubscriptionRecoveryGroupReferences(t *testing.T) {
	const withG = `proxies: [{name: n, type: socks5, server: example.org, port: 1080}]
proxy-groups: [{name: X, type: select, proxies: [n, DIRECT]}, {name: G, type: select, proxies: [n, DIRECT]}]
rules: ['DOMAIN,a.invalid,DIRECT','MATCH,DIRECT']`
	const withoutG = `proxies: [{name: n, type: socks5, server: example.org, port: 1080}]
proxy-groups: [{name: X, type: select, proxies: [n, DIRECT]}]
rules: ['DOMAIN,a.invalid,DIRECT','MATCH,DIRECT']`
	for _, op := range []string{"group-only", "combined", "explicit", "selection"} {
		t.Run(op, func(t *testing.T) {
			h := rv17subHost(t)
			p := fullPreview(t, h, withG, "")
			bAccept(t, h, p)
			bEdit(t, h, func(root map[string]json.RawMessage) {
				k := rawObject(root["kernel"])
				groups := rawArray(k, "groups")
				x := rawObject(groups[0])
				x["members"] = rawJSON([]string{"n", "direct", "G"})
				groups[0] = rawJSON(x)
				k["groups"] = rawJSON(groups)
				root["kernel"] = rawJSON(k)
			})
			exit := json.RawMessage(`{"domain":"x.invalid","outbound":"G"}`)
			if op != "group-only" {
				auditSubscriptionChange(t, h, p.ID, map[string]any{"edit_rule": 0, "rule_value": exit})
				rv17subApplyDraft(t, h, rv17subDraft(t, h, nil, "G"))
			}
			bAccept(t, h, fullPreview(t, h, withoutG, p.ID))
			h = reopenProjection(t, h)
			if !slices.Contains(bSubs(t, h)[0].Overlay.Invalid, "group:X") || len(h.doc.config.Groups) != 1 {
				t.Fatal("missing group fallback")
			}
			root := rv17subRoot(t, h.doc)
			k := rawObject(root["kernel"])
			x := rawArray(k, "groups")[0]
			if op == "explicit" || op == "selection" {
				changed := rawObject(x)
				if op == "selection" {
					changed["selected"] = rawJSON("direct")
				} else {
					changed["members"] = rawJSON([]string{"direct"})
				}
				x = rawJSON(changed)
			}
			manual := json.RawMessage(`{"name":"G","type":"select","members":["direct"]}`)
			k["groups"] = rawJSON([]json.RawMessage{manual, x})
			root["kernel"] = rawJSON(k)
			before := h.doc.text
			_, e := h.Apply(string(rawJSON(root)), h.doc.format)
			if op == "explicit" {
				if e == nil || e.Code != "subscription_conflict" || h.doc.text != before {
					t.Fatalf("conflicting member edit admitted: %v", e)
				}
				if h = reopenProjection(t, h); h.doc.text != before {
					t.Fatal("conflict changed disk")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			h = reopenProjection(t, h)
			check := func() {
				t.Helper()
				o := bSubs(t, h)[0].Overlay
				groups := rawArray(rawObject(rv17subRoot(t, h.doc)["kernel"]), "groups")
				if len(o.Invalid) > 0 || o.Groups["X"]["members_add"] == nil || len(groups) != 2 || !sameJSON(groups[0], manual) || !sameJSON(rawObject(groups[1])["members"], rawJSON([]string{"n", "direct", "G"})) {
					t.Fatalf("incoherent recovery: groups=%s overlay=%s", rawJSON(groups), rawJSON(o))
				}
				if op == "selection" && !sameJSON(rawObject(groups[1])["selected"], rawJSON("direct")) {
					t.Fatal("concurrent group selection lost")
				}
				if op != "group-only" && (h.doc.config.Routing.Final != "G" || !sameSnapshotRules(rv17subRows(h.doc), []json.RawMessage{exit})) {
					t.Fatalf("routing not recovered: %s", rawJSON(h.doc.config.Routing))
				}
			}
			check()
			rv17subApplyDraft(t, h, rv17subDraft(t, h, nil, ""))
			check()
			auditSubscriptionChange(t, h, p.ID, map[string]any{"name": "renamed"})
			bAccept(t, h, fullPreview(t, h, withoutG, p.ID))
			check()
			auditSubscriptionChange(t, h, p.ID, map[string]any{"delete_id": p.ID})
			if len(h.doc.config.Groups) != 1 || h.doc.config.Groups[0].Name != "G" {
				t.Fatal("manual group lost")
			}
		})
	}
}

func TestSubscriptionRecoveryDuplicateRemoval(t *testing.T) {
	h := rv17subHost(t)
	p := fullPreview(t, h, captureABC, "")
	bAccept(t, h, p)
	original := rv17subRows(h.doc)
	rows := append(slices.Clone(original), projectionRow("a"))
	rv17subApplyDraft(t, h, rv17subDraft(t, h, rows, ""))
	h = reopenProjection(t, h)
	before := h.doc.text
	d := rv17subDraft(t, h, rows[1:], "")
	if _, e := h.Apply(d.text, d.format); e == nil || e.Code != "subscription_conflict" || h.doc.text != before {
		t.Fatalf("manual copy substituted for deleted original: err=%v overlay=%s", e, rawJSON(bSubs(t, h)[0].Overlay))
	}
	h = reopenProjection(t, h)
	rv17subRequireRows(t, h.doc, rows...)
	// Removing only the extra tail restores the original projection.
	rv17subApplyDraft(t, h, rv17subDraft(t, h, original, ""))
	bAccept(t, h, fullPreview(t, h, captureABC, p.ID))
	rv17subRequireRows(t, h.doc, original...)
	auditSubscriptionChange(t, h, p.ID, map[string]any{"delete_id": p.ID})
	rv17subRequireRows(t, h.doc)
}

func TestSubscriptionRecoveryDuplicateUndo(t *testing.T) {
	h := rv17subHost(t)
	p := fullPreview(t, h, captureABC, "")
	bAccept(t, h, p)
	original := rv17subRows(h.doc)
	rv17subApplyDraft(t, h, rv17subDraft(t, h, original, "reject")) // save explicit slots
	rows := append(slices.Clone(original), projectionRow("a"))
	rv17subApplyDraft(t, h, rv17subDraft(t, h, rows, ""))
	before := h.doc.text
	rv17subApplyDraft(t, h, rv17subDraft(t, h, original, ""))
	// The UI's undo is the exact pre-removal document. After another manual
	// insertion the saved absolute slots can be stale; removing the same
	// extra tail must still be safe without displacing any surviving row.
	if _, e := h.Apply(before, h.doc.format); e != nil {
		t.Fatal(e)
	}
	rv17subRequireRows(t, h.doc, rows...)
	withHead := slices.Insert(slices.Clone(rows), 0, projectionRow("manual"))
	rv17subApplyDraft(t, h, rv17subDraft(t, h, withHead, ""))
	rv17subApplyDraft(t, h, rv17subDraft(t, h, withHead[:len(withHead)-1], ""))
	bAccept(t, h, fullPreview(t, h, captureABC, p.ID))
	rv17subRequireRows(t, h.doc, withHead[:len(withHead)-1]...)
	auditSubscriptionChange(t, h, p.ID, map[string]any{"delete_id": p.ID})
	rv17subRequireRows(t, h.doc, projectionRow("manual"))
}

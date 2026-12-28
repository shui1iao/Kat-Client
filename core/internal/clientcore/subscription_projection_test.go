package clientcore

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/shui1iao/Kat/internal/route"
)

func TestSubscriptionRejectEmptyRefreshKeepMatchOnly(t *testing.T) {
	h := fullHost(t)
	p := fullPreview(t, h, "rules: ['DOMAIN,example.invalid,REJECT','MATCH,DIRECT']\n", "")
	bAccept(t, h, p)
	before := h.doc.text
	for _, body := range []string{"rules: null", "rules: []", "proxies: []\nproxy-groups: []\nrule-providers: {}"} {
		for _, strict := range []bool{false, true} {
			v, e := h.previewSubscription(context.Background(), rawJSON(map[string]any{"id": p.ID, "text": body, "full_only": strict}))
			if strict {
				if e == nil || e.Code != "subscription_format_unsupported" {
					t.Fatalf("empty refresh not rejected: %q", body)
				}
			} else if q, ok := v.(subscriptionPreview); e != nil || !ok || len(q.Issues) == 0 || q.Token != "" || q.Text != "" {
				t.Fatalf("empty preview produced a candidate: %q", body)
			}
			if h.fullPending != nil || h.doc.text != before || len(h.doc.config.Routing.Rules) != 1 {
				t.Fatal("empty refresh affected accepted rules")
			}
		}
	}
	const match = "rules: ['MATCH,DIRECT']\n"
	q := fullPreview(t, h, match, p.ID)
	if !q.NeedsConfirmation {
		t.Fatal("removing all explicit rules should require confirmation")
	}
	bAccept(t, h, q)
	if len(h.doc.config.Routing.Rules) != 0 || h.doc.config.Routing.Final != "direct" || fullPreview(t, h, match, p.ID).NeedsConfirmation {
		t.Fatal("stable MATCH-only subscription not supported")
	}
}

func TestSubscriptionSwitchDeleteRestoresManualFinal(t *testing.T) {
	h := fullHost(t)
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		k["routing"] = rawJSON(map[string]string{"final": "reject"})
		root["kernel"] = rawJSON(k)
	})
	p := fullPreview(t, h, "rules: ['MATCH,DIRECT']", "")
	bAccept(t, h, p)
	q := fullPreview(t, h, "rules: ['MATCH,REJECT']", "")
	bAccept(t, h, q)
	if h.doc.config.Routing.Final != "direct" {
		t.Fatal("inactive import changed live final")
	}
	for _, id := range []string{q.ID, p.ID, q.ID} {
		v, e := h.selectSubscription(rawJSON(map[string]string{"id": id}))
		if e != nil {
			t.Fatal(e)
		}
		s := v.(subscriptionPreview)
		bAccept(t, h, &s)
	}
	auditSubscriptionChange(t, h, q.ID, map[string]any{"delete_id": q.ID})
	if h.doc.config.Routing.Final != "reject" || subActive(bSubs(t, h)[0]) {
		t.Fatal("inactive profile final leaked into manual routing")
	}
}

func TestSubscriptionRefreshTakesCurrentUnownedFinal(t *testing.T) {
	h := fullHost(t)
	p := fullPreview(t, h, "rules: ['DOMAIN,foo.invalid,REJECT']", "")
	bAccept(t, h, p)
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		r := rawObject(k["routing"])
		r["final"] = rawJSON("reject")
		k["routing"] = rawJSON(r)
		root["kernel"] = rawJSON(k)
	})
	bAccept(t, h, fullPreview(t, h, "rules: ['MATCH,DIRECT']", p.ID))
	auditSubscriptionChange(t, h, p.ID, map[string]any{"delete_id": p.ID})
	if h.doc.config.Routing.Final != "reject" {
		t.Fatal("manual edit before first MATCH was lost")
	}
}

func TestSubscriptionTopRuleKeepsInterleavedManualOrder(t *testing.T) {
	h := fullHost(t)
	fixture := "rules: ['DOMAIN,a.invalid,REJECT','DOMAIN,b.invalid,REJECT']"
	p := fullPreview(t, h, fixture, "")
	bAccept(t, h, p)
	manual := func(domain string) json.RawMessage {
		return rawJSON(map[string]string{"domain": domain + ".invalid", "action": "direct"})
	}
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		r := rawObject(k["routing"])
		rows := rawArray(r, "rules")
		r["rules"] = rawJSON([]json.RawMessage{manual("head"), rows[0], manual("middle"), rows[1], manual("tail")})
		k["routing"] = rawJSON(r)
		root["kernel"] = rawJSON(k)
	})
	before := string(rawJSON(h.doc.config.Routing.Rules))
	check := func(top ...string) {
		t.Helper()
		rules := h.doc.config.Routing.Rules
		if len(rules) < len(top) || string(rawJSON(rules[len(top):])) != before {
			t.Fatalf("manual precedence changed: %s", rawJSON(rules))
		}
		for i, name := range top {
			if !strings.Contains(string(rawJSON(rules[i])), name+".invalid") {
				t.Fatalf("wrong top rule at %d", i)
			}
		}
	}
	change := func(params map[string]any) { auditSubscriptionChange(t, h, p.ID, params) }
	change(map[string]any{"add_rule": manual("first"), "rule_position": "top"})
	check("first")
	change(map[string]any{"toggle_rule": 0})
	check()
	bAccept(t, h, fullPreview(t, h, fixture, p.ID))
	change(map[string]any{"toggle_rule": 0})
	check("first")
	change(map[string]any{"add_rule": manual("second"), "rule_position": "top"})
	change(map[string]any{"restore_rule": 1})
	check("second")
	change(map[string]any{"edit_local_rule": 0, "rule_value": manual("edited"), "disable_edited": true})
	check()
	change(map[string]any{"toggle_rule": 0})
	check("edited")
	change(map[string]any{"restore_rules": true})
	check()
}

func checkProjectionDecision(t *testing.T, h *Host, host string, want route.Kind, ordinal int) {
	t.Helper()
	var opts route.Options
	if err := json.Unmarshal(rawJSON(h.doc.config.Routing), &opts); err != nil {
		t.Fatal(err)
	}
	if err := opts.Validate(); err != nil {
		t.Fatal(err)
	}
	e, err := route.NewEngine(opts, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	m := route.Metadata{Network: "tcp", Host: host, Port: 443}
	d, err := e.Decide(t.Context(), m, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	})
	if err != nil || d.Kind != want || d.Rule != ordinal {
		t.Errorf("%s decision=%v error=%v, want %s by rule %d: %s", host, d, err, want, ordinal, rawJSON(opts.Rules))
	}
}

func reopenProjection(t *testing.T, h *Host) *Host {
	t.Helper()
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := Open(h.workspace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { next.Close() })
	return next
}

func TestSubscriptionMixedHiddenTailRefresh(t *testing.T) {
	const initial = "rules: ['DOMAIN,a.invalid,REJECT','DOMAIN,old.private.invalid,DIRECT','MATCH,REJECT']"
	const grown = "rules: ['DOMAIN,a.invalid,REJECT','DOMAIN,old.private.invalid,DIRECT','DOMAIN,new.private.invalid,DIRECT','MATCH,REJECT']"
	h := fullHost(t)
	p := fullPreview(t, h, initial, "")
	bAccept(t, h, p)
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		r := rawObject(k["routing"])
		rows := rawArray(r, "rules")
		r["rules"] = rawJSON([]json.RawMessage{rows[0], json.RawMessage(`{"domain_suffix":"private.invalid","action":"reject"}`), rows[1]})
		k["routing"] = rawJSON(r)
		root["kernel"] = rawJSON(k)
	})
	check := func() {
		t.Helper()
		for _, host := range []string{"old.private.invalid", "new.private.invalid"} {
			checkProjectionDecision(t, h, host, route.Reject, 2)
		}
	}
	check()
	auditSubscriptionChange(t, h, p.ID, map[string]any{"disable_remote_rule": 1})
	check()
	q := fullPreview(t, h, grown, p.ID)
	if !q.NeedsConfirmation {
		t.Error("a hidden row masked a manual rule during refresh")
	}
	bAccept(t, h, q)
	check()
	h = reopenProjection(t, h)
	auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rule": 0})
	check()

	// The unpatched control keeps the existing ordinal fallback for a
	// shorter refresh followed by another expansion.
	const short = "rules: ['DOMAIN,a.invalid,REJECT','MATCH,REJECT']"
	bAccept(t, h, fullPreview(t, h, short, p.ID))
	check()
	bAccept(t, h, fullPreview(t, h, grown, p.ID))
	check()

	// A temporary removal makes the patch invalid but must not erase its
	// position if that exact rule returns before the user discards it.
	auditSubscriptionChange(t, h, p.ID, map[string]any{"disable_remote_rule": 1})
	bAccept(t, h, fullPreview(t, h, short, p.ID))
	if len(bSubs(t, h)[0].Overlay.Invalid) != 1 || len(h.doc.config.Routing.Rules) != 2 {
		t.Fatal("missing remote must stay invalid and invisible")
	}
	check()
	h = reopenProjection(t, h)
	bAccept(t, h, fullPreview(t, h, grown, p.ID))
	check()
	auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rules": true})
	check()
}

func TestSubscriptionMixedRefreshSlotOrder(t *testing.T) {
	const initial = "rules: ['DOMAIN,a.invalid,REJECT','DOMAIN,b.invalid,REJECT','DOMAIN,c.invalid,REJECT']"
	const grown = "rules: ['DOMAIN,a.invalid,REJECT','DOMAIN,b.invalid,REJECT','DOMAIN,c.invalid,REJECT','DOMAIN,d.invalid,REJECT']"
	const shrunk = "rules: ['DOMAIN,c.invalid,REJECT','DOMAIN,d.invalid,REJECT']"
	for _, tc := range []struct {
		name string
		hide []int
	}{
		{"visible", nil}, {"first", []int{0}}, {"middle", []int{1}}, {"tail", []int{2}}, {"all", []int{0, 1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := fullHost(t)
			p := fullPreview(t, h, initial, "")
			bAccept(t, h, p)
			bEdit(t, h, func(root map[string]json.RawMessage) {
				k := rawObject(root["kernel"])
				r := rawObject(k["routing"])
				rows := rawArray(r, "rules")
				r["rules"] = rawJSON([]json.RawMessage{projectionRow("head"), rows[0], projectionRow("left"), rows[1], projectionRow("right"), rows[2], projectionRow("tail")})
				k["routing"] = rawJSON(r)
				root["kernel"] = rawJSON(k)
			})
			change := func(v map[string]any) { auditSubscriptionChange(t, h, p.ID, v) }
			names := []string{"a", "b", "c"}
			hidden := map[string]bool{}
			for _, i := range tc.hide {
				change(map[string]any{"disable_remote_rule": i})
				hidden[names[i]] = true
			}
			check := func(order ...string) {
				t.Helper()
				var want []string
				for _, name := range order {
					if !hidden[name] {
						want = append(want, name)
					}
				}
				checkProjectionOrder(t, h, want...)
			}
			bAccept(t, h, fullPreview(t, h, grown, p.ID))
			check("head", "a", "left", "b", "right", "c", "d", "tail")
			// Removing two predecessors must not make a surviving remote rule
			// (including an edited/disabled one) take their earlier slots.
			bAccept(t, h, fullPreview(t, h, shrunk, p.ID))
			h = reopenProjection(t, h)
			check("head", "left", "right", "c", "d", "tail")
			change(map[string]any{"add_rule": projectionRow("extra"), "rule_position": "end"})
			check("head", "left", "right", "c", "d", "tail", "extra")
			change(map[string]any{"restore_rule": len(tc.hide)})
			for _, i := range tc.hide {
				change(map[string]any{"restore_rule": 0})
				delete(hidden, names[i])
				check("head", "left", "right", "c", "d", "tail")
			}
			bAccept(t, h, fullPreview(t, h, shrunk, p.ID))
			checkProjectionOrder(t, h, "head", "left", "right", "c", "d", "tail")
		})
	}
}

func TestSubscriptionMixedReturnAndRestore(t *testing.T) {
	const initial = "rules: ['DOMAIN,a.invalid,REJECT','DOMAIN,b.invalid,REJECT','DOMAIN,c.invalid,REJECT','DOMAIN,d.private.invalid,REJECT','DOMAIN,e.invalid,DIRECT','MATCH,REJECT']"
	const shrink = "rules: ['DOMAIN,d.private.invalid,REJECT','DOMAIN,e.invalid,DIRECT','MATCH,REJECT']"
	const returned = "rules: ['DOMAIN,c.invalid,REJECT','DOMAIN,d.private.invalid,REJECT','DOMAIN,e.invalid,DIRECT','MATCH,REJECT']"
	h := fullHost(t)
	p := fullPreview(t, h, initial, "")
	bAccept(t, h, p)
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		r := rawObject(k["routing"])
		rows := rawArray(r, "rules")
		manual := json.RawMessage(`{"domain_suffix":"private.invalid","action":"direct"}`)
		r["rules"] = rawJSON(slices.Insert(rows, 4, manual))
		k["routing"] = rawJSON(r)
		root["kernel"] = rawJSON(k)
	})
	check := func(ordinal int) {
		t.Helper()
		checkProjectionDecision(t, h, "d.private.invalid", route.Reject, ordinal)
		checkProjectionDecision(t, h, "other.private.invalid", route.Direct, ordinal+1)
	}
	check(4)
	auditSubscriptionChange(t, h, p.ID, map[string]any{"disable_remote_rule": 2})
	check(3)
	bAccept(t, h, fullPreview(t, h, shrink, p.ID))
	check(1)
	h = reopenProjection(t, h)
	bAccept(t, h, fullPreview(t, h, returned, p.ID))
	check(1)
	h = reopenProjection(t, h)
	auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rule": 0})
	check(2)
}

// Place one manual row at every boundary. For original row n, the number
// of preceding manual rows must stay n+1, including after its patch returns.
func TestSubscriptionMixedSubsetBoundaries(t *testing.T) {
	for n := 3; n <= 5; n++ {
		rows := make([]json.RawMessage, n)
		want := map[string]int{}
		for i := range rows {
			rows[i] = projectionRow(string(rune('a' + i)))
			want[string(rows[i])] = i + 1
		}
		for hidden := 1; hidden < 1<<n; hidden++ {
			s := fullSubscription{Model: 2, Snapshot: fullSnapshot{Rules: rows}}
			var subset []json.RawMessage
			for i, r := range rows {
				s.RulePositions = append(s.RulePositions, 2*i+1)
				if hidden&(1<<i) != 0 {
					remoteRulePatch(&s, i).Disabled = true
				} else {
					subset = append(subset, r)
				}
			}
			check := func(pr fullSnapshot) {
				t.Helper()
				for j, r := range pr.Rules {
					if gap, ok := want[string(r)]; ok && pr.Positions[j]-j != gap {
						t.Fatalf("n=%d hidden=%b row=%s gap=%d want=%d", n, hidden, r, pr.Positions[j]-j, gap)
					}
				}
			}
			// Also drop one unpatched predecessor permanently. Only rows
			// with an actual patch have evidence of identity while absent.
			expanded := []json.RawMessage{projectionRow("prefix")}
			for _, r := range rows {
				if len(subset) <= 1 || string(r) != string(subset[0]) {
					expanded = append(expanded, r)
				}
			}
			if len(subset) > 1 {
				subset = subset[1:]
			}
			expanded = append(expanded, projectionRow("suffix"))
			for _, rules := range [][]json.RawMessage{subset, expanded} {
				prior := effectiveSubscription(&s, nil)
				old := s
				s.Snapshot.Rules = rules
				check(refreshProjection(&old, &s, prior, nil, true))
			}
			for _, reverse := range []bool{false, true} {
				current := s
				current.Overlay.Rules = slices.Clone(s.Overlay.Rules)
				for len(current.Overlay.Rules) > 0 {
					j := 0
					if reverse {
						j = len(current.Overlay.Rules) - 1
					}
					current.removeLocalSlots(nil, j)
					current.Overlay.Rules = slices.Delete(current.Overlay.Rules, j, j+1)
					check(effectiveSubscription(&current, nil))
				}
				if got := effectiveSubscription(&current, nil).Rules; !sameSnapshotRules(got, expanded) {
					t.Fatalf("n=%d hidden=%b: incomplete restore %s", n, hidden, rawJSON(got))
				}
			}
		}
	}
}

// Both fixtures are persisted orders produced by previous clients. Read
// them directly: running an old projection through today's editor first
// would remove the exact position collision being tested.
func TestSubscriptionMixedLegacyTiedPatches(t *testing.T) {
	reject := json.RawMessage(`{"domain":"d.private.invalid","action":"reject"}`)
	manual := json.RawMessage(`{"domain_suffix":"private.invalid","action":"direct"}`)
	other := json.RawMessage(`{"domain":"a.invalid","action":"reject"}`)
	for _, tc := range []struct {
		name, body string
		rows       []json.RawMessage
		positions  []int
		patches    []subscriptionRulePatch
		ordinal    int
	}{
		{"remote-edit-and-end", "rules: ['DOMAIN,a.invalid,REJECT','DOMAIN,d.private.invalid,DIRECT','MATCH,REJECT']",
			[]json.RawMessage{other, reject, manual, projectionRow("local")}, []int{0, 1, 3},
			[]subscriptionRulePatch{{Original: projectionRow("d.private"), Value: reject, Position: 1}, {Value: projectionRow("local"), Position: 1}}, 2},
		// v0.3.15: edit the first remote, swap the source rows, edit the
		// new first remote, and return to the initial source order.
		{"two-remote-edits", "rules: ['DOMAIN,d.private.invalid,DIRECT','DOMAIN,a.invalid,DIRECT','MATCH,REJECT']",
			[]json.RawMessage{reject, manual, other}, []int{0, 2},
			[]subscriptionRulePatch{{Original: projectionRow("d.private"), Value: reject, Position: 0}, {Original: projectionRow("a"), Value: other, Position: 0}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := fullHost(t)
			p := fullPreview(t, h, tc.body, "")
			bAccept(t, h, p)
			root, _ := sourceJSON(h.doc)
			subs := bSubs(t, h)
			subs[0].RulePositions = tc.positions
			subs[0].Overlay.Rules = tc.patches
			root["subscriptions"] = rawJSON(subs)
			k := rawObject(root["kernel"])
			r := rawObject(k["routing"])
			r["rules"] = rawJSON(tc.rows)
			k["routing"] = rawJSON(r)
			root["kernel"] = rawJSON(k)
			h = openPriorProjection(t, h, root)
			check := func() {
				t.Helper()
				sub := bSubs(t, h)[0]
				if !sameJSON(rawJSON(h.doc.config.Routing.Rules), rawJSON(tc.rows)) || !slices.Equal(sub.RulePositions, tc.positions) || !sameJSON(rawJSON(sub.Overlay.Rules), rawJSON(tc.patches)) {
					t.Fatalf("accepted projection changed: rules=%s slots=%v patches=%s", rawJSON(h.doc.config.Routing.Rules), sub.RulePositions, rawJSON(sub.Overlay.Rules))
				}
				checkProjectionDecision(t, h, "d.private.invalid", route.Reject, tc.ordinal)
				checkProjectionDecision(t, h, "other.private.invalid", route.Direct, tc.ordinal+1)
			}
			check()
			q := fullPreview(t, h, tc.body, p.ID)
			if q.NeedsConfirmation {
				t.Fatal("unchanged source should preserve accepted rule order")
			}
			bAccept(t, h, q)
			check()
			h = reopenProjection(t, h)
			check()
			// Restoring the first patch must not put it behind the other
			// previously tied insertion or remote edit.
			auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rule": 0})
			checkProjectionDecision(t, h, "d.private.invalid", route.Direct, tc.ordinal)
			checkProjectionDecision(t, h, "other.private.invalid", route.Direct, tc.ordinal+1)
		})
	}
}

func TestSubscriptionMixedReturningEdit(t *testing.T) {
	const initial = "rules: ['DOMAIN,d.private.invalid,REJECT','DOMAIN,b.invalid,DIRECT','MATCH,REJECT']"
	const shrink = "rules: ['DOMAIN,d.private.invalid,REJECT','MATCH,REJECT']"
	const returned = "rules: ['DOMAIN,pre.invalid,REJECT','DOMAIN,d.private.invalid,REJECT','DOMAIN,b.invalid,DIRECT','MATCH,REJECT']"
	for _, source := range []string{"fresh", "legacy-tie"} {
		for _, order := range []string{"disabled-first", "edited-first", "all"} {
			t.Run(source+"/"+order, func(t *testing.T) {
				h := fullHost(t)
				p := fullPreview(t, h, initial, "")
				bAccept(t, h, p)
				bEdit(t, h, func(root map[string]json.RawMessage) {
					k := rawObject(root["kernel"])
					r := rawObject(k["routing"])
					r["rules"] = rawJSON(slices.Insert(rawArray(r, "rules"), 1, json.RawMessage(`{"domain_suffix":"private.invalid","action":"direct"}`)))
					k["routing"] = rawJSON(r)
					root["kernel"] = rawJSON(k)
				})
				change := func(v map[string]any) { auditSubscriptionChange(t, h, p.ID, v) }
				checkProjectionDecision(t, h, "d.private.invalid", route.Reject, 1)
				change(map[string]any{"disable_remote_rule": 0})
				change(map[string]any{"edit_rule": 1, "rule_value": json.RawMessage(`{"domain":"b.invalid","action":"reject"}`)})
				bAccept(t, h, fullPreview(t, h, shrink, p.ID))
				checkProjectionDecision(t, h, "d.private.invalid", route.Direct, 1)
				h = reopenProjection(t, h)
				bAccept(t, h, fullPreview(t, h, returned, p.ID))
				subs := bSubs(t, h)
				if patches := subs[0].Overlay.Rules; len(patches) != 2 || patches[0].Position != 1 || patches[1].Position != 2 || !slices.Equal(subs[0].RulePositions, []int{0, 1, 3}) {
					t.Fatalf("incorrect rebind: patches=%s slots=%v", rawJSON(patches), subs[0].RulePositions)
				}
				if source == "legacy-tie" {
					// The previous build persisted both edits at 1 with
					// exactly the same currently visible projection.
					root, _ := sourceJSON(h.doc)
					subs[0].Overlay.Rules[1].Position = 1
					root["subscriptions"] = rawJSON(subs)
					h = openPriorProjection(t, h, root)
				} else {
					h = reopenProjection(t, h)
				}
				q := fullPreview(t, h, returned, p.ID)
				if q.NeedsConfirmation {
					t.Fatal("unchanged refresh changed precedence")
				}
				bAccept(t, h, q)
				if got := bSubs(t, h)[0]; !sameJSON(rawJSON(got.Overlay.Rules), rawJSON(subs[0].Overlay.Rules)) || !slices.Equal(got.RulePositions, subs[0].RulePositions) {
					t.Fatal("unchanged refresh rewrote saved order")
				}
				checkProjectionDecision(t, h, "d.private.invalid", route.Direct, 2)
				checkProjectionDecision(t, h, "b.invalid", route.Reject, 3)
				switch order {
				case "disabled-first":
					change(map[string]any{"restore_rule": 0})
					h = reopenProjection(t, h)
					checkProjectionDecision(t, h, "d.private.invalid", route.Reject, 2)
					checkProjectionDecision(t, h, "b.invalid", route.Reject, 4)
					change(map[string]any{"restore_rule": 0})
				case "edited-first":
					change(map[string]any{"restore_rule": 1})
					h = reopenProjection(t, h)
					checkProjectionDecision(t, h, "d.private.invalid", route.Direct, 2)
					checkProjectionDecision(t, h, "b.invalid", route.Direct, 3)
					change(map[string]any{"restore_rule": 0})
				case "all":
					change(map[string]any{"restore_rules": true})
				}
				h = reopenProjection(t, h)
				checkProjectionDecision(t, h, "d.private.invalid", route.Reject, 2)
				checkProjectionDecision(t, h, "other.private.invalid", route.Direct, 3)
				checkProjectionDecision(t, h, "b.invalid", route.Direct, 4)
				if len(bSubs(t, h)[0].Overlay.Rules) != 0 {
					t.Fatal("not all patches restored")
				}
			})
		}
	}
}

// When the restored row becomes bare, its old neighbors can share the
// destination key with another edited row. Exercise both boundaries and
// every restore order without assuming a particular leftover patch index.
func TestSubscriptionMixedRestoreTiedGroups(t *testing.T) {
	rows := []json.RawMessage{projectionRow("a"), projectionRow("b"), projectionRow("c")}
	for _, keys := range [][]int{{0, 0, 1}, {1, 2, 2}, {0, 0, 0}, {2, 2, 2}} {
		s := fullSubscription{Model: 2, Snapshot: fullSnapshot{Rules: rows}, RulePositions: []int{0, 2, 4}}
		for i, r := range rows {
			s.Overlay.Rules = append(s.Overlay.Rules, subscriptionRulePatch{Original: r, Value: projectionRow(string(rune('x' + i))), Disabled: i != 1, Position: keys[i]})
		}
		var restore func(fullSubscription)
		restore = func(before fullSubscription) {
			for i := range before.Overlay.Rules {
				next := before
				next.Overlay.Rules = slices.Clone(before.Overlay.Rules)
				next.removeLocalSlots(nil, i)
				next.Overlay.Rules = slices.Delete(next.Overlay.Rules, i, i+1)
				got := effectiveSubscription(&next, nil)
				if !sameSnapshotRules(got.slotRules, rows) || !slices.Equal(next.RulePositions, s.RulePositions) {
					t.Fatalf("keys=%v restore=%d full=%s slots=%v", keys, i, rawJSON(got.slotRules), next.RulePositions)
				}
				restore(next)
			}
		}
		restore(s)
	}
}

func TestSubscriptionMixedRestoreBesideMissingSlot(t *testing.T) {
	const initial = "rules: ['DOMAIN,d.private.invalid,REJECT','DOMAIN,b.invalid,REJECT','DOMAIN,c.invalid,REJECT','MATCH,DIRECT']"
	h := fullHost(t)
	p := fullPreview(t, h, initial, "")
	bAccept(t, h, p)
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		r := rawObject(k["routing"])
		r["rules"] = rawJSON(slices.Insert(rawArray(r, "rules"), 1, json.RawMessage(`{"domain_suffix":"private.invalid","action":"direct"}`)))
		k["routing"] = rawJSON(r)
		root["kernel"] = rawJSON(k)
	})
	for _, n := range []int{0, 1} {
		auditSubscriptionChange(t, h, p.ID, map[string]any{"disable_remote_rule": n})
	}
	bAccept(t, h, fullPreview(t, h, "rules: ['DOMAIN,d.private.invalid,REJECT','MATCH,DIRECT']", p.ID))
	bAccept(t, h, fullPreview(t, h, "rules: ['DOMAIN,pre.invalid,REJECT','DOMAIN,d.private.invalid,REJECT','DOMAIN,post.invalid,REJECT','MATCH,DIRECT']", p.ID))
	h = reopenProjection(t, h)
	auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rule": 0})
	checkProjectionDecision(t, h, "d.private.invalid", route.Reject, 2)
	auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rule": 0})
	checkProjectionDecision(t, h, "d.private.invalid", route.Reject, 2)
}

func TestSubscriptionMixedPrefixAndLocalEnd(t *testing.T) {
	const initial = "rules: ['DOMAIN,a.invalid,REJECT','DOMAIN,b.invalid,REJECT','DOMAIN,c.private.invalid,REJECT']"
	const shrink = "rules: ['DOMAIN,c.private.invalid,REJECT']"
	const expanded = "rules: ['DOMAIN,pre.invalid,REJECT','DOMAIN,a.invalid,REJECT','DOMAIN,b.invalid,REJECT','DOMAIN,c.private.invalid,REJECT','DOMAIN,post.invalid,REJECT']"
	h := fullHost(t)
	p := fullPreview(t, h, initial, "")
	bAccept(t, h, p)
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		r := rawObject(k["routing"])
		manual := json.RawMessage(`{"domain_suffix":"private.invalid","action":"direct"}`)
		r["rules"] = rawJSON(append(rawArray(r, "rules"), manual))
		k["routing"] = rawJSON(r)
		root["kernel"] = rawJSON(k)
	})
	change := func(v map[string]any) { auditSubscriptionChange(t, h, p.ID, v) }
	change(map[string]any{"disable_remote_rule": 1})
	change(map[string]any{"add_rule": projectionRow("top"), "rule_position": "top"})
	change(map[string]any{"add_rule": projectionRow("end"), "rule_position": "end"})
	bAccept(t, h, fullPreview(t, h, shrink, p.ID))
	checkProjectionDecision(t, h, "c.private.invalid", route.Reject, 2)
	bAccept(t, h, fullPreview(t, h, expanded, p.ID))
	checkProjectionDecision(t, h, "c.private.invalid", route.Reject, 4)
	change(map[string]any{"restore_rule": 1})
	checkProjectionDecision(t, h, "c.private.invalid", route.Reject, 5)
	change(map[string]any{"restore_rules": true})
	checkProjectionDecision(t, h, "c.private.invalid", route.Reject, 4)
}

func TestSubscriptionMixedRestorePrecedence(t *testing.T) {
	const fixture = "rules: ['DOMAIN,private.example.invalid,REJECT','MATCH,REJECT']"
	for _, order := range []string{"local-first", "remote-first", "all"} {
		t.Run(order, func(t *testing.T) {
			h := fullHost(t)
			p := fullPreview(t, h, fixture, "")
			bAccept(t, h, p)
			bEdit(t, h, func(root map[string]json.RawMessage) {
				k := rawObject(root["kernel"])
				r := rawObject(k["routing"])
				manual := json.RawMessage(`{"domain_suffix":"example.invalid","action":"direct"}`)
				r["rules"] = rawJSON(append(rawArray(r, "rules"), manual))
				k["routing"] = rawJSON(r)
				root["kernel"] = rawJSON(k)
			})
			check := func(want route.Kind) {
				t.Helper()
				checkProjectionDecision(t, h, "private.example.invalid", want, 1)
			}
			before := rawJSON(h.doc.config.Routing.Rules)
			check(route.Reject)
			change := func(v map[string]any) { auditSubscriptionChange(t, h, p.ID, v) }
			change(map[string]any{"add_rule": projectionRow("extra"), "rule_position": "end"})
			change(map[string]any{"edit_rule": 0, "rule_value": h.doc.config.Routing.Rules[0], "disable_edited": true})
			check(route.Direct)
			if order != "local-first" {
				bAccept(t, h, fullPreview(t, h, fixture, p.ID))
				h = reopenProjection(t, h)
				check(route.Direct)
			}
			switch order {
			case "local-first":
				change(map[string]any{"restore_rule": 0})
				change(map[string]any{"restore_rule": 0})
			case "remote-first":
				change(map[string]any{"restore_rule": 1})
				check(route.Reject)
				bAccept(t, h, fullPreview(t, h, fixture, p.ID))
				change(map[string]any{"restore_rule": 0})
			case "all":
				change(map[string]any{"restore_rules": true})
			}
			h = reopenProjection(t, h)
			check(route.Reject)
			if after := rawJSON(h.doc.config.Routing.Rules); !sameJSON(before, after) || len(bSubs(t, h)[0].Overlay.Rules) != 0 {
				t.Fatalf("restoring both changes reordered rules: %s", after)
			}
		})
	}
}

func TestSubscriptionMixedHiddenSlots(t *testing.T) {
	h := fullHost(t)
	const fixture = "rules: ['DOMAIN,duplicate.invalid,REJECT','DOMAIN,duplicate.invalid,REJECT']"
	p := fullPreview(t, h, fixture, "")
	bAccept(t, h, p)
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		r := rawObject(k["routing"])
		rows := rawArray(r, "rules")
		r["rules"] = rawJSON([]json.RawMessage{projectionRow("head"), rows[0], projectionRow("middle"), rows[1], projectionRow("tail")})
		k["routing"] = rawJSON(r)
		root["kernel"] = rawJSON(k)
	})
	change := func(v map[string]any) { auditSubscriptionChange(t, h, p.ID, v) }
	change(map[string]any{"disable_remote_rule": 0})
	checkProjectionOrder(t, h, "head", "middle", "duplicate", "tail")
	change(map[string]any{"add_rule": projectionRow("top"), "rule_position": "top"})
	change(map[string]any{"add_rule": projectionRow("end"), "rule_position": "end"})
	change(map[string]any{"toggle_rule": 0})
	bAccept(t, h, fullPreview(t, h, fixture, p.ID))
	checkProjectionOrder(t, h, "head", "middle", "duplicate", "tail", "end")
	change(map[string]any{"restore_rule": 2})
	change(map[string]any{"toggle_rule": 1})
	checkProjectionOrder(t, h, "head", "duplicate", "middle", "duplicate", "tail")
	change(map[string]any{"restore_rules": true})
	checkProjectionOrder(t, h, "head", "duplicate", "middle", "duplicate", "tail")
}

func TestSubscriptionMixedLegacyDeletedSlot(t *testing.T) {
	h := fullHost(t)
	const fixture = "rules: ['DOMAIN,remote.invalid,REJECT']"
	p := fullPreview(t, h, fixture, "")
	bAccept(t, h, p)
	// Older documents did not always save positions for a hidden block.
	root, _ := sourceJSON(h.doc)
	subs := bSubs(t, h)
	subs[0].RulePositions = nil
	subs[0].Overlay.Rules = []subscriptionRulePatch{{Original: subs[0].Snapshot.Rules[0], Deleted: true}}
	root["subscriptions"] = rawJSON(subs)
	k := rawObject(root["kernel"])
	r := rawObject(k["routing"])
	r["rules"] = rawJSON([]json.RawMessage{projectionRow("manual")})
	k["routing"] = rawJSON(r)
	root["kernel"] = rawJSON(k)
	h = openPriorProjection(t, h, root)
	bAccept(t, h, fullPreview(t, h, fixture, p.ID))
	checkProjectionOrder(t, h, "manual")
	auditSubscriptionChange(t, h, p.ID, map[string]any{"add_rule": projectionRow("end"), "rule_position": "end"})
	checkProjectionOrder(t, h, "manual", "end")
	auditSubscriptionChange(t, h, p.ID, map[string]any{"restore_rule": 0})
	checkProjectionOrder(t, h, "manual", "remote", "end")
}

func TestSubscriptionSmartExplicitClear(t *testing.T) {
	const smart = `proxies: [{name: n, type: socks5, server: example.org, port: 1080}]
proxy-groups: [{name: Auto, type: smart, proxies: [n], fixed: n, priority: {n: 1.5}, url: 'http://127.0.0.1:9/', smart: {scope: group}}]
rules: ['MATCH,Auto']`
	h := fullHost(t)
	without := strings.Replace(smart, "fixed: n, priority: {n: 1.5}, ", "", 1)
	p := fullPreview(t, h, without, "")
	bAccept(t, h, p)
	auditSubscriptionChange(t, h, p.ID, map[string]any{"name": "no override"})
	bAccept(t, h, fullPreview(t, h, smart, p.ID))
	if g := h.doc.config.Groups[0]; g.Fixed != "n" || g.Priority["n"] != 1.5 {
		t.Fatal("remote defaults not applied")
	}
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		gs := rawArray(k, "groups")
		g := rawObject(gs[0])
		delete(g, "fixed")
		delete(g, "priority")
		gs[0] = rawJSON(g)
		k["groups"] = rawJSON(gs)
		root["kernel"] = rawJSON(k)
	})
	check := func() {
		t.Helper()
		if g := h.doc.config.Groups[0]; g.Fixed != "" || len(g.Priority) > 0 {
			t.Fatalf("cleared preferences reappeared: fixed=%q priority=%v", g.Fixed, g.Priority)
		}
	}
	check()
	bAccept(t, h, fullPreview(t, h, smart, p.ID))
	check()
	bAccept(t, h, fullPreview(t, h, without, p.ID))
	auditSubscriptionChange(t, h, p.ID, map[string]any{"name": "renamed"})
	bAccept(t, h, fullPreview(t, h, smart, p.ID))
	check()
	g := rawObject(bSubs(t, h)[0].Snapshot.Groups[0])
	if g["fixed"] == nil || g["priority"] == nil {
		t.Fatal("local clear changed immutable remote snapshot")
	}
}

func TestSubscriptionRefreshRejectsReplacedRuleSet(t *testing.T) {
	for _, active := range []bool{true, false} {
		h := fullHost(t)
		if !active {
			bAccept(t, h, fullPreview(t, h, "rules: ['MATCH,DIRECT']", ""))
		}
		p := fullPreview(t, h, fullFixture, "")
		bAccept(t, h, p)
		before := h.doc.text
		fixture, _ := cacheFixture(t, h)
		if !active {
			// A URL-keyed cache alone cannot prove the contents of both files.
			fixture = strings.Replace(fixture, "rules:\n", "  second: {type: http, behavior: classical, format: yaml, url: https://example.invalid/set}\nrules:\n", 1)
		}
		q := fullPreview(t, h, fixture, p.ID)
		if h.fullPending.Dir == "" {
			t.Fatal("expected newly staged version")
		}
		path := filepath.Join(h.fullPending.Dir, "set-0")
		if err := os.WriteFile(path, []byte("payload: ['DOMAIN,v1.invalid']\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, e := h.Apply(q.Text, q.Format); e == nil || e.Detail == nil || e.Detail.Stage != "cache_verify" || e.Detail.Ordinal != 1 || h.doc.text != before {
			t.Fatalf("replaced valid rule set accepted (active=%t)", active)
		}
		if b, err := os.ReadFile(h.path); err != nil || string(b) != before {
			t.Fatal("rejected candidate changed disk")
		}
	}
}

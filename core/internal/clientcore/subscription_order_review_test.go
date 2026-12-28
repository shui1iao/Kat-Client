package clientcore

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/shui1iao/Kat/internal/clientegress"
	"github.com/shui1iao/Kat/internal/route"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// 同一测试二进制中的独立进程提供硬超时。
// 同步文件操作、Host.Close 和 YAML 合并均没有可用的取消参数。
// 子进程仍然直接执行本包的生产代码，超时不会遗留持锁的测试协程。
func rv17subRun(t *testing.T, body func(*testing.T)) {
	t.Helper()

	const key = "KAT_V17_SUB_TEST_CHILD"
	if os.Getenv(key) == t.Name() {
		body(t)
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("PRECOND cannot locate test executable: %v", err)
	}

	limit := 30 * time.Second
	if deadline, ok := t.Deadline(); ok {
		limit = min(limit, time.Until(deadline)-time.Second)
	}
	if limit < time.Second {
		t.Fatal("PRECOND insufficient remaining test budget")
	}

	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()

	cmd := exec.CommandContext(ctx, exe,
		"-test.run=^"+t.Name()+"$",
		"-test.count=1",
		"-test.v=true",
	)
	cmd.Env = append(os.Environ(), key+"="+t.Name(), "TMPDIR="+t.TempDir())
	cmd.WaitDelay = time.Second

	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("%s exceeded %s, output=%s", t.Name(), limit, output)
	}

	log := string(output)
	if err != nil {
		if cmd.ProcessState == nil {
			t.Fatalf("PRECOND cannot start isolated test: %v", err)
		}
		t.Fatalf("%s exited with %v\n%s", t.Name(), err, log)
	}
	if strings.Contains(log, "--- SKIP: "+t.Name()+" ") {
		t.Fatalf("PRECOND isolated test skipped\n%s", log)
	}
	if !strings.Contains(log, "--- PASS: "+t.Name()+" ") {
		t.Fatalf("PRECOND isolated test did not execute: %s", log)
	}
	t.Log(strings.TrimSpace(log))
}

func rv17subOpen(t *testing.T, dir string) *Host {
	t.Helper()
	h, err := Open(dir)
	if err != nil {
		t.Fatalf("PRECOND Open failed: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })

	// 未明确设置资源响应的测试禁止任何真实下载。
	h.fullFetch = func(context.Context, string, *clientegress.Policy, int64) ([]byte, error) {
		return nil, dl("connect", "connect_failed")
	}
	return h
}

func rv17subHost(t *testing.T) *Host {
	t.Helper()
	h := rv17subOpen(t, t.TempDir())
	if h.doc.format != FormatJSON || h.server != nil {
		t.Fatal("PRECOND expected a stopped host with a JSON document")
	}
	return h
}

func rv17subRoot(t *testing.T, d document) map[string]json.RawMessage {
	t.Helper()
	root, err := sourceJSON(d)
	if err != nil || root == nil {
		t.Fatalf("PRECOND sourceJSON failed: %v", err)
	}
	return root
}

func rv17subOwner(t *testing.T, d document, id string) fullSubscription {
	t.Helper()
	subs, err := subscriptionsOf(rv17subRoot(t, d))
	if err != nil {
		t.Fatalf("PRECOND invalid subscription ownership: %v", err)
	}
	for _, s := range subs {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("PRECOND subscription %q is missing", id)
	return fullSubscription{}
}

func rv17subParse(t *testing.T, h *Host, p subscriptionPreview) document {
	t.Helper()
	d, e := parseDocument(p.Text, h.workspace, p.Format)
	if e != nil {
		t.Fatalf("PRECOND candidate cannot be parsed: %v", e)
	}
	return d
}

func rv17subPreview(t *testing.T, h *Host, text, id string) subscriptionPreview {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	raw := rawJSON(map[string]any{
		"text":      text,
		"id":        id,
		"full_only": true,
	})
	v, e := h.previewSubscription(ctx, raw)
	if e != nil {
		t.Fatalf("PRECOND preview failed: %v detail=%+v", e, e.Detail)
	}
	p, ok := v.(subscriptionPreview)
	if !ok || p.Kind != "full" || p.Token == "" || p.Text == "" || p.ID == "" {
		t.Fatalf("PRECOND no usable full candidate: type=%T issues=%v", v, p.Issues)
	}
	if id != "" && p.ID != id {
		t.Fatalf("PRECOND preview ID=%q want=%q", p.ID, id)
	}
	rv17subParse(t, h, p)
	return p
}

func rv17subSelect(t *testing.T, h *Host, id string, op map[string]any) subscriptionPreview {
	t.Helper()
	params := map[string]any{"id": id}
	if op != nil {
		params["edit_only"] = true
		for k, v := range op {
			params[k] = v
		}
	}
	v, e := h.selectSubscription(rawJSON(params))
	if e != nil {
		t.Fatalf("PRECOND select failed: op=%v error=%v", op, e)
	}
	p, ok := v.(subscriptionPreview)
	if !ok || p.Token == "" || p.Text == "" || p.ID != id {
		t.Fatalf("PRECOND select returned no usable candidate: type=%T", v)
	}
	rv17subParse(t, h, p)
	return p
}

func rv17subAccept(t *testing.T, h *Host, p subscriptionPreview) {
	t.Helper()
	if _, e := h.Apply(p.Text, p.Format); e != nil {
		t.Fatalf("PRECOND Apply failed: %v detail=%+v", e, e.Detail)
	}
}

func rv17subRule(domain, action string) json.RawMessage {
	return rawJSON(map[string]string{"domain": domain, "action": action})
}

func rv17subManual() json.RawMessage {
	return json.RawMessage(`{"domain_suffix":"example.com","action":"reject"}`)
}

func rv17subRows(d document) []json.RawMessage {
	if d.config.Routing == nil {
		return nil
	}
	return rawArrayMust(rawJSON(d.config.Routing), "rules")
}

func rv17subRequireRows(t *testing.T, d document, want ...json.RawMessage) {
	t.Helper()
	got := rv17subRows(d)
	if !sameSnapshotRules(got, want) {
		t.Fatalf("PRECOND rules=%s want=%s", rawJSON(got), rawJSON(want))
	}
}

func rv17subDraft(t *testing.T, h *Host, rows []json.RawMessage, final string) document {
	t.Helper()
	root := rv17subRoot(t, h.doc)
	k := rawObject(root["kernel"])
	if k == nil {
		t.Fatal("PRECOND missing kernel object")
	}
	r := rawObject(k["routing"])
	if r == nil {
		r = map[string]json.RawMessage{}
	}
	if rows != nil {
		r["rules"] = rawJSON(rows)
	}
	if final != "" {
		r["final"] = rawJSON(final)
	}
	k["routing"] = rawJSON(r)
	root["kernel"] = rawJSON(k)

	text, err := renderSubscriptionSource(h.doc, root)
	if err != nil {
		t.Fatalf("PRECOND cannot render editor draft: %v", err)
	}
	d, e := parseDocument(text, h.workspace, h.doc.format)
	if e != nil {
		t.Fatalf("PRECOND invalid editor draft: %v", e)
	}
	return d
}

func rv17subApplyDraft(t *testing.T, h *Host, draft document) {
	t.Helper()
	if _, e := h.Apply(draft.text, draft.format); e != nil {
		t.Fatalf("PRECOND editor Apply failed: %v", e)
	}
}

func rv17subSeedManual(t *testing.T, h *Host) {
	t.Helper()
	d := rv17subDraft(t, h, []json.RawMessage{rv17subManual()}, "direct")
	rv17subApplyDraft(t, h, d)
	rv17subRequireRows(t, h.doc, rv17subManual())
}

func rv17subDecision(t *testing.T, d document) (route.Kind, int) {
	t.Helper()
	var opts route.Options
	if d.config.Routing == nil || json.Unmarshal(rawJSON(d.config.Routing), &opts) != nil {
		t.Fatal("PRECOND cannot decode route options")
	}
	if err := opts.Validate(); err != nil {
		t.Fatalf("PRECOND route validation failed: %v", err)
	}
	engine, err := route.NewEngine(opts, nil, nil)
	if err != nil {
		t.Fatalf("PRECOND route engine unavailable: %v", err)
	}
	defer engine.Close()

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	m := route.Metadata{Network: "tcp", Host: "x.example.com", Port: 443}
	decision, err := engine.Decide(ctx, m, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	})
	if err != nil {
		t.Fatalf("PRECOND route decision failed: %v", err)
	}
	return decision.Kind, decision.Rule
}

func rv17subRequireReject(t *testing.T, d document, ordinal int) {
	t.Helper()
	kind, n := rv17subDecision(t, d)
	if kind != route.Reject || n != ordinal {
		t.Fatalf("PRECOND decision=%v rule=%d want reject by rule %d", kind, n, ordinal)
	}
}

func rv17subCheckOrder(t *testing.T, d document, ordinal int, want ...json.RawMessage) {
	t.Helper()
	got := rv17subRows(d)
	if !sameSnapshotRules(got, want) {
		t.Errorf("rules=%s want=%s", rawJSON(got), rawJSON(want))
	}
	if d.config.Routing == nil {
		return
	}
	kind, n := rv17subDecision(t, d)
	if kind != route.Reject || n != ordinal {
		t.Errorf("x.example.com decision=%v rule=%d want reject by rule %d",
			kind, n, ordinal)
	}
}

func TestReturningPatchedRule(t *testing.T) {
	rv17subRun(t, func(t *testing.T) {
		h := rv17subHost(t)
		rv17subSeedManual(t, h)

		const both = "rules: ['DOMAIN,x.example.com,REJECT','DOMAIN,b.invalid,DIRECT','MATCH,DIRECT']\n"
		const onlyB = "rules: ['DOMAIN,b.invalid,DIRECT','MATCH,DIRECT']\n"

		m := rv17subManual()
		a := rv17subRule("x.example.com", "reject")
		edited := rv17subRule("x.example.com", "direct")
		b := rv17subRule("b.invalid", "direct")

		p := rv17subPreview(t, h, both, "")
		rv17subAccept(t, h, p)
		rv17subRequireRows(t, h.doc, m, a, b)

		edit := rv17subSelect(t, h, p.ID, map[string]any{
			"edit_rule":  0,
			"rule_value": edited,
		})
		rv17subAccept(t, h, edit)
		rv17subRequireRows(t, h.doc, m, edited, b)
		rv17subRequireReject(t, h.doc, 1)

		s := rv17subOwner(t, h.doc, p.ID)
		if !subActive(s) || len(s.RulePositions) != 0 ||
			len(s.Overlay.Rules) != 1 ||
			!sameJSON(s.Overlay.Rules[0].Original, a) ||
			!sameJSON(s.Overlay.Rules[0].Value, edited) {
			t.Fatalf("PRECOND expected an implicit edited block, slots=%v overlay=%s",
				s.RulePositions, rawJSON(s.Overlay))
		}

		shrink := rv17subPreview(t, h, onlyB, p.ID)
		shrunk := rv17subParse(t, h, shrink)
		rv17subRequireRows(t, shrunk, m, b)
		rv17subAccept(t, h, shrink)
		rv17subRequireRows(t, h.doc, m, b)

		missing := rv17subOwner(t, h.doc, p.ID)
		if len(missing.Overlay.Rules) != 1 ||
			!slices.Contains(missing.Overlay.Invalid, "rule:0") {
			t.Fatalf("PRECOND missing remote patch not retained: %s", rawJSON(missing.Overlay))
		}

		back := rv17subPreview(t, h, both, p.ID)
		candidate := rv17subParse(t, h, back)
		restored := rv17subOwner(t, candidate, p.ID)
		t.Logf("missing slots=%v restored slots=%v", missing.RulePositions, restored.RulePositions)
		rv17subCheckOrder(t, candidate, 1, m, edited, b)
	})
}

func TestDisabledRuleManualInsert(t *testing.T) {
	rv17subRun(t, func(t *testing.T) {
		h := rv17subHost(t)
		rv17subSeedManual(t, h)

		m := rv17subManual()
		a := rv17subRule("x.example.com", "direct")
		n := rv17subRule("unrelated.invalid", "direct")

		p := rv17subPreview(t, h, "rules: ['DOMAIN,x.example.com,DIRECT','MATCH,DIRECT']", "")
		rv17subAccept(t, h, p)
		rv17subRequireRows(t, h.doc, m, a)
		rv17subRequireReject(t, h.doc, 1)

		hide := rv17subSelect(t, h, p.ID, map[string]any{"disable_remote_rule": 0})
		rv17subAccept(t, h, hide)
		rv17subRequireRows(t, h.doc, m)

		s := rv17subOwner(t, h.doc, p.ID)
		if !slices.Equal(s.RulePositions, []int{1}) ||
			len(s.Overlay.Rules) != 1 || !s.Overlay.Rules[0].Disabled ||
			!sameJSON(s.Overlay.Rules[0].Original, a) {
			t.Fatalf("PRECOND disabled state slots=%v patches=%s",
				s.RulePositions, rawJSON(s.Overlay.Rules))
		}

		draft := rv17subDraft(t, h, []json.RawMessage{n, m}, "")
		recorded, err := recordSubscriptionEdits(h.doc, draft)
		if err != nil {
			t.Fatalf("PRECOND recordSubscriptionEdits failed: %v", err)
		}
		saved, e := parseDocument(recorded, h.workspace, draft.format)
		if e != nil {
			t.Fatalf("PRECOND recorded edit failed validation: %v", e)
		}
		rv17subRequireRows(t, saved, n, m)

		// 让宿主按正常编辑入口接纳原始草稿，避免重复应用已记录的差异。
		rv17subApplyDraft(t, h, draft)
		rv17subRequireRows(t, h.doc, n, m)
		current := rv17subOwner(t, h.doc, p.ID)
		if len(current.Overlay.Rules) != 1 || !current.Overlay.Rules[0].Disabled {
			t.Fatalf("PRECOND disabled patch unavailable before toggle: %s",
				rawJSON(current.Overlay))
		}

		show := rv17subSelect(t, h, p.ID, map[string]any{"toggle_rule": 0})
		candidate := rv17subParse(t, h, show)
		t.Logf("slots after record=%v after Apply=%v",
			rv17subOwner(t, saved, p.ID).RulePositions, current.RulePositions)
		rv17subCheckOrder(t, candidate, 2, n, m, a)
	})
}

func TestProfilePositionIsolation(t *testing.T) {
	rv17subRun(t, func(t *testing.T) {
		h := rv17subHost(t)
		rv17subSeedManual(t, h)

		m := rv17subManual()
		a := rv17subRule("x.example.com", "direct")
		b := rv17subRule("b.invalid", "direct")
		top := rv17subRule("top.invalid", "reject")

		first := rv17subPreview(t, h, "rules: ['DOMAIN,x.example.com,DIRECT']", "")
		rv17subAccept(t, h, first)
		rv17subRequireRows(t, h.doc, m, a)
		rv17subRequireReject(t, h.doc, 1)

		second := rv17subPreview(t, h, "rules: ['DOMAIN,b.invalid,DIRECT']", "")
		rv17subAccept(t, h, second)
		rv17subRequireRows(t, h.doc, m, a)

		s1 := rv17subOwner(t, h.doc, first.ID)
		s2 := rv17subOwner(t, h.doc, second.ID)
		if first.ID == second.ID || !subActive(s1) || subActive(s2) ||
			len(s1.RulePositions) != 0 {
			t.Fatalf("PRECOND active=%t/%t first slots=%v",
				subActive(s1), subActive(s2), s1.RulePositions)
		}

		switchToSecond := rv17subSelect(t, h, second.ID, nil)
		rv17subAccept(t, h, switchToSecond)
		rv17subRequireRows(t, h.doc, m, b)

		add := rv17subSelect(t, h, second.ID, map[string]any{
			"add_rule":      top,
			"rule_position": "top",
		})
		rv17subAccept(t, h, add)
		rv17subRequireRows(t, h.doc, top, m, b)

		s1 = rv17subOwner(t, h.doc, first.ID)
		s2 = rv17subOwner(t, h.doc, second.ID)
		if subActive(s1) || !subActive(s2) {
			t.Fatal("PRECOND second subscription is not active")
		}

		back := rv17subSelect(t, h, first.ID, nil)
		candidate := rv17subParse(t, h, back)
		t.Logf("first slots=%v second slots=%v", s1.RulePositions, s2.RulePositions)
		rv17subCheckOrder(t, candidate, 1, m, a)
	})
}

// A rule that the source dropped keeps its place behind a manual rule even if
// another profile was active in the meantime.
func TestProfileSwitchKeepsRemovedRulePlace(t *testing.T) {
	rv17subRun(t, func(t *testing.T) {
		h := rv17subHost(t)
		rv17subSeedManual(t, h)
		const both = "rules: ['DOMAIN,a.invalid,DIRECT','DOMAIN,x.example.com,DIRECT']"
		m := rv17subManual()
		a, b := rv17subRule("a.invalid", "direct"), rv17subRule("x.example.com", "direct")

		first := rv17subPreview(t, h, both, "")
		rv17subAccept(t, h, first)
		rv17subRequireRows(t, h.doc, m, a, b)
		rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{a, m, b}, ""))
		rv17subRequireRows(t, h.doc, a, m, b)

		rv17subAccept(t, h, rv17subPreview(t, h, "rules: ['DOMAIN,a.invalid,DIRECT']", first.ID))
		rv17subRequireRows(t, h.doc, a, m)
		second := rv17subPreview(t, h, "rules: ['DOMAIN,b.invalid,DIRECT']", "")
		rv17subAccept(t, h, second)
		rv17subAccept(t, h, rv17subSelect(t, h, second.ID, nil))
		rv17subAccept(t, h, rv17subSelect(t, h, first.ID, nil))
		rv17subRequireRows(t, h.doc, a, m)

		back := rv17subParse(t, h, rv17subPreview(t, h, both, first.ID))
		rv17subCheckOrder(t, back, 2, a, m, b)
	})
}

// Editing manual rules while a rule is missing from the source moves its place
// along; a refresh without any rule must not forget the place of the block.
func TestRemovedRulePlaceSurvivesManualEditAndEmptyRefresh(t *testing.T) {
	const both = "rules: ['DOMAIN,a.invalid,DIRECT','DOMAIN,x.example.com,DIRECT']"
	m := rv17subManual()
	a, b := rv17subRule("a.invalid", "direct"), rv17subRule("x.example.com", "direct")
	n := rv17subRule("unrelated.invalid", "direct")
	t.Run("manual edit", func(t *testing.T) {
		rv17subRun(t, func(t *testing.T) {
			h := rv17subHost(t)
			rv17subSeedManual(t, h)
			p := rv17subPreview(t, h, both, "")
			rv17subAccept(t, h, p)
			rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{a, m, b}, ""))
			rv17subAccept(t, h, rv17subPreview(t, h, "rules: ['DOMAIN,a.invalid,DIRECT']", p.ID))
			rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{a, n, m}, ""))
			rv17subRequireRows(t, h.doc, a, n, m)
			rv17subCheckOrder(t, rv17subParse(t, h, rv17subPreview(t, h, both, p.ID)), 3, a, n, m, b)
		})
	})
	t.Run("block before manual", func(t *testing.T) {
		rv17subRun(t, func(t *testing.T) {
			h := rv17subHost(t)
			rv17subSeedManual(t, h)
			reject := rv17subRule("x.example.com", "reject")
			const one = "rules: ['DOMAIN,x.example.com,REJECT','MATCH,DIRECT']"
			p := rv17subPreview(t, h, one, "")
			rv17subAccept(t, h, p)
			rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{reject, m}, ""))
			rv17subRequireRows(t, h.doc, reject, m)
			rv17subAccept(t, h, rv17subPreview(t, h, "rules: ['MATCH,DIRECT']", p.ID))
			rv17subRequireRows(t, h.doc, m)
			rv17subCheckOrder(t, rv17subParse(t, h, rv17subPreview(t, h, one, p.ID)), 1, reject, m)
		})
	})
}

// A rule that is not shown keeps its place when the manual rules around it are
// added and rewritten in one save.
func TestAddedAndRewrittenManualRowsAroundRemovedRule(t *testing.T) {
	rv17subRun(t, func(t *testing.T) {
		h := rv17subHost(t)
		rv17subSeedManual(t, h)
		const all = "rules: ['DOMAIN,x.example.com,DIRECT','MATCH,DIRECT']"
		m, b := rv17subManual(), rv17subRule("x.example.com", "direct")
		n, m2 := rv17subRule("new.invalid", "direct"), rv17subRule("example.com", "reject")
		if sameJSON(m, m2) {
			m2 = rv17subRule("x.example.com", "reject")
		}
		p := rv17subPreview(t, h, all, "")
		rv17subAccept(t, h, p)
		rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{m, b}, ""))
		rv17subAccept(t, h, rv17subPreview(t, h, "rules: ['MATCH,DIRECT']", p.ID))
		rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{m2, n}, ""))
		rv17subRequireRows(t, h.doc, m2, n)
		if o := rv17subOwner(t, h.doc, p.ID); len(o.Overlay.Rules) != 0 {
			t.Fatalf("manual rows were attributed to the subscription: %+v", o.Overlay.Rules)
		}
		rows := rv17subRows(rv17subParse(t, h, rv17subPreview(t, h, all, p.ID)))
		if len(rows) != 3 || !sameJSON(rows[0], m2) {
			t.Fatalf("returned rule passed the manual one: %s", rawJSON(rows))
		}
	})
}

// A rule removed by the source keeps its place while a local rule is added at
// the end and taken back, also across a profile switch.
func TestRemovedRulePlaceSurvivesLocalRow(t *testing.T) {
	const a, both = "rules: ['DOMAIN,a.invalid,DIRECT']", "rules: ['DOMAIN,a.invalid,DIRECT','DOMAIN,x.example.com,DIRECT']"
	setup := func(t *testing.T) (*Host, string) {
		h := rv17subHost(t)
		rv17subSeedManual(t, h)
		p := rv17subPreview(t, h, both, "")
		rv17subAccept(t, h, p)
		rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{rv17subRule("a.invalid", "direct"), rv17subManual(), rv17subRule("x.example.com", "direct")}, ""))
		rv17subAccept(t, h, rv17subPreview(t, h, a, p.ID))
		return h, p.ID
	}
	check := func(t *testing.T, h *Host, id string) {
		rv17subCheckOrder(t, rv17subParse(t, h, rv17subPreview(t, h, both, id)), 2,
			rv17subRule("a.invalid", "direct"), rv17subManual(), rv17subRule("x.example.com", "direct"))
	}
	for _, away := range []bool{false, true} {
		t.Run(fmt.Sprint("switch=", away), func(t *testing.T) {
			rv17subRun(t, func(t *testing.T) {
				h, id := setup(t)
				rv17subAccept(t, h, rv17subSelect(t, h, id, map[string]any{"add_rule": rv17subRule("local.invalid", "direct"), "rule_position": "end"}))
				if away {
					other := rv17subPreview(t, h, "rules: ['DOMAIN,other.invalid,DIRECT']", "")
					rv17subAccept(t, h, other)
					rv17subAccept(t, h, rv17subSelect(t, h, other.ID, nil))
					rv17subAccept(t, h, rv17subSelect(t, h, id, nil))
				}
				rv17subAccept(t, h, rv17subSelect(t, h, id, map[string]any{"restore_rule": 0}))
				check(t, h, id)
			})
		})
	}
	// Here the removed rule preceded the manual one, unlike the local addition.
	const changed = "rules: ['DOMAIN,a.invalid,REJECT']"
	restore := map[string]any{"restore_rule": 0}
	for _, tc := range []struct {
		name  string
		steps func(t *testing.T, h *Host, id string)
	}{
		{"switched", func(t *testing.T, h *Host, id string) {
			other := rv17subPreview(t, h, "rules: ['DOMAIN,other.invalid,DIRECT']", "")
			rv17subAccept(t, h, other)
			rv17subAccept(t, h, rv17subSelect(t, h, other.ID, nil))
			rv17subAccept(t, h, rv17subSelect(t, h, id, nil))
			rv17subAccept(t, h, rv17subSelect(t, h, id, restore))
		}},
		{"disabled", func(t *testing.T, h *Host, id string) {
			rv17subAccept(t, h, rv17subSelect(t, h, id, map[string]any{"toggle_rule": 0}))
			rv17subAccept(t, h, rv17subSelect(t, h, id, restore))
		}},
		{"refreshed", func(t *testing.T, h *Host, id string) {
			rv17subAccept(t, h, rv17subPreview(t, h, changed, id))
			rv17subAccept(t, h, rv17subSelect(t, h, id, restore))
			rv17subAccept(t, h, rv17subPreview(t, h, a, id))
		}},
		{"deleted in the editor", func(t *testing.T, h *Host, id string) {
			rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{rv17subRule("a.invalid", "direct"), rv17subManual()}, ""))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rv17subRun(t, func(t *testing.T) {
				h := rv17subHost(t)
				rv17subSeedManual(t, h)
				p := rv17subPreview(t, h, both, "")
				rv17subAccept(t, h, p)
				rows := []json.RawMessage{rv17subRule("a.invalid", "direct"), rv17subRule("x.example.com", "direct"), rv17subManual()}
				rv17subApplyDraft(t, h, rv17subDraft(t, h, rows, ""))
				rv17subAccept(t, h, rv17subPreview(t, h, a, p.ID))
				rv17subAccept(t, h, rv17subSelect(t, h, p.ID, map[string]any{"add_rule": rv17subRule("local.invalid", "direct"), "rule_position": "end"}))
				tc.steps(t, h, p.ID)
				got := rv17subRows(rv17subParse(t, h, rv17subPreview(t, h, both, p.ID)))
				if !sameSnapshotRules(got, rows) {
					t.Fatalf("order changed: %s", rawJSON(got))
				}
			})
		})
	}
}

// The local addition exists before the source removes a rule, or is itself
// rewritten in the editor while a rule is switched off.
func TestLocalRowDoesNotDisplaceRemovedRule(t *testing.T) {
	const a, both = "rules: ['DOMAIN,a.invalid,DIRECT']", "rules: ['DOMAIN,a.invalid,DIRECT','DOMAIN,x.example.com,DIRECT']"
	ra, rx := rv17subRule("a.invalid", "direct"), rv17subRule("x.example.com", "direct")
	local := rv17subRule("local.invalid", "direct")
	setup := func(t *testing.T, rows ...json.RawMessage) (*Host, string) {
		h := rv17subHost(t)
		rv17subSeedManual(t, h)
		p := rv17subPreview(t, h, both, "")
		rv17subAccept(t, h, p)
		rv17subApplyDraft(t, h, rv17subDraft(t, h, rows, ""))
		return h, p.ID
	}
	want := func(t *testing.T, d document, rows ...json.RawMessage) {
		if got := rv17subRows(d); !sameSnapshotRules(got, rows) {
			t.Fatalf("order changed: %s", rawJSON(got))
		}
	}
	for _, undo := range []bool{false, true} {
		t.Run(fmt.Sprint("added first, undone=", undo), func(t *testing.T) {
			rv17subRun(t, func(t *testing.T) {
				m := rv17subManual()
				h, id := setup(t, ra, rx, m)
				rv17subAccept(t, h, rv17subSelect(t, h, id, map[string]any{"add_rule": local, "rule_position": "end"}))
				rv17subAccept(t, h, rv17subPreview(t, h, a, id))
				rows := []json.RawMessage{ra, rx, m, local}
				if undo {
					rv17subAccept(t, h, rv17subSelect(t, h, id, map[string]any{"toggle_rule": 0}))
					rv17subAccept(t, h, rv17subSelect(t, h, id, map[string]any{"restore_rule": 0}))
					rows = rows[:3]
				}
				want(t, rv17subParse(t, h, rv17subPreview(t, h, both, id)), rows...)
			})
		})
	}
	t.Run("edited", func(t *testing.T) {
		rv17subRun(t, func(t *testing.T) {
			m := rv17subManual()
			h, id := setup(t, ra, m, rx)
			rv17subAccept(t, h, rv17subSelect(t, h, id, map[string]any{"add_rule": local, "rule_position": "top"}))
			rv17subAccept(t, h, rv17subSelect(t, h, id, map[string]any{"disable_remote_rule": 1}))
			edited := rv17subRule("local.invalid", "reject")
			rv17subApplyDraft(t, h, rv17subDraft(t, h, []json.RawMessage{edited, ra, m}, ""))
			rules := rv17subOwner(t, h.doc, id).Overlay.Rules
			n := slices.IndexFunc(rules, func(p subscriptionRulePatch) bool { return p.Disabled })
			if n < 0 {
				t.Fatalf("PRECOND the disabled rule is gone: %+v", rules)
			}
			p := rv17subSelect(t, h, id, map[string]any{"toggle_rule": n})
			want(t, rv17subParse(t, h, p), edited, ra, m, rx)
		})
	})
}

// Several additions at the end keep their order when the source grows.
func TestEndAdditionsKeepOrderWhenSourceGrows(t *testing.T) {
	rv17subRun(t, func(t *testing.T) {
		h := rv17subHost(t)
		rv17subSeedManual(t, h)
		p := rv17subPreview(t, h, "rules: ['DOMAIN,a.invalid,DIRECT']", "")
		rv17subAccept(t, h, p)
		l1, l2, l3 := rv17subRule("l1.invalid", "reject"), rv17subRule("l2.invalid", "direct"), rv17subRule("l3.invalid", "reject")
		for _, l := range []json.RawMessage{l1, l2, l3} {
			rv17subAccept(t, h, rv17subSelect(t, h, p.ID, map[string]any{"add_rule": l, "rule_position": "end"}))
		}
		rv17subAccept(t, h, rv17subSelect(t, h, p.ID, map[string]any{"toggle_rule": 0}))
		changed := rv17subRule("l3.invalid", "direct")
		rows := rv17subRows(h.doc)
		rows[slices.IndexFunc(rows, func(r json.RawMessage) bool { return sameJSON(r, l3) })] = changed
		rv17subApplyDraft(t, h, rv17subDraft(t, h, rows, ""))
		rules := rv17subOwner(t, h.doc, p.ID).Overlay.Rules
		n := slices.IndexFunc(rules, func(q subscriptionRulePatch) bool { return q.Disabled })
		if n < 0 {
			t.Fatalf("PRECOND disabled addition is gone: %s", rawJSON(rules))
		}
		rv17subAccept(t, h, rv17subSelect(t, h, p.ID, map[string]any{"toggle_rule": n}))
		order := func(d document) []int {
			at := []int{}
			for _, l := range []json.RawMessage{l1, l2, l3, changed} {
				at = append(at, slices.IndexFunc(rv17subRows(d), func(r json.RawMessage) bool { return sameJSON(r, l) }))
			}
			return at
		}
		before := order(h.doc)
		after := order(rv17subParse(t, h, rv17subPreview(t, h, "rules: ['DOMAIN,a.invalid,DIRECT','DOMAIN,b.invalid,DIRECT']", p.ID)))
		if before[0] < 0 || (before[0] < before[3]) != (after[0] < after[3]) || (before[1] < before[3]) != (after[1] < after[3]) {
			t.Fatal("end additions changed places", before, after)
		}
	})
}

package clientcore

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shui1iao/Kat/internal/clientegress"
	"github.com/shui1iao/Kat/internal/kernel"
	"github.com/shui1iao/Kat/internal/outbound/group"
)

// Load the accepted representation written by an earlier client without
// normalizing its overlay through this version's editor first.
func openPriorProjection(t *testing.T, h *Host, root map[string]json.RawMessage) *Host {
	t.Helper()
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.path, rawJSON(root), 0600); err != nil {
		t.Fatal(err)
	}
	next, err := Open(h.workspace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { next.Close() })
	return next
}

func projectionRow(name string) json.RawMessage {
	return rawJSON(map[string]string{"domain": name + ".invalid", "action": "direct"})
}

func prependManualRow(root map[string]json.RawMessage) {
	k := rawObject(root["kernel"])
	r := rawObject(k["routing"])
	r["rules"] = rawJSON(append([]json.RawMessage{projectionRow("manual")}, rawArray(r, "rules")...))
	k["routing"] = rawJSON(r)
	root["kernel"] = rawJSON(k)
}

func checkProjectionOrder(t *testing.T, h *Host, order ...string) {
	t.Helper()
	rules := h.doc.config.Routing.Rules
	if len(rules) != len(order) {
		t.Fatalf("got %s, want %v", rawJSON(rules), order)
	}
	for i, name := range order {
		if !strings.Contains(string(rawJSON(rules[i])), name+".invalid") {
			t.Fatalf("got %s, want %v", rawJSON(rules), order)
		}
	}
}

func TestSubscriptionProjectionManualBeforeTop(t *testing.T) {
	h := fullHost(t)
	const fixture = "rules: ['DOMAIN,remote.invalid,REJECT']"
	p := fullPreview(t, h, fixture, "")
	bAccept(t, h, p)
	change := func(v map[string]any) { auditSubscriptionChange(t, h, p.ID, v) }
	change(map[string]any{"add_rule": projectionRow("first"), "rule_position": "top"})
	bEdit(t, h, prependManualRow)
	checkProjectionOrder(t, h, "manual", "first", "remote")
	change(map[string]any{"add_rule": projectionRow("second"), "rule_position": "top"})
	checkProjectionOrder(t, h, "second", "manual", "first", "remote")
	change(map[string]any{"toggle_rule": 1})
	checkProjectionOrder(t, h, "second", "manual", "remote")
	bAccept(t, h, fullPreview(t, h, fixture, p.ID))
	change(map[string]any{"toggle_rule": 1})
	checkProjectionOrder(t, h, "second", "manual", "first", "remote")
	change(map[string]any{"restore_rule": 0})
	checkProjectionOrder(t, h, "manual", "first", "remote")
	change(map[string]any{"toggle_rule": 0})
	checkProjectionOrder(t, h, "manual", "remote")
	change(map[string]any{"toggle_rule": 0})
	checkProjectionOrder(t, h, "manual", "first", "remote")
}

func TestSubscriptionProjectionLegacyMatchOnlyEnd(t *testing.T) {
	for _, op := range []string{"toggle", "prepend"} {
		t.Run(op, func(t *testing.T) {
			h := fullHost(t)
			p := fullPreview(t, h, "rules: ['MATCH,DIRECT']", "")
			bAccept(t, h, p)
			bEdit(t, h, prependManualRow)
			auditSubscriptionChange(t, h, p.ID, map[string]any{"add_rule": projectionRow("end"), "rule_position": "end"})
			root, _ := sourceJSON(h.doc)
			s := bSubs(t, h)
			s[0].Overlay.Rules[0].Position = 0
			root["subscriptions"] = rawJSON(s)
			h = openPriorProjection(t, h, root)
			checkProjectionOrder(t, h, "manual", "end")
			change := func(v map[string]any) { auditSubscriptionChange(t, h, p.ID, v) }
			if op == "toggle" {
				change(map[string]any{"toggle_rule": 0})
				checkProjectionOrder(t, h, "manual")
				change(map[string]any{"toggle_rule": 0})
				checkProjectionOrder(t, h, "manual", "end")
			}
			change(map[string]any{"add_rule": projectionRow("top"), "rule_position": "top"})
			checkProjectionOrder(t, h, "top", "manual", "end")
			change(map[string]any{"restore_rule": 0})
			checkProjectionOrder(t, h, "manual", "end")
		})
	}
}

func TestSubscriptionProjectionModel2FirstRefresh(t *testing.T) {
	const smart = `proxies: [{name: n, type: socks5, server: example.org, port: 1080}]
proxy-groups: [{name: Auto, type: smart, proxies: [n], fixed: n, priority: {n: 1.5}, url: 'http://127.0.0.1:9/', smart: {scope: group}}]
rules: ['MATCH,Auto']`
	h := fullHost(t)
	p := fullPreview(t, h, smart, "")
	bAccept(t, h, p)
	root, _ := sourceJSON(h.doc)
	s := bSubs(t, h)
	s[0].URL = "https://example.invalid/sub"
	s[0].State = map[string]map[string]json.RawMessage{"Auto": {}}
	root["subscriptions"] = rawJSON(s)
	k := rawObject(root["kernel"])
	g := rawObject(rawArray(k, "groups")[0])
	delete(g, "fixed")
	delete(g, "priority")
	k["groups"] = rawJSON([]any{g})
	root["kernel"] = rawJSON(k)
	h = openPriorProjection(t, h, root)
	h.fullFetch = func(context.Context, string, *clientegress.Policy, int64) ([]byte, error) { return []byte(smart), nil }
	v, e := h.previewSubscription(context.Background(), rawJSON(map[string]any{"id": p.ID, "full_only": true}))
	if e != nil {
		t.Fatal(e)
	}
	q := v.(subscriptionPreview)
	bAccept(t, h, &q)
	if g := h.doc.config.Groups[0]; g.Fixed != "" || len(g.Priority) != 0 {
		t.Fatalf("legacy clear lost: %q, %v", g.Fixed, g.Priority)
	}
}

func TestSubscriptionProjectionProviderFixedRename(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodes")
	if err := os.WriteFile(path, []byte(strings.Replace(legacyNodes, "keep-a", "P", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	h := legacyHost(t, map[string]any{"providers": []any{map[string]any{"name": "old", "type": "file", "path": path}}})
	const fixture = `proxy-groups: [{name: Auto, type: url-test, proxies: [DIRECT], include-all: true, url: 'http://127.0.0.1:9/'}]
rules: ['MATCH,Auto']`
	p := fullPreview(t, h, fixture, "")
	bAccept(t, h, p)
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		g := rawObject(rawArray(k, "groups")[0])
		g["fixed"] = rawJSON("P")
		k["groups"] = rawJSON([]any{g})
		root["kernel"] = rawJSON(k)
	})
	providers, groups, e := kernel.CheckProviders(h.doc.config)
	if e != nil || len(groups) != 1 || groups[0].Members != 3 || len(providers) != 1 || len(providers[0].Nodes) != 2 || providers[0].Nodes[0] != "P" || h.doc.config.Groups[0].Fixed != "P" {
		t.Fatal("missing expanded member", groups, e)
	}
	auditSubscriptionChange(t, h, p.ID, map[string]any{"name": "renamed"})
	if h.doc.config.Groups[0].Fixed != "P" {
		t.Fatal("rename dropped provider preference")
	}
	q := fullPreview(t, h, fixture, p.ID)
	if q.NeedsConfirmation {
		t.Fatal("false missing member warning")
	}
	bAccept(t, h, q)
	if h.doc.config.Groups[0].Fixed != "P" {
		t.Fatal("refresh dropped provider preference")
	}
}

func TestSubscriptionProjectionProviderDoesNotMaskRemovedFixed(t *testing.T) {
	const withNode = `proxies: [{name: N, type: socks5, server: example.org, port: 1080}]
`
	const policy = `proxy-groups: [{name: Auto, type: fallback, proxies: [DIRECT], include-all: true, url: 'http://127.0.0.1:9/'}]
rules: ['MATCH,Auto']`
	for _, fixed := range []string{"N", "P"} {
		t.Run(fixed, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nodes")
			if err := os.WriteFile(path, []byte(strings.Replace(withNode, "name: N", "name: P", 1)), 0600); err != nil {
				t.Fatal(err)
			}
			h := legacyHost(t, map[string]any{"providers": []any{map[string]any{"name": "old", "type": "file", "path": path}}})
			p := fullPreview(t, h, withNode+policy, "")
			bAccept(t, h, p)
			bEdit(t, h, func(root map[string]json.RawMessage) {
				k := rawObject(root["kernel"])
				g := rawObject(rawArray(k, "groups")[0])
				g["fixed"] = rawJSON(fixed)
				k["groups"] = rawJSON([]any{g})
				root["kernel"] = rawJSON(k)
			})
			before := h.doc.text
			q := fullPreview(t, h, policy, p.ID)
			removed := fixed == "N"
			if q.NeedsConfirmation != removed || strings.Contains(strings.Join(q.Changes, "\n"), "手动选择的成员已移除") != removed {
				t.Errorf("confirmation=%t changes=%v, removed=%t", q.NeedsConfirmation, q.Changes, removed)
			}
			if _, e := h.cancelSubscription(rawJSON(map[string]string{"token": q.Token})); e != nil {
				t.Fatal(e)
			}
			if b, e := os.ReadFile(h.path); e != nil || string(b) != before || h.doc.text != before || h.doc.config.Groups[0].Fixed != fixed {
				t.Fatal("cancel changed the accepted selection")
			}
			bAccept(t, h, fullPreview(t, h, policy, p.ID))
			want := fixed
			if removed {
				want = ""
			}
			members, e := kernel.PreviewSourceGroup(h.doc.config, "Auto", "", group.Options{})
			if e != nil || strings.Join(members, ",") != "direct,P" || h.doc.config.Groups[0].Fixed != want {
				t.Fatalf("post-refresh members=%v fixed=%q, want %q, err=%v", members, h.doc.config.Groups[0].Fixed, want, e)
			}
			if fullPreview(t, h, policy, p.ID).NeedsConfirmation {
				t.Fatal("unchanged refresh repeated a removal warning")
			}
			if fixed == "P" {
				// A provider declaration alone does not guarantee membership.
				if err := os.WriteFile(path, []byte(strings.Replace(withNode, "name: N", "name: Q", 1)), 0600); err != nil {
					t.Fatal(err)
				}
				if !fullPreview(t, h, policy, p.ID).NeedsConfirmation || h.doc.config.Groups[0].Fixed != "P" {
					t.Fatal("missing dynamic member was silently accepted or preference discarded")
				}
			}
		})
	}
}

func TestSubscriptionProjectionProviderFixedLocalFilter(t *testing.T) {
	const node = `proxies: [{name: N, type: socks5, server: example.org, port: 1080}]
`
	const policy = `proxy-groups: [{name: Auto, type: fallback, proxies: [DIRECT], include-all: true, filter: '^P$', url: 'http://127.0.0.1:9/'}]
rules: ['MATCH,Auto']`
	path := filepath.Join(t.TempDir(), "nodes")
	if err := os.WriteFile(path, []byte(strings.Replace(node, "name: N", "name: P", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	h := legacyHost(t, map[string]any{"providers": []any{map[string]any{"name": "old", "type": "file", "path": path}}})
	p := fullPreview(t, h, node+policy, "")
	bAccept(t, h, p)
	bEdit(t, h, func(root map[string]json.RawMessage) {
		k := rawObject(root["kernel"])
		g := rawObject(rawArray(k, "groups")[0])
		g["filter"] = rawJSON("^(N|P)$")
		g["fixed"] = rawJSON("N")
		k["groups"] = rawJSON([]any{g})
		root["kernel"] = rawJSON(k)
	})
	check := func() {
		t.Helper()
		members, e := kernel.PreviewSourceGroup(h.doc.config, "Auto", "", group.Options{})
		if e != nil || strings.Join(members, ",") != "direct,N,P" || h.doc.config.Groups[0].Fixed != "N" {
			t.Fatalf("local filter members=%v fixed=%q err=%v", members, h.doc.config.Groups[0].Fixed, e)
		}
	}
	check()
	q := fullPreview(t, h, node+policy, p.ID)
	if q.NeedsConfirmation || strings.Contains(strings.Join(q.Changes, "\n"), "手动选择的成员已移除") {
		t.Errorf("unchanged effective member reported missing: %v", q.Changes)
	}
	bAccept(t, h, q)
	check()
	// A provider can acquire the same display name after a real deletion.
	// This is not the old subscription node even if the local filter allows it.
	if err := os.WriteFile(path, []byte(node), 0600); err != nil {
		t.Fatal(err)
	}
	q = fullPreview(t, h, policy, p.ID)
	if !q.NeedsConfirmation || !strings.Contains(strings.Join(q.Changes, "\n"), "手动选择的成员已移除") {
		t.Fatal("same-name provider masked subscription deletion")
	}
	bAccept(t, h, q)
	members, e := kernel.PreviewSourceGroup(h.doc.config, "Auto", "", group.Options{})
	if e != nil || strings.Join(members, ",") != "direct,N" || h.doc.config.Groups[0].Fixed != "" {
		t.Fatalf("same-name provider took over: members=%v fixed=%q err=%v", members, h.doc.config.Groups[0].Fixed, e)
	}
}

func TestSubscriptionProjectionSameURLActivation(t *testing.T) {
	h := fullHost(t)
	bAccept(t, h, fullPreview(t, h, fullFixture, ""))
	fixture, _ := cacheFixture(t, h)
	fixture = strings.Replace(fixture, "rules:\n", "  second: {type: http, behavior: classical, format: yaml, url: https://example.invalid/set}\nrules:\n", 1)
	p := fullPreview(t, h, fixture, "")
	bAccept(t, h, p)
	s := bSubs(t, h)[1]
	if !h.hydrateSubscription(&s) || len(s.Snapshot.RuleSets) != 2 {
		t.Fatal("expected two rule sets")
	}
	var path string
	if json.Unmarshal(rawObject(s.Snapshot.RuleSets[0])["path"], &path) != nil || filepath.Base(path) != "set-0" {
		t.Fatal("unexpected first path")
	}
	selectProfile := func() (any, *Error) { return h.selectSubscription(rawJSON(map[string]string{"id": p.ID})) }
	v, e := selectProfile()
	if e != nil {
		t.Fatal(e)
	}
	q := v.(subscriptionPreview)
	if err := os.WriteFile(path, []byte("payload: ['DOMAIN,v1.invalid']\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before := h.doc.text
	if _, e := h.Apply(q.Text, q.Format); e == nil || h.doc.text != before {
		t.Error("activation committed a changed first set")
	}
	if _, e := selectProfile(); e == nil || h.doc.text != before {
		t.Error("activation preview missed a changed first set")
	}
	// The original digest directory is still occupied by the damaged cache.
	// A normal refresh with the same approved bytes must repair activation.
	bAccept(t, h, fullPreview(t, h, fixture, p.ID))
	v, e = selectProfile()
	if e != nil {
		t.Fatal("fresh replacement is not activatable", e)
	}
	q = v.(subscriptionPreview)
	bAccept(t, h, &q)
}

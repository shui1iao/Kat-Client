package clientcore

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestLegacyOwnedEditSurvivesSelectionAndMode(t *testing.T) {
	dir := t.TempDir()
	h, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := fullPreview(t, h, fullFixture, "")
	bAccept(t, h, p)
	// An older client saved a custom address but kept the original snapshot.
	file := h.path
	const remote = `"server": "example.org"`
	const local = `"server": "manual-change.invalid"`
	changed := strings.Replace(h.doc.text, remote, local, 1)
	h.Close()
	if !strings.Contains(changed, local) {
		t.Fatal("missing fixture node")
	}
	if err := os.WriteFile(file, []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	h, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	apply := func(r map[string]json.RawMessage) {
		t.Helper()
		text, err := renderSubscriptionSource(h.doc, r)
		if err != nil {
			t.Fatal(err)
		}
		if _, e := h.Apply(text); e != nil {
			t.Fatal(e)
		}
	}
	r, _ := sourceJSON(h.doc)
	k := rawObject(r["kernel"])
	gs := rawArray(k, "groups")
	g := rawObject(gs[0])
	g["selected"] = rawJSON("direct")
	gs[0] = rawJSON(g)
	k["groups"] = rawJSON(gs)
	r["kernel"] = rawJSON(k)
	apply(r)
	r, _ = sourceJSON(h.doc)
	c := rawObject(r["client"])
	c["mode"] = rawJSON("direct")
	r["client"] = rawJSON(c)
	apply(r)
	if h.doc.config.Outbounds[0].Server != "manual-change.invalid" || h.doc.config.Groups[0].Selected != "direct" {
		t.Fatal("selection or previous address lost")
	}
	accepted := h.doc.text
	if _, e := h.Apply(strings.Replace(accepted, local, `"server": "other.invalid"`, 1)); e == nil || e.Code != "subscription_conflict" || h.doc.text != accepted {
		t.Fatal("new drift accepted")
	}
	if _, e := h.previewSubscription(context.Background(), rawJSON(map[string]any{"text": fullFixture, "id": p.ID})); e == nil || e.Code != "subscription_conflict" {
		t.Fatal("refresh would overwrite existing manual value")
	}
	if _, e := h.Apply(strings.Replace(accepted, local, remote, 1)); e != nil || h.doc.config.Outbounds[0].Server != "example.org" {
		t.Fatal("could not restore snapshot", e)
	}
}

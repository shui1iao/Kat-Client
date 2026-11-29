package clientcore

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestSubscriptionReadExactRawAndLegacyFallback(t *testing.T) {
	h := fullHost(t)
	rawSub := "# original comment must survive intact\n" + fullFixture
	p := fullPreview(t, h, rawSub, "")
	bAccept(t, h, p)

	v, e := h.Request(context.Background(), "subscription.read", rawJSON(map[string]string{"id": p.ID}))
	if e != nil {
		t.Fatalf("subscription.read failed: %+v", e)
	}
	reply := v.(subscriptionReadReply)
	if !reply.HasRaw || reply.Raw != rawSub {
		t.Fatalf("expected verbatim raw subscription, got has_raw=%v len=%d", reply.HasRaw, len(reply.Raw))
	}
	if reply.SnapshotYAML != "" {
		t.Fatalf("expected empty fallback snapshot when verbatim raw is present")
	}
	if reply.Counts.Outbounds == 0 || reply.Counts.Groups == 0 {
		t.Fatalf("unexpected counts: %+v", reply.Counts)
	}

	// Simulate an older subscription imported before source.raw existed.
	bEdit(t, h, func(r map[string]json.RawMessage) {
		subs, _ := subscriptionsOf(r)
		subs[0].SourceFile = nil
		r["subscriptions"] = rawJSON(subs)
	})
	v2, e := h.Request(context.Background(), "subscription.read", rawJSON(map[string]string{"id": p.ID}))
	if e != nil {
		t.Fatalf("legacy subscription.read failed: %+v", e)
	}
	r2 := v2.(subscriptionReadReply)
	if r2.HasRaw || r2.Raw != "" {
		t.Fatalf("expected has_raw=false for legacy sub")
	}
	if !strings.Contains(r2.SnapshotYAML, "outbounds:") || !strings.Contains(r2.SnapshotYAML, "groups:") {
		t.Fatalf("expected readable snapshot YAML fallback, got: %s", r2.SnapshotYAML)
	}
}

func TestSubscriptionSelectGlobalModeAndOfflineEditSettings(t *testing.T) {
	h := fullHost(t)
	p := fullPreview(t, h, fullFixture, "")
	bAccept(t, h, p)
	q := fullPreview(t, h, strings.ReplaceAll(fullFixture, "pick", "flower_pick"), "")
	bAccept(t, h, q)

	// Record a failed update status on q, and switch client into global mode pointing at p's group.
	h.mu.Lock()
	h.recordSubscriptionStatusLocked(q.ID, fail("subscription_fetch_failed", "subscription", "403"))
	h.mu.Unlock()
	bEdit(t, h, func(r map[string]json.RawMessage) {
		cl := rawObject(r["client"])
		cl["mode"] = rawJSON("global")
		cl["global_group"] = rawJSON("pick")
		r["client"] = rawJSON(cl)
	})

	// Inactive subscription q must be dehydrated in main document while preserving counts and SnapshotFile.
	root0, _ := sourceJSON(h.doc)
	subs0, _ := subscriptionsOf(root0)
	for _, s := range subs0 {
		if s.ID == q.ID {
			if len(s.Snapshot.Outbounds) != 0 || s.SnapshotFile == nil || s.Counts == nil || s.Counts.Outbounds == 0 {
				t.Fatalf("expected dehydrated inactive snapshot with counts & snapshot_file, got %+v", s)
			}
		}
	}

	// 1. Offline metadata edit (edit_only) must succeed without network fetch.
	autoOff := false
	newName := "花云离线版"
	newMode := "direct"
	ev, e := h.selectSubscription(rawJSON(map[string]any{
		"id":            q.ID,
		"edit_only":     true,
		"name":          newName,
		"auto_update":   autoOff,
		"download_mode": newMode,
		"interval":      7200,
	}))
	if e != nil {
		t.Fatalf("offline edit_only failed: %+v", e)
	}
	ep := ev.(subscriptionPreview)
	bAccept(t, h, &ep)

	// 2. Activating q while in global mode (even after prior update failure) must succeed
	//    and reconcile client.global_group to q's group instead of throwing apply_failed.
	sv, e := h.selectSubscription(rawJSON(map[string]any{"id": q.ID}))
	if e != nil {
		t.Fatalf("selectSubscription failed in global mode: %+v", e)
	}
	sp := sv.(subscriptionPreview)
	bAccept(t, h, &sp)

	root, _ := sourceJSON(h.doc)
	cl := rawObject(root["client"])
	var gg string
	_ = json.Unmarshal(cl["global_group"], &gg)
	if gg != "flower_pick" {
		t.Fatalf("expected global_group reconciled to flower_pick, got %q", gg)
	}
	subs, _ := subscriptionsOf(root)
	var found bool
	for _, s := range subs {
		if s.ID == q.ID {
			found = true
			if s.Name != newName || s.DownloadMode != newMode || s.Interval != 7200 || s.AutoUpdate == nil || *s.AutoUpdate {
				t.Fatalf("offline metadata edits not persisted: %+v", s)
			}
			if !subActive(s) {
				t.Fatalf("expected q active after select")
			}
		}
	}
	if !found {
		t.Fatal("subscription q missing")
	}
}

package clientcore

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/clientegress"
)

// A one-node IPv4 MMDB. Both branches point to the same country/ASN record.
func tinySharedDB(country string) []byte {
	return []byte("\x00\x00\x11\x00\x00\x11" + string(make([]byte, 16)) +
		"\xe2\x47country\xe1\x48iso_code\x42" + country + "\x58autonomous_system_number\xc2\x34\x15" +
		"\xab\xcd\xefMaxMind.com\xe3\x4aip_version\xa1\x04\x4anode_count\xc1\x01\x4brecord_size\xa1\x18")
}

func refreshDB(h *Host, kind string) *Error {
	_, e := h.Request(context.Background(), "resources.refresh", rawJSON(map[string]string{"kind": kind, "name": kind}))
	return e
}

func TestSharedDatabaseLifecycle(t *testing.T) {
	h := newHost(t)
	calls := 0
	h.fullFetch = func(_ context.Context, url string, _ *clientegress.Policy, _ int64) ([]byte, error) {
		calls++
		if url != subscriptionGeoURL && url != subscriptionASNURL {
			t.Fatalf("unexpected DB source %s", url)
		}
		return tinySharedDB("CN"), nil
	}
	stopped := func() {
		t.Helper()
		before := calls
		for _, kind := range []string{"geoip", "asn"} {
			if e := refreshDB(h, kind); e == nil || e.Code != "core_not_running" || calls != before {
				t.Fatalf("stopped %s: %v, calls=%d", kind, e, calls)
			}
		}
	}
	stopped()
	if _, e := h.Apply(fixture(t, map[string]any{"dns": map[string]any{"server": "system"}, "routing": map[string]any{"final": "direct"}})); e != nil {
		t.Fatal(e)
	}
	for range 2 {
		if _, e := h.Start(); e != nil {
			t.Fatal(e)
		}
		for _, kind := range []string{"geoip", "asn"} {
			generation := h.server.GenerationID()
			if e := refreshDB(h, kind); e != nil {
				t.Fatalf("running %s: %+v", kind, e)
			}
			if h.server.GenerationID() == generation {
				t.Fatal("database not reloaded")
			}
			got, err := os.ReadFile(h.sharedDBPath(kind))
			if err != nil || !bytes.Equal(got, tinySharedDB("CN")) {
				t.Fatal("download not published", err)
			}
		}
		if _, e := h.Stop(); e != nil {
			t.Fatal(e)
		}
		stopped()
	}
	if calls != 4 {
		t.Fatal(calls)
	}
	if _, e := h.Start(); e != nil {
		t.Fatal(e)
	}
	// Hold Close before its stop/drain phase, with a live server.
	h.iconWG.Add(1)
	closed := make(chan error, 1)
	go func() { closed <- h.Close() }()
	<-h.iconCtx.Done()
	func() { defer h.iconWG.Done(); stopped() }()
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
}

func TestSharedDatabaseStaleDownload(t *testing.T) {
	h := newHost(t)
	if _, e := h.Apply(fixture(t, map[string]any{})); e != nil {
		t.Fatal(e)
	}
	if _, e := h.Start(); e != nil {
		t.Fatal(e)
	}
	old := tinySharedDB("US")
	path, err := h.saveSharedDB("geoip", old)
	if err != nil {
		t.Fatal(err)
	}
	h.fullFetch = func(context.Context, string, *clientegress.Policy, int64) ([]byte, error) {
		if _, e := h.Reload(); e != nil {
			t.Fatal(e)
		}
		return tinySharedDB("CN"), nil
	}
	if e := refreshDB(h, "geoip"); e == nil {
		t.Fatal("stale result accepted")
	}
	h.fullFetch = func(context.Context, string, *clientegress.Policy, int64) ([]byte, error) {
		if err := os.WriteFile(h.path, []byte(h.doc.text+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return tinySharedDB("CN"), nil
	}
	if e := refreshDB(h, "geoip"); e == nil || e.Code != "document_changed" {
		t.Fatalf("changed source: %v", e)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, old) {
		t.Fatal("stale DB replaced current file")
	}
	if entries, err := os.ReadDir(h.sharedDBDir()); err != nil || len(entries) != 1 {
		t.Fatal("staging leak", entries, err)
	}
}

func TestSharedDatabaseDownloadLimit(t *testing.T) {
	h := newHost(t)
	if _, e := h.Apply(fixture(t, map[string]any{
		"geoip": map[string]any{"path": h.sharedDBPath("geoip"), "max_bytes": 128 << 20},
		"asn":   map[string]any{"path": h.sharedDBPath("asn"), "max_bytes": 4 << 20},
	})); e != nil {
		t.Fatal(e)
	}
	if _, e := h.Start(); e != nil {
		t.Fatal(e)
	}
	limits := map[string]int64{}
	h.fullFetch = func(_ context.Context, url string, _ *clientegress.Policy, limit int64) ([]byte, error) {
		limits[url] = limit
		return tinySharedDB("CN"), nil
	}
	for _, kind := range []string{"geoip", "asn"} {
		if e := refreshDB(h, kind); e != nil {
			t.Fatal(e)
		}
	}
	if limits[subscriptionGeoURL] != 64<<20 || limits[subscriptionASNURL] != 4<<20 {
		t.Fatalf("shared download limits: %v", limits)
	}
}

func TestSharedDatabaseLatePreview(t *testing.T) {
	h := newHost(t)
	if _, e := h.Apply(fixture(t, map[string]any{})); e != nil {
		t.Fatal(e)
	}
	if _, e := h.Start(); e != nil {
		t.Fatal(e)
	}
	calls := 0
	h.fullFetch = func(_ context.Context, url string, _ *clientegress.Policy, _ int64) ([]byte, error) {
		calls++
		if url != subscriptionGeoURL {
			t.Fatalf("unexpected request: %s", url)
		}
		if calls == 1 {
			// Preview found no shared DB. Complete a manual refresh before
			// allowing its older response to reach the migration write.
			if e := refreshDB(h, "geoip"); e != nil {
				t.Fatal(e)
			}
			return tinySharedDB("US"), nil
		}
		return tinySharedDB("CN"), nil
	}
	text := strings.Replace(fullFixture, "DOMAIN,example.org,pick", "GEOIP,CN,pick", 1)
	_, e := h.previewSubscription(context.Background(), rawJSON(map[string]string{"text": text}))
	if e == nil || e.Code != "subscription_stale" || calls != 2 {
		t.Fatalf("preview was not rejected as stale: %v, calls=%d", e, calls)
	}
	if b, err := os.ReadFile(h.sharedDBPath("geoip")); err != nil || !bytes.Equal(b, tinySharedDB("CN")) {
		t.Fatal("stale preview replaced manually refreshed database", err)
	}
}

func TestSharedDatabaseLegacyMigrationPreservesRefresh(t *testing.T) {
	h := newHost(t)
	legacy := filepath.Join(h.workspace, "subscription-1", "asn.mmdb")
	if err := os.Mkdir(filepath.Dir(legacy), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, tinySharedDB("US"), 0600); err != nil {
		t.Fatal(err)
	}
	path, err := h.saveSharedDB("asn", tinySharedDB("CN"))
	if err != nil {
		t.Fatal(err)
	}
	k := map[string]json.RawMessage{"asn": rawJSON(map[string]string{"path": legacy})}
	h.ensureKernelSharedDBs(k, nil)
	if !sameJSON(k["asn"], rawJSON(map[string]string{"path": path})) {
		t.Fatalf("not migrated to shared path: %s", k["asn"])
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, tinySharedDB("CN")) {
		t.Fatal("legacy snapshot replaced valid shared database", err)
	}
}

func TestSharedDatabaseProviderReloadDuringRollback(t *testing.T) {
	h := newHost(t)
	old := tinySharedDB("US")
	path, err := h.saveSharedDB("geoip", old)
	if err != nil {
		t.Fatal(err)
	}
	nodes := filepath.Join(h.workspace, "nodes")
	if err := os.WriteFile(nodes, []byte(legacyNodes), 0600); err != nil {
		t.Fatal(err)
	}
	text := fixture(t, map[string]any{
		"geoip":     map[string]string{"path": path},
		"providers": []any{map[string]string{"name": "local", "type": "file", "path": nodes}},
		"groups":    []any{map[string]any{"name": "pick", "type": "select", "use": []string{"local"}}},
	})
	if _, e := applyLegacyFixture(h, text); e != nil {
		t.Fatal(e)
	}
	if _, e := h.Start(); e != nil {
		t.Fatal(e)
	}
	if err := os.WriteFile(nodes, []byte(strings.Replace(legacyNodes, "keep-a", "changed", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	// Use distinct valid sizes so runtime metadata identifies which file
	// the provider generation read, independently of the restored pathname.
	fresh := bytes.Replace(tinySharedDB("CN"), []byte("\xab\xcd\xef"), []byte("\x00\xab\xcd\xef"), 1)
	if err := validateSubscriptionDB("geoip", fresh); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(h.sharedDBDir(), ".test-stage")
	if err := exclusiveDocumentWrite(staged, fresh); err != nil {
		t.Fatal(err)
	}
	s := h.server
	gen := s.GenerationID()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	boundary := &boundaryContext{Context: ctx, site: ".checkHostEgress", nth: 1, cancel: func() {
		defer cancel()
		if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, fresh) {
			t.Error("missed tentative publication", err)
		}
		go func() {
			_, err := s.RefreshProvider(context.Background(), "local")
			done <- err
		}()
		select {
		case err := <-done:
			t.Errorf("provider passed uncommitted DB publication: %v", err)
			done <- err
		case <-time.After(100 * time.Millisecond):
		}
	}}
	h.mu.Lock()
	h.sharedDBMu.Lock()
	_, failure := h.commitSharedDatabaseLocked(boundary, "geoip", staged, text, gen)
	h.sharedDBMu.Unlock()
	h.mu.Unlock()
	if !boundary.fired || failure == nil || failure.Code != "request_canceled" {
		t.Fatalf("rollback trigger: %v", failure)
	}
	select {
	case err := <-done:
		if err != nil || s.GenerationID() != gen+1 {
			t.Fatalf("provider did not commit: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("provider reload deadlocked")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, old) {
		t.Fatal("previous database not restored", err)
	}
	if views := s.ResourceViews(); len(views) != 1 || views[0].SizeBytes == nil || *views[0].SizeBytes != int64(len(old)) {
		t.Fatal("provider generation retained rolled back database", views)
	}
}

func TestSharedDatabaseRollback(t *testing.T) {
	for _, cancelAtReload := range []bool{false, true} {
		name := "generation-rejected"
		if cancelAtReload {
			name = "caller-canceled"
		}
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			base := fixture(t, map[string]any{})
			if _, e := h.Apply(base); e != nil {
				t.Fatal(e)
			}
			if _, e := h.Start(); e != nil {
				t.Fatal(e)
			}
			old := tinySharedDB("US")
			path, err := h.saveSharedDB("geoip", old)
			if err != nil {
				t.Fatal(err)
			}
			staged := filepath.Join(h.sharedDBDir(), ".test-stage")
			if err := exclusiveDocumentWrite(staged, tinySharedDB("CN")); err != nil {
				t.Fatal(err)
			}
			root, _ := sourceJSON(h.doc)
			root["kernel"] = rawJSON(map[string]any{"geoip": map[string]string{"path": path}})
			text, err := renderSubscriptionSource(h.doc, root)
			if err != nil {
				t.Fatal(err)
			}
			generation := h.server.GenerationID()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			boundary := &boundaryContext{Context: ctx, cancel: cancel, site: ".commitContext", nth: 1}
			want, expected := "resource_refresh_failed", generation+1
			if cancelAtReload {
				want, expected, ctx = "request_canceled", generation, boundary
			}
			h.mu.Lock()
			h.sharedDBMu.Lock()
			_, failure := h.commitSharedDatabaseLocked(ctx, "geoip", staged, text, expected)
			h.sharedDBMu.Unlock()
			h.mu.Unlock()
			if failure == nil || failure.Code != want || boundary.fired != cancelAtReload {
				t.Fatalf("failed rollback trigger: %v", failure)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, old) {
				t.Fatal("previous database not restored", err)
			}
			if got, err := os.ReadFile(h.path); err != nil || string(got) != base || h.doc.text != base || h.server.GenerationID() != generation {
				t.Fatal("source or generation changed", err)
			}
			// A stale generation must be rejected before consuming the staged
			// file. Its cleanup belongs to refreshSharedDatabase (the caller).
			if !cancelAtReload {
				if err := os.Remove(staged); err != nil {
					t.Fatal("stale generation touched the staged file", err)
				}
			}
			if entries, err := os.ReadDir(h.sharedDBDir()); err != nil || len(entries) != 1 {
				t.Fatal("DB rollback leaked files", entries, err)
			}
		})
	}
}

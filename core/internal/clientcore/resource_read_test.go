package clientcore

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/route"
)

func TestResourcesReadIPC(t *testing.T) {
	h := newHost(t)
	call := func(raw string) (any, *Error) {
		return h.Request(context.Background(), "resources.read", json.RawMessage(raw))
	}
	if _, err := call(`{"kind":"rule_set","name":"r"}`); err == nil || err.Code != "core_not_running" {
		t.Fatal(err)
	}
	for _, raw := range []string{`{}`, `{"kind":"geoip","name":"geoip"}`, `{"kind":"rule_set","name":null}`, `{"kind":"rule_set","name":"r","path":"private"}`} {
		if _, err := call(raw); err == nil || err.Code != "invalid_params" {
			t.Fatal(raw, err)
		}
	}
	path := filepath.Join(t.TempDir(), "AI.yaml")
	if err := os.WriteFile(path, []byte("payload:\n - DOMAIN-SUFFIX,claude.ai\n - DOMAIN,api.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	binaryPath, err := filepath.Abs(filepath.Join("..", "route", "testdata", "mrs-domain.mrs"))
	if err != nil {
		t.Fatal(err)
	}
	textPath := filepath.Join(t.TempDir(), "r.txt")
	if err := os.WriteFile(textPath, []byte("# note\nclaude.ai\n"), 0600); err != nil {
		t.Fatal(err)
	}
	text := fixture(t, map[string]any{"rule_sets": []any{
		map[string]any{"name": "missing", "format": "domain", "path": filepath.Join(t.TempDir(), "absent")},
		map[string]any{"name": "AI", "format": "yaml", "behavior": "classical", "path": path},
		map[string]any{"name": "text", "format": "domain", "path": textPath},
		map[string]any{"name": "binary", "format": "mrs", "behavior": "domain", "path": binaryPath},
	}})
	if _, err := applyLegacyFixture(h, text); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Start(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"AI", "text", "binary"} {
		v, err := call(`{"kind":"rule_set","name":"` + name + `"}`)
		if err != nil {
			t.Fatal(err)
		}
		got := v.(route.ResourceContent)
		if got.Items == nil || got.UpdatedAt == nil || got.Total == 0 || got.Name != name {
			t.Fatalf("%+v", got)
		}
		if name == "AI" && (len(got.Items) != 2 || got.Items[0] != "DOMAIN-SUFFIX,claude.ai") {
			t.Fatal(got)
		}
		if name == "text" && (len(got.Items) != 1 || got.Items[0] != "claude.ai") {
			t.Fatal(got)
		}
		if name == "binary" && (!got.Binary || len(got.Items) != 0 || !strings.Contains(uiJSON(got), `"items":[]`)) {
			t.Fatal(got)
		}
	}
	if _, err := call(`{"kind":"rule_set","name":"missing"}`); err == nil || err.Code != "resource_read_failed" {
		t.Fatal(err)
	}
	if _, err := call(`{"kind":"rule_set","name":"unknown"}`); err == nil || err.Code != "unsupported" {
		t.Fatal(err)
	}
	if !isBackgroundIPCMethod("resources.read") || requestBudget("resources.read") != 35*time.Second {
		t.Fatal("read should retain ordinary, non-network budget")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := call(`{"kind":"rule_set","name":"AI"}`); err != nil {
		t.Fatal("read opened the deleted file", err)
	}
	if _, err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := call(`{"kind":"rule_set","name":"AI"}`); err == nil || err.Code != "core_not_running" {
		t.Fatal(err)
	}
}

// Exercise the complete JSONL reply, including the IPC envelope and Go's
// default HTML escaping, rather than just marshaling the item slice.
func TestResourcesReadWireBudget(t *testing.T) {
	t.Setenv("KAT_ROUTE_INDEX_CACHE_DIR", t.TempDir())
	h := newHost(t)
	path := filepath.Join(t.TempDir(), "processes.txt")
	const n = 4000
	row := "PROCESS-NAME," + strings.Repeat("&", 200) + ".app"
	if err := os.WriteFile(path, []byte(strings.Repeat(row+"\n", n)), 0600); err != nil {
		t.Fatal(err)
	}
	text := fixture(t, map[string]any{"rule_sets": []any{map[string]any{"name": "budget", "format": "classical", "path": path}}})
	if _, err := h.Apply(text); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Start(); err != nil {
		t.Fatal(err)
	}
	in, req := io.Pipe()
	resp, out := io.Pipe()
	defer req.Close()
	defer resp.Close()
	done := make(chan error, 1)
	go func() { err := h.Serve(context.Background(), in, out); out.CloseWithError(err); done <- err }()
	if _, err := io.WriteString(req, `{"id":"h42","method":"resources.read","params":{"kind":"rule_set","name":"budget"}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	b, err := bufio.NewReader(resp).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	req.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var reply struct {
		ID     string
		OK     bool
		Result route.ResourceContent
	}
	if err := json.Unmarshal(b, &reply); err != nil {
		t.Fatal(err)
	}
	if reply.ID != "h42" || !reply.OK || !reply.Result.Truncated || reply.Result.Total != n || len(reply.Result.Items) == 0 || reply.Result.Items[0] != row {
		t.Fatalf("unexpected response: ok=%v total=%d", reply.OK, reply.Result.Total)
	}
	if len(b) < (4<<20)-2048 || len(b) >= MaxFrame || !bytes.Contains(b, []byte(`\u0026`)) {
		t.Fatalf("unexpected encoded frame: %d bytes", len(b))
	}
}

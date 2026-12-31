package clientcore

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRecentMemoryWire(t *testing.T) {
	var m recentMemory
	empty, err := json.Marshal(m.snapshot())
	if err != nil || string(empty) != "[]" {
		t.Fatalf("empty memory series: %s, %v", empty, err)
	}
	for i := 1; i <= 40; i++ {
		m.record(int64(i)*2000, uint64(i), true)
	}
	before := m.snapshot()
	if len(before) != 31 || before[0].At != 20000 || before[30].At != 80000 {
		t.Fatal("expected one minute at the sampler cadence")
	}
	m.record(80000, 40, true) // repeated clock value must not erase the ring
	m.record(3680000, 42, true)
	m.record(3682000, 0, false)
	after := m.snapshot()
	if len(after) != 31 || after[28].At != 80000 || after[29].At != 3680000 || after[30].Bytes != nil || *before[0].Bytes != 10 {
		t.Fatal("history changed, sleep was filled, or missing memory was treated as zero")
	}
	status := map[string]any{"memory_recent": after, "groups": []any{}}
	r := Response{ID: "r", OK: true, Result: status}
	wire, err := json.Marshal(r)
	if err != nil || !bytes.Contains(wire, []byte(`"memory_recent":[`)) || !bytes.Contains(wire, []byte(`"bytes":null`)) {
		t.Fatalf("bad working-set history encoding: %s, %v", wire, err)
	}
	short, err := encodeReply("status", r, len(wire)-1)
	if err != nil || bytes.Contains(short, []byte("memory_recent")) || !bytes.Contains(short, []byte(`"groups":[]`)) {
		t.Fatalf("optional history broke frame fallback: %s, %v", short, err)
	}
	m.record(1234, 44, true)
	if got := m.snapshot(); len(got) != 1 || got[0].At != 1234 {
		t.Fatal("clock rollback kept future samples")
	}
}

func TestRecentMemoryIsScopedToRunningServer(t *testing.T) {
	h := newHost(t)
	if _, e := h.Apply(fixture(t, map[string]any{"routing": map[string]any{"final": "direct"}})); e != nil {
		t.Fatal(e)
	}
	if _, e := h.Start(); e != nil {
		t.Fatal(e)
	}
	if rows := h.Status().(map[string]any)["memory_recent"].([]recentMemoryPoint); len(rows) == 0 {
		t.Fatal("start did not prime the history")
	}
	stopped, e := h.Stop()
	if e != nil {
		t.Fatal(e)
	}
	got, err := json.Marshal(stopped.(map[string]any)["memory_recent"])
	if err != nil || string(got) != "[]" {
		t.Fatalf("stopped core retained history: %s, %v", got, err)
	}
}

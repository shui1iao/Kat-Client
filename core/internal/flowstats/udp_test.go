package flowstats

import (
	"encoding/json"
	"testing"
	"time"
)

func TestUDPPathTimings(t *testing.T) {
	var clock timing
	clock.Observe(9999 * time.Microsecond)
	if clock.snapshot().LastSlow != 0 {
		t.Fatal("short interval marked slow")
	}
	clock.Observe(10 * time.Millisecond)
	clock.Observe(125 * time.Microsecond)
	v := clock.snapshot()
	if v.Count != 3 || v.TotalUS != 20124 || v.MaxUS != 10000 || v.Slow != 1 || v.LastSlow == 0 {
		t.Fatalf("bad timing: %+v", v)
	}
	b, err := json.Marshal(Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil || len(fields) != 20 {
		t.Fatalf("unexpected UDP path schema: %s", b)
	}
	for _, key := range []string{"send_queue", "reply_queue", "dial_slot", "egress_lock", "egress_check", "device_lock", "batch_write", "fragment_wait"} {
		var measures map[string]uint64
		if err := json.Unmarshal(fields[key], &measures); err != nil || len(measures) != 5 {
			t.Fatalf("invalid %s timing: %s", key, fields[key])
		}
	}
}

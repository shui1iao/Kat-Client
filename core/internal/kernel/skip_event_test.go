package kernel

import (
	"testing"
	"time"
)

func TestClientSkipBurstKeepsSuppressionWithOrigin(t *testing.T) {
	now := time.Unix(100, 0)
	var got []ClientLogEvent
	l := &eventLog{write: func(line []byte) error {
		e, ok := safeClientLog(now, levelInfo, line)
		if !ok {
			t.Fatalf("invalid skip event: %q", line)
		}
		got = append(got, e)
		return nil
	}}
	k := skipEventKey{rule: 1, reason: "unknown", cause: "process:unknown", detail: AttributionEvidence{Network: "udp", Stage: "owner_match", Method: "tun_tuple"}}
	emit := func(key skipEventKey, ms uint64) { l.emitWithSkip(now, "process_rule_skipped", &key, ms) }
	for i := 0; i < eventBurst; i++ {
		emit(k, 0)
	}
	other, busy := k, k
	other.rule = 5
	busy.detail.Stage = "tuple_busy"
	emit(other, 1)
	emit(busy, 2)
	emit(other, 3)
	if len(got) != eventBurst {
		t.Fatal("changed burst limit")
	}
	now = now.Add(eventWindow)
	emit(k, 4)
	emit(other, 5)
	emit(busy, 6)
	last := got[eventBurst:]
	if len(last) != 3 || last[0].Suppressed != 0 || last[1].Suppressed != 2 || last[2].Suppressed != 1 || last[1].Rule != 5 || last[2].Detail.Attribution.Stage != "tuple_busy" {
		t.Fatalf("misattributed skips: %+v", last)
	}
}

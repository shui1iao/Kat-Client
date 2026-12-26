package clientcore

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSpeedHistoryNonNullJSONAndPersistence(t *testing.T) {
	var sh speedHistory
	now := time.Unix(1795867200, 0)

	// Empty snapshot must serialize fine/coarse as [] rather than null.
	emptyJSON, err := json.Marshal(sh.snapshot(now, 0))
	if err != nil {
		t.Fatalf("marshal empty snapshot: %v", err)
	}
	if strings.Contains(string(emptyJSON), ":null") {
		t.Fatalf("empty speed history serialized null slice: %s", emptyJSON)
	}

	// Record across a 30s coarse bucket boundary and verify bucket flush + snapshot.
	base := time.Unix(1795867200, 0)
	sh.record(base, 0, 0)
	sh.record(base.Add(1*time.Second), 100, 1000)
	sh.record(base.Add(2*time.Second), 300, 3000)
	cur := base.Add(2 * time.Second)
	up, down := uint64(300), uint64(3000)
	for cur.Unix() < 1795867231 {
		cur = cur.Add(10 * time.Second)
		up += 1000
		down += 5000
		sh.record(cur, up, down)
	}
	snap := sh.snapshot(cur, 0)
	if len(snap.Fine) == 0 || len(snap.Coarse) == 0 {
		t.Fatalf("expected non-empty fine (%d) and coarse (%d)", len(snap.Fine), len(snap.Coarse))
	}

	// Stopping/sleeping must flush the open bucket at its real timestamp, never drifting to later "now".
	var stopSH speedHistory
	t0 := time.Unix(1795867200, 0)
	stopSH.record(t0, 0, 0)
	stopSH.record(t0.Add(2*time.Second), 200, 2000)
	stopSH.resetBaseline()
	later := t0.Add(20 * time.Minute)
	laterSnap := stopSH.snapshot(later, 0)
	if len(laterSnap.Coarse) != 1 {
		t.Fatalf("expected 1 flushed coarse bucket after stop, got %d", len(laterSnap.Coarse))
	}
	if laterSnap.Coarse[0].At > t0.Add(30*time.Second).UnixMilli() {
		t.Fatalf("stopped bucket timestamp drifted into the future: got %d, want <= %d", laterSnap.Coarse[0].At, t0.Add(30*time.Second).UnixMilli())
	}

	// Round-trip save & load in an isolated temp workspace using current wall clock.
	// End exactly on a boundary: previously this test intermittently straddled two buckets.
	liveNow := time.Now().Truncate(speedCoarseBucketSec * time.Second)
	hLive := &Host{workspace: t.TempDir()}
	hLive.speed.record(liveNow.Add(-2*time.Second), 0, 0)
	hLive.speed.record(liveNow.Add(-1*time.Second), 200, 4000)
	hLive.speed.record(liveNow, 500, 9000)
	if err := hLive.saveSpeedHistory(true); err != nil {
		t.Fatalf("saveSpeedHistory live: %v", err)
	}
	hReload := &Host{workspace: hLive.workspace}
	hReload.loadSpeedHistory()
	if len(hReload.speed.fine) != 2 || len(hReload.speed.coarse) != 1 {
		t.Fatalf("reloaded counts mismatch: fine=%d coarse=%d", len(hReload.speed.fine), len(hReload.speed.coarse))
	}
}

func TestSpeedEdgesAndOfflineGap(t *testing.T) {
	edge := time.Unix(1795867200, 0)
	base := edge.Add(-500 * time.Millisecond)
	var s speedHistory
	s.record(base, 0, 0)
	s.record(base.Add(200*time.Microsecond), 10, 100)
	if len(s.fine) != 0 {
		t.Fatal("zero-length interval")
	}
	end := base.Add(2 * time.Second)
	s.record(end, 200, 2000)
	snap := s.snapshot(end, 0)
	if len(snap.Fine) != 1 || len(snap.Coarse) != 2 || snap.Coarse[0].From != base.UnixMilli() || snap.Coarse[0].At != edge.UnixMilli() || snap.Coarse[1].From != edge.UnixMilli() || snap.Coarse[1].At != end.UnixMilli() || snap.Coarse[1].Down != 1000 {
		t.Fatalf("unexpected split: %+v", snap)
	}
	s.resetBaseline()
	restart := edge.Add(5 * time.Second)
	s.record(restart, 0, 0)
	s.record(restart.Add(2*time.Second), 100, 300)
	gapEnd := restart.Add(20001 * time.Millisecond)
	s.record(gapEnd, 300, 500)
	if s.latest.At != 0 {
		t.Fatal("rate bridged offline gap")
	}
	s.record(gapEnd.Add(2*time.Second), 400, 700)
	snap = s.snapshot(gapEnd.Add(2*time.Second), end.UnixMilli())
	if len(snap.Coarse) != 2 || len(snap.Fine) != 2 || snap.Coarse[0].From != restart.UnixMilli() || snap.Coarse[1].From != gapEnd.UnixMilli() || snap.Fine[1].From != gapEnd.UnixMilli() {
		t.Fatalf("bridged gap or non-exclusive since: %+v", snap)
	}
	s.record(edge, 500, 800) // Rollback: no synthetic +1ms and no old rate.
	if s.latest.At != 0 {
		t.Fatal("stale rate after clock rollback")
	}
	s.record(edge.Add(2*time.Second), 600, 900)
	snap = s.snapshot(edge.Add(time.Minute), 0)
	if len(snap.Fine) != 1 || len(snap.Coarse) != 2 || snap.Coarse[1].From != edge.UnixMilli() || snap.Coarse[1].At != edge.Add(2*time.Second).UnixMilli() {
		t.Fatalf("unordered speed points: %+v", snap)
	}
}

func TestSpeedLegacyIntervalStaysUnknown(t *testing.T) {
	samples := filterLoadedSpeedSamples([]speedSample{{At: 1000, Down: 10}, {At: 2000, From: 2000}, {At: 3000, From: 2000}}, 0, 4000, 10)
	if len(samples) != 2 || samples[1].From != 2000 {
		t.Fatalf("interval filtering: %+v", samples)
	}
	b, err := json.Marshal(samples[0])
	if err != nil || strings.Contains(string(b), `"from"`) {
		t.Fatalf("fabricated legacy start: %s", b)
	}
}

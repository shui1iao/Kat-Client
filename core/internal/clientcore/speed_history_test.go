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
	liveNow := time.Now().Truncate(time.Second)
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

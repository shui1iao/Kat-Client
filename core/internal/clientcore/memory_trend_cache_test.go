package clientcore

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestTrendAcrossWorkspaceReopen(t *testing.T) {
	dir := t.TempDir()
	h, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Millisecond)
	h.mu.Lock()
	handles := uint64(1012)
	h.trend.push(now, memoryPoint{UnixMS: now.UnixMilli(), TCP: 42, UDP: 22, GC: 77, detail: &memoryDetail{UnixMS: now.UnixMilli(), Handles: &handles, GoThreads: 37}})
	h.trend.dirty = true
	h.mu.Unlock()
	if err = h.Close(); err != nil {
		t.Fatal(err)
	}
	h, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.mu.Lock()
	defer h.mu.Unlock()
	got := h.trend.snapshot(now.Add(time.Second))
	if len(got) != 1 || got[0].TCP != 42 || got[0].UDP != 22 || got[0].GC != 77 || !h.trend.last.Equal(now) {
		t.Fatalf("unexpected restored trend: %+v", got)
	}
	if d := trendDetails(got); len(d) != 1 || d[0].Handles == nil || *d[0].Handles != handles || d[0].GoThreads != 37 {
		t.Fatalf("lost sample detail: %+v", d)
	}
	if rows := h.trend.pending(now.Add(25*time.Hour), false); rows == nil || len(rows) != 0 {
		t.Fatal("expired trend not scheduled for removal")
	}
}

func TestTrendCacheStrictAndBounded(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Millisecond)
	p := memoryPoint{UnixMS: now.UnixMilli(), Heap: 1}
	h := &Host{workspace: dir}
	for _, points := range [][]memoryPoint{
		{p, p}, {{UnixMS: p.UnixMS, Heap: maxLogSeq + 1}}, {{UnixMS: now.Add(time.Hour).UnixMilli()}},
		{{UnixMS: now.Add(-25 * time.Hour).UnixMilli()}}, make([]memoryPoint, trendCapacity+1),
	} {
		if err := h.persistMemoryTrend(points); err != nil {
			t.Fatal(err)
		}
		h.loadMemoryTrend(now)
		if h.trend.count != 0 {
			t.Fatal("accepted corrupt, stale or future samples")
		}
	}
	for _, d := range [][]memoryDetail{{{UnixMS: p.UnixMS + 1}}, {{UnixMS: p.UnixMS}, {UnixMS: p.UnixMS}}, {{UnixMS: p.UnixMS, GoThreads: maxLogSeq + 1}}} {
		b, err := json.Marshal(trendCache{Schema: 1, Points: []memoryPoint{p}, Details: d})
		if err != nil {
			t.Fatal(err)
		}
		if err = atomicWrite(filepath.Join(dir, trendFile), b); err != nil {
			t.Fatal(err)
		}
		if h.loadMemoryTrend(now); h.trend.count != 0 {
			t.Fatal("accepted unbound sample detail")
		}
	}
	b, err := json.Marshal(trendCache{Schema: 1, Points: []memoryPoint{p}})
	if err != nil {
		t.Fatal(err)
	}
	b = append(b[:len(b)-1], `,"other":"unexpected"}`...)
	if err := atomicWrite(filepath.Join(dir, trendFile), b); err != nil {
		t.Fatal(err)
	}
	h.loadMemoryTrend(now)
	if h.trend.count != 0 {
		t.Fatal("unexpected persisted metadata")
	}
}

package clientcore

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"time"
)

// A separate optional cache, never part of the source or traffic checkpoint.
// Its closed schema has no host, process, rule or connection identifiers.
const trendFile = "memory-trend.json"
const trendMaxBytes = 96 << 10
const trendWindow = 24 * time.Hour
const trendCapacity = 288
const trendStep = 5 * time.Minute

type memoryPoint struct {
	UnixMS     int64   `json:"unix_ms"`
	Private    *uint64 `json:"private_bytes,omitempty"`
	WorkingSet *uint64 `json:"working_set_bytes,omitempty"`
	Heap       uint64  `json:"heap_alloc"`
	Goroutines uint64  `json:"goroutines"`
	GC         uint64  `json:"gc_cycles"`
	TCP        uint64  `json:"active_tcp"`
	UDP        uint64  `json:"active_udp"`

	detail *memoryDetail // immutable; exported in a separate table
}

// Installed hosts reject unknown keys inside memory_trend. Bind additions to
// a sample by its timestamp instead of changing the legacy row.
type memoryDetail struct {
	UnixMS      int64   `json:"unix_ms"`
	Handles     *uint64 `json:"handles,omitempty"`
	GoThreads   uint64  `json:"go_threads"`
	GoCommitted uint64  `json:"go_committed_bytes"`
}

func (d memoryDetail) valid() bool {
	return d.GoThreads <= maxLogSeq && d.GoCommitted <= maxLogSeq && (d.Handles == nil || *d.Handles <= maxLogSeq)
}

func trendDetails(rows []memoryPoint) []memoryDetail {
	var out []memoryDetail
	for _, p := range rows {
		if p.detail != nil {
			out = append(out, *p.detail)
		}
	}
	return out
}

type memoryTrend struct {
	points      [trendCapacity]memoryPoint
	next, count int
	last        time.Time
	dirty       bool
	retryAfter  time.Time
}

// Called only from the existing traffic sampler under Host.mu. Do not replay
// skipped ticks after suspend or poll per-flow status to get the counters.
func (h *Host) sampleMemoryLocked(now time.Time) {
	t := &h.trend
	if !t.last.IsZero() && now.Sub(t.last) < trendStep {
		return
	}
	bd := readRuntimeMemoryBreakdown()
	tcp, udp := h.server.ActiveFlowCounts()
	p := memoryPoint{UnixMS: now.UnixMilli(), Heap: bd["heap_alloc"], Goroutines: bd["goroutines"], GC: bd["gc_cycles"], TCP: uint64(max(tcp, 0)), UDP: uint64(max(udp, 0))}
	if priv, ws, ok := processMemorySnapshot(); ok {
		p.Private, p.WorkingSet = priv, &ws
	}
	p.detail = &memoryDetail{UnixMS: p.UnixMS, GoThreads: bd["go_threads"], GoCommitted: bd["go_committed_bytes"]}
	if n, ok := processHandleCount(); ok {
		p.detail.Handles = &n
	}
	t.push(now, p)
	t.dirty = true
}

func (t *memoryTrend) push(now time.Time, p memoryPoint) {
	t.points[t.next] = p
	t.next = (t.next + 1) % trendCapacity
	t.count = min(t.count+1, trendCapacity)
	t.last = now
}

func (t *memoryTrend) snapshot(now time.Time) []memoryPoint {
	out := make([]memoryPoint, 0, t.count)
	cutoff := now.Add(-trendWindow).UnixMilli()
	for i := 0; i < t.count; i++ {
		p := t.points[(t.next+trendCapacity-t.count+i)%trendCapacity]
		if p.UnixMS >= cutoff && p.UnixMS <= now.UnixMilli() {
			out = append(out, p)
		}
	}
	return out
}

type trendCache struct {
	Schema  int            `json:"schema"`
	Points  []memoryPoint  `json:"points"`
	Details []memoryDetail `json:"details,omitempty"`
}

func (p memoryPoint) valid() bool {
	return p.UnixMS > 0 && p.UnixMS <= maxLogSeq && p.Heap <= maxLogSeq &&
		p.Goroutines <= maxLogSeq && p.GC <= maxLogSeq && p.TCP <= maxLogSeq && p.UDP <= maxLogSeq &&
		(p.Private == nil || *p.Private <= maxLogSeq) && (p.WorkingSet == nil || *p.WorkingSet <= maxLogSeq)
}

// Called once after acquiring the workspace lock. Only accept the exact
// encoding this writer produces, including all required numeric fields.
// Corrupt data must never prevent a launch or invalidate a live export.
func (h *Host) loadMemoryTrend(now time.Time) {
	b, err := readPrivate(filepath.Join(h.workspace, trendFile), trendMaxBytes)
	if err != nil {
		return
	}
	var c trendCache
	if json.Unmarshal(b, &c) != nil || c.Schema != 1 || c.Points == nil || len(c.Points) > trendCapacity {
		return
	}
	canonical, err := json.Marshal(c)
	if err != nil || !bytes.Equal(canonical, b) {
		return
	}
	for i, p := range c.Points {
		if !p.valid() || i > 0 && p.UnixMS <= c.Points[i-1].UnixMS {
			return
		}
	}
	// Details are ordered and each one belongs to exactly one sample. Files
	// written before this table existed simply have none.
	next := 0
	for i := range c.Points {
		if next < len(c.Details) && c.Details[next].UnixMS == c.Points[i].UnixMS {
			if !c.Details[next].valid() {
				return
			}
			c.Points[i].detail = &c.Details[next]
			next++
		}
	}
	if next != len(c.Details) {
		return
	}
	for _, p := range c.Points {
		if p.UnixMS < now.Add(-trendWindow).UnixMilli() || p.UnixMS > now.UnixMilli() {
			h.trend.dirty = true
			continue
		}
		// Carry the sampling cadence through the short-lived non-TUN core.
		h.trend.push(time.UnixMilli(p.UnixMS), p)
	}
}

// Called under Host.mu. Prune even when the core is stopped. Endpoints
// suffice because the ring is chronological; a clock rollback drops future
// samples instead of blocking collection until wall time catches up.
func (t *memoryTrend) pending(now time.Time, force bool) []memoryPoint {
	if t.count > 0 {
		first := t.points[(t.next+trendCapacity-t.count)%trendCapacity].UnixMS
		if first < now.Add(-trendWindow).UnixMilli() || t.last.UnixMilli() > now.UnixMilli() {
			rows := t.snapshot(now)
			*t = memoryTrend{dirty: true, retryAfter: t.retryAfter}
			for _, p := range rows {
				t.push(time.UnixMilli(p.UnixMS), p)
			}
		}
	}
	if !t.dirty || !force && now.Before(t.retryAfter) {
		return nil
	}
	t.dirty = false
	t.retryAfter = time.Time{}
	return t.snapshot(now)
}

// The sampler is the only writer until Close joins it. No disk I/O on
// status or per-flow paths; a failed write leaves the previous file intact.
func (h *Host) persistMemoryTrend(rows []memoryPoint) error {
	b, err := json.Marshal(trendCache{Schema: 1, Points: rows, Details: trendDetails(rows)})
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(h.workspace, trendFile), b)
}

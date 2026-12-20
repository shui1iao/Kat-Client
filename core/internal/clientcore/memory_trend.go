package clientcore

import "time"

// This ring lives only for the process lifetime. It never joins traffic history
// on disk and cannot retain host, rule or connection identifiers.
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
}

type memoryTrend struct {
	points      [trendCapacity]memoryPoint
	next, count int
	last        time.Time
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
	t.push(now, p)
}

func (t *memoryTrend) push(now time.Time, p memoryPoint) {
	t.points[t.next] = p
	t.next = (t.next + 1) % trendCapacity
	t.count = min(t.count+1, trendCapacity)
	t.last = now
}

func (t *memoryTrend) snapshot(now time.Time) []memoryPoint {
	out := make([]memoryPoint, 0, t.count)
	cutoff := now.Add(-24 * time.Hour).UnixMilli()
	for i := 0; i < t.count; i++ {
		p := t.points[(t.next+trendCapacity-t.count+i)%trendCapacity]
		if p.UnixMS >= cutoff && p.UnixMS <= now.UnixMilli() {
			out = append(out, p)
		}
	}
	return out
}

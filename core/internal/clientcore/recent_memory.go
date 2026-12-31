package clientcore

import "time"

// One minute of running time, including both endpoints. Unlike speedHistory
// and the diagnostic trend, this belongs to one live server and is never saved.
const recentMemoryCapacity = int(time.Minute/speedInterval) + 1

type recentMemoryPoint struct {
	At    int64   `json:"at"`
	Bytes *uint64 `json:"bytes"` // nil is a missed reading, not zero usage
}

type recentMemory struct {
	points      [recentMemoryCapacity]recentMemoryPoint
	next, count int
}

// Host.mu protects recording and snapshotting. Don't manufacture ticks on wake.
func (m *recentMemory) sample(now time.Time) {
	ws, ok := processMemoryBytes()
	m.record(now.UnixMilli(), ws, ok)
}

func (m *recentMemory) record(at int64, ws uint64, ok bool) {
	if m.count > 0 {
		last := m.points[(m.next+recentMemoryCapacity-1)%recentMemoryCapacity].At
		if at == last {
			return // Coalesced ticks in one millisecond are one sample.
		}
		if at < last {
			// A clock correction must not put the next reading behind old ones.
			*m = recentMemory{}
		}
	}
	p := recentMemoryPoint{At: at}
	if ok {
		p.Bytes = &ws
	}
	m.points[m.next] = p
	m.next = (m.next + 1) % recentMemoryCapacity
	m.count = min(m.count+1, recentMemoryCapacity)
}

func (m *recentMemory) snapshot() []recentMemoryPoint {
	out := make([]recentMemoryPoint, m.count)
	start := (m.next + recentMemoryCapacity - m.count) % recentMemoryCapacity
	n := copy(out, m.points[start:])
	copy(out[n:], m.points[:m.count-n])
	return out
}

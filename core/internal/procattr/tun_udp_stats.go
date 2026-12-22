package procattr

import (
	"runtime"
	"sync/atomic"
	"time"
)

type udpProofKind uint8

const (
	proofSamePID udpProofKind = iota + 1
	proofWildcard
)

// Windows TUN only. These process-lifetime totals contain no tuple, PID,
// process name, or path. A failed proof may also be a cache hit.
type UDPAttribution struct {
	Lookups          uint64 `json:"lookups"`
	CacheHits        uint64 `json:"cache_hits"`
	CacheHitBPS      uint64 `json:"cache_hit_bps"`
	MissTotalUS      uint64 `json:"miss_total_us"`
	MissMaxUS        uint64 `json:"miss_max_us"`
	TableCalls       uint64 `json:"table_calls"`
	TableTotalUS     uint64 `json:"table_total_us"`
	TableMaxUS       uint64 `json:"table_max_us"`
	SamePIDVerified  uint64 `json:"same_pid_verified"`
	WildcardVerified uint64 `json:"wildcard_verified"`
	Ambiguous        uint64 `json:"ambiguous"`
	Busy             uint64 `json:"busy"`
	Timeouts         uint64 `json:"timeouts"`
}

type udpTiming struct{ count, totalNS, maxNS atomic.Uint64 }

func (t *udpTiming) observe(d time.Duration) {
	ns := uint64(d)
	t.totalNS.Add(ns)
	for prev := t.maxNS.Load(); ns > prev && !t.maxNS.CompareAndSwap(prev, ns); prev = t.maxNS.Load() {
	}
	t.count.Add(1)
}

var udpStats struct {
	hits, samePID, wildcard, ambiguous, busy, timeouts atomic.Uint64
	miss, table                                        udpTiming
}

func recordUDPMiss(id Identity, d time.Duration) {
	udpStats.miss.observe(d)
	switch id.udpProof {
	case proofSamePID:
		udpStats.samePID.Add(1)
	case proofWildcard:
		udpStats.wildcard.Add(1)
	}
	switch id.stage {
	case stageTupleBusy:
		udpStats.busy.Add(1)
	case stageTupleTimeout:
		udpStats.timeouts.Add(1)
	default:
		if id.Status == "ambiguous" {
			udpStats.ambiguous.Add(1)
		}
	}
}
func SnapshotUDPAttribution() *UDPAttribution {
	if runtime.GOOS != "windows" {
		return nil
	}
	hits := udpStats.hits.Load()
	n := hits + udpStats.miss.count.Load()
	var rate uint64
	if n > 0 {
		rate = hits * 10000 / n
	}
	return &UDPAttribution{Lookups: n, CacheHits: hits, CacheHitBPS: rate,
		MissTotalUS: udpStats.miss.totalNS.Load() / 1000, MissMaxUS: udpStats.miss.maxNS.Load() / 1000,
		TableCalls: udpStats.table.count.Load(), TableTotalUS: udpStats.table.totalNS.Load() / 1000, TableMaxUS: udpStats.table.maxNS.Load() / 1000,
		SamePIDVerified: udpStats.samePID.Load(), WildcardVerified: udpStats.wildcard.Load(), Ambiguous: udpStats.ambiguous.Load(), Busy: udpStats.busy.Load(), Timeouts: udpStats.timeouts.Load()}
}

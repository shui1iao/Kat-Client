// Package flowstats records bounded, process-wide Windows TUN path diagnostics.
// No addresses, flow identifiers or packet contents are retained.
package flowstats

import (
	"sync/atomic"
	"time"
)

var (
	FragmentWait                                                                     timing
	FragmentBusy, FragmentTimeout                                                    atomic.Uint64
	SendQueue, ReplyQueue, DialSlot, EgressLock, EgressCheck, DeviceLock, BatchWrite timing
	IngressDrop, SendDrop, ReplyDrop, RingRetry, RingDrop                            atomic.Uint64
	OwnerRetry, OwnerRecovered, OwnerChange, OwnerRetire, MappingOpen                atomic.Uint64
)

// Stamp is only for queue entries in this process. Keep the monotonic clock
// without storing a full time.Time (and another pointer) in every queue slot.
var origin = time.Now()

func Stamp() time.Duration { return time.Since(origin) }

type timing struct {
	count, totalNS, maxNS, slow, lastSlow atomic.Uint64
}

func (t *timing) Observe(d time.Duration) {
	ns := uint64(max(d, 0))
	t.count.Add(1)
	t.totalNS.Add(ns)
	for old := t.maxNS.Load(); ns > old && !t.maxNS.CompareAndSwap(old, ns); old = t.maxNS.Load() {
	}
	if d >= 10*time.Millisecond {
		t.slow.Add(1)
		t.lastSlow.Store(uint64(time.Now().UnixMilli()))
	}
}

// Each field is sampled independently. The snapshot never stalls forwarding.
type Latency struct {
	Count    uint64 `json:"count"`
	TotalUS  uint64 `json:"total_us"`
	MaxUS    uint64 `json:"max_us"`
	Slow     uint64 `json:"slow_10ms"`
	LastSlow uint64 `json:"last_slow_unix_ms"`
}

func (t *timing) snapshot() Latency {
	return Latency{t.count.Load(), t.totalNS.Load() / 1000, t.maxNS.Load() / 1000, t.slow.Load(), t.lastSlow.Load()}
}

type UDPPath struct {
	FragmentWait    Latency `json:"fragment_wait"`
	FragmentBusy    uint64  `json:"fragment_busy"`
	FragmentTimeout uint64  `json:"fragment_timeout"`
	SendQueue       Latency `json:"send_queue"`
	ReplyQueue      Latency `json:"reply_queue"`
	DialSlot        Latency `json:"dial_slot"`
	EgressLock      Latency `json:"egress_lock"`
	EgressCheck     Latency `json:"egress_check"`
	DeviceLock      Latency `json:"device_lock"`
	BatchWrite      Latency `json:"batch_write"`
	IngressDrop     uint64  `json:"ingress_drop"`
	SendDrop        uint64  `json:"send_drop"`
	ReplyDrop       uint64  `json:"reply_drop"`
	RingRetry       uint64  `json:"ring_retry"`
	RingDrop        uint64  `json:"ring_drop"`
	OwnerRetry      uint64  `json:"owner_retry"`
	OwnerRecovered  uint64  `json:"owner_recovered"`
	OwnerChange     uint64  `json:"owner_change"`
	OwnerRetire     uint64  `json:"owner_retire"`
	MappingOpen     uint64  `json:"mapping_open"`
}

func Snapshot() *UDPPath {
	return &UDPPath{
		FragmentWait: FragmentWait.snapshot(), FragmentBusy: FragmentBusy.Load(), FragmentTimeout: FragmentTimeout.Load(),
		SendQueue: SendQueue.snapshot(), ReplyQueue: ReplyQueue.snapshot(), DialSlot: DialSlot.snapshot(),
		EgressLock: EgressLock.snapshot(), EgressCheck: EgressCheck.snapshot(), DeviceLock: DeviceLock.snapshot(), BatchWrite: BatchWrite.snapshot(),
		IngressDrop: IngressDrop.Load(), SendDrop: SendDrop.Load(), ReplyDrop: ReplyDrop.Load(), RingRetry: RingRetry.Load(), RingDrop: RingDrop.Load(),
		OwnerRetry: OwnerRetry.Load(), OwnerRecovered: OwnerRecovered.Load(), OwnerChange: OwnerChange.Load(), OwnerRetire: OwnerRetire.Load(), MappingOpen: MappingOpen.Load(),
	}
}

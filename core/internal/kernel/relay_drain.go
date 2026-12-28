package kernel

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Once one transfer has finished, only the surviving direction can advance
// this clock. The first installation can race a read/write on that direction.
type relayDrain struct {
	a, b                          net.Conn
	timeout                       time.Duration
	started, clientSet, targetSet atomic.Bool
	pending                       atomic.Int64 // bytes inside a write that has not returned
	mu                            sync.Mutex
	deadline                      time.Time
	grace                         time.Time // for the writes pending now, granted once
}

// reserve registers a large write before it enters the transport. It fails
// once the drain began: refresh stores started before it reads pending, so
// either refresh counts this write or the caller splits it.
func (d *relayDrain) reserve(n int64) bool {
	d.pending.Add(n)
	if d.started.Load() {
		d.pending.Add(-n)
		d.refresh() // it may have allowed time for this write as a whole
		return false
	}
	return true
}

const maxDrainSteps = 8 // one 64 KiB copy buffer

func (d *relayDrain) refresh() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.started.Store(true)
	// A write that was already in the transport when the drain began cannot
	// report progress until it returns. Allow it the time the same bytes get
	// as separate drain writes, instead of one interval for all of them.
	// Reads on the other side must not renew it for the same blocked write.
	now := time.Now()
	until := now.Add(d.timeout)
	if pending := d.pending.Load(); pending <= 0 {
		d.grace = time.Time{}
	} else {
		if d.grace.IsZero() {
			steps := min((pending+smallRelayBufSize-1)/smallRelayBufSize, maxDrainSteps)
			d.grace = now.Add(time.Duration(steps) * d.timeout)
		}
		if d.grace.After(until) {
			until = d.grace
		}
	}
	d.install(until)
}

// Keep per-side proof of installation for the stream failure classifier.
// A wrapper can install a deadline but return an error, or expire it early.
func (d *relayDrain) install(until time.Time) {
	d.deadline = until
	d.clientSet.Store(false)
	d.targetSet.Store(false)
	d.clientSet.Store(d.a.SetDeadline(until) == nil)
	d.targetSet.Store(d.b.SetDeadline(until) == nil)
}

func tcpPairProgress(a, b net.Conn) (uint64, bool) {
	ra, wa, oka := tcpConnProgress(a)
	rb, wb, okb := tcpConnProgress(b)
	return ra + wa + rb + wb, oka || okb
}

// Delayed ACKs or the FIN on the completed half are not drain activity.
func tcpDirectionProgress(src, dst net.Conn) (uint64, bool) {
	r, _, okr := tcpConnProgress(src)
	_, w, okw := tcpConnProgress(dst)
	return r + w, okr || okw
}

// A splice can be making steady progress without returning to userspace
// (even one 64 KiB metering chunk may take longer than DrainTimeout). Do not
// arm an absolute socket deadline under it. Sample kernel counters only during
// the half-close, then interrupt both read and write on genuine inactivity.
func (d *relayDrain) watchSplice(completed string) func() {
	src, dst := d.a, d.b
	if completed == "upload" {
		src, dst = d.b, d.a
	}
	d.started.Store(true)
	previous, _ := tcpDirectionProgress(src, dst)
	until := time.Now().Add(d.timeout)
	step := min(250*time.Millisecond, max(time.Millisecond, d.timeout/4))
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(min(step, d.timeout))
		defer timer.Stop()
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
				if current, ok := tcpDirectionProgress(src, dst); ok && current != previous {
					previous = current
					until = time.Now().Add(d.timeout)
				}
				remaining := time.Until(until)
				if remaining <= 0 {
					d.mu.Lock()
					d.install(until)
					d.mu.Unlock()
					return
				}
				timer.Reset(min(step, remaining))
			}
		}
	}()
	return func() { close(stop); <-done }
}

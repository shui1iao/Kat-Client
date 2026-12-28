package tunstack

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
)

// Bound encoded fragment sets process-wide, including while writers sleep.
// A 64 KiB datagram temporarily costs about twice its size during encoding.
// Apply backpressure to the existing synchronous caller before copying any
// bytes. Small replies never take a slot; there is no extra packet queue.
var udpFragmentSlots = make(chan struct{}, 8)

// Bound even the number of callers parked with their own payloads. Allow
// another 8 MiB at maximum UDP size, without copying or queueing the data.
var udpFragmentWaiters = make(chan struct{}, (8<<20)/(1<<16))
var errUDPFragmentBusy = errors.New("TUN_UDP_FRAGMENT_BUSY")

// ReplyGuard belongs to one outbound mapping, not the shared TUN source.
// BeginWrite is called only with the device writer ready, never while waiting
// for capacity. A successful begin must be paired with exactly one end.
type ReplyGuard interface {
	Revoked() <-chan struct{}
	BeginWrite() bool
	EndWrite()
}

func (c *sourceConn) reserveUDPFragments(revoked <-chan struct{}, retry *ringRetry) error {
	if !c.udpWriteCurrent() {
		return net.ErrClosed
	}
	select {
	case <-revoked:
		return net.ErrClosed
	default:
	}
	start := time.Now()
	retry.deadline = start.Add(batchRetryWindow)
	select {
	case udpFragmentSlots <- struct{}{}:
		return nil
	default:
	}
	select {
	case udpFragmentWaiters <- struct{}{}:
		defer func() { <-udpFragmentWaiters }()
	default:
		c.r.dropped.Add(1)
		flowstats.FragmentBusy.Add(1)
		return errUDPFragmentBusy
	}
	defer func() { flowstats.FragmentWait.Observe(time.Since(start)) }()
	timer := time.NewTimer(time.Until(retry.deadline))
	defer timer.Stop()
	select {
	case udpFragmentSlots <- struct{}{}:
		if time.Now().Before(retry.deadline) {
			return nil
		}
		<-udpFragmentSlots
	case <-timer.C:
	case <-c.closed:
		return net.ErrClosed
	case <-revoked:
		return net.ErrClosed
	case <-c.r.ctx.Done():
		return net.ErrClosed
	case <-c.r.failed:
		return net.ErrClosed
	}
	c.r.dropped.Add(1)
	flowstats.FragmentTimeout.Add(1)
	return errUDPFragmentBusy
}

func (c *sourceConn) udpWriteCurrent() bool {
	select {
	case <-c.closed:
		return false
	case <-c.r.ctx.Done():
		return false
	default:
	}
	c.r.mu.Lock()
	valid := c.currentLocked()
	c.r.mu.Unlock()
	return valid
}

func (c *sourceConn) WriteFromGuarded(b []byte, peer netip.AddrPort, guard ReplyGuard) (int, error) {
	r := c.r
	var retry ringRetry
	var revoked <-chan struct{}
	if guard != nil {
		revoked = guard.Revoked()
	}
	// Match UDPReply's IPv4/IPv6 unfragmented payload limits.
	if len(b) > UDPMTU-48 && len(b) <= 65527 && (!peer.Addr().Is4() || len(b) > UDPMTU-28) {
		if err := c.reserveUDPFragments(revoked, &retry); err != nil {
			return 0, err
		}
		defer func() { <-udpFragmentSlots }()
	}
	// Encode exactly once. A retry must use the same IP ID, checksum, and
	// fragment offset, even when another source writes between attempts.
	pkts, err := UDPReply(peer, c.key.source, b, r.packetID.Add(1))
	if err != nil {
		if !c.udpWriteCurrent() {
			return 0, net.ErrClosed
		}
		return 0, err
	}
	err = r.writeReply(pkts, &retry, c.closed, revoked, guard, c.udpWriteCurrent, &c.lastActive)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// Share fair per-fragment device access and a single congestion budget for
// both UDP and ICMP. No mapping gate is held across a yield or timer.
func (r *Runtime) writeReply(pkts [][]byte, retry *ringRetry, closed, revoked <-chan struct{}, guard ReplyGuard, current func() bool, active *atomic.Int64) error {
	probe, _ := r.cfg.Device.(packetBatchProber)
	yields := 0
	var err error
	for i := 0; i < len(pkts); {
		select {
		case <-revoked:
			return net.ErrClosed
		default:
		}
		r.lockWrite()
		if !current() {
			r.writeMu.Unlock()
			return net.ErrClosed
		}
		if guard != nil && !guard.BeginWrite() {
			r.writeMu.Unlock()
			// A mandatory proof can start between probes. Leave the writer
			// before waiting, then revalidate both source and mapping for
			// this same unsent fragment. Never reset the ring budget.
			if gate, ok := guard.(interface{ WaitWrite() bool }); ok && gate.WaitWrite() {
				continue
			}
			return net.ErrClosed
		}
		if active != nil && i == 0 && yields == 0 {
			active.Store(time.Now().UnixNano())
		}
		if probe != nil {
			// One direct allocation only: even quick cooperative yields must
			// happen outside both the runtime and native device write locks.
			var n int
			n, err = probe.TryWritePackets(pkts[i:i+1:i+1], false)
			if (err == nil && n != 1) || (err != nil && n != 0) {
				err = io.ErrShortWrite
			}
		} else {
			err = r.cfg.Device.WritePacket(pkts[i])
		}
		if guard != nil {
			guard.EndWrite()
		}
		r.writeMu.Unlock()
		if err == nil {
			i++
			if probe == nil && i < len(pkts) {
				// A legacy call may have slept. Let a woken writer run before
				// trying to reacquire the mutex for the next fragment.
				runtime.Gosched()
			}
			continue
		}
		if !isWintunRingFull(err) {
			r.fatal("TUN_DEVICE_WRITE_FAILED", err)
			return err
		}
		// Legacy writers already consumed their retries. For direct probes
		// share both budgets across the entire datagram, not per fragment.
		if probe != nil && yields < 8 {
			yields++
			runtime.Gosched()
			continue
		}
		if probe == nil || !retry.available() {
			r.dropRingFull()
			return err // no useful tail after a missing fragment
		}
		if !retry.wait(r, closed, revoked) {
			return net.ErrClosed
		}
	}
	return nil
}

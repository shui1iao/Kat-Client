// Zero-copy batched TUN packet pump for Kat's pure-Go System Stack.
package tunstack

import (
	"errors"
	"io"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
)

const (
	tunReadBatchSize = 16
	tunBatchSlotSize = 65536

	// One slow-retry allowance per pump batch or UDP datagram, not per frame.
	batchRetryDelay  = time.Millisecond
	batchRetryLimit  = 8
	batchRetryWindow = 8 * time.Millisecond
)

// A probe returns the committed prefix and a retryable ring-full error for
// the first unsent frame. It never sleeps. Only the first probe may spend a
// bounded fast-yield budget; later probes must try allocation directly.
type packetBatchProber interface {
	TryWritePackets(pkts [][]byte, fastRetry bool) (int, error)
}

type wintunRingFullError interface {
	error
	WintunRingFull() bool
}

func isWintunRingFull(err error) bool {
	var target wintunRingFullError
	return errors.As(err, &target) && target.WintunRingFull()
}

func (r *Runtime) lockWrite() {
	if r.writeMu.TryLock() {
		return
	}
	start := time.Now()
	r.writeMu.Lock()
	flowstats.DeviceLock.Observe(time.Since(start))
}

func (r *Runtime) dropRingFull() {
	r.dropped.Add(1)
	flowstats.RingDrop.Add(1)
}

func (r *Runtime) writeRawPacket(pkt []byte) {
	r.lockWrite()
	err := r.cfg.Device.WritePacket(pkt)
	r.writeMu.Unlock()
	if err != nil {
		if isWintunRingFull(err) {
			r.dropRingFull()
			return
		}
		r.fatal("TUN_DEVICE_WRITE_FAILED", err)
	}
}

// ringRetry is local to one synchronous write. It starts a timer only on
// congestion. An elapsed coarse tick must not buy a new window on progress.
type ringRetry struct {
	deadline time.Time
	timer    *time.Timer
	waits    int
}

func (b *ringRetry) available() bool {
	return b.waits < batchRetryLimit && (b.deadline.IsZero() || time.Now().Before(b.deadline))
}

// Called outside both writer locks. False means cancellation, not exhaustion.
func (b *ringRetry) wait(r *Runtime, closed, revoked <-chan struct{}) bool {
	if b.deadline.IsZero() {
		b.deadline = time.Now().Add(batchRetryWindow)
	}
	delay := min(batchRetryDelay, time.Until(b.deadline))
	if b.timer == nil {
		b.timer = time.NewTimer(delay)
	} else {
		b.timer.Reset(delay)
	}
	b.waits++
	flowstats.RingRetry.Add(1)
	select {
	case <-b.timer.C:
		return true
	case <-r.ctx.Done():
	case <-r.failed:
	case <-closed:
	case <-revoked:
	}
	b.timer.Stop()
	return false
}

func (r *Runtime) writeRawBatch(bw PacketBatchWriter, pkts [][]byte) bool {
	probe, canRetry := bw.(packetBatchProber)
	var retry ringRetry
	for len(pkts) > 0 {
		r.lockWrite()
		select {
		case <-r.ctx.Done():
			r.writeMu.Unlock()
			return false
		case <-r.failed:
			r.writeMu.Unlock()
			return false
		default:
		}
		start := time.Now()
		var written int
		var err error
		if canRetry {
			written, err = probe.TryWritePackets(pkts, retry.waits == 0)
		} else {
			// Legacy writers already exhausted their own retries on ring full.
			written, err = bw.WritePackets(pkts)
		}
		d := time.Since(start)
		r.writeMu.Unlock()
		flowstats.BatchWrite.Observe(d)

		if written < 0 || written > len(pkts) || (written == 0 && err == nil) {
			r.fatal("TUN_DEVICE_WRITE_FAILED", io.ErrShortWrite)
			return false
		}
		pkts = pkts[written:]
		if err == nil {
			continue
		}
		if !isWintunRingFull(err) || len(pkts) == 0 {
			r.fatal("TUN_DEVICE_WRITE_FAILED", err)
			return false
		}
		// Keep ownership of the read scratch, but neither writer lock, while
		// waiting. Stop/fatal can interrupt even a coarsely scheduled timer.
		if canRetry && retry.available() {
			if !retry.wait(r, nil, nil) {
				return false
			}
			continue
		}
		// Never discard the tail wholesale: a smaller/next packet may fit.
		r.dropRingFull()
		pkts = pkts[1:]
	}
	return true
}

// dispatchPacket parses a raw L3 packet and either:
//   - rewrites TCP packets in-place (returning out = pkt.raw or an explicit RST)
//   - reassembles fragmented IPv4/IPv6 packets and routes UDP/ICMP directly
//
// Returning a non-nil slice asks the pump to write that frame back to the TUN device.
func (r *Runtime) dispatchPacket(raw []byte) []byte {
	pkt, frag, ok := parseIPPacket(raw)
	if !ok {
		r.dropped.Add(1)
		return nil
	}
	if frag != nil {
		if r.reasm == nil {
			r.dropped.Add(1)
			return nil
		}
		var complete bool
		pkt, complete = r.reasm.push(frag)
		if !complete {
			return nil
		}
	}

	switch pkt.proto {
	case ipProtoTCP:
		if r.tcpSys == nil {
			r.dropped.Add(1)
			return nil
		}
		rewritten, rst := r.tcpSys.handleTCPInPlace(pkt)
		if rewritten {
			return pkt.raw
		}
		return rst
	case ipProtoUDP:
		r.handleUDP(pkt)
		return nil
	case ipProtoICMPv4:
		if r.hasICMP {
			r.icmpPacket4(pkt)
		}
		return nil
	case ipProtoICMPv6:
		if r.hasICMP {
			r.icmpPacket6(pkt)
		}
		return nil
	default:
		r.dropped.Add(1)
		return nil
	}
}

func (r *Runtime) readPackets() {
	br, hasBatchRead := r.cfg.Device.(PacketBatchReader)
	bw, hasBatchWrite := r.cfg.Device.(PacketBatchWriter)

	if hasBatchRead {
		backing := make([]byte, tunReadBatchSize*tunBatchSlotSize)
		bufs := make([][]byte, tunReadBatchSize)
		for i := range bufs {
			bufs[i] = backing[i*tunBatchSlotSize : (i+1)*tunBatchSlotSize]
		}
		sizes := make([]int, tunReadBatchSize)
		outBatch := make([][]byte, 0, tunReadBatchSize)
		for {
			cnt, e := br.ReadPackets(bufs, sizes)
			if e != nil && cnt == 0 {
				r.fatal("TUN_DEVICE_READ_FAILED", e)
				return
			}
			if r.ctx.Err() != nil {
				return
			}
			outBatch = outBatch[:0]
			for i := 0; i < cnt; i++ {
				n := sizes[i]
				if n <= 0 || n > len(bufs[i]) {
					r.dropped.Add(1)
					continue
				}
				if out := r.dispatchPacket(bufs[i][:n]); len(out) > 0 {
					outBatch = append(outBatch, out)
				}
			}
			if len(outBatch) > 0 {
				if hasBatchWrite {
					if !r.writeRawBatch(bw, outBatch) {
						return
					}
				} else {
					for _, p := range outBatch {
						r.writeRawPacket(p)
						if r.ctx.Err() != nil {
							return
						}
					}
				}
			}
			if e != nil {
				r.fatal("TUN_DEVICE_READ_FAILED", e)
				return
			}
		}
	}

	scratch := make([]byte, 65535)
	for {
		n, e := r.cfg.Device.ReadPacket(scratch)
		if e != nil {
			r.fatal("TUN_DEVICE_READ_FAILED", e)
			return
		}
		if r.ctx.Err() != nil {
			return
		}
		if n <= 0 || n > len(scratch) {
			r.dropped.Add(1)
			continue
		}
		if out := r.dispatchPacket(scratch[:n]); len(out) > 0 {
			r.writeRawPacket(out)
		}
	}
}

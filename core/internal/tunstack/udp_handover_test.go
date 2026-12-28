package tunstack

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestCarryOnlyFullySentSameFamilyDirectUDP(t *testing.T) {
	epoch := uint64(11)
	admit := true
	r := &Runtime{ctx: context.Background(), cfg: Config{Admitting: func() bool { return admit }, Epoch: func() uint64 { return epoch }}, active: map[net.Conn]struct{}{}, udpSources: map[sourceKey]*sourceConn{}, udpDrained: make(chan struct{})}
	mk := func(endpoint string, completed bool) *sourceConn {
		key := sourceKey{netip.MustParseAddrPort(endpoint), epoch}
		life, cancel := context.WithCancel(r.ctx)
		c := &sourceConn{r: r, key: key, cancel: cancel, closed: make(chan struct{}), admitted: 1}
		if completed {
			c.DirectDatagramDone()
		}
		r.udpSources[key] = c
		r.active[c] = struct{}{}
		r.udpHandlers++
		r.pending++
		r.wg.Add(1)
		go func() { <-life.Done(); r.release(c) }()
		return c
	}
	keep := mk("198.18.0.1:5000", true)
	busy := mk("198.18.0.1:5001", false)
	changed := mk("[fd4b:6174::1]:5000", true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	admit = false
	if err := r.QuiesceExceptDirect(ctx, false); err != nil {
		t.Fatal(err)
	}
	if keep.DatagramCurrent() || r.udpHandlers != 1 {
		t.Fatal("admitted while paused or old handler still running")
	}
	epoch++
	if err := r.Resume(); err != nil {
		t.Fatal(err)
	}
	if keep.AdmittedUDPEpoch(epoch) {
		t.Fatal("resume bypassed OS gate")
	}
	admit = true
	if !keep.AdmittedUDPEpoch(epoch) || keep.AdmittedUDPEpoch(epoch-1) || busy.DatagramCurrent() || changed.DatagramCurrent() {
		t.Fatal("wrong source survived handover")
	}
	r.Quiesce()
	if err := r.DrainUDP(ctx); err != nil {
		t.Fatal(err)
	}
	r.wg.Wait()
}

func TestUDPFragmentHandoverEpoch(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		src, dst := netip.MustParseAddrPort("198.18.0.1:5500"), netip.MustParseAddrPort("203.0.113.1:5501")
		if v6 {
			src, dst = netip.MustParseAddrPort("[fd4b:6174::1]:5500"), netip.MustParseAddrPort("[2001:db8::1]:5501")
		}
		epoch := uint64(11)
		r := &Runtime{ctx: t.Context(), cfg: Config{Admitting: func() bool { return true }, Epoch: func() uint64 { return epoch }}, reasm: newIPReassembler(), udpSources: map[sourceKey]*sourceConn{}}
		frames, err := UDPReply(src, dst, make([]byte, 2048), 7)
		if err != nil || len(frames) != 2 {
			t.Fatal(err, len(frames))
		}
		r.dispatchPacket(frames[0])
		if err := r.QuiesceExceptDirect(t.Context(), v6); err != nil {
			t.Fatal(err)
		}
		epoch++
		if err := r.Resume(); err != nil {
			t.Fatal(err)
		}
		k := sourceKey{src, epoch}
		c := &sourceConn{r: r, key: k, queue: make(chan udpMessage, 2)}
		r.udpSources[k] = c
		r.dispatchPacket(frames[1])
		if c.admitted != 0 {
			t.Errorf("v6=%v admitted mixed epochs", v6)
		}
		r.dispatchPacket(frames[0])
		if c.admitted != 1 {
			t.Errorf("v6=%v same epoch fragments failed", v6)
		}
	}
}

type fragmentReadDevice struct {
	*scriptedDevice
	next      func() []byte
	afterCopy func()
}

func (d *fragmentReadDevice) ReadPacket(p []byte) (int, error) {
	n := copy(p, d.next())
	if d.afterCopy != nil {
		d.afterCopy()
		d.afterCopy = nil
	}
	return n, nil
}

type fragmentBatchDevice struct{ *fragmentReadDevice }

func (d fragmentBatchDevice) ReadPackets(p [][]byte, n []int) (int, error) {
	n[0] = copy(p[0], []byte{0}) // unrelated malformed first element
	n[1], _ = d.ReadPacket(p[1])
	return 2, nil
}
func TestUDPFragmentReadFence(t *testing.T) {
	for _, mode := range []string{"same-epoch", "batch", "single", "batch-same-epoch"} {
		t.Run(mode, func(t *testing.T) {
			src, dst := netip.MustParseAddrPort("198.18.0.1:5500"), netip.MustParseAddrPort("203.0.113.1:5501")
			frames, e := UDPReply(src, dst, make([]byte, 2048), 7)
			if e != nil || len(frames) != 2 {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			epoch := uint64(11)
			r := &Runtime{ctx: ctx, cfg: Config{Admitting: func() bool { return true }, Epoch: func() uint64 { return epoch }}, reasm: newIPReassembler(), udpSources: map[sourceKey]*sourceConn{}}
			c := &sourceConn{r: r, queue: make(chan udpMessage, 3)}
			pause := func() {
				r.Quiesce()
				if mode == "batch" || mode == "single" {
					epoch++
				}
				if err := r.Resume(); err != nil {
					t.Fatal(err)
				}
				c.key = sourceKey{src, epoch}
				r.udpSources[c.key] = c
			}
			if mode == "same-epoch" {
				r.dispatchPacket(frames[0])
				pause()
				if r.reasm.totalBytes != 0 {
					t.Error("retained old fragments")
				}
				r.dispatchPacket(frames[1])
				if c.admitted != 0 {
					t.Fatal("old head joined new tail")
				}
				r.dispatchPacket(frames[0])
			} else {
				reads := 0
				d := &fragmentReadDevice{scriptedDevice: newScriptedDevice(1), afterCopy: pause, next: func() []byte {
					reads++
					switch reads {
					case 1:
						return frames[0]
					case 2:
						return frames[1]
					case 3:
						if c.admitted != 0 {
							t.Fatal("read crossing handover seeded new epoch")
						}
						return frames[0]
					default:
						cancel()
						return nil
					}
				}}
				r.cfg.Device = d
				if mode != "single" {
					r.cfg.Device = fragmentBatchDevice{d}
				}
				r.readPackets()
			}
			if c.admitted != 1 {
				t.Fatal("fresh pair lost", c.admitted)
			}
		})
	}
}

// Model the native ring: the first probe finds nothing, then blocks until
// activation. A successful probe owns every frame it copies before returning.
type waitingFragmentDevice struct {
	*scriptedDevice
	frames        [][]byte
	waiting, wake chan struct{}
	cancel        context.CancelFunc
	afterHead     func()
}

func (d *waitingFragmentDevice) read(dst [][]byte, sizes []int, before func()) (int, error) {
	for {
		if before != nil {
			before()
		}
		if d.waiting != nil {
			close(d.waiting)
			d.waiting = nil
			<-d.wake
			continue
		}
		if len(d.frames) == 0 {
			d.cancel()
			return 0, nil
		}
		count := min(len(dst), len(d.frames))
		for i, frame := range d.frames[:count] {
			sizes[i] = copy(dst[i], frame)
			if d.afterHead != nil {
				d.afterHead()
				d.afterHead = nil
			}
		}
		d.frames = d.frames[count:]
		return count, nil
	}
}
func (d *waitingFragmentDevice) ReadPacket(b []byte) (int, error) {
	return d.ReadPacketWithProbe(b, nil)
}
func (d *waitingFragmentDevice) ReadPacketWithProbe(b []byte, before func()) (int, error) {
	var size [1]int
	_, err := d.read([][]byte{b}, size[:], before)
	return size[0], err
}

type waitingFragmentBatch struct{ *waitingFragmentDevice }

func (d waitingFragmentBatch) ReadPackets(b [][]byte, n []int) (int, error) { return d.read(b, n, nil) }
func (d waitingFragmentBatch) ReadPacketsWithProbe(b [][]byte, n []int, before func()) (int, error) {
	return d.read(b, n, before)
}

func TestUDPFragmentEmptyReadWake(t *testing.T) {
	for _, reader := range []string{"single", "batch"} {
		for _, phase := range []string{"startup", "same-epoch", "new-epoch", "already-copied"} {
			t.Run(reader+"/"+phase, func(t *testing.T) {
				src, dst := netip.MustParseAddrPort("198.18.0.1:5500"), netip.MustParseAddrPort("203.0.113.1:5501")
				frames, err := UDPReply(src, dst, make([]byte, 2048), 7)
				if err != nil || len(frames) != 2 {
					t.Fatal(err, len(frames))
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				admit, epoch := phase != "startup", uint64(5)
				waiting, wake := make(chan struct{}), make(chan struct{})
				d := &waitingFragmentDevice{scriptedDevice: newScriptedDevice(1), frames: frames, waiting: waiting, wake: wake, cancel: cancel}
				r := &Runtime{ctx: ctx, cfg: Config{Device: d, Admitting: func() bool { return admit }, Epoch: func() uint64 { return epoch }}, reasm: newIPReassembler(), udpSources: map[sourceKey]*sourceConn{}}
				if reader == "batch" {
					r.cfg.Device = waitingFragmentBatch{d}
				}
				c := &sourceConn{r: r, queue: make(chan udpMessage, 1)}
				activate := func() {
					if phase != "startup" {
						admit = false
						r.Quiesce()
						if phase == "new-epoch" {
							epoch++
						}
						if e := r.Resume(); e != nil {
							t.Error(e)
						}
					}
					admit = true
					c.key = sourceKey{src, epoch}
					r.udpSources[c.key] = c
				}
				if phase == "already-copied" {
					d.afterHead = activate
				}
				done := make(chan struct{})
				go func() { defer close(done); r.readPackets() }()
				<-waiting
				if phase != "already-copied" {
					activate()
				}
				close(wake)
				<-done
				if phase == "already-copied" {
					if c.admitted != 0 || reader == "batch" && r.reasm.totalBytes != 0 {
						t.Fatalf("relabelled copied frames: admitted=%d partial=%d", c.admitted, r.reasm.totalBytes)
					}
					return
				}
				if c.admitted != 1 || r.reasm.totalBytes != 0 {
					t.Fatalf("lost first post-wake datagram: admitted=%d partial=%d drops=%d", c.admitted, r.reasm.totalBytes, r.dropped.Load())
				}
				releaseUDPPooled((<-c.queue).pooled)
			})
		}
	}
}

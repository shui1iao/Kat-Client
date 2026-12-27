package tunstack

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
	"github.com/shui1iao/Kat/internal/tunplatform"
)

type udpProbeDevice struct {
	*scriptedDevice
	probe func([]byte) (int, error)
}

func (d *udpProbeDevice) TryWritePackets(p [][]byte, fast bool) (int, error) {
	if fast || len(p) != 1 {
		panic("UDP must not yield or submit unchecked fragments inside a probe")
	}
	return d.probe(p[0])
}

func (*udpProbeDevice) WritePacket([]byte) error { panic("blocking write on a probe device") }

func udpWriteSources(dev Device, addr string) (*sourceConn, *sourceConn) {
	r := &Runtime{ctx: context.Background(), failed: make(chan struct{}), udpSources: map[sourceKey]*sourceConn{}, cfg: Config{
		Device: dev, Admitting: func() bool { return true }, Epoch: func() uint64 { return 1 },
	}}
	makeConn := func(port uint16) *sourceConn {
		key := sourceKey{netip.AddrPortFrom(netip.MustParseAddr(addr), port), 1}
		c := &sourceConn{r: r, key: key, closed: make(chan struct{})}
		r.udpSources[key] = c
		return c
	}
	return makeConn(41000), makeConn(41001)
}

func TestUDPWriteFragmentsLetOtherSourceThrough(t *testing.T) {
	for _, tc := range []struct{ addr, peer string }{
		{"198.18.0.1", "203.0.113.1:4444"}, {"fd00::1", "[2001:db8::1]:4444"},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dev := &udpProbeDevice{scriptedDevice: newScriptedDevice(1)}
				large, small := udpWriteSources(dev, tc.addr)
				peer := netip.MustParseAddrPort(tc.peer)
				payload := bytes.Repeat([]byte{1, 2, 3, 4}, 4096)
				want, err := UDPReply(peer, large.key.source, payload, 1)
				if err != nil || len(want) < 12 {
					t.Fatalf("want fragmented payload: %v", err)
				}
				short, _ := UDPReply(peer, small.key.source, make([]byte, 96), 2)
				sent, interleaved := 0, false
				dev.probe = func(p []byte) (int, error) {
					if bytes.Equal(p, short[0]) {
						if sent != 1 || interleaved {
							t.Errorf("small packet at fragment %d", sent)
						}
						interleaved = true
						return 1, nil
					}
					if sent >= len(want) || !bytes.Equal(p, want[sent]) {
						t.Errorf("replayed, skipped or corrupted fragment %d", sent)
						return 0, io.ErrUnexpectedEOF
					}
					if sent == 1 && !interleaved {
						return 0, &tunplatform.WintunRingFullError{Cause: 111}
					}
					sent++
					return 1, nil
				}
				before := flowstats.RingRetry.Load()
				start := time.Now()
				done := make(chan struct{})
				go func() {
					defer close(done)
					if n, err := large.WriteFrom(payload, peer); err != nil || n != len(payload) {
						t.Errorf("large n=%d err=%v", n, err)
					}
				}()
				synctest.Wait()
				if sent != 1 || !large.r.writeMu.TryLock() {
					t.Fatal("fragment wait held writer or lost progress")
				}
				large.r.writeMu.Unlock()
				if n, err := small.WriteFrom(make([]byte, 96), peer); n != 96 || err != nil || time.Since(start) != 0 {
					t.Fatalf("small n=%d err=%v delay=%v", n, err, time.Since(start))
				}
				<-done
				if !interleaved || sent != len(want) || large.r.dropped.Load() != 0 || flowstats.RingRetry.Load()-before != 1 {
					t.Fatalf("fragments=%d/%d interleaved=%v drops=%d", sent, len(want), interleaved, large.r.dropped.Load())
				}
			})
		})
	}
}

func TestUDPWriteFragmentBackpressureBypassesSmallPackets(t *testing.T) {
	if len(udpFragmentSlots) != 0 || len(udpFragmentWaiters) != 0 {
		t.Fatal("fragment capacity leaked")
	}
	for _, sem := range []chan struct{}{udpFragmentSlots, udpFragmentWaiters} {
		for range cap(sem) {
			sem <- struct{}{}
		}
		defer func() {
			for len(sem) > 0 {
				<-sem
			}
		}()
	}
	for _, tc := range []struct {
		addr, peer string
		limit      int
	}{
		{"198.18.0.1", "203.0.113.1:4444", UDPMTU - 28}, {"fd00::1", "[2001:db8::1]:4444", UDPMTU - 48},
	} {
		dev := newScriptedDevice(2)
		large, small := udpWriteSources(dev, tc.addr)
		peer := netip.MustParseAddrPort(tc.peer)
		before := flowstats.RingDrop.Load()
		if n, err := large.WriteFrom(make([]byte, tc.limit+1), peer); n != 0 || !errors.Is(err, errUDPFragmentBusy) {
			t.Fatalf("overload n=%d err=%v", n, err)
		}
		if large.r.packetID.Load() != 0 || large.r.dropped.Load() != 1 || large.r.Err() != nil || flowstats.RingDrop.Load() != before {
			t.Fatal("capacity refusal allocated a datagram, failed runtime, or counted as ring loss")
		}
		if n, err := small.WriteFrom(make([]byte, tc.limit), peer); n != tc.limit || err != nil || len(dev.writes) != 1 {
			t.Fatalf("unfragmented n=%d err=%v", n, err)
		}
	}
}

func TestUDPWriteFragmentFencesAndRetryBudget(t *testing.T) {
	for _, mode := range []string{"close", "cancel", "epoch", "admission", "replace", "failure", "full"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dev := &udpProbeDevice{scriptedDevice: newScriptedDevice(1)}
				c, _ := udpWriteSources(dev, "198.18.0.1")
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				c.r.ctx = ctx
				calls := 0
				dev.probe = func(p []byte) (int, error) {
					calls++
					if calls == 1 {
						return 1, nil
					}
					if mode == "failure" {
						return 0, io.EOF
					}
					return 0, &tunplatform.WintunRingFullError{Cause: 111}
				}
				before := flowstats.Snapshot()
				start := time.Now()
				done := make(chan error, 1)
				go func() {
					n, err := c.WriteFrom(make([]byte, 16384), netip.MustParseAddrPort("203.0.113.1:4444"))
					if n != 0 {
						t.Errorf("partial datagram reported n=%d", n)
					}
					done <- err
				}()
				synctest.Wait()
				c.r.mu.Lock()
				blockedAt := calls
				switch mode {
				case "epoch":
					c.r.cfg.Epoch = func() uint64 { return 2 }
				case "admission":
					c.r.cfg.Admitting = func() bool { return false }
				case "replace":
					c.r.udpSources[c.key] = &sourceConn{r: c.r, key: c.key}
				}
				c.r.mu.Unlock()
				switch mode {
				case "close":
					_ = c.Close()
				case "cancel":
					cancel()
				}
				err := <-done
				after := flowstats.Snapshot()
				switch mode {
				case "failure":
					if calls != 2 || !errors.Is(err, io.EOF) || !errors.Is(c.r.Err(), io.EOF) || after.RingRetry != before.RingRetry {
						t.Fatalf("failure swallowed: err=%v fatal=%v calls=%d", err, c.r.Err(), calls)
					}
				case "full":
					if !errors.Is(err, tunplatform.ErrWintunRingFull) || c.r.Err() != nil || after.RingRetry-before.RingRetry != 8 || after.RingDrop-before.RingDrop != 1 || c.r.dropped.Load() != 1 {
						t.Fatalf("wrong ring result: err=%v before=%+v after=%+v", err, before, after)
					}
				default:
					if !errors.Is(err, net.ErrClosed) || calls != blockedAt || c.r.Err() != nil || after.RingDrop != before.RingDrop {
						t.Fatalf("continued after fence: err=%v calls=%d/%d", err, calls, blockedAt)
					}
					if (mode == "close" || mode == "cancel") && time.Since(start) != 0 {
						t.Fatal("close did not interrupt retry timer")
					}
				}
				if len(udpFragmentSlots) != 0 {
					t.Fatal("leaked fragment slot")
				}
			})
		})
	}
}

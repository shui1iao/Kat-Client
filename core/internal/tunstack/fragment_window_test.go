package tunstack

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/tunplatform"
)

// The semaphores must be created inside synctest so a blocked waiter lets
// its clock advance. The test restores both before any other test can run.
func isolatedSlots(t *testing.T, run func()) {
	t.Helper()
	oldSlots, oldWaiters := udpFragmentSlots, udpFragmentWaiters
	if len(oldSlots)+len(oldWaiters) != 0 {
		t.Fatal("leaked capacity before test")
	}
	udpFragmentSlots = make(chan struct{}, cap(oldSlots))
	udpFragmentWaiters = make(chan struct{}, cap(oldWaiters))
	defer func() { udpFragmentSlots, udpFragmentWaiters = oldSlots, oldWaiters }()
	run()
	if len(udpFragmentSlots)+len(udpFragmentWaiters) != 0 {
		t.Fatal("slot leaked")
	}
}

func TestFragmentCongestionOneWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		isolatedSlots(t, func() {
			dev := &udpProbeDevice{scriptedDevice: newScriptedDevice(1), probe: func([]byte) (int, error) { return 0, &tunplatform.WintunRingFullError{Cause: 111} }}
			n := cap(udpFragmentSlots) + cap(udpFragmentWaiters) + 1
			start := time.Now()
			done := make(chan error, n)
			for range n {
				c, _ := udpWriteSources(dev, "198.18.0.1")
				go func() {
					_, err := c.WriteFrom(make([]byte, 1400), netip.MustParseAddrPort("203.0.113.1:443"))
					done <- err
				}()
			}
			full, busy := 0, 0
			for range n {
				err := <-done
				switch {
				case errors.Is(err, errUDPFragmentBusy):
					busy++
				case errors.Is(err, tunplatform.ErrWintunRingFull):
					full++
				default:
					t.Fatal(err)
				}
			}
			elapsed := time.Since(start)
			t.Logf("%d sources: ring losses=%d capacity/timeout=%d elapsed=%v", n, full, busy, elapsed)
			if elapsed != batchRetryWindow || full != cap(udpFragmentSlots) || busy != cap(udpFragmentWaiters)+1 {
				t.Fatal("capacity wait bought a fresh retry window")
			}
		})
	})
}

type fragmentICMPDevice struct {
	*scriptedDevice
	epoch *uint64
	calls int
}

func (d *fragmentICMPDevice) WritePacket([]byte) error { d.calls++; *d.epoch = 2; return nil }
func TestICMPFragmentRechecksEpoch(t *testing.T) {
	epoch := uint64(1)
	dev := &fragmentICMPDevice{scriptedDevice: newScriptedDevice(1), epoch: &epoch}
	c, _ := udpWriteSources(dev, "198.18.0.1")
	r := c.r
	r.cfg.Epoch = func() uint64 { return epoch }
	r.cfg.Ingress = &releaseICMPHook{call: func(context.Context, ICMPEchoRequest) (ICMPEchoReply, bool) { return ICMPEchoReply{}, true }}
	r.admitICMP(ICMPEchoRequest{Source: c.key.source.Addr(), Destination: netip.MustParseAddr("203.0.113.1")}, make([]byte, 16384))
	r.wg.Wait()
	if dev.calls != 1 {
		t.Fatalf("submitted %d ICMP fragments when epoch changed after the first", dev.calls)
	}
}

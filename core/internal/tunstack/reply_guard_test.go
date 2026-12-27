package tunstack

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
	"github.com/shui1iao/Kat/internal/tunplatform"
)

type testReplyGate struct {
	revoked chan struct{}
	held    bool
}

func (g *testReplyGate) Revoked() <-chan struct{} { return g.revoked }
func (g *testReplyGate) BeginWrite() bool {
	select {
	case <-g.revoked:
		return false
	default:
	}
	if g.held {
		panic("duplicate begin")
	}
	g.held = true
	return true
}
func (g *testReplyGate) EndWrite() {
	if !g.held {
		panic("unpaired end")
	}
	g.held = false
}

func TestMappingRevokedDuringFragmentWait(t *testing.T) {
	for _, mode := range []string{"slot", "ring", "lock", "share-window"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				isolatedSlots(t, func() {
					gate := &testReplyGate{revoked: make(chan struct{})}
					calls := 0
					dev := &udpProbeDevice{scriptedDevice: newScriptedDevice(1), probe: func([]byte) (int, error) {
						calls++
						if !gate.held {
							t.Error("submitted outside guard")
						}
						if calls == 1 {
							return 1, nil
						}
						return 0, &tunplatform.WintunRingFullError{Cause: 111}
					}}
					c, _ := udpWriteSources(dev, "198.18.0.1")
					if mode == "lock" {
						// Trigger revocation in the final source check, after taking
						// writeMu. Mutex waits are not durable synctest waits.
						c.r.cfg.Epoch = func() uint64 {
							if c.r.packetID.Load() != 0 {
								close(gate.revoked)
							}
							return 1
						}
					}
					if mode == "slot" || mode == "share-window" {
						for range cap(udpFragmentSlots) {
							udpFragmentSlots <- struct{}{}
						}
						defer func() {
							for len(udpFragmentSlots) > 0 {
								<-udpFragmentSlots
							}
						}()
					}
					before := flowstats.Snapshot()
					start := time.Now()
					done := make(chan error, 1)
					go func() {
						_, err := c.WriteFromGuarded(make([]byte, 16384), netip.MustParseAddrPort("203.0.113.1:443"), gate)
						done <- err
					}()
					synctest.Wait()
					prior := calls
					if gate.held {
						t.Fatal("wait holds mapping")
					}
					if mode == "share-window" {
						time.Sleep(6 * time.Millisecond)
						<-udpFragmentSlots
						if err := <-done; !errors.Is(err, tunplatform.ErrWintunRingFull) || time.Since(start) != batchRetryWindow || flowstats.RingRetry.Load()-before.RingRetry != 2 || flowstats.Snapshot().FragmentWait.TotalUS-before.FragmentWait.TotalUS != 6000 {
							t.Fatalf("slot+ring delay=%v err=%v", time.Since(start), err)
						}
						return
					}
					if mode != "lock" {
						close(gate.revoked)
					} else if prior != 0 {
						t.Fatal("commit after revocation")
					}
					if err := <-done; !errors.Is(err, net.ErrClosed) || calls != prior || gate.held || time.Since(start) != 0 || c.r.dropped.Load() != 0 {
						t.Fatalf("unexpected revoke: %v writes=%d/%d", err, calls, prior)
					}
					if mode == "ring" && prior < 2 {
						t.Fatal("did not enter ring retry")
					}
				})
			})
		})
	}
}

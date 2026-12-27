package direct

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func TestTCPPreferredBudget(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
		delay time.Duration
	}{
		{"single", 1, 1050 * time.Millisecond},
		{"three", 3, 2600 * time.Millisecond},
		{"eleven", 11, 1050 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var ips []netip.Addr
				for i := 1; i <= tc.count; i++ {
					ips = append(ips, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
				}
				start := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				var calls atomic.Int32
				var firstBudget time.Duration
				var chosen netip.Addr
				var elapsed time.Duration
				ctx = outbound.WithDialObserver(ctx, func(_ []netip.Addr, ip netip.Addr) { chosen = ip })
				ctx = outbound.WithTimingObserver(ctx, func(stage outbound.TimingStage, d time.Duration) {
					if stage == outbound.StageDial {
						elapsed = d
					}
				})
				win, peer := net.Pipe()
				defer win.Close()
				defer peer.Close()
				d := New(Options{Timeout: 5 * time.Second,
					Resolve: func(context.Context, string) ([]netip.Addr, error) { return ips, nil },
					DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
						calls.Add(1)
						if netip.MustParseAddrPort(addr).Addr() != ips[0] {
							return nil, syscall.ECONNREFUSED
						}
						deadline, _ := ctx.Deadline()
						firstBudget = deadline.Sub(start)
						select {
						case <-time.After(tc.delay):
							return win, nil
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					},
				})
				c, err := d.DialTCP(ctx, outbound.Addr{Host: "audit.invalid", Port: 443})
				synctest.Wait()
				t.Logf("budget=%v elapsed=%v calls=%d err=%v parent=%v", firstBudget, time.Since(start), calls.Load(), err, ctx.Err())
				if c != win || err != nil || firstBudget != 5*time.Second || chosen != ips[0] || elapsed != tc.delay || int(calls.Load()) != tc.count {
					t.Fatalf("preferred dial failed or misattributed: chosen=%v timing=%v", chosen, elapsed)
				}
			})
		})
	}
}

func TestTCPFallbackRotation(t *testing.T) {
	for _, mode := range []string{"rotate", "cancel", "no_parent_deadline"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first := netip.MustParseAddr("192.0.2.1")
				second, third := first.Next(), first.Next().Next()
				blocked := third.Next()
				ips := []netip.Addr{blocked, first, first, second, third}
				checks := map[netip.Addr]int{}
				check := func(_ context.Context, ap netip.AddrPort) bool {
					checks[ap.Addr()]++
					return ap.Addr() == blocked
				}
				start := time.Now()
				ctx := context.Background()
				if mode != "no_parent_deadline" {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
					defer cancel()
					if mode == "cancel" {
						time.AfterFunc(300*time.Millisecond, cancel)
					}
				}
				win, peer := net.Pipe()
				defer win.Close()
				defer peer.Close()
				late, probe := net.Pipe()
				defer late.Close()
				defer probe.Close()
				var active, thirds atomic.Int32
				dial := func(attempt context.Context, _, addr string) (net.Conn, error) {
					if active.Add(1) > 2 {
						t.Error("more than two concurrent sockets")
					}
					defer active.Add(-1)
					switch netip.MustParseAddrPort(addr).Addr() {
					case first:
						select {
						case <-attempt.Done():
							return nil, attempt.Err()
						case <-time.After(6 * time.Second):
							return nil, errors.New("preferred was not canceled")
						}
					case second:
						if time.Since(start) != tcpFallbackDelay {
							t.Errorf("fallback started at %v", time.Since(start))
						}
						select {
						case <-attempt.Done():
							return late, nil // a successful socket races slot expiry or cancellation
						case <-time.After(6 * time.Second):
							return nil, errors.New("fallback did not rotate")
						}
					case third:
						thirds.Add(1)
						return win, nil
					default:
						t.Error("blocked address dialed")
						return nil, ErrBlocked
					}
				}
				c, ip, err := DialCandidates(ctx, ips, 443, dial, check, nil)
				synctest.Wait()
				if mode == "cancel" {
					if !errors.Is(err, context.Canceled) || c != nil || thirds.Load() > 0 {
						t.Fatalf("cancellation: %v %v %v", ip, err, checks)
					}
				} else if c != win || ip != third || err != nil || time.Since(start) >= 5*time.Second {
					t.Fatalf("rotation: %v %v after %v", ip, err, time.Since(start))
				}
				for ip, n := range checks {
					if n != 1 {
						t.Errorf("checked %v %d times", ip, n)
					}
				}
				probe.SetReadDeadline(time.Now().Add(time.Second))
				if _, e := probe.Read(make([]byte, 1)); e != io.EOF || active.Load() != 0 {
					t.Fatalf("leaked attempt: late read=%v active=%d", e, active.Load())
				}
			})
		})
	}
}

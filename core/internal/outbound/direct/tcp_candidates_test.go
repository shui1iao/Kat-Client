package direct

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func TestTCPCandidateFallback(t *testing.T) {
	v4 := netip.MustParseAddr("127.0.0.1")
	other4 := netip.MustParseAddr("127.0.0.2")
	v6 := netip.IPv6Loopback()
	for _, tc := range []struct {
		name string
		ips  []netip.Addr
		want netip.Addr
		fast bool
	}{
		{"same_family", []netip.Addr{v4, v4, other4}, other4, false},
		{"dual_stack", []netip.Addr{v4, other4, v6}, v6, false},
		{"v6_first", []netip.Addr{v6, v4}, v4, false},
		{"early_failure", []netip.Addr{v4, other4}, other4, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				win, peer := net.Pipe()
				late, probe := net.Pipe()
				defer peer.Close()
				defer probe.Close()
				defer late.Close()
				defer win.Close()
				var calls atomic.Int32
				d := New(Options{Timeout: 5 * time.Second,
					Resolve: func(context.Context, string) ([]netip.Addr, error) { return tc.ips, nil },
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						attempt := calls.Add(1)
						want := tc.want
						if attempt == 1 {
							want = tc.ips[0]
						}
						if network != "tcp" || addr != netip.AddrPortFrom(want, 443).String() {
							t.Errorf("unexpected dial %d: %s %s", attempt, network, addr)
						}
						if attempt == 1 {
							if tc.fast {
								return nil, errors.New("refused")
							}
							<-ctx.Done()
							return late, nil // cancellation races a successful socket
						}
						return win, nil
					},
				})
				var chosen []netip.Addr
				var times []time.Duration
				ctx := outbound.WithDialObserver(context.Background(), func(ips []netip.Addr, ip netip.Addr) {
					if !slices.Equal(ips, tc.ips) {
						t.Errorf("candidate order changed: %v", ips)
					}
					chosen = append(chosen, ip)
				})
				ctx = outbound.WithTimingObserver(ctx, func(stage outbound.TimingStage, elapsed time.Duration) {
					if stage == outbound.StageDial {
						times = append(times, elapsed)
					}
				})
				var failures []outbound.Diagnostic
				ctx = outbound.WithDiagnostic(ctx, func(diag outbound.Diagnostic) {
					failures = append(failures, diag)
				})
				c, err := d.DialTCP(ctx, outbound.Addr{Host: "fallback.invalid", Port: 443})
				synctest.Wait()
				if err != nil || c != win || calls.Load() != 2 {
					t.Fatalf("winner=%v calls=%d err=%v", c == win, calls.Load(), err)
				}
				if tc.fast && len(failures) != 1 || !tc.fast && len(failures) != 0 {
					t.Fatalf("only actual dial failures should be reported: %v", failures)
				}
				delay := 250 * time.Millisecond
				if tc.fast {
					delay = 0
				}
				if time.Since(start) != delay || !slices.Equal(times, []time.Duration{delay}) || !slices.Equal(chosen, []netip.Addr{{}, tc.want}) {
					t.Fatalf("timings=%v chosen=%v total=%v", times, chosen, time.Since(start))
				}
				if !tc.fast {
					probe.SetReadDeadline(time.Now().Add(time.Second))
					if _, err := probe.Read(make([]byte, 1)); err != io.EOF {
						t.Fatalf("late socket not closed: %v", err)
					}
				}
			})
		})
	}
}

func TestTCPCandidateBudgetAndGuards(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ips := []netip.Addr{netip.IPv6Loopback()}
		for i := byte(1); i <= 6; i++ {
			ips = append(ips, netip.AddrFrom4([4]byte{127, 0, 0, i}))
		}
		var calls, active atomic.Int32
		d := New(Options{Timeout: 5 * time.Second, DisableIPv6: true,
			Resolve:  func(context.Context, string) ([]netip.Addr, error) { time.Sleep(time.Second); return ips, nil },
			Guard:    func(_ context.Context, ip netip.Addr) bool { return ip == ips[1] },
			BlockTCP: func(_ context.Context, ap netip.AddrPort) bool { return ap.Addr() == ips[2] },
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				if !slices.Contains(ips[3:], netip.MustParseAddrPort(addr).Addr()) {
					t.Errorf("blocked dial: %s", addr)
				}
				calls.Add(1)
				if active.Add(1) > 2 {
					t.Error("more than two overlapping dials")
				}
				defer active.Add(-1)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		})
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err := d.DialTCP(ctx, outbound.Addr{Host: "budget.invalid", Port: 443})
		synctest.Wait()
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 3*time.Second || calls.Load() != 4 || active.Load() != 0 {
			t.Fatalf("err=%v elapsed=%v calls=%d active=%d", err, time.Since(start), calls.Load(), active.Load())
		}
	})
}

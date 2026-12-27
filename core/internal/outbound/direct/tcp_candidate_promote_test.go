package direct

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// The preferred address fails, the last one refuses, and the one in the middle
// needs most of the budget: it must inherit the preferred slot, not be rotated out.
func TestTCPFallbackInheritsPreferredBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		win, peer := net.Pipe()
		defer win.Close()
		defer peer.Close()
		start := time.Now()
		var reports int
		c, ip, err := DialCandidates(ctx, ips, 443, func(ctx context.Context, _, addr string) (net.Conn, error) {
			switch netip.MustParseAddrPort(addr).Addr() {
			case ips[0]:
				time.Sleep(400 * time.Millisecond)
				return nil, syscall.ECONNREFUSED
			case ips[1]:
				select {
				case <-time.After(3 * time.Second):
					return win, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return nil, syscall.ECONNREFUSED
		}, nil, func(error) { reports++ })
		synctest.Wait()
		if err != nil || c != win || ip != ips[1] || time.Since(start) != 3250*time.Millisecond || reports != 2 {
			t.Fatalf("conn=%v ip=%v err=%v after %v, reports=%d", c, ip, err, time.Since(start), reports)
		}
	})
}

// Addresses the policy forbids are not waiting for the fallback's slot.
func TestTCPFallbackNotRotatedForBlockedAddresses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4")}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		win, peer := net.Pipe()
		defer win.Close()
		defer peer.Close()
		start := time.Now()
		c, ip, err := DialCandidates(ctx, ips, 443, func(ctx context.Context, _, addr string) (net.Conn, error) {
			wait := 2 * time.Second
			if netip.MustParseAddrPort(addr).Addr() == ips[0] {
				wait = 4 * time.Second
			}
			select {
			case <-time.After(wait):
				return win, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}, func(_ context.Context, ap netip.AddrPort) bool { return ap.Addr() == ips[2] || ap.Addr() == ips[3] }, nil)
		synctest.Wait()
		if err != nil || c != win || ip != ips[1] || time.Since(start) != 2250*time.Millisecond {
			t.Fatalf("conn=%v ip=%v err=%v after %v", c, ip, err, time.Since(start))
		}
	})
}

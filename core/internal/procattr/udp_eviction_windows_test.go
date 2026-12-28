//go:build windows

package procattr

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestUDPTupleFullCacheMakesBatchRoom(t *testing.T) {
	isolatedTupleCache(t, func(t *testing.T) {
		q, id := retryUDPQuery()
		q.Refresh = &UDPRefreshGate{}
		q.lookupDuration = 8 * time.Millisecond
		storeUDPTuple(q, id)
		other := q
		put := func(port uint16) {
			other.Source = netip.AddrPortFrom(q.Source.Addr(), port)
			storeUDPTuple(other, ownerFailure("unknown"))
		}
		for i := range 1023 {
			put(uint16(i + 1))
		}
		time.Sleep(udpTupleCacheTTL - 8*time.Millisecond)
		got := lookupTuple(context.Background(), q, func(_ context.Context, x Query) Identity {
			for i := range 64 {
				put(uint16(1024 + i))
				if n := len(udpTupleCache.m); n > 1024-63+i || !x.Refresh.PermitReply() {
					t.Errorf("insert %d: no batch headroom or lost refresh (size %d)", i, n)
					break
				}
			}
			return id
		})
		if got != id || len(udpTupleCache.m) > 1024 {
			t.Fatal("cache pressure replaced the active proof", got, len(udpTupleCache.m))
		}
	})
}

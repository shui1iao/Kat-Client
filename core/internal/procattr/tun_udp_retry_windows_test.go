//go:build windows

package procattr

import (
	"context"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/windows"
)

func TestTUNUDPCacheRecheckPublishesOnlyFinalProof(t *testing.T) {
	q, id := retryUDPQuery()
	defer storeUDPTuple(q, Identity{})
	transient := nativeUnavailable("denied", uint32(windows.ERROR_RETRY)).at(stageOwnerTable)
	transient.udpTransient = true
	other := id
	other.Stamp++
	for _, tc := range []struct {
		name           string
		cached, native Identity
		calls          int32
		want           string
	}{
		{"transient", transient, id, 2, "known"},
		{"new owner", transient, other, 2, "changed"},
		{"second failure", transient, transient, 2, "denied"},
		{"ambiguity", ownerFailure("ambiguous"), id, 0, "ambiguous"},
		{"wildcard", ownerFailure("unknown"), id, 0, "unknown"},
		{"access denied", nativeUnavailable("denied", uint32(windows.ERROR_ACCESS_DENIED)).at(stageOwnerTable), id, 0, "denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storeUDPTuple(q, tc.cached)
			if _, ok := cachedUDPTuple(q); ok == tc.cached.udpTransient {
				t.Fatal("transient proof cached or persistent result discarded")
			}
			var calls atomic.Int32
			got := lookupTuple(context.Background(), q, func(context.Context, Query) Identity {
				if calls.Add(1) == 1 {
					return tc.cached // a fresh failure, not a cached denial
				}
				return tc.native
			})
			cached, ok := cachedUDPTuple(q)
			if calls.Load() != tc.calls || got.Status != tc.want || ok != (tc.want != "changed" && !got.udpTransient) || ok && cached != got {
				t.Fatal("cache bypass, retry cap or published result", calls.Load(), got, cached, ok)
			}
		})
	}
}

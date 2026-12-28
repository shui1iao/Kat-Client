//go:build windows

package procattr

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func activeRefresh(t *testing.T) (Query, Identity) {
	t.Helper()
	// The previous worker can publish its buffered result before releasing
	// its slot. A busy pool intentionally skips the speculative lookup.
	until := time.Now().Add(time.Second)
	for len(refreshSlot) != 0 || len(tupleSlots) != 0 {
		if time.Now().After(until) {
			t.Fatal("previous tuple worker still holds a slot")
		}
		time.Sleep(time.Millisecond)
	}
	q, id := retryUDPQuery()
	q.Refresh = &UDPRefreshGate{}
	q.lookupDuration = 15 * time.Millisecond
	storeUDPTuple(q, id)
	t.Cleanup(func() { storeUDPTuple(q, Identity{}) })
	udpTupleCache.Lock()
	e := udpTupleCache.m[q.Source]
	// Move just the trigger, not the proof expiry. No sleep/scheduler race.
	lead := time.Duration(e.expires - e.refreshAt)
	e.refreshAt = time.Now().Add(-time.Second).UnixNano()
	udpTupleCache.m[q.Source] = e
	udpTupleCache.Unlock()
	if lead != 16*time.Millisecond {
		t.Fatal("unexpected measured lead", lead)
	}
	return q, id
}

func TestUDPRefreshAllowsRepliesBeforeScanCompletesOnly(t *testing.T) {
	q, id := activeRefresh(t)
	var admitted, afterExpiry atomic.Bool
	got := lookupTuple(context.Background(), q, func(_ context.Context, current Query) Identity {
		// This is inside the blocked native call, before any new proof. The
		// gate must not require completion of that same call to admit a reply.
		admitted.Store(current.Refresh.PermitReply())
		udpTupleCache.Lock()
		e := udpTupleCache.m[q.Source]
		e.expires = time.Now().Add(-time.Second).UnixNano()
		udpTupleCache.m[q.Source] = e
		udpTupleCache.Unlock()
		afterExpiry.Store(current.Refresh.PermitReply())
		return id
	})
	if !admitted.Load() || afterExpiry.Load() || got != id || q.Refresh.PermitReply() {
		t.Fatal("reply window must end on the old expiry, not the new one", got, admitted.Load(), afterExpiry.Load())
	}
	if fresh, ok := cachedUDPTuple(q); !ok || fresh != id {
		t.Fatal("missing fresh proof", fresh)
	}
}

func TestUDPRefreshStopsOnFirstGapBeforeRetry(t *testing.T) {
	q, id := activeRefresh(t)
	var calls atomic.Int32
	var retryAdmitted atomic.Bool
	got := lookupTuple(context.Background(), q, func(_ context.Context, current Query) Identity {
		if calls.Add(1) == 1 {
			return resolveCurrent(current, func(Query) ([]Row, string) { return nil, "known" }, nil)
		}
		retryAdmitted.Store(current.Refresh.PermitReply())
		return id
	})
	if calls.Load() != 2 || retryAdmitted.Load() || got != id || q.Refresh.PermitReply() {
		t.Fatal("retry did not keep the mandatory fence", got, calls.Load(), retryAdmitted.Load())
	}
}

func TestUDPRefreshFailureCannotResurrectOldProof(t *testing.T) {
	for _, reason := range []string{"replaced", "recycled", "ambiguous", "canceled"} {
		t.Run(reason, func(t *testing.T) {
			q, id := activeRefresh(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var leaked atomic.Bool
			got := lookupTuple(ctx, q, func(_ context.Context, current Query) Identity {
				next := id
				switch reason {
				case "replaced":
					storeUDPTuple(q, ownerFailure("ambiguous"))
					leaked.Store(current.Refresh.PermitReply())
				case "recycled":
					next.Stamp++
				case "ambiguous":
					return ownerFailure("ambiguous")
				case "canceled":
					cancel()
					leaked.Store(current.Refresh.PermitReply())
				}
				return next
			})
			cached, ok := cachedUDPTuple(q)
			if got.Status == "known" || got.PID != 0 || got.Stamp != 0 || q.Refresh.PermitReply() || leaked.Load() || ok && cached.Status == "known" {
				t.Fatal("admitted a failed refresh", got, cached, ok)
			}
			if reason == "replaced" && (!ok || cached.Status != "ambiguous") {
				t.Fatal("overwrote replacement", cached)
			}
		})
	}
}

func TestUDPRefreshNotSpeculativeUnderPressureOrWithoutActiveProof(t *testing.T) {
	q, id := activeRefresh(t)
	var calls atomic.Int32
	lookup := func(context.Context, Query) Identity { calls.Add(1); return Identity{} }
	idle := q
	idle.ActiveUDP = UDPContinuity{}
	if got := lookupTuple(context.Background(), idle, lookup); got != id {
		t.Fatal(got)
	}
	for i := 0; i < cap(tupleSlots)/2; i++ {
		tupleSlots <- struct{}{}
		defer func() { <-tupleSlots }()
	}
	if got := lookupTuple(context.Background(), q, lookup); got != id || calls.Load() != 0 || q.Refresh.PermitReply() {
		t.Fatal("ordinary cache hit spawned a scan", got, calls.Load())
	}
}

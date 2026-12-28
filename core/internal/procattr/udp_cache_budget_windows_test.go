//go:build windows

package procattr

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
	"golang.org/x/sys/windows"
)

func isolatedTupleCache(t *testing.T, test func(*testing.T)) {
	t.Helper()
	udpTupleCache.Lock()
	old := udpTupleCache.m
	udpTupleCache.m = nil
	udpTupleCache.Unlock()
	defer func() {
		udpTupleCache.Lock()
		udpTupleCache.m = old
		udpTupleCache.Unlock()
	}()
	synctest.Test(t, test)
}

func TestUDPRefreshAvoidsCadenceAmplification(t *testing.T) {
	isolatedTupleCache(t, func(t *testing.T) {
		q, id := retryUDPQuery()
		id.udpProof = proofWildcard
		q.ActiveUDP, q.Refresh = id.UDPContinuity(), &UDPRefreshGate{}
		calls := 0
		start := time.Now()
		var waited time.Duration
		for i := range 100 {
			time.Sleep(time.Until(start.Add(time.Duration(i) * 40 * time.Millisecond)))
			before := time.Now()
			got := lookupTuple(context.Background(), q, func(context.Context, Query) Identity {
				calls++
				time.Sleep(8 * time.Millisecond)
				return id
			})
			waited += time.Since(before)
			if got != id {
				t.Fatal(got)
			}
		}
		if calls != 50 || waited != 400*time.Millisecond {
			t.Fatal("25Hz scans/wait", calls, waited)
		}
	})
}

func TestUDPRefreshReservesRoomForColdBurst(t *testing.T) {
	isolatedTupleCache(t, func(t *testing.T) {
		q, id := retryUDPQuery()
		id.udpProof = proofWildcard
		q.ActiveUDP = id.UDPContinuity()
		q.lookupDuration = 8 * time.Millisecond
		var burst [6]Query
		for i := range burst {
			x := q
			x.Source = netip.AddrPortFrom(q.Source.Addr(), uint16(46000+i))
			if i < 2 {
				x.Refresh = &UDPRefreshGate{}
				storeUDPTuple(x, id)
			} else {
				x.ActiveUDP = UDPContinuity{}
			}
			burst[i] = x
		}
		time.Sleep(35 * time.Millisecond) // both active sources in the early window
		results := make(chan Identity, len(burst))
		for _, x := range burst {
			go func() {
				results <- lookupTuple(context.Background(), x, func(context.Context, Query) Identity {
					time.Sleep(8 * time.Millisecond)
					return id
				})
			}()
			synctest.Wait()
		}
		if cap(tupleSlots) != 4 || len(tupleSlots) != 4 || len(refreshSlot) != 1 || !burst[0].Refresh.PermitReply() || burst[1].Refresh.PermitReply() {
			t.Fatal("expected one early lookup beside all four mandatory ones")
		}
		for range burst {
			if got := <-results; got != id {
				t.Fatal("cold lookup crowded out", got)
			}
		}
	})
}

func TestUDPBusyCannotStickAfterOwnerLoss(t *testing.T) {
	isolatedTupleCache(t, func(t *testing.T) {
		for _, code := range []uint32{uint32(windows.ERROR_BUSY), uint32(windows.ERROR_RETRY)} {
			q, id := retryUDPQuery()
			storeUDPTuple(q, Identity{})
			busy := nativeUnavailable("denied", code).at(stageOwnerTable)
			busy.udpTransient = true
			calls := 0
			lookup := func(context.Context, Query) Identity {
				calls++
				if calls <= 2 {
					return busy
				}
				return id
			}
			if got := lookupTuple(context.Background(), q, lookup); got != busy || calls != 2 {
				t.Fatal(got, calls)
			}
			q.ActiveUDP = UDPContinuity{} // no mapping survived the failed proof
			if got := lookupTuple(context.Background(), q, lookup); got != id || calls != 3 {
				t.Fatal("cached a temporary denial", got, calls)
			}
		}
	})
}

func TestUDPTupleRollbackDoesNotExtendProof(t *testing.T) {
	isolatedTupleCache(t, func(t *testing.T) {
		q, id := retryUDPQuery()
		q.Refresh = &UDPRefreshGate{}
		storeUDPTuple(q, id)
		udpTupleCache.Lock()
		e := udpTupleCache.m[q.Source]
		e.expires += int64(time.Hour) // wall clock now an hour behind the expiry
		udpTupleCache.m[q.Source] = e
		udpTupleCache.Unlock()
		time.Sleep(udpTupleCacheTTL)
		if _, hit := cachedUDPTuple(q); hit || q.Refresh.PermitReply() {
			t.Fatal("wall rollback extended a positive owner")
		}
	})
}

func TestUDPRefreshPublicationFencesAndCounts(t *testing.T) {
	for _, mode := range []string{"sweep", "full", "superseded"} {
		t.Run(mode, func(t *testing.T) {
			isolatedTupleCache(t, func(t *testing.T) {
				q, id := retryUDPQuery()
				id.udpProof = proofWildcard
				q.ActiveUDP = id.UDPContinuity()
				q.Refresh = &UDPRefreshGate{}
				q.lookupDuration = 8 * time.Millisecond
				other := q
				for i := range 1023 {
					other.Source = netip.AddrPortFrom(q.Source.Addr(), uint16(i+1))
					storeUDPTuple(other, ownerFailure("unknown"))
				}
				if mode == "sweep" {
					time.Sleep(time.Second)
				}
				storeUDPTuple(q, id)
				time.Sleep(35 * time.Millisecond)
				other.Source = netip.AddrPortFrom(q.Source.Addr(), 1024)
				recovered, wildcard := flowstats.OwnerRecovered.Load(), udpStats.wildcard.Load()
				calls := 0
				got := lookupTuple(context.Background(), q, func(_ context.Context, x Query) Identity {
					calls++
					if calls == 1 {
						return resolveCurrent(x, func(Query) ([]Row, string) { return nil, "known" }, nil)
					}
					time.Sleep(6 * time.Millisecond) // cross the original 40ms expiry
					if _, hit := cachedUDPTuple(q); hit || q.Refresh.PermitReply() {
						t.Error("in-flight generation extended a proof")
					}
					if mode == "superseded" {
						storeUDPTuple(q, ownerFailure("ambiguous"))
					} else {
						storeUDPTuple(other, ownerFailure("unknown"))
					}
					return id
				})
				cached, ok := cachedUDPTuple(q)
				want := uint64(1)
				if mode == "superseded" {
					want = 0
					if got.Status != "changed" || cached.Status != "ambiguous" {
						t.Fatal("overwrote a replacement", got, cached)
					}
				} else if got != id || cached != id {
					t.Fatal("unrelated capacity pressure revoked owner", got, cached)
				}
				if !ok || calls != 2 || len(udpTupleCache.m) > 1024 || flowstats.OwnerRecovered.Load()-recovered != want || udpStats.wildcard.Load()-wildcard != want {
					t.Fatal("wrong retry, cache bound or final counters", calls, ok, len(udpTupleCache.m))
				}
			})
		})
	}
}

func TestUDPReplyDeadlineUnknownDoesNotCoverFailedQuery(t *testing.T) {
	isolatedTupleCache(t, func(t *testing.T) {
		q, _ := retryUDPQuery()
		negative := ownerFailure("unknown")
		storeUDPTuple(q, negative)
		deadline := UDPReplyDeadline(q.Source, negative)
		if deadline.Sub(time.Now()) != udpTupleCacheTTL {
			t.Fatal(deadline)
		}
		for _, stage := range []failureStage{stageTupleBusy, stageTupleTimeout, stageCanceled, stageOwnerTable, stageRecheckTable} {
			if !UDPReplyDeadline(q.Source, negative.at(stage)).IsZero() {
				t.Fatal("failed query inherited cached negative", stage)
			}
		}
		time.Sleep(udpTupleCacheTTL)
		if !UDPReplyDeadline(q.Source, negative).IsZero() {
			t.Fatal("extended expired negative")
		}
	})
}

package procattr

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
)

func retryUDPQuery() (Query, Identity) {
	id := Identity{Status: "known", PID: 17, Stamp: 29, Name: "app.exe", Path: `C:\App\app.exe`}
	dst := ap("203.0.113.50:443")
	return Query{tunUDP: true, Network: "udp", Source: ap("198.18.0.1:55001"), Destination: dst, Target: dst, ActiveUDP: id.UDPContinuity()}, id
}

func TestTUNUDPEmptySnapshotFullRetry(t *testing.T) {
	q, fresh := retryUDPQuery()
	before, recovered := flowstats.OwnerRetry.Load(), flowstats.OwnerRecovered.Load()
	type observations struct {
		calls, snapshots, proofs, valid, closed int
		ctx                                     context.Context
		wrongQuery                              bool
	}
	var seen observations
	got := budgetTuple(context.Background(), q, func(ctx context.Context, current Query) Identity {
		seen.calls++
		if seen.calls == 1 {
			seen.ctx = ctx
		}
		if current != q || ctx != seen.ctx {
			seen.wrongQuery = true
		}
		return resolveCurrent(current, func(Query) ([]Row, string) {
			seen.snapshots++
			if seen.snapshots == 1 {
				return nil, "known"
			}
			return []Row{{Source: q.Source, PID: fresh.PID}}, "known"
		}, func(pid uint32) (Identity, func() bool, func()) {
			seen.proofs++
			return fresh, func() bool { seen.valid++; return pid == fresh.PID }, func() { seen.closed++ }
		})
	})
	if got != fresh {
		t.Fatal("did not return the fresh proof", got)
	}
	if seen.calls != 2 || seen.snapshots != 3 || seen.proofs != 1 || seen.valid != 1 || seen.closed != 1 || seen.wrongQuery {
		t.Fatal("retry was not an independent proof in the original context", seen)
	}
	if flowstats.OwnerRetry.Load()-before != 1 || flowstats.OwnerRecovered.Load()-recovered != 1 {
		t.Fatal("incorrect proof counts")
	}
}

func TestTUNUDPRetryDoesNotAdoptAnotherOwner(t *testing.T) {
	q, prior := retryUDPQuery()
	miss := resolveCurrent(q, func(Query) ([]Row, string) { return nil, "known" }, nil)
	other, recycled, wildcard := prior, prior, prior
	other.PID++
	recycled.Stamp++
	wildcard.udpProof = proofWildcard
	for _, tc := range []struct {
		name   string
		second Identity
		want   string
	}{
		{"new PID", other, "changed"}, {"recycled PID", recycled, "changed"},
		{"different bind proof", wildcard, "changed"}, {"second gap", miss, "closed"},
		{"conflict", ownerFailure("ambiguous"), "ambiguous"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recovered := flowstats.OwnerRecovered.Load()
			var calls atomic.Int32
			got := budgetTuple(context.Background(), q, func(context.Context, Query) Identity {
				if calls.Add(1) == 1 {
					return miss
				}
				return tc.second
			})
			if calls.Load() != 2 || got.Status != tc.want || got.Name != "" || got.Path != "" || got.PID != 0 || got.Stamp != 0 || flowstats.OwnerRecovered.Load() != recovered {
				t.Fatal("new/stale owner or unbounded retry", got, calls.Load())
			}
		})
	}
}

func TestTUNUDPRetryOnlyUncontestedActiveMiss(t *testing.T) {
	q, id := retryUDPQuery()
	row := Row{Source: q.Source, PID: id.PID}
	miss := resolveCurrent(q, func(Query) ([]Row, string) { return nil, "known" }, nil)
	zero := resolveCurrent(q, func(Query) ([]Row, string) { return []Row{{Source: q.Source}}, "known" }, nil)
	conflict := resolveCurrent(q, func(Query) ([]Row, string) { return []Row{row, {Source: q.Source, PID: id.PID + 1}}, "known" }, nil)
	snapshots := 0
	gone := resolveCurrent(q, func(Query) ([]Row, string) {
		snapshots++
		if snapshots == 1 {
			return []Row{row}, "known"
		}
		return nil, "known"
	}, func(uint32) (Identity, func() bool, func()) { return id, func() bool { return true }, nil })
	inactive, proxy, rewritten := q, q, q
	inactive.ActiveUDP = UDPContinuity{}
	proxy.tunUDP = false
	rewritten.Target = ap("203.0.113.25:443")
	for _, tc := range []struct {
		q     Query
		first Identity
	}{
		{inactive, miss}, {proxy, miss}, {rewritten, miss}, {q, zero}, {q, conflict}, {q, gone},
		{q, ownerFailure("unknown")}, {q, unavailableIdentity("denied").at(stageOpenProcess)},
		{q, unavailableIdentity("changed").at(stageProcessAlive)}, {q, CanceledIdentity()},
		{q, unavailableIdentity("unknown").at(stageTupleTimeout)},
	} {
		var calls atomic.Int32
		got := budgetTuple(context.Background(), tc.q, func(context.Context, Query) Identity {
			if calls.Add(1) == 1 {
				return tc.first
			}
			return id
		})
		if got != tc.first || calls.Load() != 1 {
			t.Fatal("retried a hard failure or ineligible query", tc, got)
		}
	}
}

func TestTUNUDPRetryCanceledOrLateNeverRecovers(t *testing.T) {
	q, id := retryUDPQuery()
	miss := resolveCurrent(q, func(Query) ([]Row, string) { return nil, "known" }, nil)
	for _, cancelFirst := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		var calls atomic.Int32
		before := flowstats.OwnerRecovered.Load()
		got := budgetTuple(ctx, q, func(child context.Context, _ Query) Identity {
			if calls.Add(1) == 1 {
				if cancelFirst {
					cancel()
				}
				return miss
			}
			<-child.Done()
			return id
		})
		cancel()
		if got.Status != "unknown" || flowstats.OwnerRecovered.Load() != before || cancelFirst && (got.stage != stageCanceled || calls.Load() != 1) || !cancelFirst && (got.stage != stageTupleTimeout || calls.Load() != 2) {
			t.Fatal("late/canceled retry survived", cancelFirst, got, calls.Load())
		}
	}
	if tupleBudget != 20*time.Millisecond {
		t.Fatal("tuple budget expanded")
	}
}

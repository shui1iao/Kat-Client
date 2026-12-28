package procattr

import (
	"context"
	"runtime"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
)

const tupleBudget = 20 * time.Millisecond

var tupleSlots = make(chan struct{}, 4)

// An early refresh has a place of its own: it never takes one a mandatory
// lookup may need a moment later.
var refreshSlot = make(chan struct{}, 1)

// UDPContinuity is a comparison token, not an alternative lookup result. The
// sender supplies it only while a mapping for this source is still active.
type UDPContinuity struct {
	pid   uint32
	proof udpProofKind
	stamp uint64
}

func (id Identity) UDPContinuity() UDPContinuity {
	if id.Status != "known" || id.PID == 0 || id.Stamp == 0 {
		return UDPContinuity{}
	}
	return UDPContinuity{pid: id.PID, proof: id.udpProof, stamp: id.Stamp}
}

func (q Query) canRetryUDP() bool {
	return q.tunUDP && q.Network == "udp" && q.ActiveUDP.pid != 0 && q.ActiveUDP.stamp != 0 &&
		q.Source.IsValid() && q.Source.Port() != 0 && !q.Source.Addr().IsUnspecified() &&
		q.Destination.IsValid() && q.Destination.Port() != 0 && !q.Destination.Addr().IsUnspecified() &&
		q.Source.Addr().Is4() == q.Destination.Addr().Is4() && q.Destination == q.Target
}

// LookupTuple accepts only the trusted in-core original tuple. Native table
// APIs cannot be canceled mid-syscall: the slot stays owned until they return,
// while forwarding receives unknown within budget.
func LookupTuple(ctx context.Context, q Query) Identity {
	q.tunUDP = runtime.GOOS == "windows" && q.Network == "udp"
	return lookupTuple(ctx, q, lookupLocal)
}

func lookupTuple(ctx context.Context, q Query, lookup func(context.Context, Query) Identity) Identity {
	if ctx.Err() != nil {
		return CanceledIdentity()
	}
	cached, hit, refresh := cachedOrRefresh(ctx, q)
	q.refresh = refresh
	if hit {
		if q.tunUDP {
			udpStats.hits.Add(1)
		}
		return cached
	}
	var start time.Time
	if q.tunUDP {
		start = time.Now()
	}
	id, retried := budgetTupleMiss(ctx, q, lookup)
	refresh.stop() // including timeout while the worker still owns its slot
	if refresh != nil && id.Status == "known" && id.UDPContinuity() != q.ActiveUDP {
		id = unavailableIdentity("changed").at(stageRecheck)
	}
	if q.tunUDP {
		q.lookupDuration = time.Since(start)
	}
	// Cancellation and a newer proof for this source can still supersede
	// a successful native result at publication.
	id = publishUDPTuple(ctx, q, id)
	if q.tunUDP {
		recordUDPMiss(id, time.Since(start))
	}
	return finalTuple(id, retried)
}

// Undetermined reports that no lookup finished in time. It says nothing about
// the owner, unlike every completed lookup, including a contrary one.
func (id Identity) Undetermined() bool {
	return id.Status == "unknown" && (id.stage == stageTupleBusy || id.stage == stageTupleTimeout)
}

func budgetTuple(ctx context.Context, q Query, lookup func(context.Context, Query) Identity) Identity {
	return finalTuple(budgetTupleMiss(ctx, q, lookup))
}

func finalTuple(id Identity, retried bool) Identity {
	if retried && id.Status == "known" {
		flowstats.OwnerRecovered.Add(1)
	}
	return id
}

func budgetTupleMiss(ctx context.Context, q Query, lookup func(context.Context, Query) Identity) (Identity, bool) {
	slots := tupleSlots
	if q.refresh != nil { // already reserved by cachedOrRefresh
		slots = refreshSlot
	}
	if ctx.Err() != nil {
		if q.refresh != nil {
			<-slots
		}
		return CanceledIdentity(), false
	}
	child, cancel := context.WithTimeout(ctx, tupleBudget)
	defer cancel()
	deadline, _ := child.Deadline()
	canRetry := q.canRetryUDP()
	retry := false
	if q.refresh == nil {
		select {
		case tupleSlots <- struct{}{}:
		default:
			if !canRetry {
				return unavailableIdentity("unknown").at(stageTupleBusy), false
			}
			// One missed admission is itself the first failure. Only an active
			// owner may wait for a slot, and never beyond this same deadline.
			select {
			case tupleSlots <- struct{}{}:
				retry = true
			case <-child.Done():
				if ctx.Err() != nil {
					return CanceledIdentity(), false
				}
				return unavailableIdentity("unknown").at(stageTupleTimeout), false
			}
		}
	}
	type attempt struct {
		id      Identity
		retried bool
	}
	result := make(chan attempt, 1)
	go func() {
		defer func() { <-slots }()
		if !retry {
			id := lookup(child, q)
			q.refresh.stop() // never admit replies on old evidence during a retry
			if !canRetry || !id.udpTransient {
				result <- attempt{id: id}
				return
			}
		}
		if child.Err() != nil || !time.Now().Before(deadline) {
			return
		}
		flowstats.OwnerRetry.Add(1)
		// An independent lookup repeats both snapshots and handle checks.
		// A new occupant must not be credited with the earlier datagram.
		id := lookup(child, q)
		if id.Status == "known" && id.UDPContinuity() != q.ActiveUDP {
			id = unavailableIdentity("changed").at(stageRecheck)
		}
		result <- attempt{id: id, retried: true}
	}()
	select {
	case proof := <-result:
		if child.Err() == nil && time.Now().Before(deadline) {
			return withoutProcessEvidence(proof.id), proof.retried
		}
	case <-child.Done():
	}
	if ctx.Err() != nil {
		return CanceledIdentity(), false
	}
	return unavailableIdentity("unknown").at(stageTupleTimeout), false
}

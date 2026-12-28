package kernel

import (
	"bytes"
	"container/list"
	"context"
	"hash/maphash"
	"sync/atomic"
	"time"
)

// Resolver identity is implicit in the owning map. Preserve every query byte
// except the transaction ID (including question case, flags and EDNS options).
type dnsWirePolicy struct {
	controlled  bool
	noProxy     bool
	staticProxy string
}

type dnsWireFlightKey struct {
	wire       string
	policy     dnsWirePolicy
	epoch, seq uint64
	// Set once a caller has waited or repeats: with part of its time gone it
	// asks on its own, and never shortens a query that others join afresh.
	alone int64
}

type dnsWireFlight struct {
	done   chan struct{}
	cancel context.CancelFunc
	dnsWaiters
	exhausted atomic.Int64 // written by the worker, read by its step timers
	entry     dnsWireEntry
	err       error
}

// Upstreams share the time of the earliest live caller; the last one may use
// all that remains. Once a step was cut short, the rest of this round keeps
// that caller's limit even if it leaves, so that a caller with more time still
// has it when it repeats the query in wireLookup.
func (f *dnsWireFlight) deadline(last bool) time.Time {
	if dl := f.exhausted.Load(); dl > 0 {
		return time.Unix(0, dl)
	}
	if last {
		return time.Unix(0, f.latest.Load())
	}
	return time.Unix(0, f.first.Load())
}

func (f *dnsWireFlight) timedOut(dl int64) {
	if old := f.exhausted.Load(); old == 0 || dl < old {
		f.exhausted.Store(dl)
	}
}

// One active split per worker. Use cancellation to stop socket I/O rather
// than stamping an extendible caller deadline onto a non-extendible socket.
func (p *internalDNS) wireStep(ctx context.Context, f *dnsWireFlight, last bool, target func(time.Time) time.Time) (context.Context, func()) {
	var used atomic.Int64
	step, stop := p.withDNSDeadline(ctx, &f.dnsWaiters, func() time.Time {
		dl := f.deadline(last)
		used.Store(dl.UnixNano())
		return target(dl)
	})
	return step, func() {
		if step.Err() != nil {
			f.timedOut(used.Load())
		}
		stop()
	}
}

type dnsWireExchange func(context.Context, []byte, *dnsWireFlight) (dnsWireEntry, error)

// Admission is FIFO by flight (including deadline), but a cached reply
// can satisfy all deadlines for the same query, policy, epoch and clear seq.
// Keep only a digest of the cache key: collisions can cause a recheck,
// never answer sharing. No overflow packets or flights are retained.
type dnsWireQueue struct {
	order  list.List
	groups map[uint64]map[int64]*dnsWireGroup
	seed   maphash.Seed
}

type dnsWireGroup struct {
	cache    uint64
	alone    int64
	ready    chan struct{}
	pos      *list.Element
	waiting  int
	reserved bool
}

func (p *internalDNS) removeWireGroupLocked(g *dnsWireGroup) {
	q := p.wireAvailable
	q.order.Remove(g.pos)
	byDeadline := q.groups[g.cache]
	delete(byDeadline, g.alone)
	if len(byDeadline) == 0 {
		delete(q.groups, g.cache)
	}
	g.pos = nil
	if len(q.groups) == 0 {
		p.wireAvailable = nil
	}
}

func (p *internalDNS) wakeWireLocked() {
	if q := p.wireAvailable; q != nil && len(p.wireFlights)+p.wireWaking < cap(p.slots) {
		g := q.order.Front().Value.(*dnsWireGroup)
		p.removeWireGroupLocked(g)
		g.reserved = true
		p.wireWaking++
		close(g.ready)
	}
}

func (p *internalDNS) waitWireLocked(ctx context.Context, key dnsWireFlightKey) {
	q := p.wireAvailable
	if q == nil {
		q = &dnsWireQueue{groups: make(map[uint64]map[int64]*dnsWireGroup), seed: maphash.MakeSeed()}
		p.wireAvailable = q
	}
	alone := key.alone
	key.alone = 0
	h := maphash.Comparable(q.seed, key)
	byDeadline := q.groups[h]
	if byDeadline == nil {
		byDeadline = make(map[int64]*dnsWireGroup)
		q.groups[h] = byDeadline
	}
	g := byDeadline[alone]
	if g == nil {
		g = &dnsWireGroup{cache: h, alone: alone, ready: make(chan struct{})}
		g.pos = q.order.PushBack(g)
		byDeadline[alone] = g
	}
	g.waiting++
	p.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-g.ready:
	}
	p.mu.Lock()
	g.waiting--
	// Consume the reservation under mu, immediately before rechecking.
	// If the whole group left, the cancellation path passes the place on.
	if g.reserved && (g.waiting == 0 || ctx.Err() == nil) {
		g.reserved = false
		p.wireWaking--
	}
	if g.waiting == 0 && g.pos != nil {
		p.removeWireGroupLocked(g)
	}
}

func (p *internalDNS) wireLookup(ctx context.Context, key dnsWireFlightKey, wire []byte, exchange dnsWireExchange) (dnsWireEntry, bool, error) {
	dl, _ := ctx.Deadline() // gatewayWithPolicy always supplies a total budget
	for ; ; key.alone = dl.UnixNano() {
		p.mu.Lock()
		var f *dnsWireFlight
		for {
			// A selected caller that cannot use the place must pass it on.
			err := ctx.Err()
			if err == nil && p.dnsEpoch() != key.epoch {
				err = context.Canceled
			}
			if err != nil {
				p.wakeWireLocked()
				p.mu.Unlock()
				return dnsWireEntry{}, false, err
			}
			if v, ok := p.wireCache[key.wire]; ok && v.policy == key.policy && v.epoch == key.epoch && p.clearSeq == key.seq && v.expires.After(p.now()) {
				p.wakeWireLocked()
				p.mu.Unlock()
				return v, true, nil
			}
			f = p.wireFlights[key]
			if f != nil || len(p.wireFlights)+p.wireWaking < cap(p.slots) {
				break
			}
			key.alone = dl.UnixNano()
			p.waitWireLocked(ctx, key)
		}
		var wait chan struct{}
		if f != nil {
			p.wakeWireLocked()
			if f.waiters == 0 {
				wait = f.done
			} else {
				f.joinLocked(dl.UnixNano())
			}
		} else {
			if p.wireFlights == nil {
				p.wireFlights = make(map[dnsWireFlightKey]*dnsWireFlight)
			}
			// Detach only caller cancellation. The worker rebinds to the same
			// DNS revision and the last waiter cancels and joins it below.
			budget := 5 * time.Second
			if p.owner != nil && p.owner.cfg.Limits.DialTimeout.value() > 0 {
				budget = p.owner.cfg.Limits.DialTimeout.value()
			}
			worker, cancel := context.WithTimeout(context.WithoutCancel(ctx), max(budget, time.Until(dl)))
			f = &dnsWireFlight{done: make(chan struct{}), cancel: cancel, dnsWaiters: dnsWaiters{waiters: 1}}
			f.latest.Store(dl.UnixNano())
			f.first.Store(dl.UnixNano())
			p.wireFlights[key] = f
			// The packet buffer can be reused as soon as the first caller leaves.
			go p.runWireFlight(worker, key, f, bytes.Clone(wire), exchange)
		}
		p.mu.Unlock()
		if wait != nil {
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return dnsWireEntry{}, false, ctx.Err()
			}
		}
		select {
		case <-f.done:
			if err := ctx.Err(); err != nil {
				return dnsWireEntry{}, false, err
			}
			// Only re-enter after the worker has released both its slot
			// and its table entry. Keep the original epoch/clear boundary
			// and caller deadline, including while waiting for admission.
			if cut := f.exhausted.Load(); cut > 0 && dl.UnixNano() > cut && time.Now().Before(dl) {
				continue
			}
			return f.entry, false, f.err
		case <-ctx.Done():
			p.mu.Lock()
			last := f.leaveLocked(dl.UnixNano())
			p.mu.Unlock()
			if last {
				f.cancel()
				<-f.done
			}
			return dnsWireEntry{}, false, ctx.Err()
		}
	}
}

func (p *internalDNS) runWireFlight(parent context.Context, key dnsWireFlightKey, f *dnsWireFlight, wire []byte, exchange dnsWireExchange) {
	defer f.cancel()
	ctx, release, epoch := p.dnsScope(parent)
	defer release()
	if epoch != key.epoch {
		f.err = context.Canceled
	} else {
		select {
		case p.slots <- struct{}{}:
			if ctx.Err() == nil && p.dnsEpoch() == key.epoch {
				f.entry, f.err = exchange(ctx, wire, f)
			} else {
				f.err = context.Canceled
			}
			<-p.slots
		case <-ctx.Done():
			f.err = ctx.Err()
		}
	}
	p.mu.Lock()
	if err := ctx.Err(); err != nil {
		f.err = err
	}
	if p.dnsEpoch() != key.epoch || f.err == context.Canceled {
		f.err = context.Canceled
		f.exhausted.Store(0)
	} else if f.err == context.DeadlineExceeded {
		if hard, ok := parent.Deadline(); ok {
			f.timedOut(hard.UnixNano())
		}
	}
	if f.err == nil && f.waiters > 0 && p.clearSeq == key.seq && !f.entry.expires.IsZero() {
		p.storeWireLocked(key.wire, f.entry)
	}
	delete(p.wireFlights, key)
	close(f.done)
	p.wakeWireLocked()
	p.mu.Unlock()
}

func (p *internalDNS) storeWireLocked(key string, entry dnsWireEntry) {
	if _, exists := p.wireCache[key]; !exists && len(p.wireCache) >= p.capacity {
		var oldestKey string
		var oldestAdded time.Time
		for k, v := range p.wireCache {
			if v.epoch != entry.epoch || !v.expires.After(entry.added) {
				delete(p.wireCache, k)
				continue
			}
			if oldestKey == "" || v.added.Before(oldestAdded) {
				oldestKey = k
				oldestAdded = v.added
			}
		}
		if len(p.wireCache) >= p.capacity && oldestKey != "" {
			delete(p.wireCache, oldestKey)
		}
	}
	p.wireCache[key] = entry
	// Detach before the FIFO slot handoff, without reserving capacity.
	// A canceled caller or an evicted entry is handled by the normal recheck.
	if q := p.wireAvailable; q != nil && entry.expires.After(p.now()) {
		cacheKey := dnsWireFlightKey{wire: key, policy: entry.policy, epoch: entry.epoch, seq: p.clearSeq}
		for _, g := range q.groups[maphash.Comparable(q.seed, cacheKey)] {
			p.removeWireGroupLocked(g)
			close(g.ready)
		}
	}
}

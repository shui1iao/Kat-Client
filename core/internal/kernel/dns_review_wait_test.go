package kernel

import (
	"context"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestDNSReviewSystemLateJoin(t *testing.T) {
	for _, mode := range []string{"success", "clear", "epoch", "cancel", "quick-error"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := configuredDNS(t, "system", 8)
				var epoch atomic.Uint64
				r.dnsContext = func(ctx context.Context) (context.Context, func(), uint64) { return ctx, func() {}, epoch.Load() }
				var calls atomic.Int32
				r.bootstrap = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
					if calls.Add(1) == 1 || mode == "cancel" {
						if mode == "quick-error" {
							time.Sleep(4500 * time.Millisecond)
							return nil, errDNS
						}
						<-ctx.Done()
						return nil, ctx.Err()
					}
					time.Sleep(time.Second)
					return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
				}
				ask := func(ctx context.Context) <-chan error {
					done := make(chan error, 1)
					go func() {
						ips, err := r.lookup(ctx, "late.example")
						if err == nil && len(ips) != 1 {
							t.Error("lost answer")
						}
						done <- err
					}()
					synctest.Wait()
					return done
				}
				start := time.Now()
				ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
				defer stop()
				leader := ask(ctx)
				time.Sleep(4 * time.Second)
				late, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				a, b := ask(late), ask(late)
				want, wantCalls := error(nil), int32(2)
				switch mode {
				case "clear":
					r.clearCache()
				case "epoch":
					epoch.Add(1)
					want, wantCalls = context.Canceled, 1
				case "cancel":
					time.AfterFunc(1500*time.Millisecond, cancel)
					want = context.Canceled
				case "quick-error":
					want, wantCalls = errDNS, 1
				}
				first, second, third := <-leader, <-a, <-b
				synctest.Wait()
				t.Logf("first=%v late=%v,%v elapsed=%v calls=%d cache=%d", first, second, third, time.Since(start), calls.Load(), len(r.cache))
				if mode != "epoch" && mode != "quick-error" && first != context.DeadlineExceeded {
					t.Fatal("leader deadline", first)
				}
				if second != want || third != want || calls.Load() != wantCalls || len(r.inflight) != 0 || (len(r.cache) != 0) != (mode == "success") {
					t.Fatal("late callers lost their time or crossed a boundary")
				}
			})
		})
	}
}

// Count rechecks of the waiting caller, not the exchange worker. All exchanges
// block, so only admission (not completion) can wake the remaining callers.
type reviewDNSContext struct {
	context.Context
	checks *atomic.Int32
}

func (c reviewDNSContext) Err() error { c.checks.Add(1); return c.Context.Err() }

func TestDNSReviewWireTargetedWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &internalDNS{slots: make(chan struct{}, 1), now: time.Now}
		ctx, stop := context.WithTimeout(t.Context(), time.Minute)
		defer stop()
		var checks, calls atomic.Int32
		ask := func(ctx context.Context, key string) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, _, err := p.wireLookup(ctx, dnsWireFlightKey{wire: key}, []byte(key), func(worker context.Context, _ []byte, _ *dnsWireFlight) (dnsWireEntry, error) {
					calls.Add(1)
					<-worker.Done()
					return dnsWireEntry{}, worker.Err()
				})
				done <- err
			}()
			synctest.Wait()
			return done
		}
		first, cancel := context.WithCancel(ctx)
		leader := ask(first, "busy")
		var queue []<-chan error
		for i := range 48 {
			queue = append(queue, ask(reviewDNSContext{ctx, &checks}, strconv.Itoa(i)))
		}
		checks.Store(0)
		cancel()
		if err := <-leader; err != context.Canceled {
			t.Fatal(err)
		}
		synctest.Wait()
		t.Logf("one free slot: rechecks=%d calls=%d", checks.Load(), calls.Load())
		if checks.Load() > 2 || calls.Load() != 2 || len(p.wireFlights) != 1 {
			t.Error("unrelated waiters woke or admission was lost")
		}
		stop()
		for _, done := range queue {
			if err := <-done; err != context.Canceled {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if len(p.wireFlights) != 0 || len(p.slots) != 0 {
			t.Fatal("leaked worker")
		}
	})
}

func TestDNSReviewWireHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Hold one table position, then deterministically cancel the first
		// notified group before it can regain mu. The next one hits cache.
		busy := dnsWireFlightKey{wire: "busy"}
		p := &internalDNS{slots: make(chan struct{}, 1), now: time.Now,
			wireFlights: map[dnsWireFlightKey]*dnsWireFlight{busy: {}}, wireCache: map[string]dnsWireEntry{}}
		ctx, stop := context.WithTimeout(t.Context(), time.Minute)
		defer stop()
		var calls atomic.Int32
		gate := make(chan struct{})
		ask := func(ctx context.Context, key string) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, hit, err := p.wireLookup(ctx, dnsWireFlightKey{wire: key}, []byte(key), func(worker context.Context, _ []byte, _ *dnsWireFlight) (dnsWireEntry, error) {
					calls.Add(1)
					select {
					case <-gate:
						return dnsWireEntry{}, nil
					case <-worker.Done():
						return dnsWireEntry{}, worker.Err()
					}
				})
				if hit != (key == "cached") {
					t.Errorf("%s: hit=%v", key, hit)
				}
				done <- err
			}()
			synctest.Wait()
			return done
		}
		a, cancelA := context.WithCancel(ctx)
		b, cancelB := context.WithCancel(ctx)
		defer cancelA()
		defer cancelB()
		first, cached := ask(a, "cancel"), ask(ctx, "cached")
		left, right, last := ask(b, "shared"), ask(ctx, "shared"), ask(ctx, "last")
		p.mu.Lock()
		p.wireCache["cached"] = dnsWireEntry{expires: time.Now().Add(time.Minute)}
		delete(p.wireFlights, busy)
		p.wakeWireLocked()
		cancelA()
		p.mu.Unlock()
		synctest.Wait()
		if calls.Load() != 1 || len(p.wireFlights) != 1 {
			t.Fatal("lost handoff", calls.Load())
		}
		for key, f := range p.wireFlights {
			if key.wire != "shared" || f.waiters != 2 {
				t.Fatal("queued callers did not merge", key, f.waiters)
			}
		}
		cancelB()
		if <-first != context.Canceled || <-cached != nil || <-left != context.Canceled {
			t.Fatal("wrong cancellation or cache hit")
		}
		close(gate)
		if <-right != nil || <-last != nil {
			t.Fatal("queued caller stranded")
		}
		synctest.Wait()
		if calls.Load() != 2 || len(p.slots)+len(p.wireFlights)+p.wireWaking != 0 || p.wireAvailable != nil {
			t.Fatal("queue or capacity leak")
		}
	})
}

func TestDNSReviewWireQueuedCacheHit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &internalDNS{slots: make(chan struct{}, 1), now: time.Now,
			capacity: 1, wireCache: map[string]dnsWireEntry{}}
		start := time.Now()
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		var calls, unrelated atomic.Int32
		type result struct {
			hit bool
			err error
		}
		ask := func(ctx context.Context, key dnsWireFlightKey) <-chan result {
			done := make(chan result, 1)
			go func() {
				entry, hit, err := p.wireLookup(ctx, key, []byte(key.wire), func(worker context.Context, _ []byte, _ *dnsWireFlight) (dnsWireEntry, error) {
					if key.wire == "X" {
						calls.Add(1)
						return dnsWireEntry{server: "X1", expires: time.Now().Add(time.Minute)}, nil
					}
					<-worker.Done()
					return dnsWireEntry{}, worker.Err()
				})
				if hit && entry.server != "X1" {
					t.Error("wrong cached answer", entry.server)
				}
				done <- result{hit, err}
			}()
			synctest.Wait()
			return done
		}
		busy, cancelBusy := context.WithCancel(ctx)
		defer cancelBusy()
		leader := ask(busy, dnsWireFlightKey{wire: "busy"})
		x := dnsWireFlightKey{wire: "X"}
		x1 := ask(ctx, x)
		y := ask(ctx, dnsWireFlightKey{wire: "Y"})
		short, cancelShort := context.WithTimeout(ctx, time.Second)
		defer cancelShort()
		x2 := ask(short, x)
		medium, cancelMedium := context.WithTimeout(ctx, 2*time.Second)
		defer cancelMedium()
		x3, x4 := ask(medium, x), ask(medium, x)
		leaving, cancelLeaving := context.WithCancel(medium)
		left := ask(leaving, x)
		cancelLeaving()
		if (<-left).err != context.Canceled {
			t.Fatal("queued cancellation lost")
		}
		other := reviewDNSContext{ctx, &unrelated}
		policy := ask(other, dnsWireFlightKey{wire: "X", policy: dnsWirePolicy{noProxy: true}})
		sequence := ask(other, dnsWireFlightKey{wire: "X", seq: 1})
		z := ask(other, dnsWireFlightKey{wire: "Z"})
		unrelated.Store(0)
		cancelBusy()
		synctest.Wait()
		if (<-leader).err != context.Canceled || <-x1 != (result{}) {
			t.Fatal("first X did not run")
		}
		for i, done := range []<-chan result{x2, x3, x4} {
			got := <-done
			t.Logf("X%d: hit=%v err=%v elapsed=%v X exchanges=%d unrelated rechecks=%d", i+2, got.hit, got.err, time.Since(start), calls.Load(), unrelated.Load())
			if !got.hit || got.err != nil || time.Since(start) != 0 {
				t.Error("missed queued cache notification while Y held the slot")
			}
		}
		synctest.Wait()
		if calls.Load() != 1 || unrelated.Load() != 0 || len(p.slots) != 1 || len(p.wireFlights) != 1 || p.wireWaking != 0 {
			t.Error("cache notification affected unrelated callers or admission")
		}
		for key := range p.wireFlights {
			if key.wire != "Y" {
				t.Errorf("FIFO admission lost to %s", key.wire)
			}
		}
		stop()
		for _, done := range []<-chan result{y, policy, sequence, z} {
			if got := <-done; got.err != context.Canceled || got.hit {
				t.Error("unexpected result", got)
			}
		}
		synctest.Wait()
		if len(p.wireFlights)+len(p.slots)+p.wireWaking != 0 || p.wireAvailable != nil {
			t.Fatal("leaked wire queue or slot")
		}
	})
}

func TestDNSReviewWireQueuedCacheRecheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		busy := dnsWireFlightKey{wire: "busy"}
		p := &internalDNS{slots: make(chan struct{}, 1), now: time.Now, capacity: 1,
			wireFlights: map[dnsWireFlightKey]*dnsWireFlight{busy: {}}, wireCache: map[string]dnsWireEntry{}}
		ctx, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		var calls, checks atomic.Int32
		ask := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, hit, err := p.wireLookup(ctx, dnsWireFlightKey{wire: "X"}, nil, func(context.Context, []byte, *dnsWireFlight) (dnsWireEntry, error) {
					calls.Add(1)
					return dnsWireEntry{}, nil
				})
				if hit {
					t.Error("used evicted reply")
				}
				done <- err
			}()
			synctest.Wait()
			return done
		}
		leaving, cancel := context.WithCancel(ctx)
		left := ask(leaving)
		live := ask(reviewDNSContext{ctx, &checks})
		checks.Store(0)
		// Evict and cancel one waiter before either can recheck the cache.
		p.mu.Lock()
		entry := dnsWireEntry{added: time.Now(), expires: time.Now().Add(time.Minute)}
		p.storeWireLocked("X", entry)
		p.storeWireLocked("Y", entry)
		cancel()
		p.mu.Unlock()
		synctest.Wait()
		if <-left != context.Canceled || checks.Load() == 0 || calls.Load() != 0 || p.wireAvailable == nil || p.wireWaking != 0 {
			t.Fatal("missed recheck, bad cancellation or capacity reservation")
		}
		p.mu.Lock()
		delete(p.wireFlights, busy)
		p.wakeWireLocked()
		p.mu.Unlock()
		if err := <-live; err != nil || calls.Load() != 1 {
			t.Fatal("missed retry", err, calls.Load())
		}
		synctest.Wait()
		if p.wireAvailable != nil || len(p.wireFlights)+len(p.slots)+p.wireWaking != 0 {
			t.Fatal("leaked queue on retry")
		}
	})
}

package kernel

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// Callers with different budgets share one query over two upstreams. The first
// caller keeps both upstreams within its own time; the other one repeats what
// ran out and must still have its own time left to do so.
func TestWireFlightSharedBudget(t *testing.T) {
	const never = time.Hour
	for _, tc := range []struct {
		name          string
		up1, up2      time.Duration // answer times
		budget, leave time.Duration // the second caller's budget; the first one's cancellation
		first         error
		queries       int
		total         time.Duration
	}{
		{"second upstream in time", never, 380 * time.Millisecond, 5 * time.Second, 0, nil, 1, 880 * time.Millisecond},
		{"longer caller repeats", never, 700 * time.Millisecond, 5 * time.Second, 0, context.DeadlineExceeded, 2, 3900 * time.Millisecond},
		{"first caller leaves after a cut", 600 * time.Millisecond, never, 2 * time.Second, 650 * time.Millisecond, context.Canceled, 2, 1600 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := &internalDNS{slots: make(chan struct{}, 4), wireCache: map[string]dnsWireEntry{}, now: time.Now, capacity: 4}
				queries := 0
				exchange := func(ctx context.Context, _ []byte, f *dnsWireFlight) (dnsWireEntry, error) {
					queries++
					for i, answer := range []time.Duration{tc.up1, tc.up2} {
						start, last := time.Now(), i == 1
						step, stop := p.wireStep(ctx, f, last, func(dl time.Time) time.Time { return start.Add(dl.Sub(start) / time.Duration(2-i)) })
						select {
						case <-time.After(answer):
							stop()
							f.exhausted.Store(0) // as the gateway does for a valid answer
							return dnsWireEntry{}, nil
						case <-step.Done():
							stop()
						}
					}
					return dnsWireEntry{}, context.DeadlineExceeded
				}
				start := time.Now()
				call := func(budget, leave time.Duration) <-chan error {
					ch := make(chan error, 1)
					go func() {
						ctx, cancel := context.WithTimeout(context.Background(), budget)
						defer cancel()
						if leave > 0 {
							time.AfterFunc(leave, cancel)
						}
						_, _, err := p.wireLookup(ctx, dnsWireFlightKey{wire: "q"}, []byte("q"), exchange)
						ch <- err
					}()
					return ch
				}
				first := call(time.Second, tc.leave)
				time.Sleep(400 * time.Millisecond)
				second := call(tc.budget, 0)
				if err := <-first; err != tc.first {
					t.Fatal("first caller", err)
				}
				if err := <-second; err != nil || queries != tc.queries || time.Since(start) != tc.total {
					t.Fatal("second caller", err, queries, time.Since(start))
				}
			})
		})
	}
}

// A query that spent part of its time waiting for a place must not hand its
// short remainder to a fresh caller of the same name.
func TestWireFlightQueuedCallerAsksAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &internalDNS{slots: make(chan struct{}, 2), wireCache: map[string]dnsWireEntry{}, now: time.Now, capacity: 4}
		occupy := func(context.Context, []byte, *dnsWireFlight) (dnsWireEntry, error) {
			time.Sleep(2 * time.Second)
			return dnsWireEntry{}, nil
		}
		exchange := func(ctx context.Context, _ []byte, f *dnsWireFlight) (dnsWireEntry, error) {
			for i, answer := range []time.Duration{time.Hour, 2 * time.Second} {
				start := time.Now()
				step, stop := p.wireStep(ctx, f, i == 1, func(dl time.Time) time.Time { return start.Add(dl.Sub(start) / time.Duration(2-i)) })
				select {
				case <-time.After(answer):
					stop()
					f.exhausted.Store(0)
					return dnsWireEntry{}, nil
				case <-step.Done():
					stop()
				}
			}
			return dnsWireEntry{}, context.DeadlineExceeded
		}
		start := time.Now()
		call := func(wire string, exchange dnsWireExchange) <-chan error {
			ch := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_, _, err := p.wireLookup(ctx, dnsWireFlightKey{wire: wire}, []byte(wire), exchange)
				ch <- err
			}()
			synctest.Wait()
			return ch
		}
		x, y := call("x", occupy), call("y", occupy)
		queued := call("q", exchange)
		time.Sleep(2200 * time.Millisecond)
		fresh := call("q", exchange)
		if <-x != nil || <-y != nil || <-queued != context.DeadlineExceeded {
			t.Fatal("unexpected outcome before the fresh caller")
		}
		if err := <-fresh; err != nil || time.Since(start) != 6700*time.Millisecond {
			t.Fatal("fresh caller", err, time.Since(start))
		}
	})
}

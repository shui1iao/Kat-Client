package tunstack

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
	"github.com/shui1iao/Kat/internal/tunplatform"
)

type batchProbeFunc func([][]byte, bool) (int, error)

func (f batchProbeFunc) TryWritePackets(p [][]byte, fast bool) (int, error) { return f(p, fast) }
func (batchProbeFunc) WritePackets([][]byte) (int, error) {
	panic("probe-capable device used blocking batch write")
}

type legacyBatchFunc func([][]byte) (int, error)

func (f legacyBatchFunc) WritePackets(p [][]byte) (int, error) { return f(p) }

func TestBatchWriteOneBudgetAndUDPBetweenProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dev := newScriptedDevice(1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := &Runtime{ctx: ctx, failed: make(chan struct{}), cfg: Config{
			Device: dev, Admitting: func() bool { return true }, Epoch: func() uint64 { return 1 },
		}}
		k := sourceKey{netip.MustParseAddrPort("198.18.0.1:41000"), 1}
		c := &sourceConn{r: r, key: k, closed: make(chan struct{})}
		r.udpSources = map[sourceKey]*sourceConn{k: c}
		pkts := make([][]byte, tunReadBatchSize)
		for i := range pkts {
			pkts[i] = []byte{byte(i)}
		}
		full := &tunplatform.WintunRingFullError{Cause: syscall.Errno(111)}
		calls := 0
		probe := batchProbeFunc(func(p [][]byte, fast bool) (int, error) {
			first := int(p[0][0])
			if fast != (calls == 0) || len(p) != len(pkts)-first {
				t.Errorf("call %d: fast=%v first=%d len=%d", calls, fast, first, len(p))
			}
			calls++
			// One frame succeeds after every wait, then the next blocks. The
			// ninth success must not start another 8ms window for frame 9.
			if calls <= 9 {
				if first != calls-1 {
					t.Errorf("call %d: replayed or skipped frame, first=%d", calls, first)
				}
				return 1, full
			}
			if first != 10 {
				t.Errorf("expected only frame 9 dropped, resumed at %d", first)
			}
			return len(p), nil
		})
		before := flowstats.Snapshot()
		start := time.Now()
		done := make(chan bool, 1)
		go func() { done <- r.writeRawBatch(probe, pkts) }()
		synctest.Wait() // timer pending; fake time cannot advance while this goroutine runs
		if calls != 1 || !r.writeMu.TryLock() {
			t.Fatal("first slow wait did not release the writer")
		}
		r.writeMu.Unlock()
		if n, err := c.WriteFrom([]byte("udp"), netip.MustParseAddrPort("203.0.113.1:4444")); err != nil || n != 3 || len(dev.writes) != 1 {
			t.Fatalf("interleaved UDP reply: n=%d err=%v", n, err)
		}
		if !<-done || calls != 10 || r.dropped.Load() != 1 || r.Err() != nil || time.Since(start) != 8*time.Millisecond {
			t.Fatalf("calls=%d dropped=%d err=%v elapsed=%v", calls, r.dropped.Load(), r.Err(), time.Since(start))
		}
		after := flowstats.Snapshot()
		if after.RingRetry-before.RingRetry != 8 || after.RingDrop-before.RingDrop != 1 || after.BatchWrite.Count-before.BatchWrite.Count != 10 || after.BatchWrite.TotalUS != before.BatchWrite.TotalUS {
			t.Fatalf("waits counted as drops or critical sections: before=%+v after=%+v", before, after)
		}
	})
}

func TestBatchWriteLateRetryStillProbesTail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Runtime{ctx: context.Background(), failed: make(chan struct{})}
		before := flowstats.RingRetry.Load()
		calls := 0
		probe := batchProbeFunc(func(p [][]byte, fast bool) (int, error) {
			calls++
			if calls == 2 {
				// This retry finishes past the deadline (e.g. scheduler delay).
				time.Sleep(15600 * time.Microsecond)
			}
			if calls > 4 || int(p[0][0]) != max(0, calls-2) || fast != (calls == 1) {
				t.Fatalf("call %d: unexpected first=%d fast=%v", calls, p[0][0], fast)
			}
			if calls == 4 {
				return len(p), nil // final, smaller frame fits
			}
			return 0, &tunplatform.WintunRingFullError{Cause: 111}
		})
		if !r.writeRawBatch(probe, [][]byte{{0, 0}, {1, 1}, {2}}) || calls != 4 || r.dropped.Load() != 2 || flowstats.RingRetry.Load()-before != 1 {
			t.Fatalf("calls=%d dropped=%d waits=%d", calls, r.dropped.Load(), flowstats.RingRetry.Load()-before)
		}
	})
}

func TestBatchWriteInterruptedWhileWaiting(t *testing.T) {
	for _, mode := range []string{"close", "fatal"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				r := &Runtime{ctx: ctx, cancel: cancel, failed: make(chan struct{}), done: make(chan struct{}), cfg: Config{Device: newScriptedDevice(1)}}
				calls := 0
				probe := batchProbeFunc(func([][]byte, bool) (int, error) {
					calls++
					return 0, &tunplatform.WintunRingFullError{Cause: 111}
				})
				start := time.Now()
				done := make(chan bool, 1)
				r.wg.Add(1)
				go func() { defer r.wg.Done(); done <- r.writeRawBatch(probe, [][]byte{{1}}) }()
				synctest.Wait()
				if mode == "close" {
					if err := r.Close(context.Background()); err != nil {
						t.Fatal(err)
					}
				} else {
					r.fatal("TUN_DEVICE_READ_FAILED", io.EOF)
				}
				if <-done || calls != 1 || r.dropped.Load() != 0 || time.Since(start) != 0 {
					t.Fatalf("wait not interrupted: calls=%d drops=%d elapsed=%v", calls, r.dropped.Load(), time.Since(start))
				}
			})
		})
	}
}

func TestBatchWriteFastLegacyAndFault(t *testing.T) {
	pkts := [][]byte{{0}, {1}, {2}, {3}}
	r := &Runtime{ctx: context.Background(), failed: make(chan struct{})}
	before := flowstats.Snapshot()
	fast := batchProbeFunc(func(p [][]byte, first bool) (int, error) {
		if !first || len(p) != len(pkts) {
			t.Fatal("uncongested batch split")
		}
		return len(p), nil
	})
	if !r.writeRawBatch(fast, pkts) {
		t.Fatal("fast batch failed")
	}
	calls := 0
	legacy := legacyBatchFunc(func(p [][]byte) (int, error) {
		calls++
		if calls == 1 {
			return 1, &tunplatform.WintunRingFullError{Cause: 111}
		}
		if len(p) != 2 || p[0][0] != 2 {
			t.Fatal("legacy prefix replayed or tail lost")
		}
		return 1, io.EOF
	})
	if r.writeRawBatch(legacy, pkts) || !errors.Is(r.Err(), io.EOF) || calls != 2 || r.dropped.Load() != 1 {
		t.Fatalf("legacy calls=%d drops=%d fatal=%v", calls, r.dropped.Load(), r.Err())
	}
	after := flowstats.Snapshot()
	if after.BatchWrite.Count-before.BatchWrite.Count != 3 || after.DeviceLock.Count != before.DeviceLock.Count || after.RingRetry != before.RingRetry || after.RingDrop-before.RingDrop != 1 {
		t.Fatalf("unexpected retry or lock samples: before=%+v after=%+v", before, after)
	}
}

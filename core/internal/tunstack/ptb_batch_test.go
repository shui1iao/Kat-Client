package tunstack

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/tunplatform"
)

type ptbPumpDevice struct {
	*scriptedDevice
	batchProbeFunc
	cancel context.CancelFunc
	input  []byte
}

func (d *ptbPumpDevice) ReadPackets(dst [][]byte, sizes []int) (int, error) {
	if d.input == nil {
		d.cancel()
		return 0, nil
	}
	for i := range dst {
		sizes[i] = copy(dst[i], d.input)
	}
	d.input = nil
	return len(dst), nil
}

func TestPacketTooBigUsesOnePumpBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d := &ptbPumpDevice{scriptedDevice: newScriptedDevice(tunReadBatchSize), cancel: cancel,
			input: buildTestIPv4UDP(netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("203.0.113.20"), 40001, 443, make([]byte, UDPMTU), true)}
		calls := 0
		d.batchProbeFunc = func(p [][]byte, fast bool) (int, error) {
			calls++
			if len(p) != tunReadBatchSize || len(p[0]) < 28 || p[0][20] != 3 || p[0][21] != 4 || fast != (calls == 1) {
				t.Errorf("invalid PTB batch: frames=%d fast=%v call=%d", len(p), fast, calls)
			}
			if calls <= batchRetryLimit {
				return 0, &tunplatform.WintunRingFullError{Cause: 111}
			}
			return len(p), nil
		}
		r := &Runtime{ctx: ctx, failed: make(chan struct{}), cfg: Config{Device: d, Admitting: func() bool { return true }}}
		start := time.Now()
		done := make(chan struct{})
		go func() { defer close(done); r.readPackets() }()
		synctest.Wait()
		if calls != 1 || len(d.writes) != 0 || !r.writeMu.TryLock() {
			t.Fatalf("PTB must wait outside the lock: probes=%d blocking writes=%d", calls, len(d.writes))
		}
		r.writeMu.Unlock()
		<-done
		if calls != batchRetryLimit+1 || time.Since(start) != batchRetryWindow || r.dropped.Load() != tunReadBatchSize {
			t.Fatalf("probes=%d elapsed=%v drops=%d", calls, time.Since(start), r.dropped.Load())
		}
	})
}

package tunplatform

import (
	"errors"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
)

func TestWintunBatchBudgetSurvivesSuccessfulRetries(t *testing.T) {
	for _, tick := range []time.Duration{0, time.Millisecond, 15600 * time.Microsecond} {
		t.Run(tick.String(), func(t *testing.T) {
			var budget wintunRetryBudget
			var closed atomic.Bool
			at := time.Unix(100, 0)
			waits, sent := 0, 0
			before := flowstats.RingRetry.Load()
			retry := func(errno syscall.Errno) error {
				return budget.retry([]byte{byte(sent)}, errno, &closed,
					func() time.Time { return at },
					func() error { waits++; at = at.Add(tick); return nil },
					func(int) (uintptr, syscall.Errno) { return 1, 0 },
					func(_ uintptr, p []byte) {
						if int(p[0]) != sent {
							t.Fatal("out of order send")
						}
						sent++
					})
			}
			want := wintunAllocateRetryLimit
			if tick >= wintunAllocateMaxWait {
				want = 1
			}
			for i := 0; i < want; i++ {
				if err := retry(wintunErrorBufferOverflow); err != nil {
					t.Fatalf("frame %d: %v", i, err)
				}
			}
			if err := retry(wintunErrorBufferOverflow); !errors.Is(err, ErrWintunRingFull) {
				t.Fatalf("budget restarted after success: %v", err)
			}
			if err := retry(38); !errors.Is(err, syscall.Errno(38)) {
				t.Fatalf("exhaustion masked real failure: %v", err)
			}
			if got := flowstats.RingRetry.Load() - before; got != uint64(want) || waits != want || sent != want {
				t.Fatalf("waits=%d retries=%d sends=%d want %d", waits, got, sent, want)
			}
		})
	}
}

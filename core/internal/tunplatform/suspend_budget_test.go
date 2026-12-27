package tunplatform

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// Recovery used up its time after installing routes. Withdrawing them must not
// inherit the expired budget: they would keep capturing traffic.
func TestSuspendWithdrawsAfterExpiredRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, w, _, _ := retryFixture(t)
		defer m.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		<-ctx.Done()
		m.mu.Lock()
		defer m.mu.Unlock()
		m.suspend(ctx, "WAITING_NETWORK")
		if m.withdrawn != m.journal || m.state.Enabled {
			t.Fatal("not withdrawn:", m.state.Code)
		}
		for _, c := range m.journal.Changes {
			if c.Installed.Route != nil && w.rows[c.ID] != nil {
				t.Fatal("route left behind:", c.ID)
			}
		}
	})
}

package tunplatform

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A caller that leaves in the middle of a withdrawal must not leave the routes
// behind a stopped data plane until somebody asks for OFF again.
func TestAbandonedWithdrawalCompletes(t *testing.T) {
	m, o, b, _ := cleanupFixture(t)
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.mu.Lock()
	o.readQuery = func(_ Adapter, c Change) (*Value, error) {
		if c.Installed.Route != nil && !c.Desired {
			cancel()
		}
		return o.rows[c.ID], nil
	}
	m.mu.Unlock()
	if _, err := m.Disable(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("withdrawal was not interrupted", err)
	}
	if m.Status().CleanupComplete {
		t.Fatal("interrupted withdrawal reported complete")
	}
	for until := time.Now().Add(5 * time.Second); !m.Status().CleanupComplete; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("withdrawal never finished: %+v", m.Status())
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if b.j.Phase != "complete" || o.dev.closes != 1 {
		t.Fatal("journal or adapter left behind", b.j.Phase, o.dev.closes)
	}
}

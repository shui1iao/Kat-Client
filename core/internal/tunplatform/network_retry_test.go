package tunplatform

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// Model the Windows callback only when a row actually changes. Bound the
// feedback so an implementation without a retry gate fails instead of hanging.
type routeFeedback struct {
	*reviewBackend
	failure          string
	failures, pulses int
}

func (o *routeFeedback) Apply(ctx context.Context, a Adapter, c Change) error {
	if o.failure == c.ID && c.Desired {
		o.failures++
		return errors.New("persistent route create failure")
	}
	old := o.rows[c.ID]
	err := o.fakeOS.Apply(ctx, a, c)
	if o.failure != "" && c.Installed.Route != nil && (old == nil) != (o.rows[c.ID] == nil) && o.pulses < 9 {
		select {
		case o.dirty <- struct{}{}:
			o.pulses++
		default:
		}
	}
	return err
}

func retryFixture(t *testing.T) (*Manager, *routeFeedback, *validatingEgress, *fakeBroker) {
	t.Helper()
	m, o, b := fixtureManager(t, false)
	w := &routeFeedback{reviewBackend: &reviewBackend{o, make(chan struct{}, 1)}}
	sw := &validatingEgress{}
	m.os, m.egress = w, sw
	ctx := context.Background()
	prep, err := m.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Commit(ctx, prep.Token); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	return m, w, sw, b
}

func TestDeniedBindRetriesWithoutRepeatedWithdrawal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, w, sw, b := retryFixture(t)
		defer m.Close()
		sw.deny = true
		old, _, _ := sw.PolicySnapshot()
		old.Fail()
		w.dirty <- struct{}{}
		synctest.Wait()
		// Wait observes the last review. Publish fixture access to the next
		// timer-driven review under mu; fake time alone is not synchronization.
		m.mu.Lock()
		seq, attempts, before := b.j.Seq, len(sw.attempts), len(w.log)
		m.mu.Unlock()
		time.Sleep(30 * time.Second)
		synctest.Wait()
		wal, commits := 0, 0
		for _, v := range w.log[before:] {
			switch v {
			case "wal":
				wal++
			case "commit":
				commits++
			}
		}
		delta := len(sw.attempts) - attempts
		t.Logf("30s denied lease: attempts=%d WALs=%d commits=%d deltaSeq=%d", delta, wal, commits, b.j.Seq-seq)
		if delta < 9 || delta > 15 || wal != 0 || commits != 0 || b.j.Seq != seq {
			t.Fatal("expected bounded validation without repeating a settled withdrawal")
		}
		if p, _, frozen := sw.PolicySnapshot(); p != old || !frozen || m.Status().Enabled || m.admission.Load() || sw.released != 0 {
			t.Fatal("failed lease fell back to ordinary mode")
		}
		m.mu.Lock()
		sw.deny = false
		m.mu.Unlock()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if !m.Status().Enabled || !m.admission.Load() || b.j.Seq != seq+2 {
			t.Fatal("no timer-only recovery with one fresh route transaction", m.Status(), b.j.Seq-seq)
		}
	})
}

func TestRouteFailureFeedbackCannotBypassRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, w, _, b := retryFixture(t)
		defer m.Close()
		good, _ := w.Snapshot(context.Background(), 7)
		w.snapshotQuery = func(context.Context, uint64) (Physical, error) { return Physical{}, errors.New("transient") }
		w.dirty <- struct{}{}
		synctest.Wait()
		m.mu.Lock()
		seq := b.j.Seq
		w.failure = routeChanges()[0].ID
		w.snapshotQuery = func(context.Context, uint64) (Physical, error) { return good, nil }
		m.mu.Unlock()
		time.Sleep(2 * stableWindow)
		synctest.Wait()
		t.Logf("first stable candidate: failures=%d feedback=%d deltaSeq=%d", w.failures, w.pulses, b.j.Seq-seq)
		if w.failures != 1 || w.pulses != 1 || b.j.Seq != seq+3 || m.admission.Load() {
			t.Fatal("route notification bypassed backoff or incomplete withdrawal")
		}
		for _, c := range b.j.Changes {
			if c.Installed.Route != nil && (!isSettledRestoredRoute(c) || w.rows[c.ID] != nil) {
				t.Fatal("partial install not compensated", c)
			}
		}
		// Neither a callback nor a burst of identical hints should move the
		// deadline earlier or postpone timer-only recovery indefinitely.
		for i := 0; i < 4; i++ {
			time.Sleep(stableWindow / 4)
			w.dirty <- struct{}{}
			synctest.Wait()
		}
		if w.failures != 2 {
			t.Fatal("wrong first retry deadline", w.failures)
		}
		time.Sleep(stableWindow)
		w.dirty <- struct{}{}
		synctest.Wait()
		if w.failures != 2 {
			t.Fatal("delay did not back off", w.failures)
		}
		// A new negative observation still takes effect before retryDue.
		good.Owners[0].Up = false
		w.dirty <- struct{}{}
		synctest.Wait()
		if s := m.Status(); s.Enabled || s.Code != "EGRESS_BIND_UNSAFE" || w.failures != 2 {
			t.Fatal("negative observation ignored", s)
		}
		w.failure = ""
		good.Owners[0].Up = true
		w.dirty <- struct{}{}
		synctest.Wait()
		if m.admission.Load() {
			t.Fatal("reused stability from before the negative observation")
		}
		time.Sleep(stableWindow)
		synctest.Wait()
		if !m.admission.Load() || !m.Status().Enabled {
			t.Fatal("stable observation did not recover", m.Status())
		}
	})
}

func TestUnfinishedWithdrawalIsRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, w, sw, b := retryFixture(t)
		defer m.Close()
		w.fail = routeChanges()[0].ID
		w.snapshotQuery = func(context.Context, uint64) (Physical, error) { return Physical{}, errors.New("transient") }
		w.dirty <- struct{}{}
		synctest.Wait()
		seq := b.j.Seq
		if _, _, frozen := sw.PolicySnapshot(); !frozen || sw.released != 0 || m.admission.Load() || w.rows[w.fail] == nil {
			t.Fatal("failed withdrawal was not fenced")
		}
		m.mu.Lock()
		w.fail = ""
		m.mu.Unlock()
		time.Sleep(stableWindow)
		synctest.Wait()
		if b.j.Seq != seq+2 || sw.released != 1 || w.rows[routeChanges()[0].ID] != nil || m.admission.Load() {
			t.Fatal("failed withdrawal was mistaken for a settled WAL", m.Status(), b.j.Seq-seq)
		}
	})
}

func TestSuspensionLostReceiptCannotRetryBlindly(t *testing.T) {
	for _, op := range []string{"write_ahead", "commit"} {
		t.Run(op, func(t *testing.T) {
			m, b := receiptManager(t)
			ctx := context.Background()
			m.mu.Lock()
			b.lose, b.readFailures = op, 1
			m.reconcileObserved(ctx, Physical{}, errors.New("transient"), time.Now())
			seq := b.j.Seq
			m.mu.Unlock()
			if s := m.Status(); s.Enabled || !s.CleanupPending || s.Intent || m.admission.Load() {
				t.Fatal("uncertain receipt did not stop recovery", s)
			}
			m.reviewPhysical()
			if b.j.Seq != seq || b.stale != 0 {
				t.Fatal("automatic review replayed a WAL")
			}
			if s, err := m.Disable(ctx); err != nil || !s.CleanupComplete || b.stale != 0 {
				t.Fatal("disable could not reconcile the exact receipt", err, s)
			}
		})
	}
}

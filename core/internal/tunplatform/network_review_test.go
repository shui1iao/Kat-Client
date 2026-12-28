package tunplatform

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

type reviewBackend struct {
	*fakeOS
	dirty chan struct{}
}

func (o *reviewBackend) Watch(context.Context) (<-chan struct{}, error) { return o.dirty, nil }

func TestTransientSnapshotRechecksWithoutAnotherWindowsEvent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, o, _ := fixtureManager(t, false)
		w := &reviewBackend{o, make(chan struct{}, 1)}
		m.os = w
		m.egress = &validatingEgress{}
		defer m.Close()
		ctx := context.Background()
		prep, err := m.Prepare(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = m.Commit(ctx, prep.Token); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		good, _ := o.Snapshot(ctx, 7)
		reads := 0
		o.snapshotQuery = func(context.Context, uint64) (Physical, error) {
			reads++
			if reads == 1 {
				return Physical{}, errors.New("temporary read failure")
			}
			return good, nil
		}
		w.dirty <- struct{}{}
		synctest.Wait()
		if s := m.Status(); s.Enabled || s.State != "waiting_network" || !s.Intent {
			t.Fatal(s)
		}
		time.Sleep(stableWindow)
		synctest.Wait()
		if s := m.Status(); s.Enabled || s.State != "recovering" || m.admission.Load() {
			t.Fatal(s)
		}
		time.Sleep(stableWindow)
		synctest.Wait()
		if s := m.Status(); !s.Enabled || s.State != "on" || !m.admission.Load() {
			t.Fatal(s)
		}
	})
}

func TestReviewDoesNotHoldManagerAndCannotResumeAfterDisable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, o, _ := fixtureManager(t, false)
		defer m.Close()
		ctx := context.Background()
		prep, err := m.Prepare(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = m.Commit(ctx, prep.Token); err != nil {
			t.Fatal(err)
		}
		// Drain the Commit wakeup: the watcher also briefly takes m.mu.
		// The only contender during TryLock must be the blocked review below.
		synctest.Wait()
		p, _ := o.Snapshot(ctx, 7)
		entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		o.snapshotQuery = func(context.Context, uint64) (Physical, error) { close(entered); <-release; return p, nil }
		go func() { defer close(done); m.reviewPhysical() }()
		<-entered
		if !m.mu.TryLock() {
			close(release)
			<-done
			t.Fatal("review held manager lock during OS query")
		}
		m.mu.Unlock()
		_, err = m.Disable(ctx)
		close(release)
		<-done
		if err != nil || m.Status().Enabled || m.admission.Load() {
			t.Fatal(err, m.Status())
		}
	})
}

func TestDirectOwnerRequiresSameFamilyAndUsableSource(t *testing.T) {
	_, o, _ := fixtureManager(t, false)
	p, _ := o.Snapshot(context.Background(), 7)
	old := *p.IPv4
	old.GUID = "stable"
	next := old
	next.Sources = append([]Source(nil), old.Sources...)
	if !sameDirectOwner(&old, &next) || sameDirectOwner(nil, &next) {
		t.Fatal("unchanged family not recognized")
	}
	next.Sources[0].Usable = false
	if sameDirectOwner(&old, &next) {
		t.Fatal("source lost")
	}
	next = old
	next.GUID = "replacement"
	if sameDirectOwner(&old, &next) {
		t.Fatal("reused index")
	}
}

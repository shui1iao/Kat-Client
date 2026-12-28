package tunplatform

import (
	"context"
	"errors"
	"github.com/shui1iao/Kat/internal/clientegress"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type rv17tunBroker struct {
	*strictWALBroker
	beforeCommit func(context.Context) error
	peakRoutes   int
	writes       int
	receiptReads atomic.Int32
	onRead       func()
	lostReceipt  atomic.Bool // the service answers neither writes nor reads
}

func (b *rv17tunBroker) recoverPending(context.Context) (JournalState, error) {
	b.receiptReads.Add(1)
	if b.onRead != nil {
		b.onRead()
	}
	if b.lostReceipt.Load() {
		return JournalState{}, errors.New("timeout")
	}
	return JournalState{}, nil
}

func (b *rv17tunBroker) WriteAhead(ctx context.Context, seq uint64, a Adapter, changes []Change) (JournalState, error) {
	b.writes++
	if b.lostReceipt.Load() {
		return JournalState{}, errJournalUncertain
	}
	b.peakRoutes = max(b.peakRoutes, countRouteChanges(changes))
	return b.strictWALBroker.WriteAhead(ctx, seq, a, changes)
}

func (b *rv17tunBroker) Commit(ctx context.Context, seq uint64, observed []Observation) (JournalState, error) {
	if hook := b.beforeCommit; hook != nil {
		b.beforeCommit = nil
		if err := hook(ctx); err != nil {
			return JournalState{}, err
		}
	}
	return b.fakeBroker.Commit(ctx, seq, observed)
}

type rv17tunOS struct {
	*reviewBackend
	protected []netip.Prefix
	gap       netip.Prefix
	gapAt     string
}

func (o *rv17tunOS) Apply(ctx context.Context, a Adapter, c Change) error {
	if err := o.fakeOS.Apply(ctx, a, c); err != nil {
		return err
	}

	// Only removal can reduce coverage. Check the entire affected
	// intersection immediately after each successful removal.
	if c.Desired || c.Installed.Route == nil || len(o.protected) == 0 || o.gap.IsValid() {
		return nil
	}

	removed := routePrefix(c)
	for _, old := range o.protected {
		if !old.Overlaps(removed) {
			continue
		}
		intersection := old
		if removed.Bits() > old.Bits() {
			intersection = removed
		}
		missing := []netip.Prefix{intersection}
		for _, row := range o.rows {
			if row == nil || row.Route == nil {
				continue
			}
			r := row.Route
			p := netip.PrefixFrom(netip.MustParseAddr(r.Destination), int(r.Prefix))
			if !p.Overlaps(intersection) {
				continue
			}
			missing = subtractOne(missing, p)
			if len(missing) == 0 {
				break
			}
		}
		if len(missing) != 0 {
			o.gap = missing[0]
			o.gapAt = c.ID
			break
		}
	}
	return nil
}

type rv17tunPlane struct {
	DataPlane
	paused bool
	failed chan struct{}
}

func (p *rv17tunPlane) Failed() <-chan struct{} { return p.failed }

func (p *rv17tunPlane) Quiesce() {
	p.paused = true
	p.DataPlane.Quiesce()
}

func (p *rv17tunPlane) Resume() error {
	err := p.DataPlane.Resume()
	if err == nil {
		p.paused = false
	}
	return err
}

type rv17tunFixture struct {
	m     *Manager
	os    *rv17tunOS
	b     *rv17tunBroker
	plane *rv17tunPlane
	sw    *validatingEgress
}

func rv17tunLiveRoutes(o *fakeOS) map[string]RouteValue {
	out := make(map[string]RouteValue)
	for id, row := range o.rows {
		if row != nil && row.Route != nil {
			out[id] = *row.Route
		}
	}
	return out
}

func rv17tunExpectedRoutes(changes []Change) map[string]RouteValue {
	out := make(map[string]RouteValue)
	for _, c := range changes {
		if c.Installed.Route != nil && c.Desired {
			out[c.ID] = *c.Installed.Route
		}
	}
	return out
}

func rv17tunAppliedRoutes(j *Journal) (map[string]RouteValue, bool) {
	out := make(map[string]RouteValue)
	if j == nil {
		return out, false
	}
	for _, c := range j.Changes {
		if c.Installed.Route == nil {
			continue
		}
		if isSettledRestoredRoute(c) {
			continue
		}
		if !c.Desired || c.State != "applied" || !isValidWintunRouteChange(c) {
			return out, false
		}
		if _, duplicate := out[c.ID]; duplicate {
			return out, false
		}
		out[c.ID] = *c.Installed.Route
	}
	return out, true
}

// Run inside a synctest bubble. All manager goroutines and injected
// channels are created and shut down in the same bubble.
func rv17tunWithManager(t *testing.T, excludes []netip.Prefix, run func(context.Context, *rv17tunFixture)) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	if err := ValidateExcludeCIDRs(excludes); err != nil {
		t.Fatal("PRECOND invalid initial excludes", err)
	}
	want, err := routeChangesFor(excludes)
	if err != nil {
		t.Fatal("PRECOND cannot compute initial routes", err)
	}

	m, o, fb := fixtureManager(t, false)
	w := &rv17tunOS{
		reviewBackend: &reviewBackend{
			fakeOS: o,
			dirty:  make(chan struct{}, 1),
		},
	}
	b := &rv17tunBroker{
		strictWALBroker: &strictWALBroker{fakeBroker: fb},
	}
	sw := &validatingEgress{}
	f := &rv17tunFixture{m: m, os: w, b: b, sw: sw}
	m.os = w
	m.egress = sw
	m.config.Broker = b
	m.config.ExcludeCIDRs = slices.Clone(excludes)
	fb.rejectAbsentWAL = true

	start := m.config.Start
	m.config.Start = func(life context.Context, dev Device, flow FlowContext) (DataPlane, error) {
		p, e := start(life, dev, flow)
		if e != nil {
			return nil, e
		}
		f.plane = &rv17tunPlane{DataPlane: p, failed: make(chan struct{})}
		return f.plane, nil
	}

	physical, err := o.Snapshot(ctx, 0)
	if err != nil || physical.IPv4 == nil {
		t.Fatal("PRECOND missing physical fixture", err)
	}
	physical.Options.Schema = clientegress.Schema
	physical.Options.Enabled = true
	physical.Options.Identity = strings.Repeat("a", 64)
	physical.Options.Fingerprint = strings.Repeat("b", 64)
	physical.Options.IPv4 = &physical.IPv4.IfIndex
	physical.Options.LUID4 = &physical.IPv4.LUID
	physical.DNS = []clientegress.DNSEndpoint{{
		Address: "192.0.2.53",
		Owner:   physical.IPv4.LUID,
		IfIndex: physical.IPv4.IfIndex,
	}}
	physical.Options.DNS = slices.Clone(physical.DNS)
	o.snapshotQuery = func(ctx context.Context, _ uint64) (Physical, error) {
		return physical, ctx.Err()
	}

	defer func() {
		w.protected = nil
		b.beforeCommit = nil
		if err := m.Close(); err != nil {
			m.cancel()
			m.wg.Wait()
		}
	}()

	prep, err := m.Prepare(ctx)
	if err != nil {
		t.Fatal("PRECOND Prepare failed", err)
	}
	st, err := m.Commit(ctx, prep.Token)
	if err != nil || !st.Enabled || !st.Intent || st.State != "on" {
		t.Fatal("PRECOND Commit did not establish active TUN", st, err)
	}
	synctest.Wait()

	expected := rv17tunExpectedRoutes(want)
	applied, settled := rv17tunAppliedRoutes(m.journal)
	if !settled || !reflect.DeepEqual(applied, expected) ||
		!reflect.DeepEqual(rv17tunLiveRoutes(o), expected) ||
		!m.admission.Load() || !m.committed || !m.watchable() ||
		!m.egressReady() || f.plane == nil || f.plane.paused || o.gone {
		t.Fatal("PRECOND initial OS, journal, plane and admission disagree")
	}
	run(ctx, f)
}

func TestCanceledDisableDuringRouteCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
			m, o, b := f.m, f.os, f.b
			next := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
			changes, err := routeChangesFor(next)
			if err != nil || len(changes) <= 4 {
				t.Fatal("PRECOND replacement must change the route set", err)
			}
			expected := rv17tunExpectedRoutes(changes)

			entered := make(chan struct{})
			release := make(chan struct{})
			updateDone := make(chan error, 1)
			disableDone := make(chan error, 1)
			started := make(chan struct{})

			b.beforeCommit = func(commitCtx context.Context) error {
				close(entered)
				select {
				case <-release:
					return nil
				case <-commitCtx.Done():
					return commitCtx.Err()
				}
			}

			go func() {
				updateDone <- m.SetExcludeCIDRs(ctx, next)
			}()

			select {
			case <-entered:
			case err := <-updateDone:
				t.Fatal("PRECOND route replacement did not reach Commit", err)
			case <-ctx.Done():
				t.Fatal("PRECOND route Commit barrier timed out")
			}

			// The update is stopped in Broker.Commit while holding m.mu.
			// Mutex waits are not durable synctest waits.
			if m.mu.TryLock() {
				m.mu.Unlock()
				close(release)
				<-updateDone
				t.Fatal("PRECOND route transaction did not hold manager lock")
			}
			if !reflect.DeepEqual(rv17tunLiveRoutes(o.fakeOS), expected) ||
				!m.admission.Load() || f.plane.paused {
				close(release)
				<-updateDone
				t.Fatal("PRECOND replacement rows not installed at Commit barrier")
			}

			stopCtx, stop := context.WithCancel(ctx)
			defer stop()
			go func() {
				close(started)
				_, e := m.Disable(stopCtx)
				disableDone <- e
			}()

			select {
			case <-started:
				stop()
			case <-ctx.Done():
				close(release)
				<-updateDone
				t.Fatal("PRECOND Disable caller did not start")
			}
			if !errors.Is(stopCtx.Err(), context.Canceled) {
				close(release)
				<-updateDone
				t.Fatal("PRECOND Disable context was not canceled")
			}
			close(release)

			select {
			case err := <-updateDone:
				if err != nil {
					t.Fatal("PRECOND concurrent route replacement failed", err)
				}
			case <-ctx.Done():
				t.Fatal("PRECOND route replacement did not finish")
			}

			var disableErr error
			select {
			case disableErr = <-disableDone:
			case <-ctx.Done():
				t.Fatal("Disable did not return after the route lock was released")
			}

			synctest.Wait()
			// Allow both periodic review and any background withdrawal
			// retry to run before judging a persistent inconsistent state.
			time.Sleep(2*reviewInterval + time.Second)
			synctest.Wait()

			m.mu.Lock()
			st := m.state
			admitting := m.admission.Load()
			committed := m.committed
			watchable := m.watchable()
			worker := m.cleanupWorker
			paused := f.plane.paused
			_, _, frozen := f.sw.PolicySnapshot()
			live := rv17tunLiveRoutes(o.fakeOS)
			applied, settled := rv17tunAppliedRoutes(m.journal)
			journalPresent := m.journal != nil
			m.mu.Unlock()

			// Cancellation may leave a fully operational generation
			// intact, or a withdrawal may have completed independently.
			running := st.Enabled && st.Intent && admitting &&
				committed && watchable && !paused && !frozen &&
				settled && reflect.DeepEqual(applied, expected) &&
				reflect.DeepEqual(live, expected)
			withdrawn := !st.Enabled && !admitting && len(live) == 0

			if !running && !withdrawn {
				t.Fatalf("Disable err=%v state=%s code=%s routes=%d wantActive=%d admission=%v paused=%v frozen=%v committed=%v watchable=%v cleanupWorker=%v cleanupPending=%v journal=%v",
					disableErr, st.State, st.Code, len(live), len(expected),
					admitting, paused, frozen, committed, watchable,
					worker, st.CleanupPending, journalPresent)
			}
		})
	})
}

func TestMissingCommittedRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
			m, o := f.m, f.os
			baseline := routeChanges()
			if len(baseline) != 4 {
				t.Fatal("PRECOND expected four split-default routes")
			}
			lost := baseline[0]
			if lost.Installed.Route == nil || lost.Installed.Route.Prefix != 1 {
				t.Fatal("PRECOND selected row is not a split-default route")
			}
			if !reflect.DeepEqual(o.rows[lost.ID], &lost.Installed) {
				t.Fatal("PRECOND selected route was not installed")
			}

			good, err := o.Snapshot(ctx, m.journal.Adapter.LUID)
			if err != nil || good.Options.Fingerprint == "" ||
				good.Options.Fingerprint != m.physical.Options.Fingerprint ||
				physicalSafe(good) != nil {
				t.Fatal("PRECOND physical snapshot is not stable", err)
			}

			reads := 0
			o.snapshotQuery = func(ctx context.Context, _ uint64) (Physical, error) {
				reads++
				return good, ctx.Err()
			}

			// Simulate an external OS route-table rebuild without
			// changing the physical adapter, gateway, address or DNS.
			delete(o.rows, lost.ID)
			if len(rv17tunLiveRoutes(o.fakeOS)) != 3 || o.gone {
				t.Fatal("PRECOND expected exactly one missing route on a live adapter")
			}
			select {
			case o.dirty <- struct{}{}:
			case <-ctx.Done():
				t.Fatal("PRECOND could not deliver route notification")
			}
			synctest.Wait()
			if reads == 0 {
				t.Fatal("PRECOND route notification did not trigger a snapshot")
			}

			first := m.Status()
			firstMissing := o.rows[lost.ID] == nil

			// Include two complete periodic reviews and stability windows.
			time.Sleep(2*reviewInterval + 2*stableWindow)
			synctest.Wait()

			m.mu.Lock()
			st := m.state
			admitting := m.admission.Load()
			live := rv17tunLiveRoutes(o.fakeOS)
			fingerprint := m.physical.Options.Fingerprint
			watchable := m.watchable()
			m.mu.Unlock()

			if st.Enabled && watchable && reads < 2 {
				t.Fatal("PRECOND periodic review did not execute")
			}
			if fingerprint != good.Options.Fingerprint {
				t.Fatal("PRECOND physical fingerprint changed during review")
			}

			complete := reflect.DeepEqual(live, rv17tunExpectedRoutes(baseline))
			if !complete && (st.Enabled || admitting) {
				_, present := live[lost.ID]
				t.Fatalf("missing=%s present=%v routes=%d reviews=%d firstEnabled=%v firstMissing=%v finalEnabled=%v admission=%v state=%s fingerprint=%s",
					lost.ID, present, len(live), reads, first.Enabled,
					firstMissing, st.Enabled, admitting, st.State, fingerprint)
			}
		})
	})
}

// A gap that waits for its turn is not forgotten because one read failed, and
// a reinstall after a failed repair starts a new interval.
func TestKnownRouteGapAndRestoreInterval(t *testing.T) {
	lose := func(t *testing.T, o *rv17tunOS, id string) {
		delete(o.rows, id)
		select {
		case o.dirty <- struct{}{}:
		default:
		}
		synctest.Wait()
	}
	// Rows and writes change under the manager lock.
	installed := func(f *rv17tunFixture, id string) bool {
		f.m.mu.Lock()
		defer f.m.mu.Unlock()
		return f.os.rows[id] != nil
	}
	writes := func(f *rv17tunFixture) int {
		f.m.mu.Lock()
		defer f.m.mu.Unlock()
		return f.b.writes
	}
	reads := func(f *rv17tunFixture) int { return int(f.b.receiptReads.Load()) }
	// The watcher reads the fake without a lock, so the switch is atomic. It is
	// installed before the first notification.
	unreadable := func(o *rv17tunOS, id string) *atomic.Bool {
		var busy atomic.Bool
		o.readQuery = func(_ Adapter, c Change) (*Value, error) {
			if busy.Load() && c.ID == id {
				return nil, errors.New("busy")
			}
			return o.rows[c.ID], nil
		}
		return &busy
	}
	t.Run("unreadable row", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
				o, id := f.os, routeChanges()[0].ID
				busy := unreadable(o, id)
				lose(t, o, id)
				if !installed(f, id) {
					t.Fatal("PRECOND first repair")
				}
				lose(t, o, id) // within the interval: only scheduled
				if installed(f, id) {
					t.Fatal("PRECOND second repair must wait")
				}
				busy.Store(true)
				o.dirty <- struct{}{}
				synctest.Wait()
				busy.Store(false)
				time.Sleep(repairInterval + 2*stableWindow)
				synctest.Wait()
				if !installed(f, id) {
					t.Fatal("the known gap was forgotten")
				}
			})
		})
	})
	t.Run("row stays unreadable", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
				o, id := f.os, routeChanges()[0].ID
				busy := unreadable(o, id)
				lose(t, o, id)
				lose(t, o, id)
				if installed(f, id) {
					t.Fatal("PRECOND second repair must wait")
				}
				busy.Store(true)
				time.Sleep(4 * repairInterval)
				synctest.Wait()
				if !installed(f, id) && f.m.Status().Enabled {
					t.Fatal("a known gap stays reported as enabled")
				}
				busy.Store(false)
				time.Sleep(4 * repairInterval)
				synctest.Wait()
				if !installed(f, id) || !f.m.Status().Enabled {
					t.Fatal("not restored once readable", f.m.Status())
				}
			})
		})
	})
	t.Run("journal receipt lost", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
				id := routeChanges()[0].ID
				f.b.lostReceipt.Store(true)
				lose(t, f.os, id)
				if s := f.m.Status(); s.Enabled || !s.CleanupPending {
					t.Fatal("PRECOND must stop while the journal is uncertain", s)
				}
				time.Sleep(3 * repairInterval)
				f.b.lostReceipt.Store(false)
				time.Sleep(5 * repairInterval)
				synctest.Wait()
				if s := f.m.Status(); !s.Enabled || !installed(f, id) {
					t.Fatal("never resumed", s)
				}
			})
		})
	})
	t.Run("journal receipt lost during the restore", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
				o, id := f.os, routeChanges()[0].ID
				o.fail = id
				lose(t, o, id)
				if f.m.Status().Enabled {
					t.Fatal("PRECOND failed repair must withdraw")
				}
				o.fail = ""
				f.b.lostReceipt.Store(true)
				o.dirty <- struct{}{}
				time.Sleep(4 * repairInterval)
				synctest.Wait()
				if s := f.m.Status(); s.Enabled || !s.CleanupPending {
					t.Fatal("PRECOND the restore must have lost its receipt", s)
				}
				f.m.mu.Lock()
				token := f.m.resumeToken
				f.m.mu.Unlock()
				if token == 0 {
					t.Fatal("PRECOND no automatic settlement")
				}
				before := reads(f)
				for range 20 { // notifications must not multiply the queries
					o.dirty <- struct{}{}
					synctest.Wait()
				}
				if n := reads(f) - before; n > 1 {
					t.Fatal("receipt queried", n, "times at once")
				}
				f.b.lostReceipt.Store(false)
				time.Sleep(6 * repairInterval)
				synctest.Wait()
				if s := f.m.Status(); !s.Enabled || !installed(f, id) {
					t.Fatal("never resumed", s)
				}
			})
		})
	})
	t.Run("cancelled switch off survives a lost receipt", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
				f.b.lostReceipt.Store(true)
				stop, cancel := context.WithCancel(ctx)
				f.b.onRead = cancel
				if _, err := f.m.Disable(stop); err == nil {
					t.Fatal("PRECOND the withdrawal must fail")
				}
				time.Sleep(10 * time.Second)
				f.b.lostReceipt.Store(false)
				time.Sleep(10 * time.Second)
				synctest.Wait()
				if s := f.m.Status(); !s.CleanupComplete || installed(f, routeChanges()[0].ID) {
					t.Fatal("routes were left behind", s)
				}
			})
		})
	})
	t.Run("cancelled switch off survives a stopped data plane", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
				f.b.lostReceipt.Store(true)
				stop, cancel := context.WithCancel(ctx)
				f.b.onRead = cancel
				if _, err := f.m.Disable(stop); err == nil {
					t.Fatal("PRECOND the withdrawal must fail")
				}
				time.Sleep(2 * time.Second)
				close(f.plane.failed) // watchFatal tries to withdraw as well
				time.Sleep(8 * time.Second)
				f.b.lostReceipt.Store(false)
				time.Sleep(10 * time.Second)
				synctest.Wait()
				if s := f.m.Status(); !s.CleanupComplete || installed(f, routeChanges()[0].ID) {
					t.Fatal("routes were left behind", s)
				}
			})
		})
	})
	t.Run("next generation starts clean", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
				o, id := f.os, routeChanges()[0].ID
				o.fail = id
				lose(t, o, id)
				o.fail = ""
				_, _ = f.m.Disable(ctx)
				f.m.mu.Lock()
				defer f.m.mu.Unlock()
				if !f.m.restoreDue.IsZero() || !f.m.repairDue.IsZero() || f.m.gap != nil || f.m.resumeToken != 0 {
					t.Fatal("repair state survived the switch off")
				}
			})
		})
	})
	t.Run("switched off while the receipt is lost", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
				id := routeChanges()[0].ID
				f.b.lostReceipt.Store(true)
				lose(t, f.os, id)
				if _, err := f.m.Disable(ctx); err == nil {
					t.Fatal("PRECOND the journal is still uncertain")
				}
				f.b.lostReceipt.Store(false)
				time.Sleep(3 * reviewInterval)
				synctest.Wait()
				if s := f.m.Status(); s.Enabled || s.Intent {
					t.Fatal("resumed against the user", s)
				}
			})
		})
	})
	t.Run("lost again after restore", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rv17tunWithManager(t, nil, func(ctx context.Context, f *rv17tunFixture) {
				m, o, id := f.m, f.os, routeChanges()[0].ID
				o.fail = id
				lose(t, o, id)
				o.fail = ""
				o.dirty <- struct{}{} // hands the change to the watcher
				synctest.Wait()
				if m.Status().Enabled {
					t.Fatal("PRECOND failed repair must withdraw")
				}
				begin := time.Now()
				for !m.Status().Enabled {
					if time.Since(begin) > 20*time.Second {
						t.Fatal("never restored", m.Status())
					}
					time.Sleep(50 * time.Millisecond)
					synctest.Wait()
				}
				before := writes(f)
				lose(t, o, id)
				if writes(f) != before {
					t.Fatal("repaired immediately after the restore")
				}
				time.Sleep(repairInterval + 2*stableWindow)
				synctest.Wait()
				if !installed(f, id) || !m.Status().Enabled {
					t.Fatal("the gap was not closed after the interval")
				}
			})
		})
	})
}

package tunplatform

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/shui1iao/Kat/internal/clientegress"
)

const stableWindow = 750 * time.Millisecond
const reviewInterval = 15 * time.Second

func egressSnapshot(p Physical, generation, epoch uint64) clientegress.EgressSnapshot {
	out := clientegress.EgressSnapshot{Generation: generation, Epoch: epoch, Options: p.Options}
	for _, o := range p.Owners {
		v := clientegress.OwnerState{LUID: o.LUID, IfIndex: o.IfIndex, Family: o.Family, Up: o.Up, Safe: o.Up}
		for _, s := range o.Sources {
			v.Sources = append(v.Sources, clientegress.SourceState{Address: s.Address, Scope: s.Scope, Usable: s.Usable})
		}
		out.Owners = append(out.Owners, v)
	}
	return out
}
func (m *Manager) startWatch() error {
	dirty, e := m.os.Watch(m.life)
	if e != nil {
		return e
	}
	m.watchStarted = true
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		review := time.NewTicker(reviewInterval)
		defer review.Stop()
		var timer *time.Timer
		var due <-chan time.Time
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()
		for {
			// Wake on a live binding failure even without a row notification.
			m.mu.Lock()
			var failed <-chan struct{}
			if m.committed && m.state.Enabled && m.egress != nil {
				p, _, _ := m.egress.PolicySnapshot()
				if p != nil {
					failed = p.Failed()
				}
			}
			m.mu.Unlock()
			select {
			case <-m.life.Done():
				return
			case <-failed:
			case <-m.watchWake:
				continue // resubscribe after Commit; it just reread the OS
			case <-dirty:
			case <-review.C:
			case <-due:
				due = nil
			}
			delay := m.reviewPhysical()
			if timer != nil {
				timer.Stop()
			}
			due = nil
			if delay > 0 {
				if timer == nil {
					timer = time.NewTimer(delay)
				} else {
					timer.Reset(delay)
				}
				due = timer.C
			}
		}
	}()
	return nil
}

func (m *Manager) watchable() bool {
	return m.committed && m.journal != nil && m.plane != nil && m.state.Intent && !m.closed
}

// The watcher is the only review worker. OS table enumeration may block;
// it does not need to own the route transaction lock. Discard observations
// spanning a stop, restart or WAL change, even for the same numeric LUID.
func (m *Manager) reviewPhysical() (next time.Duration) {
	m.mu.Lock()
	if again := m.resumeRepair(); again > 0 {
		m.mu.Unlock()
		return again
	}
	if !m.watchable() {
		m.mu.Unlock()
		return 0
	}
	token, journal, luid := m.token, m.journal, m.journal.Adapter.LUID
	m.mu.Unlock()
	read, stopRead := context.WithTimeout(m.life, 3*time.Second)
	p, err := m.os.Snapshot(read, luid)
	if err == nil {
		err = read.Err()
	}
	lost, known := false, false
	if err == nil {
		lost, known = m.routeLost(read, journal)
	}
	stopRead()
	// Judge the read before queueing for the lock: a route change holding it
	// for seconds says nothing about the physical network.
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.watchable() {
		return 0
	}
	defer func() {
		// The whole recovery from a failed repair may lose a receipt, not only
		// the repair itself.
		if !m.committed && token == m.token && !m.restoreDue.IsZero() {
			m.resumeToken = m.token
			m.repairDue = time.Now().Add(repairInterval)
			next = repairInterval
		}
	}()
	if token != m.token || journal != m.journal || luid != m.journal.Adapter.LUID {
		return stableWindow
	}
	// Do not surrender the withdrawal budget to a slow or expired read.
	ctx, cancel := context.WithTimeout(m.life, 3*time.Second)
	defer cancel()
	now := time.Now()
	stabilizing := m.reconcileObserved(ctx, p, err, now)
	if !m.watchable() {
		return 0
	}
	// A changing physical network must not postpone closing a gap. A replaced
	// journal already read its own rows back.
	var again time.Duration
	if journal == m.journal {
		if lost {
			m.gap, m.gapSince = journal, now
		} else if known {
			m.gap = nil
		}
	}
	// Rows that stay unreadable must not hide a known gap for good. The repair
	// reads everything back, or stops reporting the interception as enabled.
	overdue := m.gap != nil && m.gap == m.journal && now.Sub(m.gapSince) >= 2*repairInterval
	if m.state.Enabled && (lost || overdue) && journal == m.journal {
		if again = m.repairRoutes(ctx); !m.watchable() {
			return again
		}
		if again == 0 {
			m.gap = nil
		}
	} else if m.state.Enabled && m.gap != nil && m.gap == m.journal {
		// This read could not tell. The gap found before still needs closing.
		again = max(stableWindow, time.Until(m.repairDue))
	}
	if stabilizing && m.candidate != nil {
		wait := max(time.Nanosecond, time.Until(m.candidateSince.Add(stableWindow)))
		if again > 0 {
			wait = min(wait, again)
		}
		return wait
	}
	if m.state.Enabled || again > 0 {
		return again
	}
	// Back off from the end of the attempt, not from the notification.
	// An early hint must neither bypass nor postpone the same retry. Even
	// without more notifications we re-read within 3s, not at the 15s scan.
	if !now.Before(m.retryDue) {
		m.retryDelay = min(3*time.Second, max(stableWindow, m.retryDelay*2))
		m.retryDue = time.Now().Add(m.retryDelay)
	}
	return max(time.Nanosecond, time.Until(m.retryDue), time.Until(m.restoreDue))
}

// routeLost looks for an interception row that Windows no longer has, although
// the journal says it is installed. The physical network does not change when
// a network reset or another program removes it, so nothing else notices.
// A failed read or a row with other contents proves no loss.
func (m *Manager) routeLost(ctx context.Context, j *Journal) (lost, known bool) {
	known = true
	for _, c := range j.Changes {
		if c.Installed.Route == nil || !c.Desired || c.State != "applied" {
			continue
		}
		v, err := m.os.Read(ctx, j.Adapter, c)
		if err != nil {
			known = false
		} else if v == nil {
			if gone, err := m.os.Gone(ctx, j.Adapter); err != nil || gone {
				return false, false // the adapter itself went away; the plane reports that
			}
			return true, true
		}
	}
	return false, known
}

const repairInterval = 3 * time.Second

// repairRoutes puts lost rows back under the same journal. Rows still present
// are only read back, so established traffic is not interrupted.
func (m *Manager) repairRoutes(ctx context.Context) time.Duration {
	if wait := time.Until(m.repairDue); wait > 0 {
		return wait
	}
	rows := make([]Change, 0, len(m.journal.Changes))
	for _, c := range m.journal.Changes {
		if !isSettledRestoredRoute(c) {
			rows = append(rows, c)
		}
	}
	err := m.transactRows(ctx, rows, true)
	m.repairDue = time.Now().Add(repairInterval)
	if err == nil {
		return 0
	}
	// Never keep reporting an incomplete interception as enabled.
	m.restoreDue = m.repairDue
	if errors.Is(err, errJournalUncertain) {
		m.recoveryPending(err)
	} else {
		m.suspend(ctx, "WAITING_NETWORK")
	}
	return repairInterval
}

// resumeRepair settles a repair whose journal receipt was lost. Nobody asked
// for that repair, so nobody would switch the stopped interception off and on
// again. Nothing is replayed: once the service tells what it recorded, all
// routes are withdrawn and the ordinary wait for the network restores them.
// Any other operation moved the token and takes over.
func (m *Manager) resumeRepair() time.Duration {
	if m.resumeToken == 0 {
		return 0
	}
	if m.resumeToken != m.token || m.committed || m.closed || m.journal == nil || m.plane == nil {
		m.resumeToken = 0
		return 0
	}
	if wait := time.Until(m.repairDue); wait > 0 {
		return wait // notifications must not hammer a service that is away
	}
	ctx, cancel := context.WithTimeout(m.life, 3*time.Second)
	defer cancel()
	if err := m.syncPending(ctx); err != nil {
		m.repairDue = time.Now().Add(repairInterval)
		return repairInterval
	}
	m.resumeToken = 0
	if m.journal == nil {
		return 0
	}
	m.committed = true
	m.state.CleanupPending, m.state.Failure = false, nil
	m.repairDue = time.Now().Add(repairInterval)
	m.restoreDue = m.repairDue
	m.suspend(ctx, "WAITING_NETWORK")
	if !m.committed {
		m.resumeToken = m.token
	}
	return repairInterval
}

func (m *Manager) egressReady() bool {
	if m.egress == nil {
		return true // data-plane-only test fixture
	}
	p, _, frozen := m.egress.PolicySnapshot()
	return !frozen && p.Ready()
}
func (m *Manager) admissionHealth() error {
	if !m.egressReady() {
		return errors.New("EGRESS_BIND_UNSAFE")
	}
	return m.healthy()
}

// Match one still-selected physical family, not just an interface index.
// All previously usable sources must still be valid; the switch independently
// verifies each actual socket before the data plane resumes.
func sameDirectOwner(a, b *FamilyOwner) bool {
	if a == nil || b == nil || !a.Up || !b.Up || a.LUID == 0 || a.IfIndex == 0 || a.GUID == "" ||
		a.LUID != b.LUID || a.IfIndex != b.IfIndex || a.Family != b.Family || a.GUID != b.GUID ||
		!a.hasUsableSource() {
		return false
	}
	for _, s := range a.Sources {
		if s.Usable && !slices.Contains(b.Sources, s) {
			return false
		}
	}
	return true
}

func (m *Manager) drainOwnerChange(ctx context.Context, next Physical) error {
	keep4 := sameDirectOwner(m.physical.IPv4, next.IPv4)
	keep6 := sameDirectOwner(m.physical.IPv6, next.IPv6)
	if plane, ok := m.plane.(interface {
		QuiesceExceptDirect(context.Context, bool) error
	}); ok &&
		m.state.Enabled && !m.rebindRequired && keep4 != keep6 {
		return plane.QuiesceExceptDirect(ctx, keep6)
	}
	m.plane.Quiesce()
	return m.plane.DrainUDP(ctx)
}

// Called only by the manager's serial loop under mu. Notifications are hints:
// no callback row or missing field is accepted as an OS observation.
func (m *Manager) reconcileObserved(ctx context.Context, next Physical, readErr error, now time.Time) bool {
	// Observation never grants initial route authority, even after repeated
	// stable observations or a failed observation while Prepare holds a token.
	if !m.committed {
		return false
	}
	failedBind := m.state.Enabled && !m.egressReady()
	if failedBind {
		m.rebindRequired = true
	}
	var proof clientegress.EgressSnapshot
	if readErr == nil {
		proof = egressSnapshot(next, m.state.Generation+1, m.epoch.Load())
		if m.egress != nil {
			m.egress.RetireObserved(proof.Owners)
		}
		readErr = physicalSafe(next)
	} else {
		readErr = errors.New("WAITING_NETWORK")
	}
	// A failed withdrawal is already fenced, but not settled. Retry that
	// transaction before considering recovery, including on a positive read.
	if !m.state.Enabled && m.withdrawn != m.journal {
		m.candidate = nil
		if !now.Before(m.retryDue) {
			m.suspend(ctx, "WAITING_NETWORK")
		}
		return false
	}
	if readErr != nil {
		m.candidate = nil
		m.waitForNetwork(ctx, readErr.Error())
		return false
	}
	if failedBind {
		m.candidate = nil
		m.suspend(ctx, "EGRESS_BIND_UNSAFE")
		if !m.committed || m.withdrawn != m.journal {
			return false
		}
	}
	changed := next.Options.Fingerprint != m.physical.Options.Fingerprint || m.state.State == "waiting_network" || m.state.State == "egress_bind_unsafe"
	if !changed {
		m.candidate = nil
		return false
	}
	if m.candidate == nil || m.candidate.Options.Fingerprint != next.Options.Fingerprint {
		copy := next
		m.candidate = &copy
		m.candidateSince = now
		m.retryDue, m.retryDelay = time.Time{}, 0
		return true
	}
	if now.Sub(m.candidateSince) < stableWindow {
		return true
	}
	// Only positive, unchanged candidates are throttled. Revoke bad
	// sources and process negative observations immediately above.
	if now.Before(m.retryDue) || !m.state.Enabled && now.Before(m.restoreDue) {
		return false
	}
	ownerChanged := next.Options.Identity != m.physical.Options.Identity
	if ownerChanged {
		m.admission.Store(false)
		if m.egress != nil {
			m.egress.FreezeNew()
		}
		// Never transfer a lazy, mixed or busy source across an owner change.
		if err := m.drainOwnerChange(ctx, next); err != nil {
			m.suspend(ctx, "EGRESS_BIND_UNSAFE")
			return false
		}
		m.epoch.Add(1)
	} else if !m.state.Enabled {
		if err := m.plane.DrainUDP(ctx); err != nil {
			m.suspend(ctx, "EGRESS_BIND_UNSAFE")
			return false
		}
	}
	m.state.Generation++
	proof.Generation = m.state.Generation
	proof.Epoch = m.epoch.Load()
	if m.egress != nil {
		if e := m.egress.Reconcile(proof); e != nil {
			m.rebindRequired = true
			m.suspend(ctx, e.Error())
			return false
		}
	}
	if e := m.admissionHealth(); e != nil {
		if !m.egressReady() {
			m.rebindRequired = true
		}
		m.suspend(ctx, e.Error())
		return false
	}
	// Safe resume precedes route commit; callbacks still observe OS gate=false.
	if !m.state.Enabled {
		if e := m.plane.Resume(); e != nil {
			m.suspend(ctx, e.Error())
			return false
		}
		rc, e := m.routeChanges()
		if e != nil {
			m.suspend(ctx, e.Error())
			return false
		}
		e = m.install(ctx, rc)
		if !m.restoreDue.IsZero() {
			// Recovering from a failed repair: whatever comes of it, neither a
			// repair nor another reinstall may follow at once.
			m.repairDue = time.Now().Add(repairInterval)
			m.restoreDue = m.repairDue
		}
		if e != nil {
			if errors.Is(e, errJournalUncertain) {
				m.recoveryPending(e)
				return false
			}
			m.suspend(ctx, e.Error())
			return false
		}
	}
	if ownerChanged && m.state.Enabled {
		if e := m.plane.Resume(); e != nil {
			m.suspend(ctx, e.Error())
			return false
		}
	}
	if e := m.admissionHealth(); e != nil {
		if !m.egressReady() {
			m.rebindRequired = true
		}
		m.suspend(ctx, e.Error())
		return false
	}
	m.rebindRequired = false
	m.retryDue, m.retryDelay, m.restoreDue = time.Time{}, 0, time.Time{}
	m.physical = next
	m.candidate = nil
	m.admission.Store(true)
	m.state.Enabled = true
	m.state.State = "on"
	m.state.Code = ""
	m.publish()
	return false
}

// A repeat negative observation needs no additional WAL, device changes or
// lease retirement after a successful withdrawal. Never skip unfinished work.
func (m *Manager) waitForNetwork(ctx context.Context, code string) {
	if !m.state.Enabled && m.state.Code == code && !m.state.CleanupPending &&
		(m.state.State == "waiting_network" || m.state.State == "egress_bind_unsafe") && m.egress != nil {
		p, _, frozen := m.egress.PolicySnapshot()
		if (p == nil && !frozen) || (m.rebindRequired && frozen) {
			return
		}
	}
	m.suspend(ctx, code)
}

func (m *Manager) suspend(ctx context.Context, code string) {
	// The attempt that failed may have used up its time and left routes behind.
	// Taking them out again always gets its own budget.
	if m.life.Err() == nil {
		fresh, cancel := context.WithTimeout(m.life, 3*time.Second)
		defer cancel()
		ctx = fresh
	}
	m.admission.Store(false)
	if m.plane != nil {
		m.plane.Quiesce()
	}
	if m.egress != nil {
		m.egress.FreezeNew()
	}
	m.state.Enabled = false
	m.state.Intent = true
	m.state.CleanupComplete = false
	// Retain own interface/virtual DNS and DATA Runtime for bounded recovery, but
	// remove all owned interception rows before reporting waiting/unsafe.
	routesCleared := true
	if m.journal != nil && m.journal != m.withdrawn {
		all := append([]Change(nil), m.journal.Changes...)
		for i := range all {
			if all[i].Installed.Route != nil {
				all[i].Desired = false
			}
		}
		if e := m.transact(ctx, all); e != nil {
			if errors.Is(e, errJournalUncertain) {
				m.recoveryPending(e)
				return
			}
			routesCleared = false
			code += "; RECOVERY_PENDING: " + e.Error()
		} else {
			// Only the accepted commit after full readback is reusable. A new
			// WAL, even for a failed partial reinstall, clears this in accept.
			m.withdrawn = m.journal
		}
	}
	if routesCleared && !m.rebindRequired && m.egress != nil && (m.plane == nil || m.plane.DrainUDP(ctx) == nil) {
		m.egress.ReleasePhysical()
	}
	m.state.Code = code
	m.state.State = "waiting_network"
	if code == "EGRESS_BIND_UNSAFE" {
		m.state.State = "egress_bind_unsafe"
	}
	m.publish()
}

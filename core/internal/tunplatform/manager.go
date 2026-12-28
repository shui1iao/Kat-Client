package tunplatform

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
)

type Manager struct {
	egress                                                    physicalEgress
	mu                                                        sync.Mutex
	config                                                    Config
	os                                                        osBackend
	life                                                      context.Context
	cancel                                                    context.CancelFunc
	planeCancel                                               context.CancelFunc
	wg                                                        sync.WaitGroup
	dev                                                       Device
	transferred                                               bool
	plane                                                     DataPlane
	journal                                                   *Journal
	withdrawn                                                 *Journal // exact receipt for a successful live route withdrawal
	physical                                                  Physical
	state                                                     Status
	events                                                    chan Event
	admission                                                 atomic.Bool
	epoch                                                     atomic.Uint64
	token                                                     uint64
	closed                                                    bool
	watchStarted                                              bool
	committed, rebindRequired                                 bool
	restoreDue                                                time.Time // no reinstall before this after a failed repair
	gap                                                       *Journal  // its interception is known to miss a route
	gapSince                                                  time.Time // when it was last seen missing
	resumeToken                                               uint64    // attempt whose repair left the journal uncertain
	offJob                                                    uint64    // latest cancelled switch off
	offToken                                                  uint64    // attempt a cancelled switch off still has to finish
	repairDue                                                 time.Time // earliest next reinstall of a lost route
	watchWake                                                 chan struct{}
	candidate                                                 *Physical
	candidateSince                                            time.Time
	retryDue                                                  time.Time
	retryDelay                                                time.Duration
	cleanupWorker                                             bool
	cleanupStarted                                            time.Time
	removalFirst, removalFinal, removalPending, removalSecond bool
	pendingRequiresFinish                                     bool
}

func New(c Config) (*Manager, error) {
	if c.Broker == nil || c.Egress == nil || c.Start == nil {
		return nil, At("make_config", "TUN_CONFIG", errors.New("TUN_CONFIG"))
	}
	if err := ValidateExcludeCIDRs(c.ExcludeCIDRs); err != nil {
		return nil, At("make_config", "TUN_CONFIG", err)
	}
	c.ExcludeCIDRs = append([]netip.Prefix(nil), c.ExcludeCIDRs...)
	backend, e := platformOS(c.Launch)
	if e != nil {
		return nil, At("make_identity", "", e)
	}
	return newManager(c, backend), nil
}
func newManager(c Config, backend osBackend) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{config: c, os: backend, life: ctx, cancel: cancel, state: Status{State: "off", CleanupComplete: true, NetworkClear: true}, events: make(chan Event, 1), watchWake: make(chan struct{}, 1)}
	if c.Egress != nil {
		m.egress = c.Egress
	}
	return m
}
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.state
	// Presentation only. Keep the internal waiting state and all admission
	// guards until the candidate is stable and routes have been verified.
	if m.committed && !out.Enabled && out.State == "waiting_network" && m.candidate != nil && !m.rebindRequired && out.Code == "WAITING_NETWORK" {
		out.State = "recovering"
	}
	return out
}

// DataPlaneMemoryStats queries optional numeric memory metrics from the active
// data plane without coupling tunplatform to tunstack internals.
func (m *Manager) DataPlaneMemoryStats() (tcpNATEntries, udpSources, udpQueuedBytes uint64, ok bool) {
	// Optional telemetry must never block the status/sampling lock behind
	// a route transaction. Missing counters are not a zero measurement.
	if m == nil || !m.mu.TryLock() {
		return 0, 0, 0, false
	}
	p := m.plane
	m.mu.Unlock()
	if p == nil {
		return 0, 0, 0, false
	}
	if st, has := p.(interface {
		MemoryStats() (uint64, uint64, uint64)
	}); has {
		a, b, c := st.MemoryStats()
		return a, b, c, true
	}
	return 0, 0, 0, false
}
func (m *Manager) Events() <-chan Event { return m.events }
func (m *Manager) publish() {
	m.state.Epoch = m.epoch.Load()
	select {
	case m.events <- Event{m.state}:
	default:
		select {
		case <-m.events:
		default:
		}
		select {
		case m.events <- Event{m.state}:
		default:
		}
	}
}
func (m *Manager) flowContext() FlowContext {
	return FlowContext{Admitting: m.admission.Load, Epoch: m.epoch.Load, Physical: m.physical}
}
func (o FamilyOwner) hasUsableSource() bool {
	for _, source := range o.Sources {
		if source.Usable {
			return true
		}
	}
	return false
}
func physicalSafe(p Physical) error {
	if p.IPv4 == nil && p.IPv6 == nil {
		return errors.New("WAITING_NETWORK")
	}
	required := map[[2]uint64]bool{}
	for _, o := range []*FamilyOwner{p.IPv4, p.IPv6} {
		if o != nil {
			required[[2]uint64{o.LUID, uint64(o.Family)}] = true
		}
	}
	for _, d := range p.DNS {
		family := uint64(2)
		if stringsIsIPv6(d.Address) {
			family = 23
		}
		required[[2]uint64{d.Owner, family}] = true
	}
	for k := range required {
		found := false
		for _, o := range p.Owners {
			if o.LUID == k[0] && uint64(o.Family) == k[1] {
				found = true
				if !o.Up {
					return errors.New("EGRESS_BIND_UNSAFE")
				}
				if !o.hasUsableSource() {
					return errors.New("WAITING_NETWORK")
				}
			}
		}
		if !found {
			return errors.New("EGRESS_BIND_UNSAFE")
		}
	}
	return nil
}
func stringsIsIPv6(s string) bool {
	for _, v := range s {
		if v == ':' {
			return true
		}
	}
	return false
}
func (m *Manager) accept(s JournalState) error {
	if !validState(s, m.config.Launch) {
		return errors.New("JOURNAL_IDENTITY")
	}
	copy := *s.Journal
	copy.Changes = append([]Change(nil), copy.Changes...)
	m.journal = &copy
	m.withdrawn = nil // even a partially applied WAL invalidates the old receipt
	return nil
}

// forgetRepair drops everything known about lost routes. A new generation starts
// without the pacing and the automatic recovery of an earlier one.
func (m *Manager) forgetRepair() {
	m.gap, m.gapSince, m.resumeToken = nil, time.Time{}, 0
	m.repairDue, m.restoreDue = time.Time{}, time.Time{}
}

// Resolve transport uncertainty before constructing a replacement from the
// snapshot. In-process brokers without an uncertain transport need no read.
func (m *Manager) syncPending(ctx context.Context) error {
	b, ok := m.config.Broker.(interface {
		recoverPending(context.Context) (JournalState, error)
	})
	if !ok {
		return nil
	}
	s, err := b.recoverPending(ctx)
	if err != nil || s.Journal == nil {
		return err
	}
	if err := m.accept(s); err != nil {
		return err
	}
	if s.CleanupComplete { // receipt for an already successful Finish
		m.journal = nil
	}
	return nil
}

func (m *Manager) Prepare(ctx context.Context) (prepared Prepared, err error) {
	if e := m.awaitPending(ctx); e != nil {
		return prepared, e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.journal != nil || m.plane != nil {
		return prepared, At("prepare_guard", "TUN_BUSY", errors.New("TUN_BUSY"))
	}
	m.cleanupStarted = time.Time{}
	m.removalFirst, m.removalFinal, m.removalPending, m.removalSecond = false, false, false, false
	m.pendingRequiresFinish = false
	stage := "physical_snapshot"
	m.state = Status{Intent: true, State: "preparing", CleanupComplete: false}
	m.publish()
	defer func() {
		if err != nil {
			err = At(stage, "", err)
			d := Describe(stage, err)
			cleanup, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			waiting := d.Code == "WAITING_NETWORK"
			ce := m.disableLocked(cleanup, waiting)
			if ce != nil && m.state.Code == "RECOVERY_PENDING" {
				err = ce
				return
			}
			if waiting && ce == nil && m.state.CleanupComplete && !m.state.CleanupPending {
				m.state.Intent = true
				m.state.State = "waiting_network"
				m.state.Code = "WAITING_NETWORK"
				m.state.Failure = nil
				m.publish()
				return
			}
			if ce != nil && waiting {
				err = At("active_failure", "", ce)
				d = Describe("active_failure", err)
			}
			m.state.Intent = false
			m.state.Code = d.Code
			m.state.Failure = &d
			if ce != nil && !waiting {
				m.state.Code += "; CLEANUP_PENDING"
			}
			m.state.State = "error"
			m.publish()
		}
	}()
	physical, e := m.os.Snapshot(ctx, 0)
	if e != nil {
		return prepared, e
	}
	stage = "physical_policy"
	if e = physicalSafe(physical); e != nil {
		return prepared, e
	}
	stage = "journal_begin"
	s, e := m.config.Broker.Begin(ctx)
	if e != nil {
		return prepared, e
	}
	stage = "journal_accept"
	if e = m.accept(s); e != nil {
		return prepared, e
	}
	m.physical = physical
	m.epoch.Add(1)
	m.state.Generation++
	stage = "device_open"
	m.dev, e = m.os.Device(ctx, m.journal.Adapter)
	if e != nil {
		return prepared, e
	}
	a := m.journal.Adapter
	a.LUID = m.dev.LUID()
	stage = "device_identity"
	if a.LUID == 0 || m.dev.MTU() != MTU || m.dev.GUID() != a.GUID {
		return prepared, errors.New("TUN_DEVICE_IDENTITY")
	}
	// Bind the service-generated GUID/LUID before any setting mutation.
	stage = "device_bind"
	s, e = m.config.Broker.WriteAhead(ctx, m.journal.Seq, a, nil)
	if e != nil {
		return prepared, e
	}
	stage = "journal_accept"
	if e = m.accept(s); e != nil {
		return prepared, e
	}
	stage = "settings_install"
	if e = m.install(ctx, settingChanges()); e != nil {
		return prepared, e
	}
	if m.egress != nil {
		stage = "egress_reconcile"
		if e = m.egress.Reconcile(egressSnapshot(physical, m.state.Generation, m.epoch.Load())); e != nil {
			return prepared, e
		}
	}
	if !m.watchStarted {
		stage = "physical_watch"
		if e = m.startWatch(); e != nil {
			return prepared, e
		}
	}

	planeCtx, planeCancel := context.WithCancel(m.life)
	m.planeCancel = planeCancel
	// Prepare cancellation must withdraw the settings before DATA closes.
	if e = ctx.Err(); e != nil {
		return prepared, e
	}
	m.transferred = true // from this call onward DATA owns final Close, even on error
	stage = "data_start"
	m.plane, e = m.config.Start(planeCtx, m.dev, m.flowContext())
	if e == nil {
		e = ctx.Err()
	}
	if e != nil {
		return prepared, e
	}
	stage = "data_ready"
	if e = m.healthy(); e != nil {
		return prepared, e
	}
	m.token++
	m.forgetRepair()
	m.state.State = "prepared"
	m.publish()
	m.watchFatal(m.plane)
	return Prepared{Token: m.token, Physical: m.physical}, nil
}
func (m *Manager) healthy() error {
	if m.plane == nil {
		return errors.New("DATA_NOT_READY")
	}
	if e := m.plane.Err(); e != nil {
		return e
	}
	select {
	case <-m.plane.Failed():
		return errors.New("DATA_FAILED")
	default:
	}
	select {
	case <-m.plane.Done():
		return errors.New("DATA_STOPPED")
	default:
	}
	return nil
}
func (m *Manager) watchFatal(p DataPlane) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		select {
		case <-m.life.Done():
			return
		case <-p.Failed():
		case <-p.Done():
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.plane != p || m.closed {
			return
		}
		cause := p.Err()
		stopping := cause == nil && !m.committed && !m.state.Intent
		if cause == nil {
			cause = errors.New("DATA_STOPPED")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		finishing := m.offToken == m.token // a request still being completed
		if err := m.disableLocked(ctx, true); err != nil {
			if finishing {
				m.offToken = m.token
			}
			return // retain the withdrawal failure and its retry fence
		}
		if stopping {
			return // the slow end of a requested stop, now fully cleaned up
		}
		m.state.State = "error"
		m.state.Code = cause.Error()
		m.publish()
	}()
}
func (m *Manager) Commit(ctx context.Context, token uint64) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.journal == nil || token != m.token || m.state.State != "prepared" {
		return m.state, At("commit_guard", "TUN_PREPARED_STALE", errors.New("TUN_PREPARED_STALE"))
	}
	stage := "commit_health"
	e := m.healthy()
	if e == nil {
		var next Physical
		stage = "commit_snapshot"
		next, e = m.os.Snapshot(ctx, m.journal.Adapter.LUID)
		if e == nil {
			stage = "commit_policy"
			e = physicalSafe(next)
		}
		if e == nil && (next.Options.Fingerprint != m.physical.Options.Fingerprint || !m.egressReady()) {
			if next.Options.Identity != m.physical.Options.Identity {
				m.epoch.Add(1)
			}
			m.physical = next
			m.state.Generation++
			if m.egress != nil {
				stage = "commit_reconcile"
				e = m.egress.Reconcile(egressSnapshot(next, m.state.Generation, m.epoch.Load()))
			}
		}
	}
	if e == nil {
		stage = "commit_policy"
		e = m.admissionHealth()
	}
	if e == nil {
		stage = "route_install"
		var rc []Change
		rc, e = m.routeChanges()
		if e == nil {
			e = m.install(ctx, rc)
		}
	}
	if e == nil {
		stage = "commit_final_health"
		e = m.admissionHealth()
	}
	if e != nil {
		e = At(stage, "", e)
		d := Describe(stage, e)
		cleanup, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		waiting := d.Code == "WAITING_NETWORK"
		ce := m.disableLocked(cleanup, waiting)
		if ce != nil && m.state.Code == "RECOVERY_PENDING" {
			return m.state, ce
		}
		if waiting && ce == nil && m.state.CleanupComplete && !m.state.CleanupPending {
			m.state.Intent = true
			m.state.State = "waiting_network"
			m.state.Code = "WAITING_NETWORK"
			m.state.Failure = nil
			m.publish()
			return m.state, e
		}
		if ce != nil && waiting {
			e = At("active_failure", "", ce)
			d = Describe("active_failure", e)
		}
		m.state.Intent = false
		m.state.State = "error"
		m.state.Code = d.Code
		m.state.Failure = &d
		if ce != nil && !waiting {
			m.state.Code += "; CLEANUP_PENDING"
		}
		m.publish()
		return m.state, e
	}
	m.committed = true
	select {
	case m.watchWake <- struct{}{}:
	default:
	}
	m.admission.Store(true)
	m.state.Enabled = true
	m.state.State = "on"
	m.state.Code = ""
	m.state.Failure = nil
	m.state.CleanupComplete = false
	m.publish()
	return m.state, nil
}
func settingChanges() []Change {
	var c []Change
	for _, f := range []uint16{2, 23} {
		v := Value{Interface: &InterfaceValue{Family: f, MTU: MTU, Metric: 5, AutomaticMetric: false, DADTransmits: 0}}
		c = append(c, Change{ID: fmt.Sprint("interface:", f), Installed: v, Desired: true, State: "pending"})
	}
	for _, a := range []AddressValue{{Address: "198.18.0.1", Prefix: 30, PrefixOrigin: 1, SuffixOrigin: 1}, {Address: "fd4b:6174::1", Prefix: 126, PrefixOrigin: 1, SuffixOrigin: 1}} {
		v := a
		c = append(c, Change{ID: "address:" + a.Address, Installed: Value{Address: &v}, Desired: true, State: "pending"})
	}
	return append(c, Change{ID: "dns", Installed: Value{DNS: &DNSValue{Servers: "198.18.0.2"}}, Desired: true, State: "pending"})
}
func (m *Manager) routeChanges() ([]Change, error) {
	return routeChangesFor(m.config.ExcludeCIDRs)
}

func isSettledRestoredRoute(c Change) bool {
	return c.Installed.Route != nil && !c.Desired && c.State == "restored"
}

func countRouteChanges(changes []Change) int {
	n := 0
	for _, c := range changes {
		if c.Installed.Route != nil {
			n++
		}
	}
	return n
}

// SetExcludeCIDRs publishes the new configuration only after the route commit.
func (m *Manager) SetExcludeCIDRs(ctx context.Context, excludes []netip.Prefix) error {
	next, err := routeChangesFor(excludes)
	if err != nil {
		return At("route_exclude", "TUN_CONFIG", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return At("route_install", "", err)
	}
	if m.state.State == "error" && (m.journal != nil || m.state.CleanupPending) {
		return At("route_install", "RECOVERY_PENDING", errors.New("RECOVERY_PENDING"))
	}
	if m.committed && m.state.Enabled && m.journal != nil && !m.closed {
		// accept replaces (never mutates) this snapshot, including when phase
		// two prunes the withdrawn rows. Never rewind the broker sequence.
		previous := m.journal
		err = m.replaceRoutes(ctx, next, false)
		if err == nil {
			err = At("route_install", "", ctx.Err())
		}
		if err != nil {
			return m.rollbackRoutes(previous, err)
		}
	}
	m.config.ExcludeCIDRs = append([]netip.Prefix(nil), excludes...)
	return nil
}

func (m *Manager) rollbackRoutes(previous *Journal, cause error) error {
	recovery, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := m.syncPending(recovery); err != nil {
		return m.recoveryPending(errors.Join(cause, err))
	}
	if m.journal == previous { // confirmed no accepted WAL, no OS writes
		return cause
	}
	var old []Change
	for _, c := range previous.Changes {
		if c.Installed.Route != nil && c.Desired {
			old = append(old, c)
		}
	}
	if err := m.replaceRoutes(recovery, old, true); err != nil {
		return m.recoveryPending(errors.Join(cause, err))
	}
	return cause
}

func (m *Manager) recoveryPending(cause error) error {
	// Keep the latest WAL and physical fence for Disable. A watch
	// notification must not silently resume an incomplete route set.
	m.committed = false
	m.admission.Store(false)
	if m.egress != nil {
		m.egress.FreezeNew()
	}
	if m.plane != nil {
		m.plane.Quiesce()
	}
	failure := ServiceFailure("route_install", "RECOVERY_PENDING", nil, nil, cause)
	d := Describe("route_install", failure)
	m.state.Enabled, m.state.Intent = false, false
	m.state.CleanupPending, m.state.CleanupComplete, m.state.NetworkClear = true, false, false
	m.state.State, m.state.Code, m.state.Failure = "error", d.Code, &d
	m.publish()
	return failure
}

// Use the same bounded WAL transition in both directions. Only rows whose
// absence was committed may be omitted, even during compensation.
func (m *Manager) replaceRoutes(ctx context.Context, next []Change, restoring bool) error {
	wanted := make(map[string]bool, len(next))
	for _, c := range next {
		wanted[c.ID] = true
	}
	base := make([]Change, 0, len(m.journal.Changes))
	changed := false
	for _, c := range m.journal.Changes {
		if isSettledRestoredRoute(c) {
			continue
		}
		if c.Installed.Route != nil {
			keep := wanted[c.ID]
			if !keep || !c.Desired || c.State != "applied" {
				changed = true
			}
			c.Desired = keep
			delete(wanted, c.ID)
		}
		base = append(base, c)
	}
	if !changed && len(wanted) == 0 {
		return nil
	}
	toAdd := make([]Change, 0, len(wanted))
	for _, c := range next {
		if !wanted[c.ID] {
			continue
		}
		before, e := m.os.Read(ctx, m.journal.Adapter, c)
		if e != nil {
			return At("os_read", "", e)
		}
		if before != nil {
			return At("os_read", "OS_RESOURCE_FOREIGN", errors.New("OS_RESOURCE_FOREIGN"))
		}
		c.State = "pending"
		toAdd = append(toAdd, c)
	}
	if n := countRouteChanges(base); n > MaxWintunRoutes || len(next) > MaxWintunRoutes {
		return At("route_install", "JOURNAL_LIMIT", fmt.Errorf("route changes exceed %d", MaxWintunRoutes))
	} else if n+len(toAdd) > MaxWintunRoutes {
		// The union cannot fit in one WAL. First coalesce old subnets
		// under their new covering routes. Keep every parent needed by
		// the second (split) phase, including on compensation. No bridge
		// route outside the old or new configuration is ever installed.
		phase := append([]Change(nil), base...)
		var later []Change
		for _, c := range toAdd {
			p := routePrefix(c)
			coalesce := false
			for _, old := range base {
				if old.Installed.Route != nil && !old.Desired && p.Bits() < int(old.Installed.Route.Prefix) && p.Overlaps(routePrefix(old)) {
					coalesce = true
					break
				}
			}
			if coalesce {
				phase = append(phase, c)
			} else {
				later = append(later, c)
			}
		}
		retained := make(map[string]bool)
		for i, c := range phase {
			if c.Installed.Route == nil || c.Desired {
				continue
			}
			p := routePrefix(c)
			for _, add := range later {
				if p.Overlaps(routePrefix(add)) {
					phase[i].Desired = true
					retained[c.ID] = true
					break
				}
			}
		}
		// An at-capacity transition may have no room for even one
		// overlapping parent. Fail before any mutation, never open a gap.
		if countRouteChanges(phase) > MaxWintunRoutes || len(next)+len(retained) > MaxWintunRoutes {
			return At("route_install", "JOURNAL_LIMIT", errors.New("insufficient WAL space for overlapping route handover"))
		}
		if err := m.transactRows(ctx, phase, restoring); err != nil {
			return err
		}
		base = base[:0]
		for _, c := range m.journal.Changes {
			if isSettledRestoredRoute(c) {
				continue
			}
			if retained[c.ID] {
				c.Desired = false
			}
			base = append(base, c)
		}
		toAdd = later
	}
	return m.transactRows(ctx, append(base, toAdd...), restoring)
}

func routePrefix(c Change) netip.Prefix {
	r := c.Installed.Route
	ip, _ := netip.ParseAddr(r.Destination)
	return netip.PrefixFrom(ip, int(r.Prefix))
}

func routeChanges() []Change {
	var c []Change
	for _, d := range []string{"0.0.0.0", "128.0.0.0", "::", "8000::"} {
		hop := "0.0.0.0"
		if stringsIsIPv6(d) {
			hop = "::"
		}
		v := Value{Route: &RouteValue{Destination: d, Prefix: 1, NextHop: hop, Metric: 5, Protocol: 3, ValidLifetime: ^uint32(0), PreferredLifetime: ^uint32(0)}}
		c = append(c, Change{ID: "route:" + d + "/1", Installed: v, Desired: true, State: "pending"})
	}
	return c
}
func (m *Manager) install(ctx context.Context, additional []Change) (err error) {
	stage := "os_read"
	defer func() { err = At(stage, "", err) }()
	all := make([]Change, 0, len(m.journal.Changes)+len(additional))
	for _, c := range m.journal.Changes {
		if isSettledRestoredRoute(c) {
			continue
		}
		all = append(all, c)
	}
	for _, c := range additional {
		exists := false
		for i, old := range all {
			if old.ID == c.ID {
				all[i].Desired = true
				exists = true
				break
			}
		}
		if exists {
			continue
		}
		before, e := m.os.Read(ctx, m.journal.Adapter, c)
		if e != nil {
			return e
		}
		if (c.Installed.Route != nil || c.Installed.Address != nil) && before != nil {
			return errors.New("OS_RESOURCE_FOREIGN")
		}
		if (c.Installed.Interface != nil || c.Installed.DNS != nil) && before == nil {
			return errors.New("OWN_INTERFACE_NOT_READY")
		}
		c.Before = before
		all = append(all, c)
	}
	return m.transact(ctx, all)
}
func (m *Manager) transact(ctx context.Context, desired []Change) error {
	return m.transactRows(ctx, desired, false)
}
func (m *Manager) transactRows(ctx context.Context, desired []Change, restoring bool) (err error) {
	stage := "wal_write"
	defer func() { err = At(stage, "", err) }()
	if err := ctx.Err(); err != nil {
		return err
	}
	s, e := m.config.Broker.WriteAhead(ctx, m.journal.Seq, m.journal.Adapter, desired)
	if e != nil {
		return e
	}
	stage = "journal_accept"
	if e = m.accept(s); e != nil {
		return e
	}
	var observed []Observation
	var first error
	// Make before break on replacement. Ordinary withdrawal (disable,
	// suspend) still removes routes first, before interface settings.
	var withdraw, keep []Change
	replacing := false
	for _, c := range desired {
		if !c.Desired && c.Installed.Route != nil {
			withdraw = append(withdraw, c)
			continue
		}
		keep = append(keep, c)
		if c.Desired && c.Installed.Route != nil {
			replacing = true
		}
	}
	var order []Change
	if replacing {
		order = append(keep, withdraw...)
	} else {
		order = append(withdraw, keep...)
	}
	for _, c := range order {
		if replacing && first != nil && !c.Desired && c.Installed.Route != nil {
			return first
		}
		stage = "os_read"
		if err := ctx.Err(); err != nil {
			return err
		}
		gone, e := m.os.Gone(ctx, m.journal.Adapter)
		if e != nil {
			if first == nil {
				first = At(stage, "", e)
			}
			continue
		}
		if !c.Desired && gone && c.Installed.Route == nil {
			observed = append(observed, Observation{ID: c.ID, OwnerAbsent: true})
			continue
		}
		if restoring {
			// An interrupted write may never have changed this row. Prove
			// that by readback rather than requiring a redundant OS write.
			target := c.Before
			if c.Desired {
				target = &c.Installed
			}
			v, err := m.os.Read(ctx, m.journal.Adapter, c)
			if err != nil {
				if first == nil {
					first = At(stage, "", err)
				}
				continue
			}
			if reflect.DeepEqual(v, target) {
				observed = append(observed, Observation{ID: c.ID, Current: v})
				continue
			}
		}
		stage = "os_apply"
		if e = m.os.Apply(ctx, m.journal.Adapter, c); e != nil {
			if first == nil {
				first = At(stage, "", e)
			}
			continue
		}
		stage = "os_readback"
		v, e := m.os.Read(ctx, m.journal.Adapter, c)
		if e != nil {
			if first == nil {
				first = At(stage, "", e)
			}
			continue
		}
		if c.Desired && c.Installed.Route != nil && !reflect.DeepEqual(v, &c.Installed) {
			return errors.New("route installation readback mismatch")
		}
		observed = append(observed, Observation{ID: c.ID, Current: v})
	}
	if first != nil {
		return first
	}
	stage = "journal_commit"
	if err := ctx.Err(); err != nil {
		return err
	}
	s, e = m.config.Broker.Commit(ctx, m.journal.Seq, observed)
	if e != nil {
		return e
	}
	stage = "journal_accept"
	return m.accept(s)
}
func (m *Manager) Disable(ctx context.Context) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// A request that expired in the queue has changed nothing: say so and
	// leave the running generation whole.
	if err := ctx.Err(); err != nil {
		return m.state, At("active_failure", "", err)
	}
	e := m.disableLocked(ctx, false)
	if e != nil && ctx.Err() != nil && !m.state.CleanupComplete {
		m.resumeWithdrawalLocked()
	}
	return m.state, e
}

// The data plane has stopped, but the caller gave up before the routes were
// withdrawn. Finish that request instead of leaving traffic without a path
// until somebody asks again. Any newer request or generation takes over.
func (m *Manager) resumeWithdrawalLocked() {
	m.offToken = m.token
	m.offJob++
	job := m.offJob
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		// The service may be away for a moment as well: try again within one
		// budget, leaving the manager free in between.
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		wait := time.NewTimer(time.Second)
		defer wait.Stop()
		for {
			select {
			case <-m.life.Done():
				return
			case <-ctx.Done():
				return
			case <-wait.C:
			}
			m.mu.Lock()
			if ctx.Err() != nil || m.closed || m.committed || m.offJob != job || m.token != m.offToken || m.state.CleanupComplete {
				m.mu.Unlock()
				return
			}
			err := m.disableLocked(ctx, false) // its state records a remaining failure
			m.offToken = m.token
			m.mu.Unlock()
			if err == nil {
				return
			}
			wait.Reset(repairInterval)
		}
	}()
}
func (m *Manager) disableLocked(ctx context.Context, preserveIntent bool) error {
	m.committed, m.rebindRequired = false, false
	m.retryDue, m.retryDelay = time.Time{}, 0
	m.withdrawn = nil
	m.candidate = nil
	m.state.NetworkClear = false
	m.admission.Store(false)
	if m.egress != nil {
		m.egress.FreezeNew()
	}
	m.state.Enabled = false
	m.state.Intent = preserveIntent && m.state.Intent
	m.token++
	m.forgetRepair()
	if m.plane != nil {
		m.plane.Quiesce()
	}
	if err := m.syncPending(ctx); err != nil {
		return m.recoveryPending(err)
	}
	var first error
	if m.journal != nil && len(m.journal.Changes) > 0 {
		// A previous OFF may have committed every restoration before the
		// created adapter disappeared. Do not re-bind/re-WAL a completed
		// withdrawal: the service will still verify every row in Finish.
		withdraw := false
		for _, c := range m.journal.Changes {
			if c.Desired || c.State != "restored" {
				withdraw = true
				break
			}
		}
		if withdraw {
			desired := append([]Change(nil), m.journal.Changes...)
			for i := range desired {
				desired[i].Desired = false
			}
			first = m.transact(ctx, desired)
		}
	}
	// Rust binds the live adapter on every WAL, including retries. A failed
	// or canceled withdrawal cannot surrender the sole Wintun handle.
	if first != nil {
		if errors.Is(first, errJournalUncertain) {
			return m.recoveryPending(first)
		}
		d := Describe("active_failure", first)
		m.state.CleanupPending, m.state.CleanupComplete = true, false
		m.state.State, m.state.Code, m.state.Failure = "error", d.Code, &d
		m.publish()
		return first
	}
	if m.plane != nil {
		if e := m.plane.Close(ctx); e != nil {
			first = e
		} else {
			m.plane = nil
		}
	} else if m.dev != nil && !m.transferred {
		if e := m.dev.Close(); e != nil && first == nil {
			first = e
		}
	}
	if m.planeCancel != nil {
		m.planeCancel()
		m.planeCancel = nil
	}
	if m.plane == nil {
		m.dev = nil
		m.transferred = false
	}
	finishAttempted := false
	if m.journal != nil && first == nil {
		first = m.validateWithdrawal()
		if first == nil {
			if m.pendingRequiresFinish && m.state.CleanupPending && m.cleanupWorker {
				first = m.waitAdapterGoneWithin(ctx, m.journal.Adapter, 0)
			} else {
				first = m.waitAdapterGone(ctx, m.journal.Adapter)
			}
		}
		if first == nil {
			first = m.verifyNetworkClear(ctx)
			if first != nil && first.Error() == "ADAPTER_REMAINS" {
				first = errNativePending
			}
		}
		if first == nil {
			finishAttempted = true
			first = m.finishOwnedLocked(ctx)
			if errors.Is(first, errJournalUncertain) {
				return m.recoveryPending(first)
			}
		}
	}
	if errors.Is(first, errNativePending) {
		m.pendingRequiresFinish = true
		m.state.CleanupPending = true
		m.state.CleanupComplete = false
		m.state.State = "off"
		m.state.Code = "RECOVERY_PENDING"
		m.state.Failure = nil
		if m.egress != nil {
			m.egress.ReleasePhysical()
		}
		m.startCleanupWorkerLocked()
		m.publish()
		return nil // OFF accepted, not network readiness or journal completion
	}
	// Preserve .31's proven-clear Finish-error fallback, except a pending cycle
	// MUST finish its original account before releasing the physical fence.
	clear := first == nil
	if finishAttempted && first != nil && !m.pendingRequiresFinish && m.journal != nil && m.plane == nil && m.dev == nil {
		clear = m.verifyNetworkClear(ctx) == nil
	}
	hasRouteChanges := false
	if m.journal != nil {
		for _, c := range m.journal.Changes {
			if c.Installed.Route != nil {
				hasRouteChanges = true
				break
			}
		}
	}
	m.state.NetworkClear = clear
	if (clear || !hasRouteChanges && m.plane == nil) && m.egress != nil {
		m.egress.ReleasePhysical()
	}
	if first == nil {
		m.pendingRequiresFinish = false
	}
	m.state.CleanupComplete = first == nil
	m.state.CleanupPending = first != nil && m.pendingRequiresFinish
	m.state.State = "off"
	if first != nil {
		m.state.State = "error"
		m.state.Code = first.Error()
		d := Describe("active_failure", first)
		m.state.Failure = &d
	} else {
		m.state.Code = ""
		m.state.Failure = nil
	}

	m.publish()
	return first
}

func (m *Manager) validateWithdrawal() error {
	j := m.journal
	if j == nil || j.Schema != JournalSchema || j.Engine != Engine || j.Launch != m.config.Launch || j.Seq == 0 || j.Phase != "active" && j.Phase != "complete" || j.Adapter.GUID == "" || j.Adapter.Compartment != 1 || len(j.Changes) > 0 && j.Adapter.LUID == 0 {
		return errors.New("JOURNAL_IDENTITY")
	}
	known := settingChanges()
	seen := map[string]bool{}
	routeCount := 0
	for _, c := range j.Changes {
		if c.Desired || c.State != "restored" {
			return errors.New("RECOVERY_PENDING")
		}
		if seen[c.ID] {
			return errors.New("JOURNAL_FIELDS")
		}
		seen[c.ID] = true
		if c.Installed.Route != nil {
			routeCount++
			if routeCount > MaxWintunRoutes || !isValidWintunRouteChange(c) {
				return errors.New("JOURNAL_FIELDS")
			}
			continue
		}
		valid := false
		for _, k := range known {
			if c.ID == k.ID && reflect.DeepEqual(c.Installed, k.Installed) {
				valid = true
				break
			}
		}
		if !valid {
			return errors.New("JOURNAL_FIELDS")
		}
	}
	return nil
}

// A broker-accepted journal is scoped to this exact launch, never an alias
// search. It can only describe our fixed virtual settings and split routes.
// Virtual DNS is configured on j.Adapter only; no physical DNS is changed.
func (m *Manager) verifyNetworkClear(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := m.validateWithdrawal(); e != nil {
		return e
	}
	j := m.journal
	r, e := m.inspectRemoval(ctx, j.Adapter)
	if e != nil {
		return e
	}
	if !r.Gone {
		if !m.removalSecond {
			m.removalSecond = true
			m.observeRemoval(r, "second_check")
		}
		return errors.New("ADAPTER_REMAINS")
	}
	for _, c := range j.Changes {
		if c.Installed.Route == nil {
			continue
		}
		// Read uses GetIpForwardEntry2 with the recorded LUID and route key.
		// Only ERROR_NOT_FOUND is absence, not query error or changed contents.
		v, e := m.os.Read(ctx, j.Adapter, c)
		if e != nil {
			return e
		}
		if v != nil {
			return errors.New("RECOVERY_PENDING")
		}
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	return nil
}

func (m *Manager) Close() error {
	m.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if m.closed {
		pending := !m.state.CleanupComplete
		m.mu.Unlock()
		if pending {
			return errors.New("RECOVERY_PENDING")
		}
		return nil
	}
	e := m.disableLocked(ctx, false)
	if e == nil && !m.state.CleanupComplete {
		e = errors.New("RECOVERY_PENDING")
	}
	if e != nil {
		m.mu.Unlock()
		return e
	}
	m.closed = true
	m.cancel()
	m.mu.Unlock()
	m.wg.Wait()
	return e
}

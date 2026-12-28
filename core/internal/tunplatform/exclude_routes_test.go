package tunplatform

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeExcludeCIDRsValidation(t *testing.T) {
	// Empty returns non-nil empty slices
	ps, norm, err := NormalizeExcludeCIDRs(nil)
	if err != nil || ps == nil || norm == nil || len(ps) != 0 || len(norm) != 0 {
		t.Fatalf("expected non-nil empty slices, got ps=%v norm=%v err=%v", ps, norm, err)
	}

	// Normalization, masking, deduplication, IPv4 + IPv6 + 4-in-6
	ps, norm, err = NormalizeExcludeCIDRs([]string{
		" 10.1.2.3/8 ",
		"10.0.0.0/8",
		"192.168.1.55/16",
		"fd12:3456::1234/32",
		"::ffff:172.16.5.1/108",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"10.0.0.0/8", "192.168.0.0/16", "fd12:3456::/32", "172.16.0.0/12"}
	if !reflect.DeepEqual(norm, want) {
		t.Fatalf("normalized=%v, want %v", norm, want)
	}
	if len(ps) != len(want) {
		t.Fatalf("prefix count mismatch: %d vs %d", len(ps), len(want))
	}

	// Reject default routes and malformed inputs
	for _, bad := range []string{
		"",
		"not-a-cidr",
		"10.0.0.1",
		"0.0.0.0/0",
		"::/0",
		"::ffff:0.0.0.0/96",
		"fe80::1%eth0/64",
	} {
		if _, _, err := NormalizeExcludeCIDRs([]string{bad}); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}

	// Reject > MaxExcludeCIDRs (32)
	tooMany := make([]string, MaxExcludeCIDRs+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("10.%d.0.0/16", i)
	}
	if _, _, err := NormalizeExcludeCIDRs(tooMany); err == nil {
		t.Fatal("expected error when exceeding MaxExcludeCIDRs")
	}
}

func TestComputeWintunRoutesEmptyEqualsBaseline(t *testing.T) {
	got, err := routeChangesFor(nil)
	if err != nil {
		t.Fatal(err)
	}
	baseline := routeChanges()
	if !reflect.DeepEqual(got, baseline) {
		t.Fatalf("empty exclude routes differ from baseline:\ngot:  %+v\nwant: %+v", got, baseline)
	}
}

func TestComputeWintunRoutesSubtractionExactnessAndCap(t *testing.T) {
	excludes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fd12:3456::/32"),
	}
	routes, err := ComputeWintunRoutes(excludes)
	if err != nil {
		t.Fatalf("ComputeWintunRoutes failed: %v", err)
	}
	if len(routes) <= 4 || len(routes) > MaxWintunRoutes {
		t.Fatalf("unexpected route count: %d", len(routes))
	}

	// Verify pairwise non-overlapping
	for i := 0; i < len(routes); i++ {
		if routes[i].Bits() == 0 {
			t.Fatalf("unexpected /0 route: %v", routes[i])
		}
		for j := i + 1; j < len(routes); j++ {
			if routes[i].Overlaps(routes[j]) {
				t.Fatalf("overlapping routes produced: %v and %v", routes[i], routes[j])
			}
		}
	}

	contains := func(ip netip.Addr) bool {
		matches := 0
		for _, r := range routes {
			if r.Contains(ip) {
				matches++
			}
		}
		if matches > 1 {
			t.Fatalf("IP %v matched %d routes (must be non-overlapping)", ip, matches)
		}
		return matches == 1
	}

	// Excluded IPs must NOT be covered
	for _, excludedIP := range []string{
		"10.0.0.1", "10.255.255.254",
		"172.16.0.1", "172.31.255.254",
		"192.168.0.1", "192.168.255.254",
		"fd12:3456::1", "fd12:3456:ffff::1",
	} {
		if contains(netip.MustParseAddr(excludedIP)) {
			t.Fatalf("excluded IP %s was still covered by Wintun routes", excludedIP)
		}
	}

	// Non-excluded IPs MUST be covered
	for _, includedIP := range []string{
		"1.1.1.1", "8.8.8.8", "9.255.255.255", "11.0.0.1",
		"172.15.255.255", "172.32.0.1",
		"192.167.255.255", "192.169.0.1", "223.5.5.5",
		"198.18.0.1", "198.18.0.2", "198.19.0.1", "fd4b:6174::1", "fd4b:6174:6661::1", "2001:4860:4860::8888", "2606:4700:4700::1111", "fbff::1", "fe00::1",
	} {
		if !contains(netip.MustParseAddr(includedIP)) {
			t.Fatalf("non-excluded IP %s missing from Wintun routes", includedIP)
		}
	}

	// Route count cap: many dispersed /32 exclusions exceed MaxWintunRoutes (192)
	var dispersed []netip.Prefix
	for i := 0; i < 10; i++ {
		dispersed = append(dispersed, netip.MustParsePrefix(fmt.Sprintf("%d.1.2.3/32", 1+i*20)))
	}
	if _, err := ComputeWintunRoutes(dispersed); err == nil {
		t.Fatal("expected error when subtracted routes exceed MaxWintunRoutes")
	}
}

func TestManagerExcludeRoutesWALInstallUpdateAndRollback(t *testing.T) {
	ctx := context.Background()
	osb := &fakeOS{gone: true}
	launch := Launch{
		Schema:        2,
		Engine:        Engine,
		Epoch:         strings.Repeat("a", 32),
		CorePID:       2,
		CoreCreated:   7,
		OwnerSID:      "S-1-5-21-1",
		Session:       1,
		PackageSHA256: strings.Repeat("b", 64),
		CoreSHA256:    strings.Repeat("c", 64),
	}
	broker := &fakeBroker{
		os: osb,
		j: Journal{
			Schema:  2,
			Engine:  Engine,
			Launch:  launch,
			Adapter: Adapter{Alias: "Kat-test", GUID: "11111111-1111-1111-1111-111111111111", Compartment: 1},
		},
	}
	excludes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	m := newManager(Config{
		Launch:       launch,
		Broker:       broker,
		ExcludeCIDRs: excludes,
		Start: func(_ context.Context, dev Device, _ FlowContext) (DataPlane, error) {
			return &fakePlane{os: osb, dev: dev, failed: make(chan struct{}), done: make(chan struct{})}, nil
		},
	}, osb)
	defer m.Close()

	prep, err := m.Prepare(ctx)
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	st, err := m.Commit(ctx, prep.Token)
	if err != nil || !st.Enabled || st.State != "on" {
		t.Fatalf("Commit failed: st=%+v err=%v", st, err)
	}

	// Verify WAL contains subtracted Wintun routes and none of them is 0.0.0.0/1 or 128.0.0.0/1
	wantRoutes, err := routeChangesFor(excludes)
	if err != nil {
		t.Fatal(err)
	}
	installedRoutes := map[string]bool{}
	for _, c := range broker.j.Changes {
		if c.Installed.Route != nil && c.Desired && c.State == "applied" {
			if !isValidWintunRouteChange(c) {
				t.Fatalf("invalid Wintun route change in WAL: %+v", c)
			}
			installedRoutes[c.ID] = true
		}
	}
	if len(installedRoutes) != len(wantRoutes) {
		t.Fatalf("WAL applied routes=%d, want %d", len(installedRoutes), len(wantRoutes))
	}
	if installedRoutes["route:0.0.0.0/1"] || installedRoutes["route:128.0.0.0/1"] {
		t.Fatalf("split-default /1 routes should have been subdivided, got %v", installedRoutes)
	}

	// Hot update exclude CIDRs back to empty -> restores split /1 routes and withdraws subdivided ones via WAL
	if err := m.SetExcludeCIDRs(ctx, nil); err != nil {
		t.Fatalf("SetExcludeCIDRs(nil) failed: %v", err)
	}
	activeAfterUpdate := map[string]bool{}
	for _, c := range broker.j.Changes {
		if c.Installed.Route != nil && c.Desired && c.State == "applied" {
			activeAfterUpdate[c.ID] = true
		}
	}
	if len(activeAfterUpdate) != 4 || !activeAfterUpdate["route:0.0.0.0/1"] || !activeAfterUpdate["route:128.0.0.0/1"] {
		t.Fatalf("expected 4 baseline /1 routes after clearing excludes, got %v", activeAfterUpdate)
	}

	// Disable -> full WAL rollback, validateWithdrawal succeeds, zero residual routes
	st, err = m.Disable(ctx)
	if err != nil || !st.CleanupComplete || st.State != "off" {
		t.Fatalf("Disable failed: st=%+v err=%v", st, err)
	}
	for id, row := range osb.rows {
		if row != nil {
			t.Fatalf("residual OS row after Disable: %s = %+v", id, row)
		}
	}
	for _, c := range broker.j.Changes {
		if c.Desired || c.State != "restored" {
			t.Fatalf("unrestored WAL change after Disable: %+v", c)
		}
	}
}

func TestExcludeCIDRsRejectReservedKatRangesAndEmptyRouteSet(t *testing.T) {
	// Reserved Kat TUN & FakeIP ranges and supernets overlapping them must be rejected.
	reservedCases := [][]string{
		{"198.18.0.0/15"},
		{"198.19.0.0/16"},
		{"198.19.1.0/24"},
		{"198.18.0.2/32"},
		{"198.18.0.0/30"},
		{"fd4b:6174::/64"},
		{"fd4b:6174::/126"},
		{"fd4b:6174:6661::/112"},
		{"fc00::/7"},
		{"fd00::/8"},
		{"0.0.0.0/1", "128.0.0.0/1"},
		{"::/1", "8000::/1"},
	}
	for _, tc := range reservedCases {
		if _, _, err := NormalizeExcludeCIDRs(tc); err == nil {
			t.Fatalf("NormalizeExcludeCIDRs(%v) expected error, got nil", tc)
		}
		ps := make([]netip.Prefix, 0, len(tc))
		for _, s := range tc {
			ps = append(ps, netip.MustParsePrefix(s))
		}
		if err := ValidateExcludeCIDRs(ps); err == nil {
			t.Fatalf("ValidateExcludeCIDRs(%v) expected error, got nil", tc)
		}
		if _, err := ComputeWintunRoutes(ps); err == nil {
			t.Fatalf("ComputeWintunRoutes(%v) expected error, got nil", tc)
		}
	}

	// Standard non-overlapping private CIDRs must still be accepted.
	valid := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/8",
		"fd12:3456::/32",
		"fe80::/10",
	}
	ps, norm, err := NormalizeExcludeCIDRs(valid)
	if err != nil {
		t.Fatalf("expected valid private CIDRs to pass, got %v", err)
	}
	if len(ps) != len(valid) || len(norm) != len(valid) {
		t.Fatalf("unexpected count: ps=%d norm=%d", len(ps), len(norm))
	}
	routes, err := ComputeWintunRoutes(ps)
	if err != nil {
		t.Fatalf("ComputeWintunRoutes(valid) failed: %v", err)
	}
	// Verify every reserved Kat address remains routed through Wintun.
	for _, ip := range []string{"198.18.0.1", "198.18.0.2", "198.19.12.34", "fd4b:6174::1", "fd4b:6174:6661::5"} {
		addr := netip.MustParseAddr(ip)
		covered := false
		for _, r := range routes {
			if r.Contains(addr) {
				covered = true
				break
			}
		}
		if !covered {
			t.Fatalf("reserved Kat address %s was not covered by Wintun routes", ip)
		}
	}
}

type strictWALBroker struct {
	*fakeBroker
	failWriteSeq uint64
}

func (b *strictWALBroker) WriteAhead(ctx context.Context, s uint64, a Adapter, c []Change) (JournalState, error) {
	if b.failWriteSeq != 0 && s == b.failWriteSeq {
		b.failWriteSeq = 0
		return JournalState{}, errors.New("JOURNAL_WRITE")
	}
	if len(c) > 200 || countRouteChanges(c) > MaxWintunRoutes {
		return JournalState{}, fmt.Errorf("JOURNAL_LIMIT")
	}
	// Crash-safety invariant: no non-route or non-settled route may ever be dropped
	// or rewritten from the previous durable journal.
	nextByID := make(map[string]Change, len(c))
	for _, item := range c {
		nextByID[item.ID] = item
	}
	for _, old := range b.j.Changes {
		if old.Installed.Route != nil && !old.Desired && old.State == "restored" {
			// Settled restored route already confirmed absent from OS: may be pruned.
			if n, ok := nextByID[old.ID]; ok {
				if !reflect.DeepEqual(n.Before, old.Before) || !reflect.DeepEqual(n.Installed, old.Installed) {
					return JournalState{}, fmt.Errorf("JOURNAL_REWRITE")
				}
			}
			continue
		}
		n, ok := nextByID[old.ID]
		if !ok {
			return JournalState{}, fmt.Errorf("JOURNAL_LOST_OWNERSHIP: %s", old.ID)
		}
		if !reflect.DeepEqual(n.Before, old.Before) || !reflect.DeepEqual(n.Installed, old.Installed) {
			return JournalState{}, fmt.Errorf("JOURNAL_REWRITE: %s", old.ID)
		}
	}
	state, err := b.fakeBroker.WriteAhead(ctx, s, a, c)
	if err == nil {
		// Like the service, a WAL write resets even previously applied rows.
		for i := range b.j.Changes {
			b.j.Changes[i].State = "pending"
		}
	}
	return state, err
}

func TestManagerSetExcludeCIDRsRepeatedHotUpdatesAndCrashSafety(t *testing.T) {
	ctx := context.Background()
	osb := &fakeOS{gone: true}
	launch := Launch{
		Schema:        2,
		Engine:        Engine,
		Epoch:         strings.Repeat("a", 32),
		CorePID:       2,
		CoreCreated:   7,
		OwnerSID:      "S-1-5-21-1",
		Session:       1,
		PackageSHA256: strings.Repeat("b", 64),
		CoreSHA256:    strings.Repeat("c", 64),
	}
	fb := &fakeBroker{
		os: osb,
		j: Journal{
			Schema:  2,
			Engine:  Engine,
			Launch:  launch,
			Adapter: Adapter{Alias: "Kat-test", GUID: "11111111-1111-1111-1111-111111111111", Compartment: 1},
		},
	}
	broker := &strictWALBroker{fakeBroker: fb}
	m := newManager(Config{
		Launch: launch,
		Broker: broker,
		Start: func(_ context.Context, dev Device, _ FlowContext) (DataPlane, error) {
			return &fakePlane{os: osb, dev: dev, failed: make(chan struct{}), done: make(chan struct{})}, nil
		},
	}, osb)
	defer m.Close()

	prep, err := m.Prepare(ctx)
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	if _, err := m.Commit(ctx, prep.Token); err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	// Consecutive fine-grained exclude updates. Without pruning settled restored
	// routes, cumulative distinct routes would quickly exceed MaxWintunRoutes (192).
	batches := [][]netip.Prefix{
		{netip.MustParsePrefix("10.1.2.3/32"), netip.MustParsePrefix("172.16.4.5/32")},
		{netip.MustParsePrefix("11.2.3.4/32"), netip.MustParsePrefix("172.17.5.6/32")},
		{netip.MustParsePrefix("12.3.4.5/32"), netip.MustParsePrefix("192.168.10.20/32")},
		{netip.MustParsePrefix("13.4.5.6/32"), netip.MustParsePrefix("100.64.1.2/32")},
		{netip.MustParsePrefix("14.5.6.7/32"), netip.MustParsePrefix("100.65.2.3/32")},
		{
			// Large set (>100 routes) transitioning to another disjoint large set next
			netip.MustParsePrefix("15.1.1.1/32"),
			netip.MustParsePrefix("35.2.2.2/32"),
			netip.MustParsePrefix("55.3.3.3/32"),
			netip.MustParsePrefix("75.4.4.4/32"),
		},
		{
			// Disjoint large set (>100 routes) -> exercises 2-phase coalescing and subdivision
			netip.MustParsePrefix("25.1.1.1/32"),
			netip.MustParsePrefix("45.2.2.2/32"),
			netip.MustParsePrefix("65.3.3.3/32"),
			netip.MustParsePrefix("85.4.4.4/32"),
		},
	}

	for idx, excludes := range batches {
		if err := m.SetExcludeCIDRs(ctx, excludes); err != nil {
			t.Fatalf("batch %d SetExcludeCIDRs failed: %v", idx, err)
		}
		wantChanges, err := routeChangesFor(excludes)
		if err != nil {
			t.Fatal(err)
		}
		wantIDs := map[string]bool{}
		for _, c := range wantChanges {
			wantIDs[c.ID] = true
		}
		gotOSRoutes := map[string]bool{}
		for id, row := range osb.rows {
			if row != nil && row.Route != nil {
				gotOSRoutes[id] = true
			}
		}
		if !reflect.DeepEqual(gotOSRoutes, wantIDs) {
			t.Fatalf("batch %d OS routes mismatch: got %d want %d", idx, len(gotOSRoutes), len(wantIDs))
		}
	}

	osRoutes := func() map[string]RouteValue {
		out := map[string]RouteValue{}
		for id, row := range osb.rows {
			if row != nil && row.Route != nil {
				out[id] = *row.Route
			}
		}
		return out
	}
	before := osRoutes()
	if len(before) != 118 {
		t.Fatalf("unexpected route baseline: %d", len(before))
	}
	assertRestored := func() {
		t.Helper()
		if got := osRoutes(); !reflect.DeepEqual(got, before) {
			t.Fatalf("hot update changed OS routes after failure: got %d want %d", len(got), len(before))
		}
		wal := map[string]RouteValue{}
		for _, c := range fb.j.Changes {
			if c.Installed.Route == nil || isSettledRestoredRoute(c) {
				continue
			}
			if !c.Desired || c.State != "applied" {
				t.Fatalf("unsettled WAL row after compensation: %s", c.ID)
			}
			wal[c.ID] = *c.Installed.Route
		}
		if !reflect.DeepEqual(wal, before) || !reflect.DeepEqual(m.config.ExcludeCIDRs, batches[6]) || !m.Status().Enabled || !m.admission.Load() {
			t.Fatalf("old configuration not restored: WAL rows=%d status=%+v", len(wal), m.Status())
		}
	}

	// Simulate a mid-transaction OS apply failure during a hot update:
	// Every route currently installed in the OS MUST still be present in WAL.
	failExcl := []netip.Prefix{netip.MustParsePrefix("99.9.9.9/32")}
	failRoutes, err := routeChangesFor(failExcl)
	if err != nil {
		t.Fatal(err)
	}
	osb.fail = failRoutes[0].ID
	if err := m.SetExcludeCIDRs(ctx, failExcl); err == nil {
		t.Fatal("expected SetExcludeCIDRs to fail on injected OS apply error")
	}
	osb.fail = ""

	assertRestored()

	// Cancel after a removal was applied (the fake OS ignores ctx itself).
	interrupted, cancel := context.WithCancel(ctx)
	defer cancel()
	osb.readQuery = func(_ Adapter, c Change) (*Value, error) {
		if c.Installed.Route != nil && !c.Desired && osb.rows[c.ID] == nil {
			cancel()
		}
		return osb.rows[c.ID], nil
	}
	err = m.SetExcludeCIDRs(interrupted, failExcl)
	osb.readQuery = nil
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected interrupted transaction, got %v", err)
	}
	assertRestored()

	// Fail the second WAL, then fail OS installation after the second WAL
	// pruned the first phase's restorations. Reverse transition also needs two phases.
	broker.failWriteSeq = fb.j.Seq + 2
	if err := m.SetExcludeCIDRs(ctx, batches[5]); err == nil || broker.failWriteSeq != 0 {
		t.Fatalf("second WAL failure not exercised: %v", err)
	}
	assertRestored()
	disjoint, err := routeChangesFor(batches[5])
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range disjoint {
		if _, ok := before[c.ID]; !ok {
			osb.fail = c.ID
			break
		}
	}
	seq := fb.j.Seq
	if err := m.SetExcludeCIDRs(ctx, batches[5]); err == nil || fb.j.Seq < seq+7 {
		t.Fatalf("expected second phase failure and two-phase rollback: %v seq delta=%d", err, fb.j.Seq-seq)
	}
	osb.fail = ""
	assertRestored()

	// If the compensating WAL itself fails, the original WAL still protects
	// all partial changes, and no healthy state may be published before Disable.
	broker.failWriteSeq = fb.j.Seq + 1
	osb.fail = failRoutes[0].ID
	err = m.SetExcludeCIDRs(ctx, failExcl)
	osb.fail = ""
	status := m.Status()
	if err == nil || err.Error() != "RECOVERY_PENDING" || status.State != "error" || status.Enabled || status.CleanupComplete || status.NetworkClear || !status.CleanupPending || status.Failure == nil || m.admission.Load() || m.committed {
		t.Fatalf("rollback failure not fenced: %+v err=%v", status, err)
	}
	if err := m.SetExcludeCIDRs(ctx, nil); err == nil || !reflect.DeepEqual(m.config.ExcludeCIDRs, batches[6]) {
		t.Fatal("recovery pending accepted another update")
	}

	walByID := map[string]bool{}
	for _, c := range fb.j.Changes {
		walByID[c.ID] = true
	}
	for id, row := range osb.rows {
		if row != nil && row.Route != nil && !walByID[id] {
			t.Fatalf("crash-safety violation: OS-installed route %s missing from WAL after mid-update failure", id)
		}
	}

	// Disable must still cleanly roll back 100% of OS rows with zero residue.
	st, err := m.Disable(ctx)
	if err != nil || !st.CleanupComplete || st.State != "off" {
		t.Fatalf("Disable after failed hot update failed: st=%+v err=%v", st, err)
	}
	for id, row := range osb.rows {
		if row != nil {
			t.Fatalf("residual OS row after Disable: %s = %+v", id, row)
		}
	}
}

func TestHotExcludeNeverUncoversRetainedRoutes(t *testing.T) {
	m, o, _ := fixtureManager(t, false)
	defer m.Close()
	ctx := t.Context()
	prep, e := m.Prepare(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Commit(ctx, prep.Token); e != nil {
		t.Fatal(e)
	}
	defer func() { o.readQuery = nil }()
	// At every readback, check the whole old/new intersection, including
	// reverse compensation after a failed installation. Each intersection
	// of two CIDRs is either empty or the more specific of the two.
	var common []netip.Prefix
	o.readQuery = func(_ Adapter, c Change) (*Value, error) {
		if c.Installed.Route != nil {
			live := map[netip.Prefix]bool{}
			for _, v := range o.rows {
				if v != nil && v.Route != nil {
					live[netip.PrefixFrom(netip.MustParseAddr(v.Route.Destination), int(v.Route.Prefix))] = true
				}
			}
			for _, p := range common {
				cover := p
				for cover.Bits() > 0 && !live[cover] {
					cover = netip.PrefixFrom(cover.Addr(), cover.Bits()-1).Masked()
				}
				if !live[cover] {
					t.Fatalf("lost %s during %s desired=%v", p, c.ID, c.Desired)
				}
			}
		}
		return o.rows[c.ID], nil
	}
	var previous []netip.Prefix
	update := func(next []netip.Prefix, fail bool) {
		t.Helper()
		before, e := ComputeWintunRoutes(previous)
		if e != nil {
			t.Fatal(e)
		}
		after, e := ComputeWintunRoutes(next)
		if e != nil {
			t.Fatal(e)
		}
		common = nil
		for _, a := range before {
			for _, b := range after {
				if a.Overlaps(b) {
					p := a
					if b.Bits() > p.Bits() {
						p = b
					}
					common = append(common, p)
				}
			}
		}
		if fail {
			o.fail = "route:" + after[0].String()
		}
		err := m.SetExcludeCIDRs(ctx, next)
		o.fail = ""
		if (err != nil) != fail || !m.Status().Enabled {
			t.Fatalf("failed=%t err=%v enabled=%v", fail, err, m.Status().Enabled)
		}
		if !fail {
			previous = next
		}
	}
	small := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fd00::/16")}
	update(small, false)
	update(nil, false)
	a := []netip.Prefix{netip.MustParsePrefix("15.1.1.1/32"), netip.MustParsePrefix("35.2.2.2/32"), netip.MustParsePrefix("55.3.3.3/32"), netip.MustParsePrefix("75.4.4.4/32")}
	b := []netip.Prefix{netip.MustParsePrefix("25.1.1.1/32"), netip.MustParsePrefix("45.2.2.2/32"), netip.MustParsePrefix("65.3.3.3/32"), netip.MustParsePrefix("85.4.4.4/32")}
	update(a, false)
	update(b, true)
	update(b, false)
	update(a, false)
}

func TestHotExcludeNoOverlapCapacity(t *testing.T) {
	m, o, b := fixtureManager(t, false)
	defer m.Close()
	ctx := t.Context()
	prep, e := m.Prepare(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Commit(ctx, prep.Token); e != nil {
		t.Fatal(e)
	}
	next := []netip.Prefix{netip.MustParsePrefix("2001::1/128"), netip.MustParsePrefix("fe80::/64")}
	if rows, err := routeChangesFor(next); err != nil || len(rows) != MaxWintunRoutes {
		t.Fatal(len(rows), err)
	}
	seq := b.j.Seq
	if err := m.SetExcludeCIDRs(ctx, next); err == nil || b.j.Seq != seq || !m.Status().Enabled || len(m.config.ExcludeCIDRs) != 0 {
		t.Fatalf("expected intact old generation: err=%v seq=%d", err, b.j.Seq)
	}
	for _, c := range routeChanges() {
		if !reflect.DeepEqual(o.rows[c.ID], &c.Installed) {
			t.Fatalf("lost %s", c.ID)
		}
	}
}

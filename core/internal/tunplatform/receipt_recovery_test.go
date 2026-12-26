package tunplatform

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// Model service CAS and a durable mutation followed by a lost transport ACK.
// Reads never mutate, and a WAL after adapter destruction is rejected.
type receiptService struct {
	*strictWALBroker
	lose         string
	readFailures int
	corrupt      func(*JournalState)
	stale        int
}

func (b *receiptService) exchange(ctx context.Context, r JournalRequest) (JournalState, error) {
	var err error
	if r.Op == "read" {
		if b.readFailures > 0 {
			b.readFailures--
			return JournalState{}, errors.New("lost read")
		}
	} else {
		if r.ExpectedSeq != b.j.Seq {
			b.stale++
			return JournalState{}, errors.New("JOURNAL_SEQUENCE")
		}
		switch r.Op {
		case "begin":
			_, err = b.Begin(ctx)
		case "write_ahead":
			_, err = b.WriteAhead(ctx, r.ExpectedSeq, *r.Adapter, r.Desired)
		case "commit":
			_, err = b.Commit(ctx, r.ExpectedSeq, r.Observed)
		case "finish":
			_, err = b.Finish(ctx, r.ExpectedSeq)
		}
		if err != nil {
			return JournalState{}, err
		}
		b.j.LastRequest = r.RequestID
		if b.lose == r.Op {
			b.lose = ""
			return JournalState{}, errors.New("lost ACK")
		}
	}
	s := b.state()
	j := *s.Journal
	j.Changes = slices.Clone(j.Changes)
	s.Journal, s.LastRequest = &j, j.LastRequest
	if r.Op == "read" && b.corrupt != nil {
		b.corrupt(&s)
	}
	return s, nil
}

func receiptManager(t *testing.T) (*Manager, *receiptService) {
	t.Helper()
	m, _, fb := fixtureManager(t, false)
	fb.rejectAbsentWAL = true
	b := &receiptService{strictWALBroker: &strictWALBroker{fakeBroker: fb}}
	m.config.Broker = &JournalClient{Launch: m.config.Launch, Exchange: b.exchange}
	t.Cleanup(func() { m.cancel(); m.wg.Wait() })
	ctx := context.Background()
	p, err := m.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Commit(ctx, p.Token); err != nil {
		t.Fatal(err)
	}
	return m, b
}

func TestReceiptRecoveryBeforeRouteCompensation(t *testing.T) {
	ctx := context.Background()
	for _, op := range []string{"write_ahead", "commit"} {
		t.Run(op, func(t *testing.T) {
			m, b := receiptManager(t)
			b.lose, b.readFailures = op, 1
			err := m.SetExcludeCIDRs(ctx, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
			if !errors.Is(err, errJournalUncertain) || !m.Status().Enabled || !m.admission.Load() || m.journal.Seq != b.j.Seq || b.stale != 0 {
				t.Fatalf("compensation failed: %v %+v seq=%d/%d stale=%d", err, m.Status(), m.journal.Seq, b.j.Seq, b.stale)
			}
			for _, c := range b.j.Changes {
				if c.Installed.Route == nil {
					continue
				}
				if c.Desired != (c.Installed.Route.Prefix == 1) || c.Desired != (c.State == "applied") || c.Desired != (b.os.rows[c.ID] != nil) {
					t.Fatalf("candidate leaked: %+v", c)
				}
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReceiptRecoveryRejectsForeignOrInconsistentState(t *testing.T) {
	m, b := receiptManager(t)
	ctx := context.Background()
	previous := m.journal
	b.lose, b.readFailures = "commit", 2
	err := m.SetExcludeCIDRs(ctx, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	if err == nil || err.Error() != "RECOVERY_PENDING" || m.Status().Enabled || !m.Status().CleanupPending || m.admission.Load() {
		t.Fatalf("unconfirmed mutation still admitted: %v %+v", err, m.Status())
	}
	if m.journal.Seq != previous.Seq+1 || b.j.Seq != previous.Seq+2 {
		t.Fatal("lost commit not exercised")
	}
	last := m.journal
	for name, corrupt := range map[string]func(*JournalState){
		"truncated":       func(s *JournalState) { s.Journal.Changes = nil },
		"launch":          func(s *JournalState) { s.Journal.Launch.CorePID++ },
		"adapter":         func(s *JournalState) { s.Journal.Adapter.LUID++ },
		"inner request":   func(s *JournalState) { s.Journal.LastRequest = "wrong" },
		"foreign request": func(s *JournalState) { s.LastRequest, s.Journal.LastRequest = "wrong", "wrong" },
		"inner seq":       func(s *JournalState) { s.Journal.Seq-- },
		"advanced":        func(s *JournalState) { s.Seq++; s.Journal.Seq++ },
		"phase":           func(s *JournalState) { s.Phase, s.Journal.Phase, s.CleanupComplete = "complete", "complete", true },
	} {
		b.corrupt = corrupt
		b.os.log = nil
		st, err := m.Disable(ctx)
		if err == nil || !st.CleanupPending || st.NetworkClear || m.journal != last || b.os.dev.closes != 0 || b.stale != 0 || slices.ContainsFunc(b.os.log, func(action string) bool { return action != "quiesce" }) {
			t.Fatalf("%s: foreign receipt accepted: %v %+v log=%v", name, err, st, b.os.log)
		}
	}
	b.corrupt = nil
	if st, err := m.Disable(ctx); err != nil || !st.CleanupComplete || b.j.Phase != "complete" || b.stale != 0 || b.os.dev.closes != 1 {
		t.Fatalf("retry: %v %+v", err, st)
	}
}

func TestReceiptRecoveryDuringDisable(t *testing.T) {
	for _, op := range []string{"write_ahead", "commit", "finish"} {
		t.Run(op, func(t *testing.T) {
			m, b := receiptManager(t)
			ctx := context.Background()
			b.lose, b.readFailures = op, 1
			st, err := m.Disable(ctx)
			if err == nil || st.Enabled || !st.CleanupPending || st.CleanupComplete || (b.os.dev.closes != 0) != (op == "finish") {
				t.Fatalf("lost ACK: %v %+v closes=%d", err, st, b.os.dev.closes)
			}
			if st, err = m.Disable(ctx); err != nil || !st.CleanupComplete || m.journal != nil || b.j.Phase != "complete" || b.stale != 0 || b.os.dev.closes != 1 {
				t.Fatalf("retry: %v %+v", err, st)
			}
		})
	}
}

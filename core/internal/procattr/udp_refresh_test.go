package procattr

import "testing"

func TestUDPRefreshFencesBeforeProcessHandleTeardown(t *testing.T) {
	q, id := retryUDPQuery()
	q.Refresh = &UDPRefreshGate{}
	q.refresh = &udpRefresh{gate: q.Refresh}
	q.Refresh.active.Store(q.refresh)
	row := Row{Source: q.Source, PID: id.PID}
	closed, snapshots := false, 0
	got := resolveCurrent(q, func(Query) ([]Row, string) {
		snapshots++
		if snapshots == 2 {
			return nil, "ambiguous"
		}
		return []Row{row}, "known"
	}, func(uint32) (Identity, func() bool, func()) {
		return id, func() bool { return true }, func() {
			closed = true
			if q.Refresh.active.Load() != nil {
				t.Fatal("allowing replies while tearing down a failed proof")
			}
		}
	})
	if !closed || got.Status != "ambiguous" || got.PID != 0 || snapshots != 2 {
		t.Fatal(got, closed, snapshots)
	}

	// A non-cancellable native worker may still finish after another packet.
	next := &udpRefresh{gate: q.Refresh}
	q.Refresh.active.Store(next)
	q.refresh.stop()
	if q.Refresh.active.Load() != next {
		t.Fatal("late worker revoked a different generation")
	}
}

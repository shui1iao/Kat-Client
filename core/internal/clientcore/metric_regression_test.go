package clientcore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/kernel"
)

func TestHistoryRollbackAcrossMidnightAndReopen(t *testing.T) {
	dir := t.TempDir()
	h := &Host{workspace: dir}
	d := time.Date(2026, 12, 24, 23, 0, 0, 0, trafficZone)
	h.history.add(d, 1, 2)
	h.history.add(d.Add(2*time.Hour), 3, 6)
	h.history.add(d.Add(30*time.Minute), 4, 8)
	h.history.add(d.Add(-24*time.Hour), 5, 10)
	h.history.add(d, 5, 10) // An idle tick must not prune the 25th either.
	if err := h.saveHistory(); err != nil {
		t.Fatal(err)
	}
	next, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	next.mu.Lock()
	defer next.mu.Unlock()
	rows := next.history.Daily
	if next.history.readErr != nil || next.history.TotalDown != 10 || len(rows) != 3 || rows[0].Date != "2026-12-23" || rows[1].Date != "2026-12-24" || rows[1].Down != 4 || rows[2].Date != "2026-12-25" || rows[2].Down != 4 {
		t.Fatalf("invalid rollback: %+v", rows)
	}
}

func TestLegacyHistoryRepairRetainsOriginal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic-history.json")
	raw := `{"total_up":80,"total_down":100,"daily":[
 {"date":"2026-12-24","down":7,"direct_down":2,"proxy_down":5,"domain_count":5,"domains":[{"name":"a","down":4}]},
 {"date":"2026-12-25","down":5},
 {"date":"2026-12-24","down":8,"direct_down":3,"proxy_down":5,"domains":[{"name":"a","down":3},{"name":"b","down":5}]}]}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	h := &Host{workspace: dir}
	if err := h.loadHistory(); err != nil {
		t.Fatal(err)
	}
	if err := h.saveHistory(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path + ".before-repair-" + digest([]byte(raw)) + ".bak"); err != nil || string(got) != raw {
		t.Fatalf("original not retained: %v", err)
	}
	if err := h.loadHistory(); err != nil {
		t.Fatal(err)
	}
	if h.history.dirty || h.history.TotalDown != 100 || h.history.TotalUp != 80 || len(h.history.Daily) != 2 {
		t.Fatal("repaired history did not round-trip")
	}
	d := h.history.Daily[0]
	if d.Down != 15 || d.DirectDown != 5 || d.ProxyDown != 10 || d.DomainCount != 5 || len(d.Domains) != 2 || d.Domains[0].Name != "a" || d.Domains[0].Down != 7 {
		t.Fatalf("incorrect day merge: %+v", d)
	}
}

func TestHistoryBadDayKeepsIndependentCountersReadOnly(t *testing.T) {
	h, err := decodeHistory([]byte(`{"total_up":90,"daily":[{"date":"2026-02-28","up":15},{"date":"2026-02-30","up":9}]}`))
	if err == nil || h.readErr == nil || h.TotalUp != 90 || len(h.Daily) != 1 || h.Daily[0].Up != 15 {
		t.Fatalf("unsafe recovery: %+v", h)
	}
}

func TestInvalidHistoryCannotBlockOpenOrBeOverwritten(t *testing.T) {
	for _, raw := range []string{`{"total_up":17,`, `{"daily":[{"date":"2026-02-30"}]}`, `{"daily":[],"future_schema":2}`, strings.Repeat("x", (64<<10)+1), `{"daily":[{"date":"2026-12-24","down":18446744073709551615},{"date":"2026-12-24","down":1}]}`} {
		dir := t.TempDir()
		path := filepath.Join(dir, "traffic-history.json")
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		h, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		h.history.add(time.Now(), 1, 2)
		saveErr := h.saveHistory()
		h.mu.Unlock()
		_ = h.Close()
		if got, err := os.ReadFile(path); saveErr == nil || err != nil || string(got) != raw {
			t.Fatalf("unsafe history recovery: %v / %v", saveErr, err)
		}
	}
}

func TestStatusTrafficIsDetachedAndReadOnly(t *testing.T) {
	h := newHost(t)
	// Keep an independent sampler tick from obscuring the source of a write.
	h.cancel()
	<-h.done
	now := time.Now()
	h.history.addDetailed(now, 1, 2, 0, 0, []kernel.DomainTrafficView{{Name: "a", ProxyDown: 2}})
	tr := h.Status().(map[string]any)["traffic"].(map[string]any)
	days := tr["daily"].([]daily)
	if rate, ok := tr["rate_sample"]; !ok || rate != nil {
		t.Fatal("stopped rate must be explicitly null")
	}
	h.history.Daily[0].Domains[0].Down = 42
	h.history.add(now, 10, 20)
	if days[0].Down != 2 || days[0].Domains[0].Down != 2 || tr["total_down"] != uint64(2) {
		t.Fatal("old status changed")
	}
	if _, err := os.Stat(filepath.Join(h.workspace, "traffic-history.json")); !os.IsNotExist(err) {
		t.Fatal("status persisted dirty history")
	}
}

func TestInstanceRateIsExactFineSampleAndStatusDoesNotAccount(t *testing.T) {
	h := newHost(t)
	if _, err := h.Apply(fixture(t, map[string]any{})); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Start(); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	base := time.Now().Add(-2 * time.Second)
	h.speed = speedHistory{fine: []speedSample{{At: base.UnixMilli(), Down: 12}}}
	h.speed.record(base, 0, 0)
	h.history.add(base, 123, 456)
	status := func() map[string]any { return h.statusLocked().(map[string]any)["traffic"].(map[string]any) }
	if rate, ok := status()["rate_sample"]; !ok || rate != nil {
		t.Fatal("legacy speed point promoted into live rate")
	}
	h.speed.record(base.Add(2*time.Second), 100, 400)
	rate := status()["rate_sample"]
	fine := h.speed.snapshot(time.Now(), 0).Fine
	if len(fine) != 2 || rate != fine[1] || fine[1].From != base.UnixMilli() || fine[1].Up != 50 || fine[1].Down != 200 {
		t.Fatalf("sample mismatch: %+v / %+v", rate, fine)
	}
	if h.history.lastDown != 456 || !h.history.dirty {
		t.Fatal("status advanced or saved accounting")
	}
	h.speed.resetBaseline()
	if status()["rate_sample"] != nil {
		t.Fatal("old sample survived reset")
	}
}

func TestConnectionGroupOrderMembersAndEmptyLists(t *testing.T) {
	if mergeActiveConns(nil) == nil || mergeClosedConns(nil) == nil {
		t.Fatal("nil lists must encode as []")
	}
	h := newHost(t)
	reply, err := h.listConnections(json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	m := contractJSON(t, reply)
	emptyJSONArray(t, m, "active")
	emptyJSONArray(t, m, "closed")
	if m["sampled_at"].(float64) <= 0 {
		t.Fatal("missing capture time")
	}
	var active []kernel.ConnInfo
	var closed []kernel.ClosedConn
	for i, name := range []string{"", "alpha", "beta", "", "beta", "alpha"} {
		c := kernel.ConnInfo{ID: uint64(i + 1), Network: "tcp", Target: "192.168.1.1:80", Down: 1, DurationMS: int64(i + 1)}
		if i == 1 {
			c.Target = "192.168.2.1:80"
		}
		c.ProcessName = name
		active = append(active, c)
		end := time.Unix(int64(i), 0)
		c.Start = end.Add(-time.Duration(c.DurationMS) * time.Millisecond)
		closed = append(closed, kernel.ClosedConn{ConnInfo: c, End: end})
	}
	a := mergeActiveConns(active)
	b := mergeClosedConns(closed)
	if len(a) != 2 || len(b) != 2 || a[0].Target != "192.168.0.0/16:80" || a[0].Chain == nil || b[1].Chain == nil || a[0].ProcessName != "alpha" || b[1].ProcessName != "beta" {
		t.Fatalf("grouping mismatch: %+v / %+v", a, b)
	}
	if !slices.Equal(a[0].MemberIDs, []uint64{1, 2, 4, 6}) || !slices.Equal(a[1].MemberIDs, []uint64{3, 5}) || a[0].DurationMS != 6 || b[0].DurationMS != 5001 || !b[0].Start.Equal(closed[0].Start) || b[0].Down != 4 || b[0].End.Unix() != 5 {
		t.Fatalf("lost group members: %+v / %+v", a, b)
	}
	active[0].Chain = []string{"a|b"}
	active[1].Chain = []string{"a", "b"}
	if len(mergeActiveConns(active[:2])) != 2 {
		t.Fatal("ambiguous chain key")
	}
}

func TestClosedConnectionSpanWithParallelMembers(t *testing.T) {
	start := time.Date(2027, 1, 1, 21, 22, 30, 0, time.UTC)
	end := start.Add(2 * time.Minute)
	var rows []kernel.ClosedConn
	for i, lag := range []time.Duration{time.Second, 0, 0} {
		c := kernel.ConnInfo{ID: uint64(i + 1), Network: "tcp", Target: "example.com:443", Start: start.Add(lag), Up: 2, Down: 3}
		c.DurationMS = end.Sub(c.Start).Milliseconds()
		rows = append(rows, kernel.ClosedConn{ConnInfo: c, End: end})
	}
	got := mergeClosedConns(rows)
	if len(got) != 1 || !got[0].Start.Equal(start) || !got[0].End.Equal(end) || got[0].DurationMS != 120000 || got[0].Up != 6 || got[0].Down != 9 {
		t.Fatalf("expected one two-minute interval with all bytes: %+v", got)
	}
}

func TestTrafficBucketsUseDisplayTimeZone(t *testing.T) {
	var h history
	now := time.Date(2026, 12, 31, 15, 59, 0, 0, time.UTC)
	h.add(now, 1, 3)
	h.add(now.Add(time.Minute).In(time.FixedZone("west", -8*3600)), 3, 5)
	if len(h.Daily) != 2 || h.Daily[0].Date != "2026-12-31" || h.Daily[1].Date != "2027-01-01" || h.Daily[1].Down != 2 || h.HourlyDate != h.Daily[1].Date || len(h.Hourly) != 1 || h.Hourly[0].Hour != 0 || h.Hourly[0].Up != 2 {
		t.Fatalf("expected midnight rollover at UTC+8: %+v / %+v", h.Daily, h.Hourly)
	}
}

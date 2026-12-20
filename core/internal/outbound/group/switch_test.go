package group

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func assertSwitchEvent(t *testing.T, ev *eventLog, index int, group, from, to, policy, trigger string, latency ...string) {
	t.Helper()
	want := append([]string{"group_switch", "group", group, "from", from, "to", to, "policy", policy, "trigger", trigger}, latency...)
	got := ev.all()
	if index >= len(got) || !slices.Equal(got[index], want) {
		t.Fatalf("want event %d: %q; got events %q", index, want, got)
	}
}

func TestSwitchEventsSnapshotAtDecision(t *testing.T) {
	c, ev := newFakeClock(), &eventLog{}
	g := newAuto(t, Options{Type: TypeURLTest, Priority: map[string]float64{"a": 4}}, members(newFake("a"), newFake("b")), c, nil, nil)
	g.events = func(event string, fields ...string) {
		if !g.mu.TryLock() {
			t.Error("event delivered under group lock")
			return
		}
		g.mu.Unlock()
		ev.sink(event, fields...)
	}
	// Queue two decisions before delivery. The first winner has a higher raw
	// latency, and the second round must not overwrite the first snapshot.
	g.mu.Lock()
	g.acceptSamplesLocked([]ProbeSample{
		{Name: "a", Latency: 40 * ms_, At: c.Now()}, {Name: "b", Latency: 90 * ms_, At: c.Now()},
	})
	c.Advance(time.Second)
	g.acceptSamplesLocked([]ProbeSample{
		{Name: "a", Latency: 10 * ms_, At: c.Now()}, {Name: "b", Latency: 80 * ms_, At: c.Now()},
	})
	g.unlock()
	assertSwitchEvent(t, ev, 0, "g", "a", "b", "url-test", "initial", "before_ms", "40", "after_ms", "90")
	assertSwitchEvent(t, ev, 1, "g", "b", "a", "url-test", "probe", "before_ms", "80", "after_ms", "10")
	g.realFailure(0, "", true)
	assertSwitchEvent(t, ev, 2, "g", "a", "b", "url-test", "failover", "after_ms", "80")
}

func TestSwitchFallbackTriggers(t *testing.T) {
	c, ev := newFakeClock(), &eventLog{}
	g := newAuto(t, Options{Type: TypeFallback}, members(newFake("a"), newFake("b")), c, nil, ev)
	if err := g.SetFixed("b"); err != nil {
		t.Fatal(err)
	}
	if err := g.SetFixed(""); err != nil {
		t.Fatal(err)
	}
	g.Current()
	assertSwitchEvent(t, ev, 0, "g", "a", "b", "fallback", "fixed")
	assertSwitchEvent(t, ev, 1, "g", "b", "a", "fallback", "reselect")
	g.RecordProbeRound([]ProbeSample{
		{Name: "a", At: c.Now(), Err: errors.New("down")}, {Name: "b", At: c.Now(), Latency: 20 * ms_},
	})
	assertSwitchEvent(t, ev, 2, "g", "a", "b", "fallback", "failover", "after_ms", "20")
	c.Advance(time.Second)
	g.RecordProbe("a", 100*ms_, c.Now(), nil)
	assertSwitchEvent(t, ev, 3, "g", "b", "a", "fallback", "probe", "before_ms", "20", "after_ms", "100")
}

func TestSwitchOmitsStaleOrFailedProbe(t *testing.T) {
	c, ev := newFakeClock(), &eventLog{}
	g := newAuto(t, Options{Type: TypeLoadBalance}, members(newFake("a"), newFake("b")), c, nil, ev)
	v2Round(g, c, 50*ms_, 80*ms_)
	c.Advance(time.Second)
	// Correlated failures preserve optimistic health, not display evidence.
	g.RecordProbeRound([]ProbeSample{
		{Name: "a", At: c.Now(), Err: errors.New("down")}, {Name: "b", At: c.Now(), Err: errors.New("down")},
	})
	if err := g.SetFixed("b"); err != nil {
		t.Fatal(err)
	}
	assertSwitchEvent(t, ev, 0, "g", "a", "b", "load-balance", "fixed")

	ev = &eventLog{}
	g = newAuto(t, Options{Type: TypeURLTest}, members(newFake("a"), newFake("b")), c, nil, ev)
	old := c.Now().Add(-2 * g.cfg.interval)
	g.RecordProbeRound([]ProbeSample{
		{Name: "a", At: old, Latency: 200 * ms_}, {Name: "b", At: old, Latency: 80 * ms_},
	})
	assertSwitchEvent(t, ev, 0, "g", "a", "b", "url-test", "initial")
	g.RecordProbe("a", 10*ms_, c.Now(), nil)
	assertSwitchEvent(t, ev, 1, "g", "b", "a", "url-test", "probe", "after_ms", "10")
}

func TestSwitchEffectiveFixedLifecycle(t *testing.T) {
	for _, kind := range []string{TypeFallback, TypeURLTest} {
		t.Run(kind, func(t *testing.T) {
			c, ev := newFakeClock(), &eventLog{}
			g := newAuto(t, Options{Type: kind, Probe: &ProbeOptions{URL: "http://probe.test/", ClientHead: true}}, members(newFake("a"), newFake("b")), c, nil, ev)
			pin := func(member string) {
				t.Helper()
				if err := g.SetFixed(member); err != nil {
					t.Fatal(err)
				}
			}
			check := func(current string, count int) {
				t.Helper()
				for range 3 {
					if g.Snapshot().Current != current || g.Current() != current || len(ev.all()) != count {
						t.Fatalf("want %s and %d events, got %s %v", current, count, g.Current(), ev.all())
					}
				}
			}
			v2Round(g, c, 10*ms_, 180*ms_)
			pin("b")
			check("b", 1)
			assertSwitchEvent(t, ev, 0, "g", "a", "b", kind, "fixed", "before_ms", "10", "after_ms", "180")
			c.Advance(time.Second)
			v2Round(g, c, 11*ms_, 190*ms_)
			check("b", 1)
			if g.cur != 0 || dial(t, g, "x.test") != "b" {
				t.Fatal("automatic standby or fixed dial preference changed")
			}
			c.Advance(time.Second)
			g.RecordProbe("b", 0, c.Now(), errors.New("down"))
			assertSwitchEvent(t, ev, 1, "g", "b", "a", kind, "failover", "after_ms", "11")
			check("a", 2)
			c.Advance(time.Second)
			g.RecordProbe("b", 195*ms_, c.Now(), nil)
			assertSwitchEvent(t, ev, 2, "g", "a", "b", kind, "probe", "before_ms", "11", "after_ms", "195")
			check("b", 3)
			pin("a") // cur is already a, but b was effective
			assertSwitchEvent(t, ev, 3, "g", "b", "a", kind, "fixed", "before_ms", "195", "after_ms", "11")
			pin("b")
			c.Advance(time.Second)
			v2Round(g, c, 13*ms_, 210*ms_)
			check("b", 5)
			pin("")
			check("a", 6)
			assertSwitchEvent(t, ev, 5, "g", "b", "a", kind, "reselect", "before_ms", "210", "after_ms", "13")
		})
	}
}

func TestSwitchConfiguredFixedCooldown(t *testing.T) {
	for _, kind := range []string{TypeSmart, TypeLoadBalance} {
		t.Run(kind, func(t *testing.T) {
			c, ev := newFakeClock(), &eventLog{}
			g := newAuto(t, Options{Type: kind, Fixed: "b"}, members(newFake("a"), newFake("b")), c, nil, ev)
			v2Round(g, c, 10*ms_, 200*ms_)
			if g.Snapshot().Current != "b" || len(ev.all()) != 0 {
				t.Fatal("bootstrap reported a hidden candidate", ev.all())
			}
			c.Advance(time.Second)
			g.RecordProbe("b", 0, c.Now(), errors.New("down"))
			if g.Current() != "a" {
				t.Fatal("no failover")
			}
			assertSwitchEvent(t, ev, 0, "g", "b", "a", kind, "failover", "after_ms", "10")
			for range 2 {
				c.Advance(6 * time.Second)
				g.RecordProbe("b", 210*ms_, c.Now(), nil)
				if g.Snapshot().Current != "a" || len(ev.all()) != 1 {
					t.Fatal("premature recovery", ev.all())
				}
			}
			c.Advance(5 * time.Second)
			if g.Current() != "b" || g.Snapshot().Current != "b" || len(ev.all()) != 2 {
				t.Fatal("missing recovery", ev.all())
			}
			assertSwitchEvent(t, ev, 1, "g", "a", "b", kind, "reselect", "before_ms", "10", "after_ms", "210")
		})
	}
}

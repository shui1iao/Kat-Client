package group

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func TestSmartFirstRoundWaitsForAllAndWeightsNormalProbe(t *testing.T) {
	clk := newFakeClock()
	a, b := newFake("a"), newFake("b")
	g := newAuto(t, Options{Type: TypeSmart, Priority: map[string]float64{"a": .01}}, members(a, b), clk, nil, nil)
	release, fast := make(chan struct{}), make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	g.probe = func(ctx context.Context, m outbound.Outbound) (time.Duration, error) {
		if m.Name() == "b" {
			close(fast)
			return 20 * time.Millisecond, nil
		}
		select {
		case <-release:
			return 300 * time.Millisecond, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	g.Start(context.Background())
	<-fast
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if c, err := g.DialTCP(ctx, outbound.Addr{Host: "cold.example", Port: 443}); c != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("partial/fastest result admitted a business dial", c, err)
	}
	if a.dialCount()+b.dialCount() != 0 || g.Current() != "" || g.Snapshot().Current != "" {
		t.Fatal("cold selection/traffic fabricated")
	}
	free()
	waitRounds(t, g, 1)
	if got := dial(t, g, "warm.example"); got != "a" {
		t.Fatal("full normal-probe weighted winner lost", got)
	}
	(<-a.peers).Close()
	if g.Snapshot().Current != "a" {
		t.Fatal("first actual selection not projected")
	}
}

func TestSmartIncompleteOrFailedFirstRoundIsNotReady(t *testing.T) {
	for _, mode := range []string{"all_failed", "preflight_failed"} {
		t.Run(mode, func(t *testing.T) {
			p := &ProbeOptions{URL: "http://probe.test/"}
			if mode == "preflight_failed" {
				p.Prepare = func(context.Context, string) error { return errors.New("no admission") }
			}
			a, b := newFake("a"), newFake("b")
			g := newAuto(t, Options{Type: TypeSmart, Probe: p}, members(a, b), newFakeClock(), nil, nil)
			g.probe = func(context.Context, outbound.Outbound) (time.Duration, error) { return 0, errors.New("probe down") }
			g.Start(context.Background())
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := g.WaitReady(ctx); !errors.Is(err, errProbeDependencyUnready) {
				t.Fatal("failed/incomplete round became ready or waited forever", err)
			}
			if g.Current() != "" || g.Snapshot().Current != "" || a.dialCount()+b.dialCount() != 0 {
				t.Fatal("failed first round fell back to index zero")
			}
			select {
			case <-g.firstReady:
				t.Fatal("failed round closed successful-readiness signal")
			default:
			}
		})
	}
}

func TestSmartExplicitFixedAndWarmInheritanceKeepNoWait(t *testing.T) {
	p := newFakeProbe(nil)
	p.block = make(chan struct{})
	g := newAuto(t, Options{Type: TypeSmart, Fixed: "b"}, members(newFake("a"), newFake("b")), newFakeClock(), p, nil)
	g.Start(context.Background())
	defer close(p.block)
	if got := dial(t, g, "fixed.example"); got != "b" || g.Current() != "b" || g.Snapshot().Current != "b" {
		t.Fatal("manual fixed was hidden or forced to wait", got)
	}
	(<-g.members[1].(*fakeOut).peers).Close()

	old, clk := v2Group(t, TypeSmart)
	v2Round(old, clk, 200*time.Millisecond, 20*time.Millisecond)
	warm := newAuto(t, Options{Type: TypeSmart, Priority: map[string]float64{"a": 1.5}}, members(newFake("a"), newFake("b")), clk, nil, nil)
	warm.InheritLearning(old)
	if warm.cold || warm.Current() != "b" || warm.WaitReady(context.Background()) != nil {
		t.Fatal("same-identity inheritance reopened cold gate")
	}
	select {
	case <-warm.firstReady:
	default:
		t.Fatal("inherited bootstrap lost ready state")
	}
	if got := dial(t, warm, "inherited.example"); got != "b" {
		t.Fatal("warm path retested/changed member", got)
	}
	(<-warm.members[1].(*fakeOut).peers).Close()
}

func TestSmartDesktopReloadBatchesFirstRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk, ev := newFakeClock(), &eventLog{}
		o := Options{Type: TypeSmart, Probe: &ProbeOptions{URL: "http://probe.test/", ClientHead: true}}
		old := newAuto(t, o, members(newFake("a"), newFake("b"), newFake("c")), clk, nil, nil)
		old.RecordProbeRound([]ProbeSample{
			{Name: "a", Latency: 111 * ms_, At: clk.Now()},
			{Name: "b", Latency: 150 * ms_, At: clk.Now()},
			{Name: "c", Latency: 160 * ms_, At: clk.Now()},
		})
		clk.Advance(time.Second)
		g := newAuto(t, o, members(newFake("a"), newFake("b"), newFake("c")), clk, nil, ev)
		g.InheritLearning(old)
		release := map[string]chan struct{}{"a": make(chan struct{}), "b": make(chan struct{}), "c": make(chan struct{})}
		lat := map[string]time.Duration{"a": 36 * ms_, "b": 76 * ms_, "c": 72 * ms_}
		g.probe = func(ctx context.Context, m outbound.Outbound) (time.Duration, error) {
			select {
			case <-release[m.Name()]:
				return lat[m.Name()], nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		g.Start(context.Background())
		// Each success would beat the previous raw latency: a -> b -> c -> a.
		for _, name := range []string{"b", "c", "a"} {
			close(release[name])
			synctest.Wait()
			if g.Current() != "a" || g.Snapshot().Current != "a" || len(ev.all()) != 0 {
				t.Fatalf("after %s: current=%s events=%v", name, g.Current(), ev.all())
			}
			if name != "a" && snapMember(g, name).ProbeAt.Equal(clk.Now()) {
				t.Fatalf("published %s before round completion", name)
			}
		}
		for _, m := range g.Snapshot().Members {
			if !m.ProbeAt.Equal(clk.Now()) || m.ProbeLatency != lat[m.Name] {
				t.Fatalf("missing final measurement: %+v", m)
			}
		}
	})
}

func TestSmartDesktopReloadUsesNormalGateAndFailover(t *testing.T) {
	for _, mode := range []string{"confirm", "damped", "failure"} {
		t.Run(mode, func(t *testing.T) {
			clk, ev := newFakeClock(), &eventLog{}
			o := Options{Type: TypeSmart, Probe: &ProbeOptions{URL: "http://probe.test/", ClientHead: true}}
			old := newAuto(t, o, members(newFake("a"), newFake("b")), clk, nil, nil)
			v2Round(old, clk, 90*ms_, 100*ms_)
			clk.Advance(time.Minute)
			if mode != "confirm" {
				o.Damping = &DampingOptions{}
			}
			p := newFakeProbe(map[string]time.Duration{"a": 360 * ms_, "b": 20 * ms_})
			p.set("a", 360*ms_, mode == "failure")
			g := newAuto(t, o, members(newFake("a"), newFake("b")), clk, p, ev)
			g.InheritLearning(old)
			g.Start(context.Background())
			waitRounds(t, g, 1)
			if mode == "failure" {
				if g.Current() != "b" || len(ev.all()) != 1 {
					t.Fatal("failed current did not fail over once", g.Current(), ev.all())
				}
				assertSwitchEvent(t, ev, 0, "g", "a", "b", TypeSmart, "failover", "after_ms", "20")
				return
			}
			s := g.Snapshot()
			if s.Current != "a" || len(ev.all()) != 0 {
				t.Fatal("first refresh bypassed damping", s.Current, ev.all())
			}
			if mode == "damped" {
				if s.ConfirmProgress != 0 {
					t.Fatal("probe counted as business evidence")
				}
				return
			}
			if s.Candidate != "b" || s.ConfirmProgress != 1 {
				t.Fatal("first refresh did not count as one confirmation", s.Candidate, s.ConfirmProgress)
			}
			clk.Advance(time.Second)
			probeNow(t, g)
			if g.Current() != "b" || len(ev.all()) != 1 {
				t.Fatal("confirmed improvement not promoted once", g.Current(), ev.all())
			}
			assertSwitchEvent(t, ev, 0, "g", "a", "b", TypeSmart, "probe", "before_ms", "360", "after_ms", "20")
		})
	}
}

func TestSmartDependencyPreflightAndPreparedRace(t *testing.T) {
	child := newAuto(t, Options{Name: "child", Type: TypeSmart}, members(newFake("leaf")), realClock{}, nil, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	child.probe = func(ctx context.Context, _ outbound.Outbound) (time.Duration, error) {
		close(entered)
		select {
		case <-release:
			return time.Millisecond, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	child.Start(context.Background())
	<-entered
	preparing := make(chan struct{})
	parent := newAuto(t, Options{Type: TypeFallback, Probe: &ProbeOptions{URL: "http://probe.test/", Prepare: func(ctx context.Context, _ string) error { close(preparing); return child.WaitReady(ctx) }}}, members(newFake("route")), realClock{}, nil, nil)
	parent.probe = func(context.Context, outbound.Outbound) (time.Duration, error) { return time.Millisecond, nil }
	done := make(chan ProbeSample, 1)
	go func() { done <- parent.measuredProbe(context.Background(), 0) }()
	<-preparing
	// The newly-cold race must return before child readiness, not hold a
	// parent's HTTP capacity waiting for the same child's first round.
	prepared := context.WithValue(context.Background(), preparedProbeKey{}, true)
	if err := child.WaitReady(prepared); !errors.Is(err, errProbeDependencyUnready) {
		t.Fatal("prepared target waited for cold Smart", err)
	}
	if n := len(backgroundProbeSlots); n != 1 {
		t.Fatal("preflight held parent HTTP slot", n)
	}
	free()
	r := <-done
	if r.Err != nil || r.At.IsZero() || child.Current() != "leaf" {
		t.Fatal("preflight did not prepare full child bootstrap", r)
	}
}

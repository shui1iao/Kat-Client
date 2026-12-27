package group

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestDesktopLazyRefreshAndCorrelatedOutage(t *testing.T) {
	for _, kind := range []string{TypeURLTest, TypeFallback, TypeLoadBalance} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clk := newFakeClock()
				p := newFakeProbe(map[string]time.Duration{"a": time.Millisecond, "b": 2 * time.Millisecond})
				g := newAuto(t, Options{Type: kind, Probe: desktopProbe()}, members(newFake("a"), newFake("b")), clk, p, nil)
				g.Start(context.Background())
				defer g.Close()
				synctest.Wait()
				for range 2 {
					clk.Advance(g.cfg.interval)
					synctest.Wait()
				}
				if got := g.roundsRun.Load(); got != 1 {
					t.Errorf("startup plus two idle intervals ran %d rounds, want 1", got)
				}
				// Resume, then touch the group before the next periodic deadline.
				openSmartUDP(t, g).Close()
				synctest.Wait()
				clk.Advance(time.Second)
				openSmartUDP(t, g).Close()
				p.set("a", 0, true)
				p.set("b", 0, true)
				before := g.roundsRun.Load()
				clk.Advance(g.cfg.interval - time.Second)
				synctest.Wait()
				if got := g.roundsRun.Load(); got != before+1 || !g.st[0].probeOK || !g.st[0].lastProbeFailed {
					t.Fatal("touched tick lost or health overwritten", got)
				}
				for range 4 {
					clk.Advance(100 * time.Millisecond)
					openSmartUDP(t, g).Close()
					synctest.Wait()
				}
				if got := g.roundsRun.Load(); got != before+1 || before != 2 {
					t.Fatalf("4 ordinary calls after correlated outage: rounds=%d -> %d, want 3 -> 3", before+1, got)
				}
			})
		})
	}
}

func TestMixedPartialFailureDoesNotRefreshPool(t *testing.T) {
	for _, kind := range []string{TypeURLTest, TypeFallback, TypeLoadBalance} {
		t.Run(kind, func(t *testing.T) {
			clk := newFakeClock()
			g := newAuto(t, Options{Type: kind, Probe: desktopProbe()}, members(newFake("a"), newFake("b"), newFake("c")), clk, nil, nil)
			fail := errors.New("probe down")
			initial := clk.Now()
			g.RecordProbeRound([]ProbeSample{{Name: "a", At: initial}, {Name: "b", At: initial, Err: fail}, {Name: "c", At: initial}})
			clk.Advance(g.cfg.interval)
			g.RecordProbeRound([]ProbeSample{{Name: "a", At: clk.Now(), Err: fail}, {Name: "b", At: clk.Now(), Err: fail}})
			if !g.lastRound.Equal(initial) || !g.st[0].probeOK || g.st[1].probeOK || !g.st[1].probeAt.Equal(clk.Now()) {
				t.Fatal("partial outage must update individual health, not the pool deadline", g.lastRound.Sub(initial))
			}
		})
	}
}

func TestSmartColdFailureBoundsDemandRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		p := newFakeProbe(map[string]time.Duration{})
		p.set("a", 0, true)
		p.set("b", 0, true)
		g := newAuto(t, Options{Type: TypeSmart, Probe: desktopProbe()}, members(newFake("a"), newFake("b")), clk, p, nil)
		g.Start(context.Background())
		defer g.Close()
		synctest.Wait()
		for range 4 {
			clk.Advance(100 * time.Millisecond)
			if _, err := g.ListenPacket(context.Background()); !errors.Is(err, errProbeDependencyUnready) {
				t.Fatal("cold failure must not admit traffic", err)
			}
			synctest.Wait()
		}
		if n := g.roundsRun.Load(); n != 1 {
			t.Errorf("four cold callers retriggered full checks: %d rounds", n)
		}
		clk.Advance(firstRecoveryDelay - 400*time.Millisecond)
		synctest.Wait()
		if p.count("a") < 2 || p.count("b") < 2 {
			t.Fatal("directed recovery suppressed")
		}
		clk.Advance(12*time.Second - firstRecoveryDelay)
		synctest.Wait()
		if n := g.roundsRun.Load(); n != 2 {
			t.Errorf("startup retry suppressed or duplicated: %d", n)
		}
		p.set("a", time.Millisecond, false)
		// Let a directed check observe recovery, then wait out the existing
		// health hysteresis before asking a new full round to confirm it.
		clk.Advance(20 * time.Second)
		synctest.Wait()
		clk.Advance(10 * time.Second)
		synctest.Wait()
		clk.Advance(time.Millisecond)
		openSmartUDP(t, g)
		if g.Current() != "a" {
			t.Fatal("fresh demand never recovered")
		}
	})
}

func TestLBFullRefreshWithSupersededSample(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		p := newFakeProbe(map[string]time.Duration{"a": time.Millisecond, "b": 2 * time.Millisecond})
		g := newAuto(t, Options{Type: TypeLoadBalance, Probe: desktopProbe()}, members(newFake("a"), newFake("b")), clk, p, nil)
		g.Start(context.Background())
		defer g.Close()
		synctest.Wait()
		clk.Advance(time.Second)
		openSmartUDP(t, g).Close()
		p.set("a", 0, true)
		p.set("b", 0, true)
		p.block = make(chan struct{})
		clk.Advance(g.cfg.interval - time.Second)
		synctest.Wait()
		clk.Advance(time.Millisecond)
		g.realSuccess(0, "biz.test", 0, false)
		close(p.block)
		synctest.Wait()
		openSmartUDP(t, g).Close()
		synctest.Wait()
		if g.st[0].lastProbeFailed || !g.st[1].lastProbeFailed || g.roundsRun.Load() != 2 {
			t.Fatal("superseded sample replaced health or retriggered the full round", g.roundsRun.Load())
		}
	})
}

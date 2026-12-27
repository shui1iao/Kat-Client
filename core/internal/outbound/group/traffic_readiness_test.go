package group

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func TestDesktopSmartFirstBusinessTCPWaitsOnlyForFastReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lazy := true
		a, b := newFake("a"), newFake("b")
		g := newAuto(t, Options{Type: TypeSmart, Lazy: &lazy, Probe: &ProbeOptions{
			URL: "http://probe.test/", ClientHead: true,
		}}, members(a, b), realClock{}, nil, nil)
		fast, slow := make(chan struct{}), make(chan struct{})
		g.probe = func(ctx context.Context, m outbound.Outbound) (time.Duration, error) {
			release, lat := slow, 100*time.Millisecond
			if m.Name() == "b" {
				release, lat = fast, 40*time.Millisecond
			}
			select {
			case <-release:
				return lat, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		g.Start(context.Background())
		defer g.Close()
		startDial := func(ctx context.Context) <-chan string {
			result := make(chan string, 1)
			go func() {
				c, err := g.DialTCP(ctx, outbound.Addr{Host: "business.test", Port: 443})
				if err != nil {
					result <- err.Error()
					return
				}
				defer c.Close()
				result <- ownerOf(c)
			}()
			return result
		}
		business := startDial(context.Background())
		probe := startDial(WithProbeMeasurement(context.Background(), &ProbeMeasurement{}))
		manual := make(chan error, 1)
		go func() { manual <- g.WaitReady(context.Background()) }()
		synctest.Wait() // all three callers arrived while still cold
		if a.dialCount()+b.dialCount() != 0 || !isProbing(g) {
			t.Fatal("traffic admitted before any successful sample")
		}
		close(fast)
		synctest.Wait()
		select {
		case got := <-business:
			if got != "b" {
				t.Fatal("first business dial did not use the healthy member", got)
			}
		default:
			t.Fatal("first business dial still blocked on the slow member")
		}
		select {
		case got := <-probe:
			t.Fatal("probe got business-only early admission", got)
		case err := <-manual:
			t.Fatal("manual preparation got business-only early admission", err)
		default:
		}
		close(slow)
		synctest.Wait()
		if err := <-manual; err != nil {
			t.Fatal(err)
		}
		if got := <-probe; got != "b" || a.dialCount() != 0 || b.dialCount() != 2 || g.roundsRun.Load() != 1 {
			t.Fatal("cold callers did not share one full round", got, a.dialCount(), b.dialCount(), g.roundsRun.Load())
		}
		(<-b.peers).Close()
		(<-b.peers).Close()
	})
}

func TestWarmCorrelatedFailuresAdvanceRefreshWithoutChangingHealth(t *testing.T) {
	for _, kind := range []string{TypeURLTest, TypeFallback} {
		t.Run(kind, func(t *testing.T) {
			clk := newFakeClock()
			a, b := newFake("a"), newFake("b")
			p := newFakeProbe(map[string]time.Duration{"a": 10 * time.Millisecond, "b": 80 * time.Millisecond})
			g := newAuto(t, Options{Type: kind, Probe: &ProbeOptions{URL: "http://probe.test/", ClientHead: true}}, members(a, b), clk, p, nil)
			g.Start(context.Background())
			waitRounds(t, g, 1)
			business := func() {
				t.Helper()
				if got := dial(t, g, "business.test"); got != "a" {
					t.Fatal("changed selection on a shared probe outage", got)
				}
				(<-a.peers).Close()
				pc, err := g.ListenPacket(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				pc.Close()
			}
			clk.Advance(time.Second)
			business() // touch the lazy group before its periodic tick
			p.set("a", 0, true)
			p.set("b", 0, true)
			clk.Advance(g.cfg.interval - time.Second)
			waitRounds(t, g, 2)
			if !g.lastRound.Equal(clk.Now()) || !g.st[0].probeOK || !g.st[1].probeOK || !g.st[0].lastProbeFailed || !g.st[1].lastProbeFailed {
				t.Fatal("correlated failure lost health or left refresh overdue", g.lastRound)
			}
			for range 4 {
				clk.Advance(100 * time.Millisecond)
				business()
			}
			if isProbing(g) || g.roundsRun.Load() != 2 || p.count("a") != 2 || p.count("b") != 2 {
				t.Fatal("ordinary traffic started a new round", g.roundsRun.Load())
			}
			// The quiet period is not a blanket throttle on genuine failures.
			p.set("b", 80*time.Millisecond, false)
			for range g.cfg.maxFailed {
				g.realFailure(0, "business.test", false)
			}
			waitRounds(t, g, 3)
			if got := g.Current(); got != "b" {
				t.Fatal("passive failure verification did not fail over", got)
			}
		})
	}
}

func TestPartialRetainedFailuresDoNotDeferFullRefresh(t *testing.T) {
	for _, kind := range []string{TypeURLTest, TypeFallback} {
		clk := newFakeClock()
		g := newAuto(t, Options{Type: kind}, members(newFake("a"), newFake("b"), newFake("c")), clk, nil, nil)
		start := clk.Now()
		g.RecordProbeRound([]ProbeSample{{Name: "a", At: start}, {Name: "b", At: start}, {Name: "c", At: start}})
		clk.Advance(time.Second)
		failed := errors.New("shared outage")
		g.RecordProbeRound([]ProbeSample{{Name: "a", At: clk.Now(), Err: failed}, {Name: "b", At: clk.Now(), Err: failed}})
		if !g.lastRound.Equal(start) {
			t.Fatal(kind, "partial failures delayed full refresh")
		}
		clk.Advance(time.Second)
		end := clk.Now()
		g.RecordProbeRound([]ProbeSample{{Name: "a", At: end, Err: failed}, {Name: "b", At: end.Add(-time.Millisecond), Err: failed}, {Name: "c", At: end.Add(-2 * time.Millisecond), Err: failed}})
		if !g.lastRound.Equal(end) {
			t.Fatal(kind, "did not use the latest accepted time", g.lastRound)
		}
	}
}

package group

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func TestSmartStreamingAdmissionTimeoutIsIncomplete(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := backgroundProbeSlots
		backgroundProbeSlots = make(chan struct{}, 1)
		defer func() { backgroundProbeSlots = old }()
		admit := make(chan struct{})
		p := desktopProbe()
		p.Prepare = func(_ context.Context, name string) error {
			if name == "b" {
				<-admit
			}
			return nil
		}
		a, b := newFake("a"), newFake("b")
		probe := newFakeProbe(map[string]time.Duration{"a": 50 * time.Millisecond, "b": time.Millisecond})
		g := newAuto(t, Options{Type: TypeSmart, Probe: p, Priority: map[string]float64{"b": .01}, Smart: &SmartOptions{ExplorationRate: .05}}, members(a, b), realClock{}, probe, nil)
		g.random = func() float64 { return 0 }
		g.Start(context.Background())
		defer g.Close()
		synctest.Wait()
		if g.Current() != "a" {
			t.Fatal("streamed choice not usable")
		}
		manual := make(chan error, 1)
		go func() { manual <- g.WaitReady(context.Background()) }()
		backgroundProbeSlots <- struct{}{}
		close(admit)
		synctest.Wait()
		time.Sleep(16 * time.Second)
		synctest.Wait()
		<-backgroundProbeSlots
		if err := <-manual; !errors.Is(err, errProbeDependencyUnready) || g.completeRound || g.firstReadyClosed || probe.count("b") != 0 {
			t.Errorf("slot timeout released manual readiness: complete=%v err=%v b probes=%d", g.completeRound, err, probe.count("b"))
		}
		if got := dial(t, g, "fast.test"); got != "a" {
			t.Error("exploration chose unmeasured member", got)
		}
		if err := g.WaitReady(context.Background()); err != nil || !g.completeRound || probe.count("b") != 1 {
			t.Fatal("next complete round did not restore manual readiness", err, probe.count("b"))
		}
	})
}

func directedFailureGroup(t *testing.T) (*autoGroup, *fakeClock, *fakeProbe) {
	t.Helper()
	lazy := true
	clk := newFakeClock()
	p := newFakeProbe(map[string]time.Duration{})
	p.set("a", 0, true)
	g := newAuto(t, Options{Type: TypeSmart, Fixed: "a", Lazy: &lazy}, members(newFake("a"), newFake("b")), clk, p, nil)
	v2Round(g, clk, 50*ms_, 100*ms_)
	g.Start(context.Background())
	return g, clk, p
}

func TestSmartLateReplyWithdrawsOnlyItsSuspicion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, clk, _ := directedFailureGroup(t)
		defer g.Close()
		a := g.smartObserver(0, siteKey("one.test", 443, "tcp"), 0)
		b := g.smartObserver(0, siteKey("two.test", 443, "tcp"), 0)
		defer a.close()
		defer b.close()
		a.beforeWrite(1)
		b.beforeWrite(1)
		clk.Advance(4 * time.Second)
		if len(g.st[0].suspectHosts) != 2 {
			t.Fatal("missing soft timeouts")
		}
		a.afterRead(1, nil)
		b.afterRead(1, nil)
		clk.Advance(firstRecoveryDelay)
		synctest.Wait()
		if len(g.st[0].suspectHosts) != 0 || isDown(g) || g.Current() != "a" {
			t.Fatal("late replies left convictions on fixed member", g.st[0].suspectHosts, g.Current())
		}
	})
}

func TestSmartLateReplyKeepsNewerFailure(t *testing.T) {
	g, clk := v2Group(t, TypeSmart)
	v2Round(g, clk, 50*ms_, 100*ms_)
	key := siteKey("same.test", 443, "tcp")
	o := g.smartObserver(0, key, 0)
	defer o.close()
	o.beforeWrite(1)
	clk.Advance(3 * time.Second)
	failSite(g, "same.test") // same clock tick, newer observation
	failSite(g, "other.test")
	o.afterRead(1, nil)
	r := g.sites.get(key, clk.Now()).recs[0]
	if len(g.st[0].suspectHosts) != 2 || r.failAt.IsZero() || r.quality.failure != 1 {
		t.Fatal("late success erased newer evidence", len(g.st[0].suspectHosts), r.failAt, r.quality.failure)
	}
}

func TestSmartExpiredSuspicionStopsDirectedChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, clk, p := directedFailureGroup(t)
		defer g.Close()
		failSite(g, "one.test")
		for _, d := range []time.Duration{5, 15, 30, 60, 300} {
			clk.Advance(d * time.Second)
			synctest.Wait()
		}
		if g.st[0].recoveryStop != nil || g.st[0].recoveryStep != 0 || p.count("a") != 2 || isDown(g) {
			t.Fatal("healthy member still probing after suspicion expired", p.count("a"), g.st[0].recoveryStep)
		}
		failSite(g, "fresh.test")
		if g.st[0].recoveryDue.Sub(clk.Now()) != firstRecoveryDelay {
			t.Fatal("fresh suspicion inherited stale backoff")
		}
	})
}

func TestSmartCloseBetweenReadinessAndChoice(t *testing.T) {
	before := smartSiteSlots.Load()
	g, clk := v2Group(t, TypeSmart)
	v2Round(g, clk, 50*ms_, 100*ms_)
	if err := g.WaitReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Deterministic interleaving of DialTCP and a reload's Close.
	g.Close()
	defer g.sites.clear()
	c, err := g.smartDialTCP(context.Background(), outbound.Addr{Host: "after.test", Port: 443})
	if c != nil {
		c.Close()
	}
	g.Close()
	if err == nil || g.members[0].(*fakeOut).dialCount() != 0 || smartSiteSlots.Load() != before {
		t.Fatal("closed group dialed or leaked process quota", err, smartSiteSlots.Load()-before)
	}
}

func TestSmartExplorationReleaseAfterSiteLoss(t *testing.T) {
	for _, mode := range []string{"ttl", "evict"} {
		t.Run(mode, func(t *testing.T) {
			g, clk := v2Group(t, TypeSmart)
			v2Round(g, clk, 100*ms_, 101*ms_)
			g.cfg.exploration = .05
			g.random = func() float64 { return 0 }
			dst := outbound.Addr{Host: "old.test", Port: 443}
			c, err := g.DialTCP(context.Background(), dst)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			key, flight := g.exploring, g.siteFlightSeq
			if key == "" || ownerOf(c) != "b" {
				t.Fatal("no exploration")
			}
			if mode == "ttl" {
				clk.Advance(smartSiteTTL)
			} else {
				g.sites.cap = 1
				g.sites.ensure("other", clk.Now(), g.cur)
			}
			c.Close()
			if g.exploring != "" || dial(t, g, "next.test") != "b" {
				t.Fatal("lost cache entry stranded global exploration", g.exploring)
			}
			g.smartOrderLocked(key, clk.Now())
			g.releaseSiteFlight(key, flight)
			if g.exploring != key || g.sites.get(key, clk.Now()).flight == 0 {
				t.Fatal("old close released newer flight")
			}
		})
	}
}

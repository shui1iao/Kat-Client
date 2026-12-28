package group

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func desktopProbe() *ProbeOptions {
	return &ProbeOptions{URL: "http://probe.test/", ClientHead: true}
}

func TestSmartUDPRefillsLostPermits(t *testing.T) {
	clk := newFakeClock()
	ctx := context.Background()
	a, b, c, d := newFake("a"), newFake("b"), newFake("c"), newFake("d")
	entered, release := make(chan struct{}), make(chan struct{})
	fail := errors.New("associate failed")
	attempts := 0
	slow := &lazyOpenMember{a, func(context.Context) (outbound.PacketConn, error) {
		attempts++
		if attempts == 2 {
			close(entered)
			<-release
		}
		return nil, fail
	}}
	g := newAuto(t, Options{Type: TypeSmart, Fixed: "a", Probe: desktopProbe()}, members(slow, b, c, d), clk, nil, nil)
	b.lpErr, c.lpErr = fail, fail
	if _, err := g.ListenPacket(ctx); !errors.Is(err, fail) || d.lps != 0 {
		t.Fatal("must still cap real attempts at three", err, d.lps)
	}
	b.lpErr, c.lpErr = nil, nil
	clk.Advance(5 * time.Second)
	done := make(chan error, 1)
	go func() {
		pc, err := g.ListenPacket(ctx)
		if pc != nil {
			pc.Close()
		}
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("first request did not try the pin", err)
	}
	openSmartUDP(t, g) // B and C take the two trial permits while A is opening.
	openSmartUDP(t, g)
	close(release)
	if err := <-done; err != nil || d.lps != 1 || b.lps != 2 || c.lps != 2 || attempts != 2 {
		t.Fatalf("lost permits consumed retry budget: err=%v attempts=%d/%d/%d/%d", err, attempts, b.lps, c.lps, d.lps)
	}
}

func TestSmartUDPNestedDenialIsNotFailure(t *testing.T) {
	for _, kind := range []string{TypeSmart, TypeLoadBalance} {
		t.Run(kind, func(t *testing.T) {
			clk := newFakeClock()
			a, b := newFake("a"), newFake("b")
			child := newAuto(t, Options{Name: "child", Type: TypeSmart, Fixed: "a", Probe: desktopProbe()}, members(a), clk, nil, nil)
			parent := newAuto(t, Options{Type: kind, Fixed: "child", Probe: desktopProbe()}, members(child, b), clk, nil, nil)
			a.lpErr = errors.New("setup failed")
			if _, err := child.ListenPacket(context.Background()); !errors.Is(err, a.lpErr) {
				t.Fatal(err)
			}
			a.lpErr = nil
			send := func() {
				pc := openSmartUDP(t, parent)
				if _, err := pc.WriteTo([]byte("test"), outbound.Addr{Host: "biz.test", Port: 443}); err != nil {
					t.Fatal(err)
				}
				pc.Close()
			}
			clk.Advance(4 * time.Second)
			send() // child in backoff
			clk.Advance(time.Second)
			trial := openSmartUDP(t, child)
			for range 5 {
				send() // child trial is waiting for a reply
			}
			a.lastPC.in <- []byte("OK")
			if _, _, err := trial.ReadFrom(make([]byte, 8)); err != nil {
				t.Fatal(err)
			}
			send()
			owner := dial(t, parent, "biz.test")
			if owner == "a" {
				(<-a.peers).Close()
			} else {
				(<-b.peers).Close()
			}
			if owner != "a" || a.lps != 3 || b.lps != 6 || parent.st[0].udpRecovery.failures != 0 || parent.st[0].consec != 0 || parent.st[0].recovery.down {
				t.Fatalf("child permit poisoned parent: tcp=%s opens=%d/%d udp failures=%d consecutive=%d", owner, a.lps, b.lps, parent.st[0].udpRecovery.failures, parent.st[0].consec)
			}
		})
	}
}

func TestSmartUDPParentTrialDoesNotRenewOnBusyChild(t *testing.T) {
	clk := newFakeClock()
	a := newFake("a")
	child := newAuto(t, Options{Name: "child", Type: TypeSmart, Fixed: "a"}, members(a), clk, nil, nil)
	parent := newAuto(t, Options{Type: TypeSmart, Fixed: "child"}, members(child), clk, nil, nil)
	a.lpErr = errors.New("setup failed")
	if _, err := parent.ListenPacket(context.Background()); !errors.Is(err, a.lpErr) || parent.st[0].udpRecovery.failures != 1 {
		t.Fatal("real transport failure must count", err)
	}
	a.lpErr = nil
	clk.Advance(5 * time.Second)
	trial := openSmartUDP(t, child)
	expectUDPBackoff(t, parent)
	a.lastPC.in <- []byte("OK")
	if _, _, err := trial.ReadFrom(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	openSmartUDP(t, parent)
}

func TestSmartUDPPinBackoffCapAndFallback(t *testing.T) {
	clk := newFakeClock()
	a, b := newFake("a"), newFake("b")
	g := newAuto(t, Options{Type: TypeSmart, Fixed: "b", Probe: desktopProbe()}, members(a, b), clk, nil, nil)
	b.lpErr = errors.New("down")
	for _, sec := range []int{5, 15, 30, 60, 300, 300} {
		before := b.lps
		openSmartUDP(t, g)
		if b.lps != before+1 {
			t.Fatal("missed pin trial", sec)
		}
		clk.Advance(time.Duration(sec)*time.Second - time.Millisecond)
		openSmartUDP(t, g)
		if b.lps != before+1 {
			t.Fatal("early pin trial", sec)
		}
		clk.Advance(time.Millisecond)
	}
	b.lpErr = nil
	trial := openSmartUDP(t, g)
	openSmartUDP(t, g)
	b.lastPC.in <- []byte("OK")
	if _, _, err := trial.ReadFrom(make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	openSmartUDP(t, g)
	if a.lps != 13 || b.lps != 8 || g.Current() != "b" {
		t.Fatal("backup/pin selection", a.lps, b.lps, g.Current())
	}
}

func TestSmartStreamingAdmissionAndExploration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := newFake("a"), newFake("b")
		lazy := true
		g := newAuto(t, Options{Type: TypeSmart, Lazy: &lazy, Probe: desktopProbe(), Priority: map[string]float64{"a": .01}, Smart: &SmartOptions{ExplorationRate: .05}}, members(a, b), realClock{}, nil, nil)
		fast, slow := make(chan struct{}), make(chan struct{})
		g.random = func() float64 { return .01 }
		g.probe = func(ctx context.Context, m outbound.Outbound) (time.Duration, error) {
			wait := fast
			if m.Name() == "a" {
				wait = slow
			}
			select {
			case <-wait:
				return 40 * time.Millisecond, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		ctx := context.Background()
		g.Start(ctx)
		defer g.Close()
		business := make(chan string, 1)
		go func() {
			c, err := g.DialTCP(ctx, outbound.Addr{Host: "biz.test", Port: 443})
			if err != nil {
				business <- err.Error()
				return
			}
			defer c.Close()
			business <- ownerOf(c)
		}()
		synctest.Wait()
		close(fast)
		synctest.Wait()
		select {
		case got := <-business:
			if got != "b" {
				t.Error("first business chose untested member", got)
			}
		default:
			t.Error("business still waiting for slow member")
		}
		// Late callers arrive after the first success, not before it.
		manual, probe := make(chan error, 1), make(chan error, 1)
		go func() { manual <- g.WaitReady(ctx) }()
		go func() {
			c, err := g.DialTCP(WithProbeMeasurement(ctx, &ProbeMeasurement{}), outbound.Addr{Host: "probe.test", Port: 80})
			if c != nil {
				c.Close()
			}
			probe <- err
		}()
		synctest.Wait()
		if len(manual) != 0 || len(probe) != 0 {
			t.Errorf("late manual/probe escaped full readiness: %d/%d", len(manual), len(probe))
		}
		// Desktop background dependency preflight and its already-admitted
		// target must both retain the streaming policy (no HTTP slot wait).
		if err := g.WaitReady(context.WithValue(ctx, bgPrepKey{}, true)); err != nil {
			t.Fatal(err)
		}
		if err := g.awaitFirst(context.WithValue(ctx, preparedProbeKey{}, true)); err != nil {
			t.Fatal(err)
		}
		close(slow)
		synctest.Wait()
		if <-manual != nil || <-probe != nil || g.WaitReady(ctx) != nil || g.roundsRun.Load() != 1 || g.Current() != "a" {
			t.Fatal("complete round did not release waiters or pick the weighted winner")
		}
		for _, m := range []*fakeOut{a, b} {
			for len(m.peers) > 0 {
				(<-m.peers).Close()
			}
		}
	})
}

func TestSmartPartialManualOnlyAdmitsFastTraffic(t *testing.T) {
	clk := newFakeClock()
	g := newAuto(t, Options{Type: TypeSmart, Probe: desktopProbe()}, members(newFake("a"), newFake("b")), clk, nil, nil)
	g.RecordProbe("b", time.Millisecond, clk.Now(), nil)
	openSmartUDP(t, g)
	if err := g.WaitReady(context.Background()); !errors.Is(err, errProbeDependencyUnready) {
		t.Fatal("partial sample released full readiness", err)
	}
	clk.Advance(time.Second)
	g.RecordProbeRound([]ProbeSample{{Name: "a", At: clk.Now()}, {Name: "b", At: clk.Now()}})
	if err := g.WaitReady(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSmartUDPNestedBusyRefusalIsNotFailure(t *testing.T) {
	clk := newFakeClock()
	a := newFake("a")
	child := newAuto(t, Options{Name: "child", Type: TypeSmart, Fixed: "a"}, members(a), clk, nil, nil)
	lb := newAuto(t, Options{Name: "lb", Type: TypeLoadBalance}, members(child), clk, nil, nil)
	parent := newAuto(t, Options{Type: TypeSmart, Fixed: "lb"}, members(lb), clk, nil, nil)
	a.lpErr = errors.New("setup failed")
	if _, err := child.ListenPacket(context.Background()); !errors.Is(err, a.lpErr) {
		t.Fatal(err)
	}
	// The load balancer opens lazily, but refuses while nothing below it can
	// carry UDP, so that a parent may still try another member.
	_, err := parent.ListenPacket(context.Background())
	if !errors.Is(err, outbound.ErrNoMember) || parent.st[0].udpRecovery.failures != 0 || lb.st[0].consec != 0 {
		t.Fatal("lazy denial became transport failure", err, parent.st[0].udpRecovery.failures, lb.st[0].consec)
	}
	// A second branch with an actual failed setup must not be masked.
	b := newFake("b")
	b.lpErr = errors.New("real setup failure")
	mixed := newAuto(t, Options{Name: "mixed", Type: TypeFallback}, members(child, b), clk, nil, nil)
	outer := newAuto(t, Options{Type: TypeSmart, Fixed: "mixed"}, members(mixed), clk, nil, nil)
	if _, err := outer.ListenPacket(context.Background()); !errors.Is(err, b.lpErr) || outer.st[0].udpRecovery.failures != 1 {
		t.Fatal("busy branch masked real setup failure", err)
	}
}

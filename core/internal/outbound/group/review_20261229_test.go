package group

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLBPassivelyDownMemberRecoversWithoutAnotherTrigger(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	clk := newFakeClock()
	p := newFakeProbe(map[string]time.Duration{"a": 50 * ms_, "b": 60 * ms_})
	g := newAuto(t, Options{Type: TypeLoadBalance, Strategy: StrategyRoundRobin}, members(a, b), clk, p, nil)
	g.Start(context.Background())
	probeNow(t, g)
	clk.Advance(time.Second)
	for i := 0; i < g.cfg.maxFailed; i++ {
		g.realFailure(0, "", false)
	}
	down := func() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.st[0].recovery.down }
	if !down() {
		t.Fatal("member not down after repeated failures")
	}
	// The directed checks finish in their own goroutines; step slowly and stay
	// far below the regular probe interval.
	for i := 0; i < 60 && down(); i++ {
		clk.Advance(time.Second)
		time.Sleep(3 * time.Millisecond)
	}
	if down() {
		t.Fatal("a member answering every probe stayed down")
	}
}

func TestURLTestDirectedRecoveryReleasesFirstWaiters(t *testing.T) {
	g := newAuto(t, Options{Type: TypeURLTest}, members(newFake("a"), newFake("b")), newFakeClock(), newFakeProbe(nil), nil)
	g.mu.Lock()
	ready := make(chan struct{})
	g.cold, g.fastReady = true, ready
	g.st[1].probed, g.st[1].probeOK = true, true
	g.urlTestReevalLocked(g.clk.Now(), triggerReselect)
	g.unlock()
	select {
	case <-ready:
	default:
		t.Fatal("selection made, first waiters still blocked")
	}
}

func TestDeviceWithoutRouteIsNotAMemberFailure(t *testing.T) {
	if isNetUnavailable(errors.New("timeout")) || isNetUnavailable(nil) {
		t.Fatal("ordinary failures must still count")
	}
}

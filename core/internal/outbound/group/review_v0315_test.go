package group

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

// One member can never be measured, so no round is complete. Traffic after the
// interval must not probe the whole pool on every request.
func TestIncompleteRoundsDoNotFollowEveryRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		p := newFakeProbe(map[string]time.Duration{"a": time.Millisecond, "b": time.Millisecond})
		g := newAuto(t, Options{Type: TypeFallback, Probe: desktopProbe()}, members(newFake("a"), newFake("b")), clk, p, nil)
		g.cfg.prepare = func(_ context.Context, name string) error {
			if name == "b" {
				return errProbeDependencyUnready
			}
			return nil
		}
		g.Start(context.Background())
		defer g.Close()
		synctest.Wait()
		clk.Advance(g.cfg.interval)
		openSmartUDP(t, g).Close()
		synctest.Wait()
		before := g.roundsRun.Load()
		for range 10 {
			clk.Advance(time.Second)
			openSmartUDP(t, g).Close()
			synctest.Wait()
		}
		if got := g.roundsRun.Load(); got != before {
			t.Fatalf("10 requests ran %d more rounds", got-before)
		}
		clk.Advance(incompleteRoundRetry)
		openSmartUDP(t, g).Close()
		synctest.Wait()
		if got := g.roundsRun.Load(); got <= before {
			t.Fatal("the incomplete round was never retried")
		}
	})
}

// Three nested children decline their own trials. That is not three failures:
// the healthy member ranked fourth must still be reached.
func TestDeclinedChildrenDoNotUseUpUDPAttempts(t *testing.T) {
	clk := newFakeClock()
	busy := []*fakeOut{newFake("a"), newFake("b"), newFake("c")}
	d := newFake("d")
	g := newAuto(t, Options{Type: TypeSmart}, members(busy[0], busy[1], busy[2], d), clk, nil, nil)
	var round []ProbeSample
	for i, name := range []string{"a", "b", "c", "d"} {
		round = append(round, ProbeSample{Name: name, Latency: time.Duration(i+1) * time.Millisecond, At: clk.Now()})
	}
	g.RecordProbeRound(round)
	for _, m := range busy {
		m.lpErr = errUDPTrialBusy
	}
	for range 3 {
		openSmartUDP(t, g).Close()
	}
	if d.lps != 3 {
		t.Fatal("fourth member reached", d.lps, "times")
	}
	for i := range busy {
		if g.st[i].udpRecovery.failures != 0 {
			t.Fatal("a declined trial counted as a failure")
		}
	}
	d.lpErr = errUDPTrialBusy
	if _, err := g.ListenPacket(context.Background()); !udpTrialBusyOnly(err) || !errors.Is(err, outbound.ErrNoMember) {
		t.Fatal("all busy must stay busy for the parent", err)
	}
}

func TestLazyDeclineReturnsTheParentLease(t *testing.T) {
	clk, a := newFakeClock(), newFake("a")
	g := newAuto(t, Options{Type: TypeSmart}, members(a), clk, nil, nil)
	g.RecordProbe("a", time.Millisecond, clk.Now(), nil)
	a.lpErr = errors.New("setup")
	if _, err := g.ListenPacket(context.Background()); err == nil {
		t.Fatal("expected a failure")
	}
	a.lpErr = nil
	clk.Advance(firstRecoveryDelay)
	pc := openSmartUDP(t, g).(*obsPacket)
	expectUDPBackoff(t, g)
	pc.PacketConn = declinePacket{pc.PacketConn}
	if _, err := pc.WriteTo([]byte("x"), outbound.Addr{Host: "test.example", Port: 1}); !udpTrialBusyOnly(err) {
		t.Fatal(err)
	}
	pc = openSmartUDP(t, g).(*obsPacket)
	if _, err := pc.WriteTo([]byte("x"), outbound.Addr{Host: "test.example", Port: 1}); err != nil {
		t.Fatal(err)
	}
	pc.PacketConn = declinePacket{pc.PacketConn}
	_, _ = pc.WriteTo([]byte("y"), outbound.Addr{Host: "other.example", Port: 1})
	expectUDPBackoff(t, g) // the first datagram still awaits its reply
}

type declinePacket struct{ outbound.PacketConn }

func (declinePacket) WriteTo([]byte, outbound.Addr) (int, error) { return 0, errUDPTrialBusy }

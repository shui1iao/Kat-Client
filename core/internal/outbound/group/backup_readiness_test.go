package group

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func TestLBPinBetweenReservationAndFirstWrite(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	g := newAuto(t, Options{Type: TypeLoadBalance, Strategy: StrategyRoundRobin}, members(a, b), newFakeClock(), nil, nil)
	p := openSmartUDP(t, g).(*lbPacket)
	dst := outbound.Addr{Host: "reserved.test", Port: 443}
	if p.MemberFor(dst) != "a" || g.SetFixed("a") != nil {
		t.Fatal("could not fix the reserved member")
	}
	a.lpErr = errUDPTrialBusy
	for i := 1; i <= 2; i++ {
		if _, err := p.WriteTo([]byte("q"), dst); err != nil || p.WriteMember() != "b" {
			t.Fatalf("packet %d: got %q instead of backup: %v", i, p.WriteMember(), err)
		}
		a.lpErr = nil
	}
}

func TestLBFixedIneligiblePinsUDPBackup(t *testing.T) {
	for _, mode := range []string{"tcp_only", "full"} {
		t.Run(mode, func(t *testing.T) {
			a, b, c := newFake("a"), newFake("b"), newFake("c")
			ms := members(b, c)
			if mode == "full" {
				for len(ms) < lbMaxSubs {
					ms = append(ms, newFake(fmt.Sprint(len(ms))))
				}
			} else {
				a.udp = false
			}
			g := newAuto(t, Options{Type: TypeLoadBalance, Strategy: StrategyRoundRobin}, append(ms, a), newFakeClock(), nil, nil)
			p := openSmartUDP(t, g).(*lbPacket)
			write := func(host, want string) {
				t.Helper()
				if _, err := p.WriteTo([]byte("q"), outbound.Addr{Host: host, Port: 443}); err != nil || p.WriteMember() != want {
					t.Fatalf("write via %s, want %s: %v", p.WriteMember(), want, err)
				}
			}
			reserved := outbound.Addr{Host: "reserved.test", Port: 443}
			if mode == "full" {
				if g.SetFixed("a") != nil || p.MemberFor(reserved) != "a" || g.SetFixed("") != nil {
					t.Fatal("could not reserve an unopened fixed route")
				}
				for i, m := range ms {
					write(fmt.Sprintf("%d.test", i), m.Name())
				}
			}
			if err := g.SetFixed("a"); err != nil {
				t.Fatal(err)
			}
			dst := outbound.Addr{Host: "game.test", Port: 443}
			write(dst.Host, "b")
			if got := p.MemberFor(dst); got != "b" {
				t.Errorf("MemberFor moved active backup to %s", got)
			}
			write(dst.Host, "b")
			if g.Current() != "a" || a.lps != 0 || b.lps != 1 {
				t.Fatal("fixed TCP preference changed or unexpected UDP opens")
			}
			if mode == "full" {
				if p.MemberFor(reserved) == "a" {
					t.Fatal("old reservation can bypass the UDP sub-session limit")
				}
				p.dropSub(p.sub(lbMaxSubs - 1))
				write("new.test", "a") // capacity restored, old session is still pinned
				write(dst.Host, "b")
			} else {
				write("new.test", "c")
			}
			if err := g.SetFixed("c"); err != nil {
				t.Fatal(err)
			}
			write(dst.Host, "c")
		})
	}
}

func TestSmartStreamedRoundKeepsNewerFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newAuto(t, Options{Type: TypeSmart, Probe: desktopProbe()}, members(newFake("a"), newFake("b")), newFakeClock(), nil, nil)
		g.probe = func(_ context.Context, m outbound.Outbound) (time.Duration, error) {
			if m.Name() == "a" {
				g.realFailure(0, "", false)
			}
			return time.Millisecond, nil
		}
		g.Start(context.Background())
		defer g.Close()
		synctest.Wait()
		if !g.completeRound || !g.firstReadyClosed || g.Current() != "b" || !g.st[0].recovery.down || g.st[0].probed {
			t.Fatalf("complete=%v current=%q down=%v probed=%v", g.completeRound, g.Current(), g.st[0].recovery.down, g.st[0].probed)
		}
	})
}

func TestSmartFullRetryWithNewerTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		admitB := false
		p := desktopProbe()
		p.Prepare = func(_ context.Context, name string) error {
			if name == "b" && !admitB {
				return errProbeDependencyUnready
			}
			return nil
		}
		g := newAuto(t, Options{Type: TypeSmart, Probe: p}, members(newFake("a"), newFake("b")), clk, nil, nil)
		first := clk.Now()
		g.probe = func(_ context.Context, m outbound.Outbound) (time.Duration, error) {
			if m.Name() == "a" && clk.Now().After(first) {
				// Traffic advances the epoch after each probe has started, even
				// when the clock does not advance before the probe returns.
				o := g.smartObserver(0, siteKey("game.test", 443, "tcp"), 0)
				o.afterRead(1, nil)
				o.close()
				return 0, errors.New("superseded failure")
			}
			return time.Millisecond, nil
		}
		g.Start(context.Background())
		defer g.Close()
		synctest.Wait()
		if g.completeRound || g.Current() != "a" {
			t.Fatal("expected fast traffic only")
		}
		clk.Advance(time.Second)
		if err := g.WaitReady(context.Background()); !errors.Is(err, errProbeDependencyUnready) || g.completeRound || g.firstReadyClosed {
			t.Fatal("traffic filled in a missing measurement", err)
		}
		synctest.Wait()
		admitB = true
		clk.Advance(time.Second)
		err := g.WaitReady(context.Background())
		synctest.Wait()
		if err != nil || !g.completeRound || !g.firstReadyClosed || !g.hasRound || !g.lastRound.Equal(clk.Now()) {
			t.Fatalf("full retry did not release readiness: complete=%v err=%v", g.completeRound, err)
		}
		a := &g.st[0]
		if !a.probeOK || a.recovery.down || a.probeAt != first || a.healthAt != clk.Now() || !g.st[1].probeOK {
			t.Fatal("old probe replaced real traffic or fresh sibling was not applied")
		}
	})
}

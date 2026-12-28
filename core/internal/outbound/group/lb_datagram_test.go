package group

import (
	"context"
	"errors"
	"testing"

	"github.com/shui1iao/Kat/internal/outbound"
)

func busyFixedLB(t *testing.T, backups ...outbound.Outbound) *autoGroup {
	t.Helper()
	clk := newFakeClock()
	leaf := newFake("leaf")
	a := newAuto(t, Options{Name: "a", Type: TypeSmart, Fixed: "leaf"}, members(leaf), clk, nil, nil)
	leaf.lpErr = errors.New("UDP setup failed")
	if _, err := a.ListenPacket(context.Background()); !errors.Is(err, leaf.lpErr) {
		t.Fatal(err)
	}
	leaf.lpErr = nil
	return newAuto(t, Options{Name: "inner", Type: TypeLoadBalance, Strategy: StrategyRoundRobin, Fixed: "a"}, append(members(a), backups...), clk, nil, nil)
}

func TestLBFixedBusyPinsBackupUntilDropOrSwitch(t *testing.T) {
	b, c := newFake("b"), newFake("c")
	g := busyFixedLB(t, b, c)
	p := openSmartUDP(t, g).(*lbPacket)
	dst := outbound.Addr{Host: "play.example", Port: 443}
	write := func(want string) {
		t.Helper()
		if _, err := p.WriteTo([]byte("q"), dst); err != nil || p.WriteMember() != want {
			t.Fatalf("write via %s, want %s: %v", p.WriteMember(), want, err)
		}
	}
	write("b")
	write("b")
	if p.MemberFor(dst) != "b" || g.Current() != "a" || g.st[0].consec != 0 {
		t.Fatal("temporary UDP route changed group health or fixed preference")
	}
	p.dropSub(p.sub(1))
	write("c")
	if err := g.SetFixed("b"); err != nil {
		t.Fatal(err)
	}
	write("b")
	if b.lps != 2 || c.lps != 1 {
		t.Fatal("unexpected UDP opens", b.lps, c.lps)
	}
}

func TestLBNestedIndependentDatagramBudgets(t *testing.T) {
	b := newFake("b")
	inner := busyFixedLB(t, b)
	outer := newAuto(t, Options{Type: TypeLoadBalance}, members(inner), newFakeClock(), nil, nil)
	p := openSmartUDP(t, outer)
	// Distinct keys require fresh choices even after the first key is pinned.
	for i, host := range []string{"one.test", "two.test", "three.test", "four.test"} {
		if _, err := p.WriteTo([]byte("q"), outbound.Addr{Host: host, Port: 443}); err != nil {
			t.Fatalf("independent datagram %d lost retry: %v", i+1, err)
		}
	}
	if b.lps != 1 || b.lastPC.sent != 4 {
		t.Fatal("working child session was replaced")
	}
}

func TestLBNestedOneDatagramStillSharesBudget(t *testing.T) {
	// The outer retry to the nested Smart/LB consumes one of two retries;
	// there is only one left for the inner LB, even through the observer.
	x, a, b, c := newFake("x"), newFake("a"), newFake("b"), newFake("c")
	x.lpErr, a.lpErr, b.lpErr = errors.New("x"), errors.New("a"), errors.New("b")
	clk := newFakeClock()
	inner := newAuto(t, Options{Name: "inner", Type: TypeLoadBalance, Strategy: StrategyRoundRobin, Fixed: "a"}, members(a, b, c), clk, nil, nil)
	smart := newAuto(t, Options{Name: "smart", Type: TypeSmart, Fixed: "inner"}, members(inner), clk, nil, nil)
	outer := newAuto(t, Options{Type: TypeLoadBalance, Fixed: "x"}, members(x, smart), clk, nil, nil)
	p := openSmartUDP(t, outer)
	_, err := p.WriteTo([]byte("q"), outbound.Addr{Host: "first.test", Port: 443})
	if !errors.Is(err, b.lpErr) || x.lps != 1 || a.lps != 1 || b.lps != 1 || c.lps != 0 {
		t.Fatal("same datagram amplified attempts", err, x.lps, a.lps, b.lps, c.lps)
	}
}

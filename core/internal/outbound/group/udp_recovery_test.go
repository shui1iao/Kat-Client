package group

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func openSmartUDP(t *testing.T, g *autoGroup) outbound.PacketConn {
	t.Helper()
	pc, err := g.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc
}

func expectUDPBackoff(t *testing.T, g *autoGroup) {
	t.Helper()
	if pc, err := g.ListenPacket(context.Background()); pc != nil || !errors.Is(err, outbound.ErrNoMember) {
		t.Fatalf("expected no eligible UDP member, got %v, %v", pc, err)
	}
}

func TestSmartUDPSingleMemberRecoversOnlyOnReply(t *testing.T) {
	clk, a := newFakeClock(), newFake("a")
	g := newAuto(t, Options{Type: TypeSmart}, members(a), clk, nil, nil)
	g.RecordProbe("a", time.Millisecond, clk.Now(), nil)
	fail := errors.New("temporary UDP associate failure")
	a.lpErr = fail
	if _, err := g.ListenPacket(context.Background()); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	a.lpErr = nil
	clk.Advance(4 * time.Second)
	g.RecordProbe("a", time.Millisecond, clk.Now(), nil)
	expectUDPBackoff(t, g)
	if a.lps != 1 || !g.UDP() || g.Current() != "a" {
		t.Fatal("HTTP revived UDP or UDP changed TCP eligibility")
	}
	clk.Advance(time.Second)
	pc := openSmartUDP(t, g)
	if _, err := pc.WriteTo([]byte("request"), outbound.Addr{Host: "test.example", Port: 443}); err != nil {
		t.Fatal(err)
	}
	expectUDPBackoff(t, g) // neither setup nor successful send proves recovery
	a.lastPC.in <- []byte("reply")
	if n, _, err := pc.ReadFrom(make([]byte, 16)); err != nil || n != 5 {
		t.Fatal(n, err)
	}
	openSmartUDP(t, g) // no second session or second reply needed to reopen
	if a.lps != 3 || clk.pending() != 0 {
		t.Fatal("unexpected setup count or background recovery timer", a.lps, clk.pending())
	}
}

func TestSmartUDPUnansweredTrialExpiresAndLateResultsAreIgnored(t *testing.T) {
	clk, a := newFakeClock(), newFake("a")
	g := newAuto(t, Options{Type: TypeSmart, Fixed: "a"}, members(a), clk, nil, nil)
	a.lpErr = errors.New("udp setup")
	for _, delay := range []time.Duration{5 * time.Second, 15 * time.Second} {
		if _, err := g.ListenPacket(context.Background()); !errors.Is(err, a.lpErr) {
			t.Fatal("missing real retry", err)
		}
		clk.Advance(delay - time.Millisecond)
		expectUDPBackoff(t, g)
		clk.Advance(time.Millisecond)
	}
	a.lpErr = nil
	old := openSmartUDP(t, g)
	oldInner := a.lastPC
	clk.Advance(15 * time.Second) // an unanswered live association cannot monopolize UDP
	current := openSmartUDP(t, g)
	oldInner.in <- []byte("late")
	if _, _, err := old.ReadFrom(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	expectUDPBackoff(t, g) // old reply did not promote the newer trial
	a.lastPC.in <- []byte("ok")
	if _, _, err := current.ReadFrom(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	oldInner.Close()
	if _, _, err := old.ReadFrom(make([]byte, 8)); err == nil {
		t.Fatal("missing old transport failure")
	}
	openSmartUDP(t, g) // old transport error did not reopen the circuit either
	if a.lps != 5 {
		t.Fatal("unexpected setup count", a.lps)
	}
}

func TestSmartUDPHalfOpenSingleFlightAndCancellation(t *testing.T) {
	clk := newFakeClock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	a := newFake("a")
	attempts := 0
	m := &lazyOpenMember{a, func(ctx context.Context) (outbound.PacketConn, error) {
		attempts++
		switch attempts {
		case 1:
			return nil, errors.New("udp setup")
		case 2:
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return a.ListenPacket(ctx)
	}}
	o := Options{Type: TypeSmart, Fixed: "a"}
	g := newAuto(t, o, members(m), clk, nil, nil)
	if _, err := g.ListenPacket(ctx); err == nil {
		t.Fatal("expected setup failure")
	}
	clk.Advance(5 * time.Second)
	done := make(chan error, 1)
	go func() { _, err := g.ListenPacket(ctx); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("no half-open setup", err)
	}
	clk.Advance(time.Minute)
	expectUDPBackoff(t, g) // even a slow setup has exactly one owner
	next := newAuto(t, o, members(newFake("a")), clk, nil, nil)
	next.InheritLearning(g)
	openSmartUDP(t, next) // pending old-generation setup must not be inherited
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	clk.Advance(5 * time.Second)
	openSmartUDP(t, g) // cancellation released ownership without escalating backoff
	if attempts != 3 {
		t.Fatal("duplicate setups", attempts)
	}
}

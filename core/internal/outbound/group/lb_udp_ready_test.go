package group

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

// choiceOut stands for a group that can carry UDP, but not with every choice.
type choiceOut struct {
	*fakeOut
	ready bool
}

func (c *choiceOut) udpReady(*udpQuery) bool { return c.ready }

// As groups do, it refuses at once what its choice cannot carry.
func (c *choiceOut) ListenPacket(ctx context.Context) (outbound.PacketConn, error) {
	if !c.ready {
		return nil, noMember(c.name, "UDP")
	}
	return c.fakeOut.ListenPacket(ctx)
}

func TestLoadBalanceUDPFollowsNestedChoice(t *testing.T) {
	open := func(t *testing.T, ready ...bool) (*lbPacket, []*choiceOut) {
		var names []string
		var ms []outbound.Outbound
		var cs []*choiceOut
		for i, r := range ready {
			c := &choiceOut{newFake(string(rune('a' + i))), r}
			names, ms, cs = append(names, c.name), append(ms, c), append(cs, c)
		}
		g, err := newGroup(Options{Name: "lb", Type: TypeLoadBalance, Members: names, Strategy: StrategyRoundRobin, Probe: &ProbeOptions{URL: "http://127.0.0.1:9"}}, ms, nil, hooks{clk: newFakeClock()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { g.Close() })
		pc, err := g.ListenPacket(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		return pc.(*lbPacket), cs
	}
	one, two := outbound.Addr{Host: "one.com", Port: 53}, outbound.Addr{Host: "two.net", Port: 53}
	t.Run("open session serves new destinations", func(t *testing.T) {
		p, cs := open(t, true)
		for _, dst := range []outbound.Addr{one, two} {
			if _, err := p.WriteTo([]byte("x"), dst); err != nil {
				t.Fatal(dst.Host, err)
			}
			cs[0].ready = false // the nested group now selects a TCP node
		}
	})
	t.Run("reservation is checked again", func(t *testing.T) {
		p, cs := open(t, true, true)
		if p.MemberFor(one) != "a" {
			t.Fatal("precondition: a is reserved")
		}
		cs[0].ready = false
		if _, err := p.WriteTo([]byte("x"), one); err != nil || cs[0].lps != 0 || cs[1].lps != 1 {
			t.Fatal("must use the other member", err, cs[0].lps, cs[1].lps)
		}
	})
	t.Run("failed open falls back to an open session", func(t *testing.T) {
		p, cs := open(t, true, true)
		if _, err := p.WriteTo([]byte("x"), one); err != nil || cs[0].lps != 1 {
			t.Fatal("precondition: a is open", err)
		}
		cs[0].ready, cs[1].lpErr = false, errors.New("setup")
		if _, err := p.WriteTo([]byte("x"), two); err != nil || cs[1].lps == 0 {
			t.Fatal("must reuse the open session after b failed", err, cs[1].lps)
		}
	})
	t.Run("member without a UDP choice is skipped", func(t *testing.T) {
		p, cs := open(t, false, true)
		for _, dst := range []outbound.Addr{one, two} {
			if _, err := p.WriteTo([]byte("x"), dst); err != nil {
				t.Fatal(err)
			}
		}
		if cs[0].lps != 0 {
			t.Fatal("opened a member that cannot carry UDP now")
		}
	})
}

// slowOut fails after a while, during which another member's choice changes.
type slowOut struct {
	*fakeOut
	during func()
}

func (s *slowOut) ListenPacket(ctx context.Context) (outbound.PacketConn, error) {
	s.during()
	return nil, errors.New("setup")
}

func TestUDPCandidatesFollowChoicesDuringSetup(t *testing.T) {
	b, c := &choiceOut{newFake("b"), false}, &choiceOut{newFake("c"), true}
	a := &slowOut{newFake("a"), func() { b.ready, c.ready = true, false }}
	g, err := newGroup(Options{Name: "f", Type: TypeFallback, Members: []string{"a", "b", "c"}, Probe: &ProbeOptions{URL: "http://127.0.0.1:9"}}, []outbound.Outbound{a, b, c}, nil, hooks{clk: newFakeClock()})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	pc, err := g.ListenPacket(context.Background())
	if err != nil || b.lps != 1 || c.lps != 0 {
		t.Fatal("must follow the current choices", err, b.lps, c.lps)
	}
	pc.Close()
}

func TestLoadBalanceRefusesUDPWhileParentCanChoose(t *testing.T) {
	g := testLB(t, StrategyRoundRobin, newFakeClock(), "a")
	g.members[0] = &choiceOut{g.members[0].(*fakeOut), false}
	if _, err := g.ListenPacket(context.Background()); !udpDeclinedOnly(err) {
		t.Fatal("must decline locally", err)
	}
}

// Only the fourth member works, so every wasted turn of the rotation loses the
// datagram: the attempts are fixed member, then the rotation in its order.
func TestLoadBalanceUDPRetriesKeepRotation(t *testing.T) {
	names := []string{"f", "a", "b", "c"}
	var ms []outbound.Outbound
	var fs []*fakeOut
	for _, n := range names {
		f := newFake(n)
		f.lpErr = errors.New("setup")
		ms, fs = append(ms, f), append(fs, f)
	}
	fs[2].lpErr = nil
	gr, err := newGroup(Options{Name: "lb", Type: TypeLoadBalance, Members: names, Fixed: "f", Strategy: StrategyRoundRobin, Probe: &ProbeOptions{URL: "http://127.0.0.1:9"}}, ms, nil, hooks{clk: newFakeClock()})
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	pc, err := gr.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, err := pc.WriteTo([]byte("x"), outbound.Addr{Host: "one.com", Port: 53}); err != nil || fs[0].lps+fs[1].lps != 2 || fs[3].lps != 0 {
		t.Fatal(err, fs[0].lps, fs[1].lps, fs[2].lps, fs[3].lps)
	}
}

// Being refused is demand too. A paused Smart whose only UDP member failed its
// last probe has to look again, or it never notices that the member recovered.
func TestRefusedUDPWakesPausedSmart(t *testing.T) {
	clk := newFakeClock()
	tcp, u := newFake("tcp"), newFake("u")
	tcp.udp = false
	smart := newAuto(t, Options{Type: TypeSmart}, members(tcp, u), clk, nil, nil)
	smart.RecordProbeRound([]ProbeSample{
		{Name: "tcp", Latency: time.Millisecond, At: clk.Now()},
		{Name: "u", Err: errors.New("down"), At: clk.Now()},
	})
	clk.Advance(time.Hour)
	at := clk.Now()
	smart.mu.Lock()
	last := smart.lastUse
	smart.mu.Unlock()
	if smart.udpReady(newUDPQuery()) {
		t.Fatal("precondition: no usable UDP member")
	}
	smart.mu.Lock()
	if smart.lastUse != last {
		t.Error("only looking must not keep an unused group awake")
	}
	smart.mu.Unlock()
	lb := testLB(t, StrategyRoundRobin, clk, "a")
	lb.members[0] = wrappedOut{smart}
	if _, err := lb.ListenPacket(context.Background()); !udpDeclinedOnly(err) {
		t.Fatal("must decline", err)
	}
	smart.mu.Lock()
	defer smart.mu.Unlock()
	if smart.lastUse.Before(at) {
		t.Fatal("the refused request did not count as use")
	}
}

// wrappedOut hides the group as the kernel's tracking wrapper does.
type wrappedOut struct{ outbound.Outbound }

func (w wrappedOut) Underlying() outbound.Outbound { return w.Outbound }

// An unrelated nested group must not be asked once the pinned member answers.
func TestUDPReadyStopsAtPinnedMember(t *testing.T) {
	asked := 0
	other := &askedOut{newFake("other"), &asked}
	g, err := newGroup(Options{Name: "lb", Type: TypeLoadBalance, Members: []string{"other", "b"}, Fixed: "b", Probe: &ProbeOptions{URL: "http://127.0.0.1:9"}}, []outbound.Outbound{other, newFake("b")}, nil, hooks{clk: newFakeClock()})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	pc, err := g.ListenPacket(context.Background())
	if err != nil || asked != 0 {
		t.Fatal(err, "asked", asked)
	}
	pc.Close()
}

type askedOut struct {
	*fakeOut
	asked *int
}

func (a *askedOut) udpReady(*udpQuery) bool { *a.asked++; return true }

// A group without any UDP member cannot be helped by probing it.
func TestRefusedUDPLeavesTCPOnlySmartAsleep(t *testing.T) {
	clk := newFakeClock()
	tcp := newFake("tcp")
	tcp.udp = false
	smart := newAuto(t, Options{Type: TypeSmart}, members(tcp), clk, nil, nil)
	smart.RecordProbeRound([]ProbeSample{{Name: "tcp", Latency: time.Millisecond, At: clk.Now()}})
	lb := testLB(t, StrategyRoundRobin, clk, "a", "b")
	lb.members[0], lb.members[1] = wrappedOut{smart}, &choiceOut{newFake("b"), false}
	smart.mu.Lock()
	last := smart.lastUse
	smart.mu.Unlock()
	clk.Advance(time.Hour)
	if _, err := lb.ListenPacket(context.Background()); !udpDeclinedOnly(err) {
		t.Fatal("must decline", err)
	}
	smart.mu.Lock()
	defer smart.mu.Unlock()
	if smart.lastUse != last {
		t.Fatal("probing resumed for nothing")
	}
}

// A cold Smart whose only member waits for its UDP trial refuses at once: the
// first round cannot change that, and a parent needs the time.
func TestColdSmartWithBusyUDPTrialRefusesAtOnce(t *testing.T) {
	clk := newFakeClock()
	g := newAuto(t, Options{Type: TypeSmart}, members(newFake("a")), clk, nil, nil)
	g.st[0].udpRecovery.failures, g.st[0].udpRecovery.retryAt = 1, clk.Now().Add(time.Minute)
	if _, err := g.ListenPacket(context.Background()); !errors.Is(err, errProbeDependencyUnready) {
		t.Fatal("not started: the reason must stay visible", err)
	}
	g.started, g.ctx = true, context.Background()
	if _, err := g.ListenPacket(context.Background()); !errors.Is(err, outbound.ErrNoMember) || !udpDeclinedOnly(err) {
		t.Fatal(err)
	}
}

// A ready Smart that only its parent's record turns away has nothing to probe.
func TestRefusedUDPLeavesReadySmartAsleep(t *testing.T) {
	clk := newFakeClock()
	inner := newAuto(t, Options{Name: "inner", Type: TypeSmart}, members(newFake("u")), clk, nil, nil)
	inner.RecordProbeRound([]ProbeSample{{Name: "u", Latency: time.Millisecond, At: clk.Now()}})
	outer := newAuto(t, Options{Name: "outer", Type: TypeSmart}, members(inner), clk, nil, nil)
	outer.RecordProbeRound([]ProbeSample{{Name: "inner", Err: errors.New("down"), At: clk.Now()}})
	lb := testLB(t, StrategyRoundRobin, clk, "a")
	lb.members[0] = wrappedOut{outer}
	clk.Advance(time.Hour)
	at := clk.Now()
	if _, err := lb.ListenPacket(context.Background()); !udpDeclinedOnly(err) {
		t.Fatal("must decline", err)
	}
	for _, g := range []*autoGroup{inner, outer} {
		g.mu.Lock()
		used := !g.lastUse.Before(at)
		g.mu.Unlock()
		if used != (g == outer) {
			t.Fatal(g.cfg.name, "used", used)
		}
	}
}

// Probing cannot change which member a Select points to.
func TestRefusedUDPLeavesSmartWithTCPChoiceAsleep(t *testing.T) {
	clk := newFakeClock()
	tcp := newFake("tcp")
	tcp.udp = false
	pick, err := newGroup(Options{Name: "pick", Type: TypeSelect, Members: []string{"tcp", "u"}}, []outbound.Outbound{tcp, newFake("u")}, nil, hooks{clk: clk})
	if err != nil {
		t.Fatal(err)
	}
	smart := newAuto(t, Options{Type: TypeSmart}, []outbound.Outbound{wrappedOut{pick}}, clk, nil, nil)
	smart.RecordProbeRound([]ProbeSample{{Name: pick.Name(), Latency: time.Millisecond, At: clk.Now()}})
	lb := testLB(t, StrategyRoundRobin, clk, "a")
	lb.members[0] = wrappedOut{smart}
	clk.Advance(time.Hour)
	at := clk.Now()
	if _, err := lb.ListenPacket(context.Background()); !udpDeclinedOnly(err) {
		t.Fatal("must decline", err)
	}
	smart.mu.Lock()
	defer smart.mu.Unlock()
	if !smart.lastUse.Before(at) {
		t.Fatal("probing resumed for nothing")
	}
}

// A group that was stopped says so, rather than that it lacks UDP. A parent
// that opens lazily passes it over without holding that against it.
func TestStoppedGroupKeepsItsReason(t *testing.T) {
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	for _, kind := range []string{TypeURLTest, TypeSmart} {
		g := newAuto(t, Options{Name: "child", Type: kind}, []outbound.Outbound{&choiceOut{newFake("a"), false}}, newFakeClock(), nil, nil)
		g.started, g.ctx = true, stopped
		if _, err := g.ListenPacket(context.Background()); !errors.Is(err, context.Canceled) {
			t.Fatal(kind, err)
		}
	}
	clk := newFakeClock()
	smart := newAuto(t, Options{Name: "child", Type: TypeSmart}, members(newFake("a")), clk, nil, nil)
	smart.started, smart.ctx = true, stopped
	lb := testLB(t, StrategyRoundRobin, clk, "x")
	lb.members[0] = wrappedOut{smart}
	if _, err := lb.ListenPacket(context.Background()); !udpDeclinedOnly(err) {
		t.Fatal("must decline at once", err)
	}
}

// Stopped groups cost no attempt: the fourth member is reached.
func TestStoppedGroupsDoNotUseUpUDPAttempts(t *testing.T) {
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	clk := newFakeClock()
	lb := testLB(t, StrategyRoundRobin, clk, "a", "b", "c", "d")
	d := lb.members[3].(*fakeOut)
	for i, kind := range []string{TypeSmart, TypeURLTest, TypeSmart} {
		g := newAuto(t, Options{Name: "child", Type: kind}, members(newFake("x")), clk, nil, nil)
		g.started, g.ctx = true, stopped
		lb.members[i] = wrappedOut{g}
	}
	pc, err := lb.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, err := pc.WriteTo([]byte("x"), outbound.Addr{Host: "one.com", Port: 53}); err != nil || d.lps != 1 {
		t.Fatal(err, d.lps)
	}
	for i := range 3 {
		if lb.st[i].consec != 0 {
			t.Fatal("a stopped group counted as a failure")
		}
	}
}

// 64 groups sharing one large group: its members are looked at once.
func BenchmarkUDPReadySharedGroup(b *testing.B) {
	clk := newFakeClock()
	auto := func(name, kind string, ms []outbound.Outbound) *autoGroup {
		var names []string
		for _, m := range ms {
			names = append(names, m.Name())
		}
		g, err := newGroup(Options{Name: name, Type: kind, Members: names, Probe: desktopProbe()}, ms, nil, hooks{clk: clk})
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { g.Close() })
		return g.(*autoGroup)
	}
	var leaves, subs []outbound.Outbound
	for i := range 512 {
		leaves = append(leaves, newFake(fmt.Sprint("n", i)))
	}
	shared := auto("t", TypeURLTest, leaves)
	var round []ProbeSample
	for i := range 64 {
		g := auto(fmt.Sprint("s", i), TypeLoadBalance, []outbound.Outbound{wrappedOut{shared}})
		subs = append(subs, wrappedOut{g})
		round = append(round, ProbeSample{Name: g.Name(), Err: errors.New("down"), At: clk.Now()})
	}
	smart := auto("smart", TypeSmart, subs)
	smart.RecordProbeRound(round)
	for b.Loop() {
		smart.udpReady(newUDPQuery())
	}
}

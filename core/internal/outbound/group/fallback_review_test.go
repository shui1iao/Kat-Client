package group

import (
	"context"
	"errors"
	"github.com/shui1iao/Kat/internal/outbound"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

var rv17groupDst = outbound.Addr{Host: "business.test", Port: 443}

type rv17groupResult struct {
	via string
	err error
}

// 在独立的 synctest bubble 内运行，每个测试拥有自己的虚拟时钟和截止时间。
func rv17groupRun(t *testing.T, fn func(*testing.T, context.Context)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		fn(t, ctx)
	})
}

func rv17groupNeed(t *testing.T, ok bool, reason string) {
	t.Helper()
	if !ok {
		t.Fatal("PRECOND " + reason)
	}
}

func rv17groupLeaf(t *testing.T, name string) *fakeOut {
	t.Helper()
	f := newFake(name)
	t.Cleanup(func() {
		for {
			select {
			case peer := <-f.peers:
				_ = peer.Close()
			default:
				return
			}
		}
	})
	return f
}

func rv17groupNew(t *testing.T, o Options, p *fakeProbe, ms ...outbound.Outbound) Group {
	t.Helper()
	if o.Name == "" {
		o.Name = "root"
	}
	o.Members = names(ms)
	if o.Type != TypeSelect && o.Probe == nil {
		o.Probe = desktopProbe()
	}
	if p == nil {
		lat := make(map[string]time.Duration, len(ms))
		for i, m := range ms {
			lat[m.Name()] = time.Duration(i+1) * 10 * time.Millisecond
		}
		p = newFakeProbe(lat)
	}
	g, err := newGroup(o, ms, nil, hooks{clk: realClock{}, probe: p.fn})
	if err != nil {
		t.Fatal("PRECOND newGroup", o.Name, err)
	}
	t.Cleanup(func() { _ = g.Close() })
	return g
}

func rv17groupAuto(t *testing.T, o Options, p *fakeProbe, ms ...outbound.Outbound) *autoGroup {
	t.Helper()
	g, ok := rv17groupNew(t, o, p, ms...).(*autoGroup)
	if !ok {
		t.Fatal("PRECOND expected automatic group", o.Name)
	}
	return g
}

func rv17groupDial(ctx context.Context, m outbound.Outbound) rv17groupResult {
	c, err := m.DialTCP(ctx, rv17groupDst)
	r := rv17groupResult{err: err}
	if c != nil {
		r.via = ownerOf(c)
		_ = c.Close()
	}
	return r
}

func rv17groupSent(f *fakeOut) (*fakePC, int) {
	f.mu.Lock()
	pc := f.lastPC
	f.mu.Unlock()
	if pc == nil {
		return nil, 0
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc, pc.sent
}

func rv17groupSend(ctx context.Context, m outbound.Outbound) (int, error) {
	pc, err := m.ListenPacket(ctx)
	if err != nil {
		return 0, err
	}
	defer pc.Close()
	if err := pc.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return 0, err
	}
	return pc.WriteTo([]byte("q"), rv17groupDst)
}

func TestNestedUDPDecline(t *testing.T) {
	rv17groupRun(t, func(t *testing.T, ctx context.Context) {
		tcp := rv17groupLeaf(t, "tcp")
		tcp.udp = false
		udp := rv17groupLeaf(t, "udp")
		b := rv17groupLeaf(t, "b")

		s := rv17groupNew(t, Options{
			Name: "selector", Type: TypeSelect, Selected: "tcp",
		}, nil, tcp, udp)
		lb := rv17groupAuto(t, Options{
			Name: "lb", Type: TypeLoadBalance,
			Strategy: StrategyRoundRobin,
		}, nil, s)
		g := rv17groupAuto(t, Options{
			Type: TypeSmart, Fixed: "lb",
		}, nil, lb, b)
		bootstrapSmartTrafficFixture(g)

		rv17groupNeed(t, s.Current() == "tcp" && s.UDP() &&
			lb.UDP() && g.Current() == "lb" && b.UDP(),
			"required Smart/LB/Select topology is unavailable")

		pc, err := s.ListenPacket(ctx)
		if pc != nil {
			_ = pc.Close()
		}
		rv17groupNeed(t, pc == nil && errors.Is(err, outbound.ErrNoMember),
			"selected TCP-only member did not decline UDP locally")

		n, err := rv17groupSend(ctx, b)
		rv17groupNeed(t, err == nil && n == 1,
			"backup cannot send a datagram")

		var sent [2]int
		var sizes [2]int
		var results [2]error
		for i := range 2 {
			old, oldSent := rv17groupSent(b)
			sizes[i], results[i] = rv17groupSend(ctx, g)
			synctest.Wait()
			current, count := rv17groupSent(b)
			if current == old {
				count -= oldSent
			}
			sent[i] = count
		}

		g.mu.Lock()
		failures := g.st[0].udpRecovery.failures
		g.mu.Unlock()

		if sent[1] != 1 || sizes[1] != 1 || results[1] != nil ||
			sent[0] > 1 || udp.lps != 0 || failures != 0 {
			t.Fatalf("backup sends=%v sizes=%v errors=%v unselectedUDPopens=%d parentFailures=%d",
				sent, sizes, results, udp.lps, failures)
		}
	})
}

func TestFallbackCorrelatedRefusal(t *testing.T) {
	rv17groupRun(t, func(t *testing.T, ctx context.Context) {
		fs := []*fakeOut{
			rv17groupLeaf(t, "a"), rv17groupLeaf(t, "b"),
			rv17groupLeaf(t, "c"), rv17groupLeaf(t, "d"),
		}
		lat := make(map[string]time.Duration)
		var ms []outbound.Outbound
		for _, f := range fs {
			f.typ = "socks5"
			lat[f.Name()] = 10 * time.Millisecond
			ms = append(ms, f)
		}

		p := newFakeProbe(lat)
		g := rv17groupAuto(t, Options{
			Type: TypeFallback, Probe: desktopProbe(),
		}, p, ms...)
		g.Start(ctx)
		defer g.Close()
		synctest.Wait()

		rv17groupNeed(t, g.roundsRun.Load() == 1 && g.Current() == "a",
			"initial fallback choice is not a")
		for i := range fs {
			rv17groupNeed(t, g.fallbackUpTest(i) && g.st[i].probeOK,
				"initial pool is not entirely healthy")
		}

		refusal := &net.OpError{
			Op: "dial", Net: "tcp",
			Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080},
			Err:  syscall.ECONNREFUSED,
		}
		for _, f := range fs[:3] {
			rv17groupNeed(t, serverRefused(f, refusal),
				"native refusal was not classified as a proxy-server refusal")
			f.setErr(refusal)
		}
		control := rv17groupDial(ctx, fs[3])
		rv17groupNeed(t, control.err == nil && control.via == "d",
			"fourth member is not independently reachable")
		beforeD := fs[3].dialCount()

		for _, f := range fs {
			p.set(f.Name(), 0, true)
		}
		probeFailure := errors.New("common probe target unavailable")
		var last rv17groupResult

		for round := range 10 {
			time.Sleep(time.Second)
			at := time.Now()
			var samples []ProbeSample
			for _, f := range fs {
				samples = append(samples, ProbeSample{
					Name: f.Name(), At: at, Err: probeFailure,
				})
			}
			g.RecordProbeRound(samples)
			synctest.Wait()

			if round == 0 {
				allMeasured := true
				for i := range fs {
					allMeasured = allMeasured && g.st[i].lastProbeFailed &&
						g.st[i].probeAt.Equal(at)
				}
				rv17groupNeed(t, allMeasured,
					"correlated failure round was not accepted")
			}

			last = rv17groupDial(ctx, g)
			synctest.Wait()
			if last.err == nil && last.via == "d" {
				return
			}
		}

		if fs[3].dialCount() == beforeD || last.err != nil {
			t.Fatalf("10 correlated outage rounds, business dials=%d/%d/%d/%d current=%q probeRounds=%d lastErr=%v",
				fs[0].dialCount(), fs[1].dialCount(), fs[2].dialCount(),
				fs[3].dialCount()-beforeD, g.Current(), g.roundsRun.Load(), last.err)
		}
	})
}

// Backups that refuse at their own server are skipped even though the current
// member failed in an ordinary, inconclusive way.
func TestFallbackSkipsRefusingBackups(t *testing.T) {
	rv17groupRun(t, func(t *testing.T, ctx context.Context) {
		members := make([]outbound.Outbound, 4)
		for i, name := range []string{"a", "b", "c", "d"} {
			f := rv17groupLeaf(t, name)
			f.typ = "socks5"
			switch name {
			case "a":
				f.setErr(errors.New("reset by peer"))
			case "b", "c":
				f.setErr(&net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}, Err: syscall.ECONNREFUSED})
			}
			members[i] = f
		}
		g := rv17groupAuto(t, Options{Type: TypeFallback}, nil, members...)
		_ = rv17groupDial(ctx, g)
		if r := rv17groupDial(ctx, g); r.err != nil || r.via != "d" {
			t.Fatalf("via=%q err=%v", r.via, r.err)
		}
	})
}

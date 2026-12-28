package group

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func TestDesktopURLTestPreparedDialKeepsFastAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := newFake("a"), newFake("b")
		child := newAuto(t, Options{Name: "child", Type: TypeURLTest, Probe: desktopProbe()}, members(a, b), realClock{}, nil, nil)
		slow := make(chan struct{})
		child.probe = func(ctx context.Context, m outbound.Outbound) (time.Duration, error) {
			if m == a {
				select {
				case <-slow:
				case <-ctx.Done():
					return 0, ctx.Err()
				}
			}
			return time.Millisecond, nil
		}
		ctx := context.Background()
		child.Start(ctx)
		defer child.Close()
		synctest.Wait()
		manual := make(chan error, 1)
		go func() { manual <- child.WaitReady(ctx) }()
		p := desktopProbe()
		p.Prepare = func(ctx context.Context, _ string) error { return child.WaitReady(ctx) }
		parent := newAuto(t, Options{Type: TypeFallback, Probe: p}, members(child), realClock{}, nil, nil)
		parent.probe = func(ctx context.Context, m outbound.Outbound) (time.Duration, error) {
			c, err := m.DialTCP(ctx, outbound.Addr{Host: "probe.test", Port: 80})
			if c != nil {
				c.Close()
			}
			return time.Millisecond, err
		}
		r := parent.measuredProbe(ctx, 0)
		synctest.Wait()
		if r.Started.IsZero() || r.Err != nil || r.At.IsZero() || a.dialCount() != 0 || b.dialCount() != 1 || len(manual) != 0 || child.completeRound {
			t.Fatalf("preflight/target mismatch: %+v a=%d b=%d manual=%d full=%v", r, a.dialCount(), b.dialCount(), len(manual), child.completeRound)
		}
		(<-b.peers).Close()
		close(slow)
		if err := <-manual; err != nil {
			t.Fatal(err)
		}
	})
}

func TestCallerDeadlineIsNotMemberFailure(t *testing.T) {
	for _, kind := range []string{TypeFallback, TypeURLTest, TypeLoadBalance, TypeSmart} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := newFake("a"), newFake("b")
				g := newAuto(t, Options{Type: kind, Fixed: "a"}, members(a, b), realClock{}, nil, nil)
				a.onDial = func(ctx context.Context, _ outbound.Addr) (net.Conn, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				dst := outbound.Addr{Host: "slow.test", Port: 443}
				_, err := g.DialTCP(ctx, dst)
				synctest.Wait()
				s := &g.st[0]
				if !errors.Is(err, context.DeadlineExceeded) || b.dialCount() != 0 || s.consec != 0 || len(s.failTimes) != 0 || len(s.suspectHosts) != 0 {
					t.Fatalf("caller deadline counted: err=%v backup=%d consec=%d failures=%d", err, b.dialCount(), s.consec, len(s.failTimes))
				}
				// A member's own timeout with a live caller remains a failure.
				a.onDial = nil
				a.setErr(context.DeadlineExceeded)
				if dial(t, g, dst.Host) != "b" || (s.consec == 0 && len(s.failTimes) == 0 && len(s.suspectHosts) == 0) {
					t.Fatal("member timeout lost attribution or failover")
				}
				(<-b.peers).Close()
			})
		})
	}
}

func TestPreviewDoesNotCommitRecovery(t *testing.T) {
	clk := newFakeClock()
	g := newAuto(t, Options{Type: TypeSmart, Fixed: "a"}, members(newFake("a")), clk, nil, nil)
	bootstrapSmartTrafficFixture(g)
	s := &g.st[0]
	s.recovery.observe(false, clk.Now())
	s.recovery.observe(true, clk.Now())
	clk.Advance(5 * time.Second)
	s.recovery.observe(true, clk.Now())
	s.real.failure = 1
	clk.Advance(5 * time.Second)
	before := s.recovery
	if got := PreviewMember(g); got != "a" || s.recovery != before {
		t.Fatalf("preview=%q changed down from %v to %v", got, before.down, s.recovery.down)
	}
	if !g.fallbackUpTest(0) || s.recovery.down || s.real.failure != 0 || !s.epoch.Equal(clk.Now()) {
		t.Fatal("actual Smart recovery lost its epoch reset")
	}
}

func TestSmartFixedSiteTrialOwnership(t *testing.T) {
	for _, scope := range []string{"group", "site"} {
		t.Run(scope, func(t *testing.T) {
			clk := newFakeClock()
			a, b := newFake("a"), newFake("b")
			g := newAuto(t, Options{Type: TypeSmart, Fixed: "a", Probe: desktopProbe(), Smart: &SmartOptions{Scope: scope}}, members(a, b), clk, nil, nil)
			dst := outbound.Addr{Host: "site.test", Port: 443}
			a.setErr(errors.New("site failed"))
			if dial(t, g, "Site.TEST.") != "b" {
				t.Fatal("no fixed failure fallback")
			}
			(<-b.peers).Close()
			a.setErr(nil)
			if dial(t, g, "other.test") != "a" || g.Current() != "a" {
				t.Fatal("site failure affected other hosts")
			}
			(<-a.peers).Close()
			r := g.sites.get(siteKey(dst.Host, dst.Port, "tcp"), clk.Now()).recs[0]
			clk.Advance(r.retryAt.Sub(clk.Now()) - time.Nanosecond)
			if dial(t, g, dst.Host) != "b" || a.dialCount() != 2 {
				t.Fatal("premature trial")
			}
			(<-b.peers).Close()
			clk.Advance(time.Nanosecond)
			entered := make(chan struct{}, 2)
			a.onDial = func(ctx context.Context, _ outbound.Addr) (net.Conn, error) {
				entered <- struct{}{}
				<-ctx.Done()
				return nil, ctx.Err()
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := g.DialTCP(ctx, dst); done <- err }()
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("no trial: %v", err)
			}
			// Even a real backup failure cannot start a second trial.
			b.setErr(errors.New("backup failed"))
			second, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			_, err := g.DialTCP(second, dst)
			cancel()
			if !errors.Is(<-done, context.Canceled) || err == nil || a.dialCount() != 3 || b.dialCount() != 3 || r.halfOpen || r.failures != 1 {
				t.Fatalf("trial overlapped or cancellation poisoned retry: a=%d b=%d err=%v", a.dialCount(), b.dialCount(), err)
			}
			a.onDial = nil
			c, err := g.DialTCP(context.Background(), dst)
			if err != nil || ownerOf(c) != "a" {
				t.Fatal("cancellation did not release the trial", err)
			}
			defer c.Close()
			peer := <-a.peers
			defer peer.Close()
			go peer.Write([]byte("ok"))
			if _, err := c.Read(make([]byte, 2)); err != nil || !r.failAt.IsZero() || dial(t, g, dst.Host) != "a" {
				t.Fatal("real reply did not restore the pin", err)
			}
			(<-a.peers).Close()
		})
	}
}

func TestSmartPinTrialDoesNotFollowBackup(t *testing.T) {
	clk := newFakeClock()
	a, b := newFake("a"), newFake("b")
	g := newAuto(t, Options{Type: TypeSmart, Fixed: "a"}, members(a, b), clk, nil, nil)
	dst := outbound.Addr{Host: "site.test", Port: 443}
	key := siteKey(dst.Host, dst.Port, "tcp")
	g.smartAttemptFailure(0, key, false)
	r := g.sites.get(key, clk.Now()).recs[0]
	clk.Advance(r.retryAt.Sub(clk.Now()))
	a.setErr(errors.New("trial failed"))
	backup, err := g.DialTCP(context.Background(), dst)
	if err != nil || ownerOf(backup) != "b" || r.failures != 2 {
		t.Fatal("failed trial did not fall back", err)
	}
	defer backup.Close()
	defer (<-b.peers).Close()
	// The unrelated backup stays open without any application traffic.
	clk.Advance(r.retryAt.Sub(clk.Now()))
	a.setErr(nil)
	if got := dial(t, g, dst.Host); got != "a" {
		t.Fatal("a finished trial was still owned by the backup", got)
	}
	(<-a.peers).Close()
}

func TestSmartOnlyPinCannotBypassSiteCooldown(t *testing.T) {
	clk, a := newFakeClock(), newFake("a")
	g := newAuto(t, Options{Type: TypeSmart, Fixed: "a"}, members(a), clk, nil, nil)
	dst := outbound.Addr{Host: "site.test", Port: 443}
	g.smartAttemptFailure(0, siteKey(dst.Host, dst.Port, "tcp"), false)
	checkBlocked := func(want int) {
		t.Helper()
		c, err := g.DialTCP(context.Background(), dst)
		if c != nil {
			c.Close()
		}
		if !errors.Is(err, outbound.ErrNoMember) || a.dialCount() != want {
			t.Fatalf("global retry bypassed site gate: err=%v dials=%d", err, a.dialCount())
		}
	}
	checkBlocked(0)
	clk.Advance(circuitBackoff(1))
	c, err := g.DialTCP(context.Background(), dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	defer (<-a.peers).Close()
	checkBlocked(1) // socket creation alone is not a site reply
}

func TestMixedUDPDeclinesAndReset(t *testing.T) {
	for _, kind := range []string{TypeFallback, TypeURLTest, TypeSmart, TypeLoadBalance} {
		t.Run(kind, func(t *testing.T) {
			clk := newFakeClock()
			a, b, c, d := newFake("a"), newFake("b"), newFake("c"), newFake("d")
			x, y, z := newFake("x"), newFake("y"), newFake("z")
			x.lpErr, y.lpErr, z.lpErr = outbound.ErrRejected, errUDPTrialBusy, errUDPTrialBusy
			a.lpErr, b.lpErr, c.lpErr = errors.New("a"), errors.New("b"), errors.New("c")
			inner := newAuto(t, Options{Name: "inner", Type: kind, Fixed: "x"}, members(x, a, y, z, b, c), clk, nil, nil)
			outer := newAuto(t, Options{Type: TypeLoadBalance, Fixed: "inner"}, members(inner, d), clk, nil, nil)
			pc := openSmartUDP(t, outer)
			dst := outbound.Addr{Host: "play.test", Port: 443}
			_, err := pc.WriteTo([]byte("one"), dst)
			if !errors.Is(err, c.lpErr) || a.lps != 1 || b.lps != 1 || c.lps != 1 || d.lps != 0 || inner.st[0].consec != 0 || inner.st[0].udpRecovery.failures != 0 {
				t.Fatalf("wrong first attempts %d/%d/%d/%d, err=%v", a.lps, b.lps, c.lps, d.lps, err)
			}
			clk.Advance(firstRecoveryDelay)
			c.lpErr = nil
			if _, err := pc.WriteTo([]byte("two"), dst); err != nil || c.lps != 2 || d.lps != 0 {
				t.Fatalf("next datagram lost fresh budget c=%d d=%d err=%v", c.lps, d.lps, err)
			}
		})
	}
}

func TestEagerUDPRetriesCarryIntoFirstLazyWrite(t *testing.T) {
	clk := newFakeClock()
	x, a, b, c := newFake("x"), newFake("a"), newFake("b"), newFake("c")
	x.lpErr, a.lpErr, b.lpErr = errors.New("x"), errors.New("a"), errors.New("b")
	inner := newAuto(t, Options{Name: "inner", Type: TypeURLTest, Fixed: "a"}, members(a, b, c), clk, nil, nil)
	mid := newAuto(t, Options{Name: "mid", Type: TypeLoadBalance, Fixed: "inner"}, members(inner), clk, nil, nil)
	outer := newAuto(t, Options{Type: TypeFallback, Fixed: "x"}, members(x, mid), clk, nil, nil)
	p := openSmartUDP(t, outer)
	dst := outbound.Addr{Host: "game.test", Port: 443}
	if _, err := p.WriteTo([]byte("q"), dst); !errors.Is(err, b.lpErr) || x.lps != 1 || a.lps != 1 || b.lps != 1 || c.lps != 0 {
		t.Fatal("first write bypassed setup attempts", err, x.lps, a.lps, b.lps, c.lps)
	}
	if _, err := p.WriteTo([]byte("q"), dst); err != nil || a.lps != 2 || b.lps != 2 || c.lps != 1 {
		t.Fatal("setup attempts leaked to next write", err, a.lps, b.lps, c.lps)
	}
}

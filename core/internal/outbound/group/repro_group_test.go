package group

import (
	"context"
	"errors"
	"github.com/shui1iao/Kat/internal/outbound"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestAuditPinSite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := newFake("a"), newFake("b")
		g := newAuto(t, Options{Type: TypeSmart, Fixed: "a", Probe: desktopProbe()}, members(a, b), realClock{}, nil, nil)
		dst := outbound.Addr{Host: "site.test", Port: 443}
		a.setErr(errors.New("site unavailable"))
		if owner := dial(t, g, dst.Host); owner != "b" {
			t.Fatal(owner)
		}
		(<-b.peers).Close()
		g.mu.Lock()
		entry := g.sites.get(siteKey(dst.Host, dst.Port, "tcp"), g.clk.Now())
		if entry == nil || entry.recs[0] == nil {
			g.mu.Unlock()
			t.Fatal("missing record")
		}
		remaining := entry.recs[0].retryAt.Sub(g.clk.Now())
		g.mu.Unlock()
		a.mu.Lock()
		a.onDial = func(ctx context.Context, _ outbound.Addr) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
		a.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		start := time.Now()
		c, e := g.DialTCP(ctx, dst)
		if c != nil {
			c.Close()
		}
		synctest.Wait()
		t.Logf("retry window=%s second request elapsed=%s a=%d b=%d error=%v", remaining, time.Since(start), a.dialCount(), b.dialCount(), e)
		if e != nil || a.dialCount() != 1 {
			t.Error("reopened the failed member before its site retry time")
		}
	})
}
func TestAuditMixedBudget(t *testing.T) {
	for _, kind := range []string{TypeSmart, TypeFallback, TypeURLTest} {
		t.Run(kind, func(t *testing.T) {
			clk := newFakeClock()
			a, b, c, d := newFake("a"), newFake("b"), newFake("c"), newFake("d")
			for _, m := range []*fakeOut{a, b, c} {
				m.lpErr = errors.New("unavailable")
			}
			inner := newAuto(t, Options{Name: "inner", Type: kind, Fixed: "a"}, members(a, b, c), clk, nil, nil)
			outer := newAuto(t, Options{Type: TypeLoadBalance, Fixed: "inner"}, members(inner, d), clk, nil, nil)
			p := openSmartUDP(t, outer)
			_, e := p.WriteTo([]byte("q"), outbound.Addr{Host: "game.test", Port: 443})
			t.Logf("member opens %d+%d+%d+%d err=%v", a.lps, b.lps, c.lps, d.lps, e)
			if a.lps+b.lps+c.lps+d.lps > 3 {
				t.Error("more than 3 opens")
			}
		})
	}
}

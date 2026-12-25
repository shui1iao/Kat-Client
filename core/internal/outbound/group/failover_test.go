package group

import (
	"context"
	"testing"
	"time"
)

func suspectGroup(t *testing.T, names ...string) (*autoGroup, *fakeClock, *fakeProbe) {
	t.Helper()
	c := newFakeClock()
	lat := map[string]time.Duration{}
	fs := members()
	for i, n := range names {
		lat[n] = time.Duration(i+1) * 50 * ms_
		fs = append(fs, newFake(n))
	}
	p := newFakeProbe(lat)
	lazy := true
	g := newAuto(t, Options{Type: TypeSmart, Lazy: &lazy}, fs, c, p, nil)
	g.Start(context.Background())
	probeNow(t, g)
	c.Advance(time.Minute)
	if g.Current() != "a" {
		t.Fatal("fixture did not select a", g.Current())
	}
	return g, c, p
}

func failSite(g *autoGroup, host string) {
	g.smartAttemptFailure(0, siteKey(host, 443, "tcp"), false)
}

// passTime advances in steps that let directed checks commit in between.
func passTime(t *testing.T, g *autoGroup, c *fakeClock, p *fakeProbe, d time.Duration) {
	t.Helper()
	for ; d > 0; d -= 500 * time.Millisecond {
		n := p.count("a")
		c.Advance(500 * time.Millisecond)
		time.Sleep(2 * time.Millisecond)
		if p.count("a") == n {
			continue
		}
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			g.mu.Lock()
			s := &g.st[0]
			committed := s.recovery.down || s.recoveryStop != nil || s.probeAt.Equal(c.Now())
			g.mu.Unlock()
			if committed {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("check did not commit")
			}
		}
	}
}

func isDown(g *autoGroup) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.st[0].recovery.down
}

// The outage of 2026-12-25: a dead server behind a relay that still accepts
// TCP, and a new site every twelve seconds. The third site used to be ignored
// while the first two expired, so the member was never convicted. The checks
// are placed so that only the replacement of the oldest site can convict.
func TestSmartContinuingSiteFailuresConvict(t *testing.T) {
	g, c, p := suspectGroup(t, "a", "b")
	p.set("a", 0, true)
	failSite(g, "one.example")
	passTime(t, g, c, p, 12*time.Second)
	failSite(g, "two.example")
	g.mu.Lock() // the check is still far away when the third site fails
	g.st[0].recoveryStop()
	g.st[0].recoveryStop, g.st[0].recoveryStep = nil, 2
	g.scheduleRecoveryLocked(0, c.Now())
	g.mu.Unlock()
	passTime(t, g, c, p, 12*time.Second)
	if isDown(g) {
		t.Fatal("convicted without a check")
	}
	failSite(g, "three.example") // 24s; the first site expires at 30s
	passTime(t, g, c, p, 4500*time.Millisecond)
	g.mu.Lock()
	g.st[0].recoveryStop()
	g.st[0].recoveryStop, g.st[0].recoveryStep = nil, 0
	g.scheduleRecoveryLocked(0, c.Now()) // commits at 33.5s
	g.mu.Unlock()
	passTime(t, g, c, p, 5*time.Second)
	if !isDown(g) || g.Current() != "b" {
		t.Fatal("two recent sites and a failed check did not convict", g.Current())
	}
}

// One site alone never convicts, however often it fails.
func TestSmartOneSiteNeverConvicts(t *testing.T) {
	g, c, p := suspectGroup(t, "a", "b")
	p.set("a", 0, true)
	for range 8 {
		failSite(g, "one.example")
		passTime(t, g, c, p, 8*time.Second)
	}
	if isDown(g) || g.Current() != "a" {
		t.Fatal("one site convicted the member")
	}
}

// A timer whose callback has already started keeps its place: the running
// check is the early one, and no second one is scheduled beside it.
func TestSmartUnstoppableTimerIsKept(t *testing.T) {
	g, c, p := suspectGroup(t, "a", "b")
	p.set("a", 0, true)
	failSite(g, "one.example")
	passTime(t, g, c, p, 5*time.Second)
	g.mu.Lock()
	stop, due, asked := g.st[0].recoveryStop, g.st[0].recoveryDue, 0
	g.st[0].recoveryStop = func() bool { asked++; return false }
	g.mu.Unlock()
	timers := c.pending()
	failSite(g, "two.example")
	g.mu.Lock()
	step, kept, same := g.st[0].recoveryStep, g.st[0].recoveryStop != nil, g.st[0].recoveryDue == due
	g.st[0].recoveryStop = stop
	g.mu.Unlock()
	if asked != 1 || step != 1 || !kept || !same || c.pending() != timers {
		t.Fatal("started timer was replaced", asked, step, kept, same, c.pending()-timers)
	}
}

func TestSmartSuspectsKeepLatestTwoSites(t *testing.T) {
	g, c, _ := suspectGroup(t, "a", "b")
	g.mu.Lock()
	defer g.mu.Unlock()
	base := c.Now()
	add := func(h string, at time.Duration) { g.addSuspectLocked(0, siteKey(h, 443, "tcp"), base.Add(at)) }
	add("one.example", 0)
	add("two.example", 12*time.Second)
	add("one.example", 13*time.Second) // a repeat only refreshes
	add("three.example", 24*time.Second)
	hosts := g.st[0].suspectHosts
	if len(hosts) != 2 || hosts["one.example"].IsZero() || hosts["three.example"].IsZero() {
		t.Fatal("not the two latest sites", hosts)
	}
	if n := g.suspectCountLocked(0, base.Add(43*time.Second+time.Nanosecond)); n != 1 {
		t.Fatal("expiry changed", n)
	}
}

// The second site brings a distant check forward to the first interval; it
// neither delays one that is due sooner nor repeats itself.
func TestSmartSecondSiteBringsCheckForward(t *testing.T) {
	g, c, p := suspectGroup(t, "a", "b")
	p.set("a", 0, true)
	due := func() time.Duration {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.st[0].recoveryStop == nil {
			return -1
		}
		return g.st[0].recoveryDue.Sub(c.Now())
	}
	failSite(g, "one.example")
	c.Advance(2 * time.Second)
	failSite(g, "two.example")
	if d := due(); d != 3*time.Second {
		t.Fatal("first check moved", d)
	}
	g, c, p = suspectGroup(t, "a", "b")
	p.set("a", 0, true)
	failSite(g, "one.example")
	passTime(t, g, c, p, 5*time.Second)
	if d := due(); d != 15*time.Second {
		t.Fatal("second interval", d)
	}
	failSite(g, "one.example")
	if d := due(); d != 15*time.Second {
		t.Fatal("the same site moved the check", d)
	}
	c.Advance(time.Second)
	failSite(g, "two.example")
	if d := due(); d != firstRecoveryDelay {
		t.Fatal("check not brought forward", d)
	}
	c.Advance(time.Second)
	n := p.count("a")
	failSite(g, "three.example")
	if d := due(); d != 4*time.Second || p.count("a") != n {
		t.Fatal("further sites postponed the check", d)
	}
}

// The brought forward check is a regular one: a member that answers it, or
// business traffic newer than it, is not convicted.
func TestSmartBroughtForwardCheckKeepsHealthyMember(t *testing.T) {
	g, c, p := suspectGroup(t, "a", "b")
	p.set("a", 0, true)
	failSite(g, "one.example")
	passTime(t, g, c, p, 5*time.Second)
	failSite(g, "two.example")
	p.set("a", 50*ms_, false)
	passTime(t, g, c, p, 6*time.Second)
	if isDown(g) || g.Current() != "a" || g.st[0].recoveryStep != 0 || g.st[0].recoveryStop != nil {
		t.Fatal("answering member demoted", g.Current(), g.st[0].recoveryStep)
	}
}

// Members already out of service keep their recovery pace.
func TestSmartDownMemberKeepsRecoveryPace(t *testing.T) {
	g, c, p := suspectGroup(t, "a", "b")
	p.set("a", 0, true)
	g.smartAttemptFailure(0, siteKey("one.example", 443, "tcp"), true)
	passTime(t, g, c, p, 5*time.Second)
	g.mu.Lock()
	for g.st[0].recoveryDue.Sub(c.Now()) <= firstRecoveryDelay { // a distant recovery probe
		g.st[0].recoveryStop()
		g.st[0].recoveryStop = nil
		g.st[0].recoveryStep++
		g.scheduleRecoveryLocked(0, c.Now())
	}
	due := g.st[0].recoveryDue
	g.addSuspectLocked(0, siteKey("one.example", 443, "tcp"), c.Now())
	g.addSuspectLocked(0, siteKey("two.example", 443, "tcp"), c.Now())
	defer g.mu.Unlock()
	if !g.st[0].recovery.down || g.st[0].recoveryStop == nil || g.st[0].recoveryDue != due {
		t.Fatal("recovery rescheduled")
	}
}

package group

import (
	"slices"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

// udpQuery is one question whether UDP can be carried right now. Subscriptions
// can share one child between many groups: every answer is found out once.
type udpQuery struct {
	ready  map[any]bool
	health map[*autoGroup]groupHealth
}
type groupHealth struct {
	alive bool
	at    time.Time
}

func newUDPQuery() *udpQuery {
	return &udpQuery{ready: map[any]bool{}, health: map[*autoGroup]groupHealth{}}
}

// UDP reports a capability of the configuration: some member can carry UDP. A
// load-balance child opens its sessions lazily, so a parent that relied on it
// alone would learn only from the first datagram that the member selected
// further down carries TCP only, and would lose every session that way.
func udpReady(m outbound.Outbound, q *udpQuery) bool {
	for in := m; in != nil; {
		if g, ok := in.(interface{ udpReady(*udpQuery) bool }); ok {
			return g.udpReady(q)
		}
		u, ok := in.(interface{ Underlying() outbound.Outbound }) // the kernel wraps members
		if !ok {
			break
		}
		in = u.Underlying()
	}
	return m.UDP()
}

func readyOnce(g any, seen map[any]bool, ask func() bool) bool {
	if ready, ok := seen[g]; ok {
		return ready
	}
	ready := ask()
	seen[g] = ready
	return ready
}

// nested returns the group behind a member, if it is one that tracks health.
func nested(m outbound.Outbound) *autoGroup {
	for m != nil {
		if g, ok := m.(*autoGroup); ok {
			return g
		}
		u, ok := m.(interface{ Underlying() outbound.Outbound })
		if !ok {
			return nil
		}
		m = u.Underlying()
	}
	return nil
}

// udpReady reports whether a session opened now could reach a UDP member. It
// stops at the first one, trying the pinned member before the others: asking
// nested groups for their health can walk a whole subscription.
func (g *autoGroup) udpReady(q *udpQuery) bool {
	return readyOnce(g, q.ready, func() bool {
		if g.cfg.kind == TypeURLTest && g.stopped() {
			return false // awaitFirst refuses
		}
		return g.membersReady(q, true)
	})
}

// membersReady looks for a member that carries UDP. Without admitted it leaves
// out whether a Smart is still starting: that has its own wait and its own error.
func (g *autoGroup) membersReady(q *udpQuery, admitted bool) bool {
	g.mu.Lock()
	pinned := g.cfg.fixedIndex
	if g.cfg.fixed == "" || pinned >= len(g.members) {
		pinned = -1
	}
	g.mu.Unlock()
	ready := func(i int) bool {
		return udpReady(g.members[i], q) && (g.cfg.kind != TypeSmart || g.smartUDPAdmits(i, admitted, q))
	}
	if pinned >= 0 && ready(pinned) {
		return true
	}
	for i := range g.members {
		if i != pinned && ready(i) {
			return true
		}
	}
	return false
}
func (g *selectGroup) udpReady(q *udpQuery) bool {
	return readyOnce(g, q.ready, func() bool { return udpReady(g.members[g.current()], q) })
}

// smartUDPAdmits reports whether smartListenPacket would try this member now,
// without taking a trial or counting as use. Health counts only once awaitFirst
// would let traffic pass, and nothing passes while it would refuse at once.
func (g *autoGroup) smartUDPAdmits(i int, admitted bool, q *udpQuery) bool {
	g.mu.Lock()
	defer g.unlock()
	now := g.clk.Now()
	if !g.st[i].udpRecovery.ready(now) {
		return false
	}
	if !admitted {
		return true
	}
	if g.cfg.fixed != "" || !g.cold && (g.completeRound || g.cfg.head) {
		return g.fallbackUpWithLocked(i, q)
	}
	return g.activeLocked() && (!g.cold || g.probing || !now.Before(g.coldRetryAt))
}

// demandUDP tells the Smart groups below that traffic was refused for want of a
// UDP member. That is demand: a paused group must probe again, or a member that
// recovered meanwhile stays refused. Groups that are ready themselves, turned
// away only by their parent's own record, have nothing to find out.
func (g *autoGroup) demandUDP(d *udpDemand) {
	if d.told[g] {
		return
	}
	d.told[g] = true
	if g.cfg.kind == TypeSmart && udpPath(g, d.path) {
		g.mu.Lock()
		g.useLocked(g.clk.Now())
		g.unlock()
	}
	for _, m := range g.members {
		if udpPath(m, d.path) && !udpReady(m, d.asked) {
			demandUDP(m, d)
		}
	}
}
func (g *selectGroup) demandUDP(d *udpDemand) { demandUDP(g.members[g.current()], d) }

// udpDemand is one refused request on its way down. Groups can be shared by
// many parents, so everything found out about one is kept for all of them.
type udpDemand struct {
	told, path map[any]bool
	asked      *udpQuery
}

func demandBelow(g *autoGroup, asked *udpQuery) {
	g.demandUDP(&udpDemand{map[any]bool{}, map[any]bool{}, asked})
}

func demandUDP(m outbound.Outbound, d *udpDemand) {
	for m != nil {
		if g, ok := m.(interface{ demandUDP(*udpDemand) }); ok {
			g.demandUDP(d)
			return
		}
		u, ok := m.(interface{ Underlying() outbound.Outbound }) // the kernel wraps members
		if !ok {
			return
		}
		m = u.Underlying()
	}
}

// udpPath reports whether the current choices lead to a UDP member at all,
// healthy or not. Without one, no probe can help.
func udpPath(m outbound.Outbound, seen map[any]bool) bool {
	for in := m; in != nil; {
		switch g := in.(type) {
		case *selectGroup:
			return readyOnce(g, seen, func() bool { return udpPath(g.members[g.current()], seen) })
		case *autoGroup:
			return readyOnce(g, seen, func() bool {
				return slices.ContainsFunc(g.members, func(m outbound.Outbound) bool { return udpPath(m, seen) })
			})
		}
		u, ok := in.(interface{ Underlying() outbound.Outbound })
		if !ok {
			break
		}
		in = u.Underlying()
	}
	return m.UDP()
}

// stopped reports a group without a first round that no longer runs.
func (g *autoGroup) stopped() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg.fixed == "" && !g.completeRound && (g.closed || g.started && g.ctx.Err() != nil)
}

// startsNow reports a first round that a caller would wait for. While a Smart
// refuses at once instead, awaitFirst names the reason.
func (g *autoGroup) startsNow() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	admitted := g.cfg.fixed != "" || !g.cold && (g.completeRound || g.cfg.head)
	return !admitted && g.activeLocked() &&
		(g.cfg.kind != TypeSmart || !g.cold || g.probing || !g.clk.Now().Before(g.coldRetryAt))
}

package group

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/shui1iao/Kat/internal/outbound"
)

// Load-balance group.
//
// Health: a member is healthy unless its last probe failed or it has had
// max_failed_times (default 5) consecutive real failures (dial error, or data
// written and nothing read before the connection ended). Reaching the limit
// triggers a probe round at once; a successful probe or connection brings the
// member back. Probing is lazy by default (only while the group is used,
// results older than probe.interval are refreshed); lazy: false probes every
// interval from Start. When no member is healthy, all members are used.
//
// Destination key: the registrable domain (eTLD+1, public suffix list) of a
// domain target, the domain itself when it has none, or the IP literal.
//
// Strategies:
//   - round-robin: the next healthy member for every new connection (UDP:
//     for every new destination key of a session);
//   - consistent-hashing: rendezvous hashing of the destination key over the
//     healthy member names. A key always maps to the same member while the
//     member set and health are unchanged; removing (or losing the health of)
//     a member only moves the keys that mapped to it;
//   - sticky-sessions: source IP + destination key stays on one member for
//     sticky_ttl (default 10m, counted from the assignment); the first member
//     is chosen at random among the healthy ones; an unhealthy member is
//     replaced at once.
//
// A dial failure tries the next candidate (at most 3 members), as the other
// automatic groups do. UDP sessions dispatch datagrams per destination key:
// each key is pinned to one member for the session's life; the member
// sessions are opened on first use.
const (
	lbStickyCap   = 4096 // sticky-session entries per group
	lbRouteCap    = 1024 // destination keys remembered per UDP session
	lbMaxSubs     = 32   // member sessions per UDP session
	lbOpenTimeout = 15 * time.Second
	lbReadQueue   = 64
)

type stickyEntry struct {
	member  string
	expires time.Time
}

type lbState struct {
	rr         uint64
	fixedEpoch uint64 // non-zero; changing the preference invalidates temporary backup pins
	sticky     map[string]stickyEntry
}

func newLBState() *lbState { return &lbState{fixedEpoch: 1, sticky: map[string]stickyEntry{}} }

// DestinationKey returns the load-balance key of a destination host.
func DestinationKey(host string) string {
	if _, e := netip.ParseAddr(host); e == nil {
		return host
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if k, e := publicsuffix.EffectiveTLDPlusOne(h); e == nil {
		return k
	}
	return h
}

func hrwScore(key, member string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(key))
	h.Write([]byte{0})
	h.Write([]byte(member))
	x := h.Sum64()
	// splitmix64 finalizer: FNV alone is weak in the high bits.
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

// lbUpLocked: healthy (see the package comment above).
func (g *autoGroup) lbUpLocked(i int) bool {
	return g.fallbackUpLocked(i)
}

func (g *autoGroup) lbEligible(i int, udp bool, allowed func(int) bool) bool {
	return (!udp || g.members[i].UDP()) && (allowed == nil || allowed(i))
}

// lbOrderLocked returns the candidate members for one connection (at most
// maxAttempts). allowed restricts the members considered (nil = all).
func (g *autoGroup) lbOrderLocked(src netip.Addr, key string, udp bool, now time.Time, allowed func(int) bool) []int {
	if i, ok := g.fixedHealthyLocked(); ok && g.lbEligible(i, udp, allowed) {
		return []int{i}
	}
	var pool []int
	for _, up := range []bool{true, false} {
		for i := range g.st {
			if !g.lbEligible(i, udp, allowed) {
				continue
			}
			if g.lbUpLocked(i) == up {
				pool = append(pool, i)
			}
		}
		if len(pool) > 0 {
			break // healthy members only; all members when none is healthy
		}
	}
	if len(pool) == 0 {
		return nil
	}
	order := make([]int, 0, len(pool))
	switch g.cfg.strategy {
	case StrategyRoundRobin:
		start := int(g.lb.rr % uint64(len(pool)))
		g.lb.rr++
		for k := range pool {
			order = append(order, pool[(start+k)%len(pool)])
		}
	case StrategyConsistentHashing:
		order = g.hrwOrder(pool, key)
	case StrategyStickySessions:
		skey := src.String() + "|" + key
		first := -1
		if e, ok := g.lb.sticky[skey]; ok && now.Before(e.expires) {
			for _, i := range pool {
				if g.cfg.members[i] == e.member && g.lbUpLocked(i) {
					first = i
				}
			}
		}
		if first < 0 {
			first = pool[rand.IntN(len(pool))]
			if len(g.lb.sticky) >= lbStickyCap {
				for k, e := range g.lb.sticky {
					if !now.Before(e.expires) {
						delete(g.lb.sticky, k)
					}
				}
				if len(g.lb.sticky) >= lbStickyCap {
					clear(g.lb.sticky)
				}
			}
			g.lb.sticky[skey] = stickyEntry{g.cfg.members[first], now.Add(g.cfg.stickyTTL)}
		}
		order = append(order, first)
		for _, i := range g.hrwOrder(pool, skey) {
			if i != first {
				order = append(order, i)
			}
		}
	}
	if len(order) > maxAttempts {
		order = order[:maxAttempts]
	}
	return order
}

func (g *autoGroup) hrwOrder(pool []int, key string) []int {
	type sc struct {
		i int
		s uint64
	}
	all := make([]sc, len(pool))
	for k, i := range pool {
		all[k] = sc{i, hrwScore(key, g.cfg.members[i])}
	}
	// partial selection sort: only the first maxAttempts are needed
	n := min(maxAttempts, len(all))
	out := make([]int, 0, n)
	for k := 0; k < n; k++ {
		best := k
		for j := k + 1; j < len(all); j++ {
			if all[j].s > all[best].s {
				best = j
			}
		}
		all[k], all[best] = all[best], all[k]
		out = append(out, all[k].i)
	}
	return out
}

// lbPick returns the candidates for one TCP connection or UDP destination.
func (g *autoGroup) lbPick(src netip.Addr, key string, udp bool, allowed func(int) bool) []int {
	g.mu.Lock()
	defer g.unlock()
	return g.lbPickLocked(src, key, udp, allowed)
}

func (g *autoGroup) lbPickLocked(src netip.Addr, key string, udp bool, allowed func(int) bool) []int {
	now := g.clk.Now()
	g.useLocked(now)
	c := g.lbOrderLocked(src, key, udp, now, allowed)
	if len(c) > 0 {
		g.cur = c[0]
		if g.cfg.fixedIndex < 0 {
			g.effective = g.cur
		} else if !udp {
			g.observeFixedLocked(g.cur == g.cfg.fixedIndex, triggerReselect)
		}
	}
	return c
}

func (g *autoGroup) lbDialTCP(ctx context.Context, dst outbound.Addr) (net.Conn, error) {
	cands := g.lbPick(outbound.SourceFrom(ctx), DestinationKey(dst.Host), false, nil)
	if len(cands) == 0 {
		return nil, noMember(g.cfg.name, "TCP")
	}
	var errs []error
	for attempt := 0; attempt < len(cands) && attempt < maxAttempts; attempt++ {
		i := cands[attempt]
		if attempt > 0 && !retryBudget(ctx) {
			break
		}
		if ctx.Err() != nil {
			break
		}
		c, err := g.members[i].DialTCP(ctx, dst)
		if err == nil {
			if isProbe(ctx) {
				return c, nil
			}
			return wrapConn(c, g.newObserver(i, dst.Host)), nil
		}
		errs = append(errs, err)
		if !isProbe(ctx) && !isCanceled(ctx) && !tcpDeclinedOnly(err) {
			g.realFailure(i, dst.Host, false)
		}
		if attempt == 0 && len(cands) == 1 && ctx.Err() == nil {
			g.mu.Lock()
			if g.cfg.fixed == g.cfg.members[i] {
				// fixed is a healthy-first preference, not a ban on TCP dial
				// fallbacks. Do not run lbPick here: a temporary fallback must
				// not publish its member as the group's persistent current.
				backups := g.lbOrderLocked(outbound.SourceFrom(ctx), DestinationKey(dst.Host), false, g.clk.Now(), func(j int) bool { return j != i })
				cands = append(cands, backups...)
			}
			g.unlock()
		}
	}
	if len(errs) == 0 {
		return nil, fmt.Errorf("group %q: %w", g.cfg.name, ctx.Err())
	}
	return nil, fmt.Errorf("group %q: %d member(s) failed: %w", g.cfg.name, len(errs), errors.Join(errs...))
}

func (g *autoGroup) lbListenPacket(ctx context.Context) (outbound.PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The session opens members lazily. Refuse now what the first datagram would
	// have to refuse, while a parent group can still try another member.
	g.mu.Lock()
	g.useLocked(g.clk.Now())
	g.unlock()
	if ready := newUDPQuery(); !g.udpReady(ready) {
		demandBelow(g, ready)
		return nil, noMember(g.cfg.name, "UDP")
	}
	budget, _ := ctx.Value(lbWriteKey{}).(*lbWriteBudget)
	if budget == nil && !isProbe(ctx) {
		// A non-lazy parent may already have tried members during setup.
		// Its remaining budget belongs to the first datagram only.
		first, _ := ctx.Value(budgetKey{}).(*dialBudget)
		budget = &lbWriteBudget{first: first}
	}
	p := &lbPacket{
		g: g, ctx: context.WithoutCancel(ctx), src: outbound.SourceFrom(ctx), budget: budget,
		subs: map[int]*lbSub{}, route: map[string]lbRoute{},
		in: make(chan lbDatagram, lbReadQueue), done: make(chan struct{}), wake: make(chan struct{}, 1),
	}
	return p, nil
}

// ---- UDP dispatch ----

type lbDatagram struct {
	b      []byte
	src    outbound.Addr
	member int
}

type lbSub struct {
	i  int
	pc outbound.PacketConn
}

type lbRoute struct {
	i          int
	fixedEpoch uint64 // preference at selection, including UDP-ineligible fixed members
}

// Nested lazy sessions share one writer, including through Smart observers.
// The holder follows the session, but its counter lives for one WriteTo only.
type lbWriteKey struct{}
type lbWriteBudget struct{ first, current *dialBudget }

// lbPacket is one UDP session of a load-balance group. One writer and one
// reader may use it concurrently (the outbound.PacketConn contract).
type lbPacket struct {
	g      *autoGroup
	ctx    context.Context // values only: opening member sessions later
	src    netip.Addr
	budget *lbWriteBudget

	mu          sync.Mutex
	closed      bool
	subs        map[int]*lbSub
	route       map[string]lbRoute
	rdl         time.Time
	readMember  string
	writeMember string // only accessed by the single packet writer
	wdl         time.Time
	opening     *lbOpening // single writer; protected by mu
	wg          sync.WaitGroup

	in   chan lbDatagram
	done chan struct{}
	wake chan struct{}
	once sync.Once
}

// MemberFor reports the member the session uses for dst (assigning one when
// dst is new). The kernel uses it to attribute statistics per member.
func (p *lbPacket) MemberFor(dst outbound.Addr) string {
	route, ok := p.assign(DestinationKey(dst.Host))
	if !ok {
		return ""
	}
	return p.g.cfg.members[route.i]
}

// assign returns the route for key, choosing one when key is new.
func (p *lbPacket) assign(key string) (lbRoute, bool) {
	p.mu.Lock()
	full := len(p.subs) >= lbMaxSubs
	if route, ok := p.route[key]; ok {
		i := route.i
		p.g.mu.Lock()
		fixed, healthy := p.g.fixedHealthyLocked()
		// A MemberFor reservation cannot open a 33rd session. An existing
		// backup stays pinned even if another destination frees a slot.
		opened := p.subs[i] != nil
		if !opened && !full && healthy && i == fixed {
			// The user may have pinned the reserved member after MemberFor.
			// A fallback from its first open belongs to today's preference.
			route.fixedEpoch = p.g.lb.fixedEpoch
		}
		backup := i != fixed && route.fixedEpoch == p.g.lb.fixedEpoch && (opened || p.g.lbUpLocked(i))
		keep := (opened || !full) && (backup || fixed < 0 || (healthy && i == fixed) || (!healthy && p.g.lbUpLocked(i)))
		p.g.mu.Unlock()
		if keep {
			p.mu.Unlock()
			return route, true
		}
		delete(p.route, key)
	}
	open := map[int]bool{}
	for i := range p.subs {
		open[i] = true
	}
	p.mu.Unlock()
	var allowed func(int) bool
	if full {
		allowed = func(i int) bool { return open[i] }
	}
	// Capture the preference together with the pick: a TCP-healthy fixed
	// member can be skipped before openSub (no UDP, or no free slot).
	p.g.mu.Lock()
	c := p.g.lbPickLocked(p.src, key, true, allowed)
	var route lbRoute
	if fixed := p.g.cfg.fixedIndex; fixed >= 0 && len(c) > 0 && (c[0] == fixed || !p.g.lbEligible(fixed, true, allowed)) {
		route.fixedEpoch = p.g.lb.fixedEpoch
	}
	p.g.unlock()
	if len(c) == 0 {
		return lbRoute{}, false
	}
	route.i = c[0]
	p.mu.Lock()
	if len(p.route) >= lbRouteCap {
		clear(p.route)
	}
	p.route[key] = route
	p.mu.Unlock()
	return route, true
}

func (p *lbPacket) sub(i int) *lbSub {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.subs[i]
}

type lbOpening struct {
	cancel context.CancelCauseFunc
	timer  *time.Timer
}

// The setup caller no longer owns this PacketConn. Give each lazy open a
// single time budget across its retries. Close and changes to the packet
// write deadline can cancel that open while a member is still dialing.
func (p *lbPacket) beginOpen() (context.Context, func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.writeStateLocked(); err != nil {
		return nil, nil, err
	}
	base := p.ctx
	if p.budget != nil {
		base = context.WithValue(base, lbWriteKey{}, p.budget)
		base = context.WithValue(base, budgetKey{}, p.budget.current)
	}
	budget, stop := context.WithTimeout(base, lbOpenTimeout)
	ctx, cancel := context.WithCancelCause(budget)
	op := &lbOpening{cancel: cancel}
	p.opening = op
	p.armOpenDeadlineLocked()
	return ctx, func() {
		p.mu.Lock()
		p.opening = nil
		if op.timer != nil {
			op.timer.Stop()
		}
		p.mu.Unlock()
		cancel(nil)
		stop()
	}, nil
}
func (p *lbPacket) writeStateLocked() error {
	if p.closed {
		return net.ErrClosed
	}
	if !p.wdl.IsZero() && !time.Now().Before(p.wdl) {
		return os.ErrDeadlineExceeded
	}
	return nil
}
func (p *lbPacket) armOpenDeadlineLocked() {
	op := p.opening
	if op == nil {
		return
	}
	if op.timer != nil {
		op.timer.Stop()
		op.timer = nil
	}
	if p.wdl.IsZero() {
		return
	}
	if d := time.Until(p.wdl); d <= 0 {
		op.cancel(os.ErrDeadlineExceeded)
	} else {
		op.timer = time.AfterFunc(d, func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.opening == op {
				if err := p.writeStateLocked(); err != nil {
					op.cancel(err)
				}
			}
		})
	}
}

// openSub opens a member session for key, trying the next candidates when
// the assigned member fails.
func (p *lbPacket) openSub(key string, route lbRoute) (*lbSub, error) {
	ctx, finish, err := p.beginOpen()
	if err != nil {
		return nil, err
	}
	defer finish()
	tried := map[int]bool{}
	cands := []int{route.i}
	var errs []error
	var declined error
	for len(cands) > 0 {
		i := cands[0]
		cands = cands[1:]
		if tried[i] {
			continue
		}
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		retry := len(errs) > 0
		if retry && !retryBudget(ctx) {
			break
		}
		tried[i] = true
		route.i = i // retries retain the original fixed preference epoch
		p.mu.Lock()
		if s := p.subs[i]; s != nil {
			p.route[key] = route
			p.mu.Unlock()
			return s, nil
		}
		p.mu.Unlock()
		pc, err := p.g.members[i].ListenPacket(ctx)
		if err == nil {
			s := &lbSub{i: i, pc: pc}
			p.mu.Lock()
			state := p.writeStateLocked()
			if state == nil {
				state = context.Cause(ctx)
			}
			if state == nil {
				state = pc.SetWriteDeadline(p.wdl)
			}
			if state != nil {
				p.mu.Unlock()
				pc.Close()
				return nil, state
			}
			if old := p.subs[i]; old != nil { // cannot happen with one writer; keep the first
				p.mu.Unlock()
				pc.Close()
				return old, nil
			}
			p.subs[i] = s
			p.route[key] = route
			p.wg.Add(1)
			p.mu.Unlock()
			go p.readLoop(s)
			return s, nil
		}
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		if local, attempted := udpAdmission(err); !attempted {
			if retry {
				refundUDPRetry(ctx)
			}
			if declined == nil {
				declined = err
			}
		} else {
			errs = append(errs, err)
			if !local && !isProbe(ctx) {
				p.g.realFailure(i, "", false)
			}
			if len(errs) >= maxAttempts {
				break
			}
		}
		if len(cands) == 0 {
			for _, c := range p.g.lbPick(p.src, key, true, func(j int) bool { return !tried[j] }) {
				cands = append(cands, c)
			}
		}
	}
	if len(errs) == 0 {
		if declined != nil {
			return nil, fmt.Errorf("group %q: %w", p.g.cfg.name, declined)
		}
		return nil, noMember(p.g.cfg.name, "UDP")
	}
	return nil, fmt.Errorf("group %q: %d member(s) failed: %w", p.g.cfg.name, len(errs), errors.Join(errs...))
}

func (p *lbPacket) readLoop(s *lbSub) {
	defer p.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, src, err := s.pc.ReadFrom(buf)
		if err != nil {
			p.dropSub(s)
			return
		}
		p.g.realSuccess(s.i, src.Host, 0, false)
		d := lbDatagram{b: append([]byte(nil), buf[:n]...), src: src, member: s.i}
		select {
		case p.in <- d:
		case <-p.done:
			return
		}
	}
}

func (p *lbPacket) dropSub(s *lbSub) {
	p.mu.Lock()
	if p.subs[s.i] == s {
		delete(p.subs, s.i)
		for k, route := range p.route {
			if route.i == s.i {
				delete(p.route, k)
			}
		}
	}
	p.mu.Unlock()
	s.pc.Close()
}

func (p *lbPacket) WriteTo(b []byte, dst outbound.Addr) (int, error) {
	p.mu.Lock()
	state := p.writeStateLocked()
	p.mu.Unlock()
	if state != nil {
		return 0, state
	}
	key := DestinationKey(dst.Host)
	route, ok := p.assign(key)
	if !ok {
		return 0, noMember(p.g.cfg.name, "UDP")
	}
	s := p.sub(route.i)
	if s == nil {
		// First lazy open owns this datagram's budget until even the
		// innermost write has returned. Reused children join it too.
		if b := p.budget; b != nil && b.current == nil {
			b.current, b.first = b.first, nil
			if b.current == nil {
				b.current = &dialBudget{active: 1, total: 1}
			}
			defer func() { b.current = nil }()
		}
		var err error
		if s, err = p.openSub(key, route); err != nil {
			return 0, err
		}
	}
	n, err := s.pc.WriteTo(b, dst)
	if err == nil {
		p.writeMember = p.g.cfg.members[s.i]
	} else {
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if !closed && !isProbe(p.ctx) && !isDeadline(err) && !udpDeclinedOnly(err) {
			p.g.realFailure(s.i, dst.Host, false)
		}
		p.dropSub(s)
	}
	return n, err
}

func (p *lbPacket) ReadFrom(b []byte) (int, outbound.Addr, error) {
	for {
		p.mu.Lock()
		dl := p.rdl
		p.mu.Unlock()
		var timeout <-chan time.Time
		var t *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, outbound.Addr{}, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(d)
			timeout = t.C
		}
		stop := func() {
			if t != nil {
				t.Stop()
			}
		}
		select {
		case d := <-p.in:
			p.mu.Lock()
			p.readMember = p.g.cfg.members[d.member]
			p.mu.Unlock()
			stop()
			return copy(b, d.b), d.src, nil
		case <-p.done:
			stop()
			return 0, outbound.Addr{}, net.ErrClosed
		case <-timeout:
			return 0, outbound.Addr{}, os.ErrDeadlineExceeded
		case <-p.wake:
			stop() // deadline changed: re-evaluate
		}
	}
}

// WriteMember reports the successful write's actual member after lazy failover,
// without reassigning a destination on a second MemberFor call.
func (p *lbPacket) WriteMember() string { return p.writeMember }

func (p *lbPacket) LocalEndpoints() []string {
	p.mu.Lock()
	subs := make([]outbound.PacketConn, 0, len(p.subs))
	for _, s := range p.subs {
		subs = append(subs, s.pc)
	}
	p.mu.Unlock()
	var endpoints []string
	for _, pc := range subs {
		endpoints = append(endpoints, outbound.LocalEndpoints(pc)...)
	}
	slices.Sort(endpoints)
	return slices.Compact(endpoints)
}

// ReadMember is the member that supplied the most recent ReadFrom.
func (p *lbPacket) ReadMember() string { p.mu.Lock(); defer p.mu.Unlock(); return p.readMember }

func (p *lbPacket) Close() error {
	p.once.Do(func() {
		p.mu.Lock()
		p.closed = true
		if p.opening != nil {
			p.opening.cancel(net.ErrClosed)
		}
		subs := p.subs
		p.subs = map[int]*lbSub{}
		p.mu.Unlock()
		close(p.done)
		for _, s := range subs {
			s.pc.Close()
		}
		p.wg.Wait()
	})
	return nil
}

func (p *lbPacket) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.rdl = t
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
	return nil
}

func (p *lbPacket) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return net.ErrClosed
	}
	p.wdl = t
	p.armOpenDeadlineLocked()
	var first error
	for _, s := range p.subs {
		if err := s.pc.SetWriteDeadline(t); err != nil && first == nil {
			first = err
		}
	}
	return first
}

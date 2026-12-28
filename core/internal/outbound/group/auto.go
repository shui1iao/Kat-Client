package group

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

// memberState is the per-member bookkeeping shared by the automatic groups.
type memberState struct {
	openCount        int
	openUntil        time.Time
	observationEpoch uint64
	suspectHosts     map[string]*time.Time // immutable; pointer identifies the exact failure even on tied timestamps
	udpRecovery      udpRecovery
	samples          []latencySample
	recovery         recovery
	real             quality
	dial             decayMean
	cold             time.Duration
	coldAt, epoch    time.Time
	recoveryStop     func() bool
	recoveryStep     int
	recoveryDue      time.Time // when recoveryStop fires
	usage            [10]resultBucket
	// last probe round
	probed          bool
	probeOK         bool
	lastProbeFailed bool // actual HTTP outcome, independent of retained/passive health
	probeLat        time.Duration
	probeAt         time.Time
	healthAt        time.Time

	probeFailures int         // confirmed independent full-round failures, not business failures
	consec        int         // consecutive real failures (fallback)
	failTimes     []time.Time // url-test: real failures of this member within the window

	ewma      time.Duration
	hasEWMA   bool
	penalty   float64
	penaltyAt time.Time
}

// autoGroup implements url-test, fallback and load-balance.
type autoGroup struct {
	rankAt        time.Time
	rankOrder     []int
	rankScores    []float64
	hardDirty     bool
	passiveBucket int64
	siteFlightSeq uint64
	exploring     string
	exploreFlight uint64 // independent of the evictable site entry
	random        func() float64
	allRetry      time.Time
	halfOpen      bool
	paused        bool
	sites         *siteCache
	cfg           config
	members       []outbound.Outbound
	events        outbound.EventSink
	clk           clock
	probe         probeFunc

	gate            switchGate
	evidence        uint64
	freezeUntil     time.Time
	challengeStop   func() bool
	challengeActive bool
	challengeRuns   int
	lastChallenge   time.Time
	mu              sync.Mutex
	st              []memberState
	cur             int
	curSince        time.Time
	cold            bool          // no probe round has completed yet
	effective       int           // last group-level choice, independent of the automatic standby (cur)
	fixedOwnHealth  bool          // last real eligibility check ruled out a nested health source
	pending         []switchEvent // switch events to emit after unlocking

	firstReady       chan struct{} // URLTest: full round; Smart: successful full bootstrap
	firstReadyClosed bool
	fastReady        chan struct{} // Desktop streaming first healthy member signal
	roundDone        chan struct{} // current automatic round terminal, even if incomplete/down
	completeRound    bool
	hasRound         bool
	lastRound        time.Time // full-pool refresh, not a partial/manual member update
	roundEnd         time.Time // last automatic round, complete or not; bounds demand-driven retries
	coldRetryAt      time.Time // earliest demand-driven retry after a failed Smart bootstrap
	fallbackRoundAt  time.Time // end of last independent full fallback evidence set
	probing          bool
	started          bool
	closed           bool
	ctx              context.Context
	cancel           context.CancelFunc
	stopCtx          func() bool
	lastUse          time.Time
	inheritedSmart   bool        // inherited a desktop Smart choice, not necessarily still healthy
	startupDone      bool        // first automatic round only; manual rounds do not consume it
	retryStop        func() bool // client-only one-shot startup recovery
	tickStop         func() bool // pending periodic tick
	lb               *lbState    // load-balance
	wg               sync.WaitGroup
	roundsRun        atomic.Int64 // completed probe rounds (tests)
}

func newAutoGroup(c config, ms []outbound.Outbound, events outbound.EventSink, h hooks) *autoGroup {
	g := &autoGroup{
		cfg: c, members: ms, events: events, clk: h.clk, probe: h.probe,
		st: make([]memberState, len(ms)), cold: true, firstReady: make(chan struct{}), fastReady: make(chan struct{}),
	}
	g.resetEffectiveLocked()
	g.curSince = g.clk.Now()
	g.gate.reset()
	g.random = defaultRandom
	if c.kind == TypeSmart {
		g.sites = newSiteCache(smartSiteCap)
	}
	if c.kind == TypeLoadBalance {
		g.lb = newLBState()
	}
	return g
}

func (g *autoGroup) Name() string      { return g.cfg.name }
func (g *autoGroup) Type() string      { return g.cfg.kind }
func (g *autoGroup) Members() []string { return append([]string(nil), g.cfg.members...) }

func (g *autoGroup) UDP() bool {

	for _, m := range g.members {
		if m.UDP() {
			return true
		}
	}
	return false
}

// HasFixed reports the live preference, not the generation's initial config.
func (g *autoGroup) HasFixed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg.fixed != ""
}

func (g *autoGroup) Current() string {
	g.mu.Lock()
	defer g.unlock()
	if i, ok := g.fixedHealthyLocked(); ok {
		g.observeFixedLocked(true, triggerReselect)
		return g.cfg.members[i]
	}
	if g.cfg.kind == TypeSmart && g.cold && g.cfg.fixed == "" {
		return "" // no automatic selection before a valid full bootstrap
	}
	if g.cfg.kind == TypeURLTest && (g.cold || !g.fallbackUpLocked(g.cur)) {
		g.urlTestReevalLocked(g.clk.Now(), triggerReselect)
	}
	if (g.cfg.kind == TypeFallback) || (g.cfg.kind == TypeLoadBalance && g.cfg.fixed != "" && !g.fallbackUpLocked(g.cur)) {
		i, trigger := g.fallbackPickLocked(triggerReselect)
		g.switchToLocked(i, g.clk.Now(), trigger)
	}
	g.observeFixedLocked(false, triggerReselect)
	return g.cfg.members[g.cur]
}

// unlock releases g.mu and then emits queued switch events, so an event sink
// may call back into the group.
func (g *autoGroup) unlock() {
	ev := g.pending
	g.pending = nil
	g.mu.Unlock()
	for _, e := range ev {
		emitSwitch(g.events, e)
	}
}

// A correlated failure can advance probeAt while preserving probeOK and the
// previous latency. Require a matching success, not just optimistic health.
func (g *autoGroup) switchProbeMSLocked(i int, at time.Time) int64 {
	s := &g.st[i]
	if !s.probed || !s.probeOK || s.recovery.down || s.probeAt.IsZero() {
		return 0
	}
	if len(s.samples) == 0 || !s.samples[len(s.samples)-1].at.Equal(s.probeAt) {
		return 0
	}
	// Expire when due for refresh, capped at the stability window's upper bound.
	if age := at.Sub(s.probeAt); age < 0 || age >= min(g.cfg.interval, 30*time.Minute) {
		return 0
	}
	// Smart's stability samples may use cold latency; report the displayed
	// probe measurement, never a score, median, or business response time.
	return s.probeLat.Milliseconds()
}

// A healthy preference overrides cur. Do not call fallbackUpLocked here: it
// can advance recovery and consult child groups. Keep selection and its
// timestamps exactly as before, even when only the standby changes.
func (g *autoGroup) switchToLocked(i int, now time.Time, trigger switchTrigger) {
	if i == g.cur && !(g.cfg.kind == TypeSmart && g.cold && g.cfg.fixed == "") {
		return
	}
	g.cur, g.curSince = i, now
	g.gate.reset()
	if fixed := g.cfg.fixedIndex; fixed < 0 {
		g.recordEffectiveLocked(i, trigger)
	} else if (!g.cfg.head || g.fixedOwnHealth) && g.st[fixed].probed && !g.st[fixed].probeOK {
		g.observeFixedLocked(false, trigger)
	}
}

func (g *autoGroup) resetEffectiveLocked() {
	g.effective = g.cur
	if g.cfg.fixedIndex >= 0 {
		g.effective = g.cfg.fixedIndex
	} else if g.cfg.kind == TypeSmart && g.cold && g.cfg.fixed == "" {
		g.effective = -1
	}
}

// Use eligibility already resolved by Current, Snapshot or candidate selection,
// not a site-specific retry or an individual UDP destination.
func (g *autoGroup) observeFixedLocked(up bool, trigger switchTrigger) {
	fixed := g.cfg.fixedIndex
	if fixed < 0 {
		return
	}
	if up {
		g.recordEffectiveLocked(fixed, trigger)
		return
	}
	if g.effective == fixed {
		trigger = triggerFailover
	} else if g.cfg.kind == TypeLoadBalance {
		// Per-destination rotation does not constitute a group switch.
		g.effective = g.cur
		return
	}
	g.recordEffectiveLocked(g.cur, trigger)
}

// On a completed probe decision, an ordinary leaf's own result is decisive.
// Nested health can override a parent's sample; wait for real selection rather
// than walk that graph again. Likewise do not advance a pending cooldown.
func (g *autoGroup) observeProbeLocked() {
	i := g.cfg.fixedIndex
	if i < 0 {
		return
	}
	if g.cfg.head && !g.fixedOwnHealth {
		return
	}
	s := &g.st[i]
	if !s.probed || s.probeOK && (s.recovery.down || s.consec != 0) {
		return
	}
	g.observeFixedLocked(s.probeOK, triggerProbe)
}

func (g *autoGroup) recordEffectiveLocked(i int, trigger switchTrigger) {
	prev := g.effective
	if prev == i {
		return
	}
	g.effective = i
	e := switchEvent{group: g.cfg.name, to: g.cfg.members[i], policy: g.cfg.kind, trigger: trigger}
	at := g.clk.Now()
	if prev >= 0 {
		e.from = g.cfg.members[prev]
		e.beforeMS = g.switchProbeMSLocked(prev, at)
	}
	e.afterMS = g.switchProbeMSLocked(i, at)
	g.pending = append(g.pending, e)
}

// ---- lifecycle and probe scheduling ----

// Start enables background probing. url-test and fallback probe lazily (only
// when the group is used and results are missing or older than the interval);
// smart probes immediately and then every interval while it is being used.
func (g *autoGroup) Start(ctx context.Context) {
	g.mu.Lock()
	defer g.unlock()
	if g.started || g.closed {
		return
	}
	g.started = true
	g.ctx, g.cancel = context.WithCancel(ctx)
	g.stopCtx = context.AfterFunc(g.ctx, g.stopTimers)
	switch {
	case g.cfg.kind == TypeSmart && g.cfg.lazy:
		// lazy smart: nothing until the first use resumes probing.
		g.paused = true
	case g.cfg.kind == TypeSmart, !g.cfg.lazy, g.cfg.head:
		now := g.clk.Now()
		g.lastUse = now
		g.triggerRoundLocked()
		g.scheduleTickLocked()
	}
}

// Close stops probing and waits for in-flight probe rounds. Members and
// connections handed out earlier are not closed.
func (g *autoGroup) Close() error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	if g.sites != nil {
		g.sites.clear()
	}
	if g.stopCtx != nil {
		g.stopCtx() // Close stops the timers itself
	}
	if g.cancel != nil {
		g.cancel()
	}
	if g.challengeStop != nil {
		g.challengeStop()
		g.challengeStop = nil
	}
	for i := range g.st {
		if stop := g.st[i].recoveryStop; stop != nil {
			stop()
			g.st[i].recoveryStop = nil
		}
	}
	if g.retryStop != nil {
		g.retryStop()
		g.retryStop = nil
	}
	if g.tickStop != nil {
		g.tickStop()
		g.tickStop = nil
	}
	g.mu.Unlock()
	g.wg.Wait()
	return nil
}

func (g *autoGroup) stopTimers() {
	g.mu.Lock()
	if g.challengeStop != nil {
		g.challengeStop()
		g.challengeStop = nil
	}
	for i := range g.st {
		if stop := g.st[i].recoveryStop; stop != nil {
			stop()
			g.st[i].recoveryStop = nil
		}
	}
	if g.retryStop != nil {
		g.retryStop()
		g.retryStop = nil
	}
	if g.tickStop != nil {
		g.tickStop()
		g.tickStop = nil
	}
	g.mu.Unlock()
}

func (g *autoGroup) activeLocked() bool {
	return g.started && !g.closed && g.ctx.Err() == nil
}

func (g *autoGroup) triggerRoundLocked() {
	if !g.activeLocked() || g.probing {
		return
	}
	g.probing = true
	done := make(chan struct{})
	g.roundDone = done
	g.wg.Add(1)
	go g.runRound(g.ctx, done)
}

func (g *autoGroup) scheduleTickLocked() {
	if !g.activeLocked() {
		return
	}
	if g.tickStop != nil {
		g.tickStop()
	}
	g.tickStop = g.clk.AfterFunc(g.cfg.interval, g.tick)
}

// tick is the smart group's periodic probe. Probing pauses when the group has
// not been used for smartIdleFactor intervals and resumes on the next use.
func (g *autoGroup) tick() {
	g.mu.Lock()
	defer g.unlock()
	g.tickStop = nil
	if !g.activeLocked() {
		return
	}
	if g.cfg.kind != TypeSmart {
		// Fallback and LB never perform a latency-based cold selection.
		if g.cfg.head && g.cfg.lazy && g.hasRound && (g.cfg.kind != TypeURLTest || !g.cold) && g.clk.Now().Sub(g.lastUse) >= g.cfg.interval {
			g.scheduleTickLocked()
			return
		}
		// Non-lazy groups probe every interval; desktop lazy groups always
		// have a startup round and tick only when touched in the last interval.
		g.triggerRoundLocked()
		g.scheduleTickLocked()
		return
	}
	if g.clk.Now().Sub(g.lastUse) >= smartIdleFactor*g.cfg.interval {
		g.paused = true
		return
	}
	g.triggerRoundLocked()
	g.scheduleTickLocked()
}

const incompleteRoundRetry = 30 * time.Second

// useLocked records that the group is selecting a member for traffic.
func (g *autoGroup) useLocked(now time.Time) {
	g.lastUse = now
	switch g.cfg.kind {
	case TypeURLTest, TypeFallback, TypeLoadBalance:
		// A member that cannot be measured keeps a round incomplete. Traffic
		// must not turn that into back-to-back probes of the whole pool.
		if (!g.hasRound || now.Sub(g.lastRound) >= g.cfg.interval) && (g.roundEnd.IsZero() || now.Sub(g.roundEnd) >= min(g.cfg.interval, incompleteRoundRetry)) {
			g.triggerRoundLocked()
		}
	case TypeSmart:
		if g.paused && g.activeLocked() {
			g.paused = false
			if !g.hasRound || now.Sub(g.lastRound) >= g.cfg.interval {
				g.triggerRoundLocked()
			}
			g.scheduleTickLocked()
		}
	}
}

func (g *autoGroup) acceptStartupSuccessLocked(i int, r ProbeSample) bool {
	if r.At.IsZero() || r.Err != nil || g.closed || g.startupDone || !g.cfg.head {
		return false
	}
	s := &g.st[i]
	if (!s.probeAt.IsZero() && !r.At.After(s.probeAt)) || !g.addProbeLocked(i, r) {
		return false
	}
	g.startupSelectBestLocked(r.At)
	return true
}

type bgPrepKey struct{}

type fastTrafficKey struct{}

func (g *autoGroup) notifyFastReadyLocked() {
	if g.fastReady != nil {
		close(g.fastReady)
		g.fastReady = nil
	}
}

func (g *autoGroup) startupSelectBestLocked(now time.Time) {
	defer g.observeProbeLocked()
	trigger := triggerProbe
	if g.cold {
		trigger = triggerInitial
	}
	switch g.cfg.kind {
	case TypeURLTest:
		best := -1
		for j, s := range g.st {
			if s.probeOK && g.fallbackUpLocked(j) && (best < 0 || ms(s.probeLat)*g.cfg.priority[j] < ms(g.st[best].probeLat)*g.cfg.priority[best]) {
				best = j
			}
		}
		if best >= 0 {
			g.cold = false
			g.switchToLocked(best, now, trigger)
			g.notifyFastReadyLocked()
		}
	case TypeSmart:
		best := -1
		for j, s := range g.st {
			if s.probeOK && g.fallbackUpLocked(j) && (best < 0 || float64(s.probeLat)*g.cfg.priority[j] < float64(g.st[best].probeLat)*g.cfg.priority[best]) {
				best = j
			}
		}
		if best >= 0 {
			g.switchToLocked(best, now, trigger)
			g.cold = false
			g.notifyFastReadyLocked()
			for _, e := range g.sitesElementsLocked() {
				if len(e.recs) == 0 {
					e.current, e.since = best, now
					e.gate.reset()
				}
			}
		}
	case TypeFallback:
		i, cause := g.fallbackPickLocked(triggerProbe)
		g.switchToLocked(i, now, cause)
	}
}

func (g *autoGroup) runRound(ctx context.Context, done chan struct{}) {
	defer g.wg.Done()
	defer close(done)
	g.mu.Lock()
	progressiveStartup := g.cfg.head && !g.startupDone
	// A usable inherited choice needs a normal round, not a new bootstrap.
	// Keep the first-round retry independent of streaming successful samples.
	if progressiveStartup && g.inheritedSmart && g.fallbackUpLocked(g.cur) {
		progressiveStartup = false
	}
	g.mu.Unlock()

	res := make([]ProbeSample, len(g.members))
	streamed := false // protected by g.mu
	var wg sync.WaitGroup
	jobs := make(chan int)
	for range min(probeConcurrency, len(g.members)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				r := g.measuredProbe(ctx, i)
				res[i] = r
				if progressiveStartup && r.Err == nil && !r.At.IsZero() && ctx.Err() == nil {
					g.mu.Lock()
					if ctx.Err() == nil && g.acceptStartupSuccessLocked(i, r) {
						streamed = true
					}
					g.unlock()
				}
			}
		}()
	}
	for i := range g.members {
		select {
		case jobs <- i:
		case <-ctx.Done():
		}
	}
	close(jobs)
	wg.Wait()
	g.mu.Lock()
	g.probing = false
	g.roundEnd = g.clk.Now()
	if ctx.Err() == nil && !g.closed {
		first := !g.startupDone
		g.startupDone = true
		if first && g.cfg.head {
			for _, r := range res {
				if r.Err != nil {
					g.retryStop = g.clk.AfterFunc(12*time.Second, g.retryStartup)
					break
				}
			}
		}
		g.acceptSamplesLocked(res)
		// Exactly one job per member. Streaming or a newer traffic epoch
		// can supersede a measured result without undoing the measurement.
		// Only accepted samples above count as fresh health/ranking evidence.
		var end time.Time
		for _, r := range res {
			if r.At.IsZero() {
				end = time.Time{} // admission/dependency failure, not a target result
				break
			}
			end = maxTime(end, r.At)
		}
		if first && streamed && !end.IsZero() {
			g.lastRound = maxTime(g.lastRound, g.clk.Now())
			g.startupSelectBestLocked(g.lastRound)
			if g.cfg.kind != TypeSmart || !g.cfg.hasDamping {
				g.gate.evidence = g.evidence
				for _, el := range g.sitesElementsLocked() {
					el.gate.evidence = g.evidence
				}
			}
		}
		if !end.IsZero() && g.cfg.head && !g.completeRound {
			g.hasRound = true
			g.lastRound = maxTime(g.lastRound, end)
			g.markCompleteLocked()
		} else if g.hasRound && g.cfg.kind != TypeSmart {
			g.lastRound = maxTime(g.lastRound, end)
		}
		if g.cfg.kind == TypeSmart && g.cold {
			g.coldRetryAt = g.clk.Now().Add(firstRecoveryDelay)
		}
	}
	g.unlock()
	g.roundsRun.Add(1)
}

func (g *autoGroup) retryStartup() {
	g.mu.Lock()
	defer g.unlock()
	g.retryStop = nil
	g.triggerRoundLocked() // lifecycle/overlap gates are unchanged
}

// ---- selection ----

// reevaluateLocked recomputes the group-level current member.
func (g *autoGroup) reevaluateLocked(now time.Time, trigger switchTrigger) {
	switch g.cfg.kind {
	case TypeURLTest:
		g.urlTestReevalLocked(now, trigger)
	case TypeFallback:
		i, cause := g.fallbackPickLocked(trigger)
		g.switchToLocked(i, now, cause)
	case TypeSmart:
		g.smartReevalLocked(now, false)
	}
}

// url-test: switch only when the current member failed its last probe, or the
// best member is faster by more than the tolerance. If every probe failed the
// current member is kept.
func (g *autoGroup) urlTestCostLocked(i int, now time.Time) float64 {
	if g.cfg.hasDamping {
		return g.comparisonCostLocked(i, now)
	}
	return ms(g.st[i].probeLat) * g.cfg.priority[i]
}

func (g *autoGroup) urlTestReevalLocked(now time.Time, trigger switchTrigger) {
	best := -1
	for i, s := range g.st {
		if s.probeOK && g.fallbackUpLocked(i) && (best < 0 || g.urlTestCostLocked(i, now) < g.urlTestCostLocked(best, now)) {
			best = i
		}
	}
	if best < 0 {
		return
	}
	if g.cold {
		g.cold = false
		g.switchToLocked(best, now, triggerInitial)
		g.notifyFastReadyLocked()
		return
	}
	if !g.fallbackUpLocked(g.cur) || !g.st[g.cur].probeOK {
		g.switchToLocked(best, now, triggerFailover)
		g.gate.reset()
		return
	}
	if now.Before(g.freezeUntil) {
		return
	}
	if !g.cfg.hasDamping {
		if best != g.cur && g.urlTestCostLocked(g.cur, now)-g.urlTestCostLocked(best, now) > ms(g.cfg.tolerance) {
			g.switchToLocked(best, now, trigger)
		}
		return
	}
	_, a := g.medianLocked(g.cur, now)
	_, b := g.medianLocked(best, now)
	if g.gateLocked(&g.gate, g.cur, best, g.comparisonCostLocked(g.cur, now), g.comparisonCostLocked(best, now), a >= 3 && b >= 3, g.curSince, now, g.memberEvidenceLocked(g.cur, nil), g.memberEvidenceLocked(best, nil)) {
		g.switchToLocked(best, now, trigger)
	}
}
func (g *autoGroup) fallbackUpLocked(i int) bool { return g.fallbackUpWithLocked(i, nil) }

// nestedHealth asks a member for its own health. One udpQuery asks every group
// once, however many parents share it.
func (q *udpQuery) nestedHealth(m outbound.Outbound) (alive bool, at time.Time, known bool) {
	if q != nil {
		if g := nested(m); g != nil {
			h, ok := q.health[g]
			if !ok {
				h.alive, h.at = g.clientHealth(q)
				q.health[g] = h
			}
			return h.alive, h.at, true
		}
	}
	if n, ok := m.(interface {
		ClientGroupHealth() (bool, time.Time, bool)
	}); ok {
		alive, at, known = n.ClientGroupHealth()
	}
	if n, ok := m.(interface{ ClientHealth() (bool, time.Time) }); ok {
		alive, at = n.ClientHealth()
		known = true
	}
	return
}

func (g *autoGroup) fallbackUpWithLocked(i int, q *udpQuery) bool {
	s := &g.st[i]
	if g.cfg.head {
		alive, at, known := q.nestedHealth(g.members[i])
		if i == g.cfg.fixedIndex {
			g.fixedOwnHealth = !known
		}
		if known && (!s.probed || !s.probeAt.After(at)) {
			if at.IsZero() {
				if !alive {
					return false
				}
				if g.cfg.kind == TypeFallback || g.cfg.kind == TypeURLTest {
					return !s.probed || s.probeOK
				}
				return !s.recovery.down
			}
			if g.cfg.kind == TypeFallback || g.cfg.kind == TypeURLTest {
				return alive
			}
			s.recovery.observe(alive, at)
			if !alive {
				return false
			}
		}
	}
	if g.cfg.kind == TypeFallback || g.cfg.kind == TypeURLTest {
		return !s.probed || s.probeOK
	}
	limit := g.cfg.maxFailed
	if limit == 0 {
		limit = 1
	}
	now := g.clk.Now()
	wasDown := s.recovery.down
	if g.cfg.kind == TypeSmart && wasDown && s.probed && s.probeOK && s.probeAt.After(s.recovery.observed) && !now.Before(s.openUntil) {
		s.recovery = recovery{}
	}
	ready := s.recovery.ready(now)
	if wasDown && ready && g.cfg.kind == TypeSmart {
		s.real = quality{}
		s.dial = decayMean{}
		s.epoch = now
		s.openUntil = time.Time{}
		g.hardDirty = true
	}
	return (!s.probed || s.probeOK) && s.consec < limit && ready
}

// fallback: first member (in order) whose last probe succeeded (or that was
// not probed yet) and that has not failed fallbackFailLimit real connections
// in a row; the first member when none qualifies.
func (g *autoGroup) fallbackPickLocked(trigger switchTrigger) (int, switchTrigger) {
	// Load-balance enters this path only after testing the current member
	// down. Otherwise use the existing scan, not an extra health callback.
	if g.cfg.kind == TypeLoadBalance {
		trigger = triggerFailover
	}
	for i := range g.st {
		if g.fallbackUpLocked(i) {
			return i, trigger
		}
		if i == g.cur {
			trigger = triggerFailover
		}
	}
	return 0, trigger
}

// fallbackIndependentRoundLocked rejects duplicate, overlapping, partial and
// stale evidence sets. A node retry or a status read is never a failure round.
func (g *autoGroup) fallbackIndependentRoundLocked(results []ProbeSample) bool {
	if g.cfg.kind != TypeFallback || len(results) != len(g.members) {
		return false
	}
	seen := map[string]bool{}
	end := g.fallbackRoundAt
	for _, r := range results {
		if seen[r.Name] || r.At.IsZero() || errors.Is(r.Err, context.Canceled) {
			return false
		}
		seen[r.Name] = true
		i := -1
		for j, n := range g.cfg.members {
			if n == r.Name {
				i = j
				break
			}
		}
		if i < 0 {
			return false
		}
		st := &g.st[i]
		if !r.At.After(st.probeAt) || !r.At.After(g.fallbackRoundAt) || (r.versioned && r.observationEpoch != st.observationEpoch) || (!r.Started.IsZero() && (r.Started.Before(st.healthAt) || r.Started.Before(g.fallbackRoundAt))) {
			return false
		}
		if r.At.After(end) {
			end = r.At
		}
	}
	g.fallbackRoundAt = end
	return true
}

// Use the existing verification spacing and lifecycle retry slot to request a
// new complete round, rather than waiting a desktop interval after tentative
// failure. It remains distinct evidence, not the same sample counted twice.
func (g *autoGroup) scheduleFallbackConfirmationLocked() {
	if !g.activeLocked() || g.retryStop != nil {
		return
	}
	g.retryStop = g.clk.AfterFunc(5*time.Second, g.retryStartup)
}

// UDP may need to look past local denials to find maxAttempts actual opens.
// Smart additionally checks UDP eligibility at reservation time.
func (g *autoGroup) candidatesLocked(host string, udp bool, now time.Time) []int {
	fixed, fixedOK := g.fixedHealthyLocked()
	g.observeFixedLocked(fixedOK, triggerReselect)
	if udp && fixedOK && !g.members[fixed].UDP() {
		fixedOK = false
	}
	var order []int
	switch g.cfg.kind {
	case TypeURLTest:
		// current, then members with a successful probe by latency, then the rest in order
		order = append(order, g.cur)
		rest := make([]int, 0, len(g.st))
		for i := range g.st {
			if i != g.cur {
				rest = append(rest, i)
			}
		}
		sort.SliceStable(rest, func(a, b int) bool {
			sa, sb := g.st[rest[a]], g.st[rest[b]]
			if sa.probeOK != sb.probeOK {
				return sa.probeOK
			}
			return sa.probeOK && g.weightedLatency(rest[a]) < g.weightedLatency(rest[b])
		})
		order = append(order, rest...)
	case TypeFallback:
		order = append(order, g.cur)
		for _, up := range []bool{true, false} {
			for i := range g.st {
				if i != g.cur && g.fallbackUpLocked(i) == up {
					order = append(order, i)
				}
			}
		}
	case TypeSmart:
		order = g.smartOrderLocked(host, now)
	}
	// A Smart site order already applied the pin, including its local
	// cooldown and single-flight trial. Never reinsert it by global health.
	if fixedOK && (g.cfg.kind != TypeSmart || host == "") {
		order = orderCurrent(order, fixed)
	}
	if udp && g.cfg.kind == TypeSmart {
		return order
	}
	out := make([]int, 0, maxAttempts)
	for _, i := range order {
		if (!g.fallbackUpLocked(i) && g.cfg.kind == TypeSmart) || (udp && !g.members[i].UDP()) {
			continue
		}
		out = append(out, i)
		if !udp && len(out) == maxAttempts {
			break
		}
	}
	return out
}

// ---- traffic ----

// DialTCP dials through the selected member. When a member's dial fails (no
// client data has been sent yet) the next candidate is tried, at most
// maxAttempts members in total, within ctx. Failures after the connection is
// returned are reported to the caller and never retried.
// Cold URL-test requests share the lifecycle-owned first full round. A
// caller can leave without canceling other callers; no lock is held waiting.
func (g *autoGroup) closeFirstReadyLocked() {
	g.notifyFastReadyLocked()
	if !g.firstReadyClosed {
		g.firstReadyClosed = true
		close(g.firstReady)
	}
}

func (g *autoGroup) markCompleteLocked() {
	g.completeRound = true
	if g.cfg.kind != TypeSmart || !g.cold {
		g.closeFirstReadyLocked()
	}
}

// WaitReady prepares nested/via/relay dependencies before target HTTP admission.
// Automatic Smart and URLTest share their lifecycle-owned full first round;
// explicit fixed keeps its existing manual preference/no-wait semantics.
func (g *autoGroup) WaitReady(ctx context.Context) error { return g.awaitFirst(ctx) }

func (g *autoGroup) awaitFirst(ctx context.Context) error {
	g.mu.Lock()
	fixed := g.cfg.fixed != ""
	smart := g.cfg.kind == TypeSmart
	g.mu.Unlock()
	if (g.cfg.kind != TypeURLTest && !smart) || fixed {
		return nil
	}
	// Keep the original context cause visible, while marking a cold Smart
	// wait as local readiness work rather than a failed target observation.
	waitError := func(err error) error {
		if smart && err != nil {
			return errors.Join(errProbeDependencyUnready, err)
		}
		return err
	}
	if e := ctx.Err(); e != nil {
		return waitError(e)
	}
	prepared, _ := ctx.Value(preparedProbeKey{}).(bool)
	// Desktop background targets retain the fast permission of their
	// preflight. Manual preparation and ordinary probe dials never get it.
	allowFast := g.cfg.head && (ctx.Value(bgPrepKey{}) != nil || ctx.Value(fastTrafficKey{}) != nil || prepared)
	g.mu.Lock()
	// Stopping background probing after a valid bootstrap must not
	// invalidate the existing hot traffic path.
	if smart && !g.cold && (g.completeRound || allowFast) {
		g.mu.Unlock()
		return nil
	}
	if g.closed {
		g.mu.Unlock()
		return waitError(context.Canceled)
	}
	// A complete successful manual bootstrap is usable even for the standalone
	// API. An unstarted cold Smart must not silently dial its zero-valued cur.
	if !g.started {
		g.mu.Unlock()
		if !smart {
			return nil
		}
		return errProbeDependencyUnready
	}
	life := g.ctx
	if life.Err() != nil {
		g.mu.Unlock()
		return waitError(stoppedBy(life))
	}
	if !smart && (g.completeRound || (allowFast && !g.cold)) {
		g.mu.Unlock()
		return nil
	}
	g.lastUse = g.clk.Now()
	// Join any scheduled check in progress, but don't launch another
	// full-pool check per flow while cold. Directed checks and the desktop
	// startup retry are lifecycle-owned and bypass this demand-only gate.
	if smart && g.cold && !g.probing && g.lastUse.Before(g.coldRetryAt) {
		g.mu.Unlock()
		return errProbeDependencyUnready
	}
	g.triggerRoundLocked()
	ready := g.firstReady
	if allowFast && g.fastReady != nil {
		ready = g.fastReady
	}
	var roundDone <-chan struct{}
	if smart {
		roundDone = g.roundDone
	}
	g.mu.Unlock()
	// A background target may discover a newly cold dependency after preflight.
	// Never wait for that child's round while holding a shared HTTP slot.
	if prepared {
		return errProbeDependencyUnready
	}
	select {
	case <-ctx.Done():
		return waitError(ctx.Err())
	case <-life.Done():
		return waitError(stoppedBy(life))
	case <-ready:
		if e := ctx.Err(); e != nil {
			return waitError(e)
		}
		return waitError(stoppedBy(life))
	case <-roundDone:
		if e := ctx.Err(); e != nil {
			return waitError(e)
		}
		if life.Err() != nil {
			return waitError(stoppedBy(life))
		}
		g.mu.Lock()
		usable := (!g.cold && (g.completeRound || allowFast)) || g.cfg.fixed != ""
		g.mu.Unlock()
		if usable {
			return nil
		}
		// Incomplete/admission-only/all-down first rounds are not readiness.
		// A later caller may share/request a new bounded round, not a partial
		// success or an implicit first-member business attempt.
		return errProbeDependencyUnready
	}
}

func (g *autoGroup) DialTCP(ctx context.Context, dst outbound.Addr) (net.Conn, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	ctx = withDialBudget(ctx)
	if g.cfg.kind == TypeLoadBalance {
		return g.lbDialTCP(ctx, dst)
	}
	// Use the desktop fast-ready signal even for a Smart business dial that
	// arrived before the first successful probe. Do not tag the dial itself:
	// probe/dependency callers retain their own readiness policy.
	waitCtx := ctx
	if g.cfg.head && !isProbe(ctx) {
		waitCtx = context.WithValue(ctx, fastTrafficKey{}, true)
	}
	if e := g.awaitFirst(waitCtx); e != nil {
		return nil, e
	}
	if g.cfg.kind == TypeSmart {
		return g.smartDialTCP(ctx, dst)
	}
	g.mu.Lock()
	now := g.clk.Now()
	g.useLocked(now)
	g.reevaluateLocked(now, triggerReselect)
	cands := g.candidatesLocked(dst.Host, false, now)
	g.unlock()
	var errs []error
	for attempt, i := range cands {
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
			g.realFailure(i, dst.Host, (g.cfg.kind == TypeURLTest || g.cfg.kind == TypeFallback) && serverRefused(g.members[i], err))
		}
	}
	if len(cands) == 0 {
		return nil, noMember(g.cfg.name, "TCP")
	}
	if len(errs) == 0 {
		return nil, fmt.Errorf("group %q: %w", g.cfg.name, ctx.Err())
	}
	return nil, fmt.Errorf("group %q: %d member(s) failed: %w", g.cfg.name, len(errs), errors.Join(errs...))
}

// ListenPacket picks among UDP-capable members only. The returned session
// stays on that member for its whole life.
func (g *autoGroup) ListenPacket(ctx context.Context) (outbound.PacketConn, error) {
	if g.cfg.kind == TypeLoadBalance {
		return g.lbListenPacket(ctx)
	}
	// Waiting for the first round cannot give a group UDP that no choice below
	// it has. The parent needs that time for another member.
	ready := newUDPQuery()
	if ctx.Err() == nil && (g.cfg.kind == TypeURLTest || g.cfg.kind == TypeSmart) && g.startsNow() && !g.membersReady(ready, false) {
		demandBelow(g, ready)
		return nil, noMember(g.cfg.name, "UDP")
	}
	waitCtx := ctx
	if g.cfg.head && !isProbe(ctx) {
		waitCtx = context.WithValue(ctx, fastTrafficKey{}, true)
	}
	if e := g.awaitFirst(waitCtx); e != nil {
		return nil, e
	}
	ctx = withDialBudget(ctx)
	g.mu.Lock()
	now := g.clk.Now()
	g.useLocked(now)
	g.reevaluateLocked(now, triggerReselect)
	cands := g.candidatesLocked("", true, now)
	g.unlock()
	var errs []error
	var declined error
	for _, i := range cands {
		retry := len(errs) != 0
		if len(errs) == maxAttempts || ctx.Err() != nil || (retry && !retryBudget(ctx)) {
			break
		}
		var pc outbound.PacketConn
		var err error
		attempted := true
		if g.cfg.kind == TypeSmart {
			pc, err, attempted = g.smartListenPacket(ctx, i)
		} else {
			pc, err = g.members[i].ListenPacket(ctx)
			_, attempted = udpAdmission(err)
		}
		if !attempted {
			if retry {
				refundUDPRetry(ctx)
			}
			if declined == nil {
				declined = err
			}
			continue
		}
		if err == nil {
			return pc, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		if len(cands) == 0 || ctx.Err() == nil {
			if declined != nil {
				return nil, fmt.Errorf("group %q: %w", g.cfg.name, declined)
			}
			return nil, noMember(g.cfg.name, "UDP")
		}
		return nil, fmt.Errorf("group %q: %w", g.cfg.name, ctx.Err())
	}
	return nil, fmt.Errorf("group %q: %d member(s) failed: %w", g.cfg.name, len(errs), errors.Join(errs...))
}

func (g *autoGroup) newObserver(i int, host string) *observer {
	o := &observer{clk: g.clk}
	if g.cfg.kind == TypeSmart {
		o.noReply = noReplyTimeout
	}
	o.report = func(ok bool, ttfb time.Duration, has bool) {
		if ok {
			g.realSuccess(i, host, ttfb, has)
		} else {
			g.realFailure(i, host, false)
		}
	}
	return o
}

// realFailure: a dial error, or data written and the connection closed/errored
// with zero bytes back. Smart v2 attribution/soft timeout uses smartObserver.
// refused (url-test only) marks a dial error where the member's proxy server
// itself refused the TCP connection (see serverRefused): it triggers the
// re-test at once instead of after urlTestFailCount failures.
func (g *autoGroup) realFailure(i int, host string, refused bool) {
	g.mu.Lock()
	defer g.unlock()
	now := g.clk.Now()
	s := &g.st[i]
	switch g.cfg.kind {
	case TypeURLTest:
		if i != g.cur && (g.cfg.fixed == "" || i != g.cfg.fixedIndex) {
			return
		}
		kept := s.failTimes[:0]
		for _, t := range s.failTimes {
			if now.Sub(t) < urlTestFailWindow {
				kept = append(kept, t)
			}
		}
		s.failTimes = append(kept, now)
		if len(s.failTimes) >= g.cfg.maxFailed || refused {
			if refused {
				s.healthAt = now
				s.observationEpoch++
				s.probed = true
				s.probeOK = false
				g.reevaluateLocked(now, triggerPassive)
			}
			s.failTimes = nil
			g.triggerRoundLocked()
		}
	case TypeFallback:
		if i != g.cur && (g.cfg.fixed == "" || i != g.cfg.fixedIndex) {
			// A backup was tried after the current member failed. Its own
			// server refusing us is as certain here; anything else is not.
			if refused && g.fallbackUpLocked(i) {
				s.healthAt = now
				s.observationEpoch++
				s.probed = true
				s.probeOK = false
				g.reevaluateLocked(now, triggerPassive)
				g.triggerRoundLocked()
			}
			return
		}
		window := g.cfg.timeout
		if window <= 0 {
			window = defaultTimeout
		}
		kept := s.failTimes[:0]
		for _, t := range s.failTimes {
			if now.Sub(t) < window {
				kept = append(kept, t)
			}
		}
		s.failTimes = append(kept, now)
		s.consec = len(s.failTimes)
		if len(s.failTimes) >= g.cfg.maxFailed || refused {
			if refused {
				// The proxy server itself refused us. Do not wait for a probe
				// round that keeps old health when its test site is down too.
				s.healthAt = now
				s.observationEpoch++
				s.probed = true
				s.probeOK = false
				g.reevaluateLocked(now, triggerPassive)
			}
			s.failTimes = nil
			s.consec = 0
			g.triggerRoundLocked()
		}
	case TypeLoadBalance:
		s.healthAt = now
		s.observationEpoch++
		s.consec++
		if s.consec >= g.cfg.maxFailed || refused {
			s.recovery.observe(false, now)
		}
		if s.recovery.down {
			// Coming back takes two good probes; one round is not enough.
			g.scheduleRecoveryLocked(i, now)
		}
		if s.consec == g.cfg.maxFailed {
			// The member is now skipped; re-test at once so that it can
			// come back as soon as it answers probes again.
			g.triggerRoundLocked()
		}
	case TypeSmart:
		if g.closed {
			return
		}
		s.healthAt = now
		s.observationEpoch++
		g.smartFailLocked(i, now)
		if host != "" {
			g.sites.record(host, i, false, now, g.cur)
		}
		g.reevaluateLocked(now, triggerPassive)
	}
}

func (g *autoGroup) realSuccess(i int, host string, ttfb time.Duration, hasTTFB bool) {
	if g.cfg.kind == TypeURLTest {
		return
	}
	g.mu.Lock()
	defer g.unlock()
	now := g.clk.Now()
	switch g.cfg.kind {
	case TypeFallback:
		g.st[i].consec = 0
		g.st[i].failTimes = nil
		g.reevaluateLocked(now, triggerPassive)
		return
	case TypeLoadBalance:
		g.st[i].healthAt = now
		g.st[i].observationEpoch++
		g.st[i].consec = 0
		g.st[i].probeOK = true
		g.st[i].recovery.observe(true, now)
	case TypeSmart:
		if g.closed {
			return
		}
		g.st[i].healthAt = now
		g.st[i].observationEpoch++
		g.smartSuccessLocked(i, ttfb, hasTTFB, now)
		if host != "" {
			g.sites.record(host, i, true, now, g.cur)
		}
		g.smartReevalLocked(now, true)
	}
}

// Snapshot reports per-member state without any destination information.
func (g *autoGroup) Snapshot() Snapshot {
	g.mu.Lock()
	defer g.unlock()
	now := g.clk.Now()
	if g.cfg.kind == TypeURLTest && (g.cold || !g.fallbackUpLocked(g.cur)) {
		g.urlTestReevalLocked(now, triggerReselect)
	}
	if (g.cfg.kind == TypeFallback) || (g.cfg.kind == TypeLoadBalance && g.cfg.fixed != "" && !g.fallbackUpLocked(g.cur)) {
		i, trigger := g.fallbackPickLocked(triggerReselect)
		g.switchToLocked(i, now, trigger)
	}
	s := Snapshot{Name: g.cfg.name, Type: g.cfg.kind, Current: g.cfg.members[g.cur], Fixed: g.cfg.fixed}
	if g.cfg.kind == TypeSmart && g.cold && g.cfg.fixed == "" {
		s.Current = ""
	}
	if g.cfg.fixed != "" {
		i, ok := g.fixedHealthyLocked()
		g.observeFixedLocked(ok, triggerReselect)
		if ok {
			s.Current = g.cfg.members[i]
		}
	}
	if g.cfg.kind == TypeSmart {
		s.SelectionMode = g.cfg.scope
		s.LearnedSites = g.learnedSitesLocked(now)
		s.Reason = "insufficient_data"
	}
	if g.cfg.fixed != "" {
		if s.Current == g.cfg.fixed {
			s.Reason = "fixed"
		} else {
			s.Reason = "fixed_fallback"
		}
	}
	s.ConfirmRequired = g.cfg.confirms
	s.ConfirmProgress = g.gate.wins
	if g.gate.candidate >= 0 && g.gate.wins > 0 {
		s.Candidate = g.cfg.members[g.gate.candidate]
	}
	s.RemainingDwell = max(time.Duration(0), g.cfg.dwell-now.Sub(g.curSince))
	minute, mostDials := now.Unix()/60, 0
	for i, st := range g.st {
		m := MemberSnapshot{
			Name: g.cfg.members[i], UDP: g.members[i].UDP(),
			Probed: st.probed, ProbeOK: st.probeOK, ProbeFailed: st.lastProbeFailed, ProbeLatency: st.probeLat, ProbeAt: st.probeAt,
			Failures: st.consec,
		}
		switch g.cfg.kind {
		case TypeURLTest:
			m.Priority = g.cfg.priority[i]
			m.Failures = 0
			for _, t := range st.failTimes {
				if now.Sub(t) < urlTestFailWindow {
					m.Failures++
				}
			}
		case TypeSmart:
			// Keep the header and rows on the same sample. A tie keeps the first member.
			m.TCPDials10m = st.tcpDials10m(minute)
			if m.TCPDials10m > mostDials {
				mostDials, s.MostUsedMember = m.TCPDials10m, m.Name
				if s.Fixed == "" {
					s.Reason = "lowest_cost"
				}
			}
			m.ScoreParts, m.EffectiveSamples, m.DecisionKnown = g.scorePartsLocked(i, nil, now)
			if m.ScoreParts.RealMS != nil {
				m.Latency = msDur(*m.ScoreParts.RealMS)
			}
			m.SuccessRate, m.SampleCount = st.real.rate(now)
			d, _, _ := st.dial.value(now)
			m.DialLatency = msDur(d)
			m.HealthState = "healthy"
			if g.suspectCountLocked(i, now) > 0 {
				m.HealthState = "suspect"
			}
			if !g.fallbackUpLocked(i) {
				m.HealthState = "open"
				m.CooldownUntil = st.openUntil
				if m.CooldownUntil.IsZero() {
					m.CooldownUntil = st.recovery.observed.Add(15 * time.Second)
				}
				if st.recovery.successes > 0 {
					m.HealthState = "recovering"
					m.CooldownUntil = st.recovery.first.Add(10 * time.Second)
				}
			}

			m.Penalty = msDur(g.penaltyLocked(i, now))
			m.Priority = g.cfg.priority[i]
			m.Score = msDur(g.scoreLocked(i, now))
		}
		s.Members = append(s.Members, m)
	}
	return s
}

// weightedLatency preserves exact old url-test arithmetic at weight 1.
func (g *autoGroup) weightedLatency(i int) time.Duration {
	v, n := g.medianLocked(i, g.clk.Now())
	if n == 0 {
		v = g.st[i].probeLat
	}
	return time.Duration(float64(v) * g.cfg.priority[i])
}

// ProbeSample is one member's real HTTP(S) result within a manual round.
// A failed sample must carry Err; Latency is not used on failure.
type ProbeSample struct {
	observationEpoch uint64
	versioned        bool
	Started          time.Time
	Name             string
	Latency          time.Duration
	ColdLatency      time.Duration
	At               time.Time
	Err              error
}

// RecordProbe retains the single-result API for existing callers.
func (g *autoGroup) RecordProbe(name string, lat time.Duration, at time.Time, err error) {
	g.RecordProbeRound([]ProbeSample{{Name: name, Latency: lat, At: at, Err: err}})
}

// RecordProbeRound installs one collected manual round atomically and evaluates
// selection only after all accepted samples have updated health and active priors. In
// particular, Smart's cold-start choice must see the whole round, not whichever
// member happened to finish first. Callers must discard canceled rounds.
func (g *autoGroup) RecordProbeRound(results []ProbeSample) {
	g.mu.Lock()
	defer g.unlock()
	if g.closed {
		return
	}
	g.acceptSamplesLocked(results)
}

// Same-URL manual samples are proxy health, not private to the probed group.
func (g *autoGroup) RecordURLProbe(url string, sample ProbeSample) {
	if g.cfg.head && g.cfg.url == url && (g.cfg.kind == TypeURLTest || g.cfg.kind == TypeFallback || g.cfg.kind == TypeSmart || g.cfg.kind == TypeLoadBalance) {
		g.RecordProbeRound([]ProbeSample{sample})
	}
}

// Runtime group graph is acyclic (validated by the kernel). Unknown health is
// optimistic for ordinary leaves, but an empty or wholly failed group is down.
// ClientHealth returns the latest underlying health observation time as well
// as OR health. The validated graph is acyclic; parent and child locks never
// form a cycle. A parent's newer probe must not be overwritten by stale child data.
func (g *autoGroup) ClientHealth() (bool, time.Time) { return g.clientHealth(nil) }
func (g *autoGroup) clientHealth(q *udpQuery) (bool, time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	alive := false
	var at time.Time
	for i := range g.members {
		if g.fallbackUpWithLocked(i, q) {
			alive = true
		}
		t := g.st[i].probeAt
		if g.st[i].healthAt.After(t) {
			t = g.st[i].healthAt
		}
		if _, ct, _ := q.nestedHealth(g.members[i]); ct.After(t) {
			t = ct
		}
		if t.After(at) {
			at = t
		}
	}
	return alive, at
}
func (g *autoGroup) ClientAlive() bool { alive, _ := g.ClientHealth(); return alive }

// Fixed is a persistent preference, never cleared by transient health. Runtime
// selection falls back to the group's normal algorithm until it recovers.
func (g *autoGroup) fixedHealthyLocked() (int, bool) {
	i := g.cfg.fixedIndex
	return i, g.cfg.fixed != "" && i >= 0 && i < len(g.members) && g.fallbackUpLocked(i)
}

// SetFixed updates only the manual preference; learned scores, member objects,
// live sessions and active probes belong to this same group and are retained.
func (g *autoGroup) SetFixed(name string) error {
	g.mu.Lock()
	defer g.unlock()
	i := -1
	if name != "" {
		for n, m := range g.cfg.members {
			if m == name {
				i = n
				break
			}
		}
		if i < 0 {
			return fmt.Errorf("fixed target is not a member")
		}
	}
	if g.lb != nil && g.cfg.fixed != name {
		g.lb.fixedEpoch++
	}
	g.cfg.fixed = name
	g.cfg.fixedIndex = i
	g.fixedOwnHealth = false
	g.gate.reset()
	g.rankAt = time.Time{}
	g.hardDirty = true
	if g.challengeStop != nil {
		g.challengeStop()
		g.challengeStop = nil
	}
	g.challengeActive = false
	if i >= 0 && g.fallbackUpLocked(i) {
		g.switchToLocked(i, g.clk.Now(), triggerFixed)
		g.recordEffectiveLocked(i, triggerFixed)
	} else if i < 0 && g.cfg.kind == TypeSmart && g.cold {
		g.effective = -1 // no automatic selection until bootstrap
	} else {
		g.recordEffectiveLocked(g.cur, triggerReselect)
	}
	return nil
}

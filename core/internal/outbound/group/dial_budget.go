package group

import (
	"context"
	"sync"
	"time"
)

// One request shares its bounded retry budget through nested groups/via hops.
type dialBudget struct {
	mu            sync.Mutex
	active, total int
}
type budgetKey struct{}

func (b *dialBudget) acquire() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active >= 2 || b.total >= 3 {
		return false
	}
	b.active++
	b.total++
	return true
}
func (b *dialBudget) release() { b.mu.Lock(); b.active--; b.mu.Unlock() }

func (b *dialBudget) retry() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.total >= 3 {
		return false
	}
	b.total++
	return true
}

func withDialBudget(ctx context.Context) context.Context {
	if isProbe(ctx) || ctx.Value(budgetKey{}) != nil {
		return ctx
	}
	return context.WithValue(ctx, budgetKey{}, &dialBudget{active: 1, total: 1})
}
func retryBudget(ctx context.Context) bool {
	b, _ := ctx.Value(budgetKey{}).(*dialBudget)
	return b == nil || b.retry()
}

// A retry must reserve before descending into another group. Return just
// that reservation if the entire branch declined without an actual open.
func refundUDPRetry(ctx context.Context) {
	if b, _ := ctx.Value(budgetKey{}).(*dialBudget); b != nil {
		b.mu.Lock()
		b.total--
		b.mu.Unlock()
	}
}

// firstRecoveryDelay precedes the first directed check of a member.
const firstRecoveryDelay = 5 * time.Second

func recoveryDelay(step int) time.Duration {
	waits := [...]time.Duration{firstRecoveryDelay, 15 * time.Second, 30 * time.Second, 60 * time.Second, 300 * time.Second}
	return waits[min(step, len(waits)-1)]
}

func (g *autoGroup) scheduleRecoveryLocked(i int, now time.Time) {
	s := &g.st[i]
	if !g.activeLocked() || s.recoveryStop != nil {
		return
	}
	delay := recoveryDelay(s.recoveryStep)
	s.recoveryDue = now.Add(delay)
	s.recoveryStop = g.clk.AfterFunc(delay, func() {
		g.mu.Lock()
		s.recoveryStop = nil
		if !g.activeLocked() {
			g.mu.Unlock()
			return
		}
		// The suspicion can expire or be corrected while waiting for this
		// timer. Only a member already down needs unconditional recovery.
		if g.cfg.kind == TypeSmart && !s.recovery.down && g.suspectCountLocked(i, g.clk.Now()) == 0 {
			s.recoveryStep = 0
			g.mu.Unlock()
			return
		}
		ctx := g.ctx
		g.wg.Add(1)
		g.mu.Unlock()
		go func() {
			defer g.wg.Done()
			r := g.measuredProbe(ctx, i)
			g.mu.Lock()
			defer g.unlock()
			if ctx.Err() != nil || g.closed {
				return
			}
			// Do not convict a healthy member from a stale verification.
			if r.Err != nil && !s.recovery.down {
				smart := g.cfg.kind == TypeSmart
				suspects := g.suspectCountLocked(i, g.clk.Now())
				if (smart && suspects == 0) || (!smart && (!s.probed || s.probeOK)) {
					s.recoveryStep = 0
					return
				}
				if !smart || suspects < 2 {
					s.recoveryStep++
					g.scheduleRecoveryLocked(i, g.clk.Now())
					return
				}
			}
			trigger := triggerReselect
			if g.addProbeLocked(i, r) {
				trigger = triggerProbe
			}
			if r.Err != nil {
				s.recoveryStep++
			} else {
				s.recoveryStep = 0
			}
			if s.recovery.down {
				g.scheduleRecoveryLocked(i, g.clk.Now())
			} else {
				s.recoveryStep = 0
			}
			g.reevaluateLocked(g.clk.Now(), trigger)
			if trigger == triggerProbe {
				g.observeProbeLocked()
			}
		}()
	})
}

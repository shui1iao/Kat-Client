package group

import (
	"context"
	"fmt"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

// Preserve ErrNoMember for callers, but don't turn a child's local admission
// decision into a transport failure at every level of a nested policy.
var errUDPTrialBusy = fmt.Errorf("UDP recovery pending: %w", outbound.ErrNoMember)

// A group may wrap or join errors from several attempts. A genuine failed
// attempt alongside a busy sibling must still count as a transport failure.
func udpTrialBusyOnly(err error) bool {
	for err != nil {
		if err == errUDPTrialBusy {
			return true
		}
		switch e := err.(type) {
		case interface{ Unwrap() error }:
			err = e.Unwrap()
		case interface{ Unwrap() []error }:
			children := e.Unwrap()
			for _, child := range children {
				if !udpTrialBusyOnly(child) {
					return false
				}
			}
			return len(children) != 0
		default:
			return false
		}
	}
	return false
}

// Smart UDP recovery is driven solely by real sessions. The group lock protects
// this state; no timer, HTTP result or successful socket creation revives UDP.
type udpRecovery struct {
	epoch    uint64
	failures int
	opening  bool
	retryAt  time.Time
}

func (r *udpRecovery) ready(now time.Time) bool {
	return r.failures == 0 || (!r.opening && !now.Before(r.retryAt))
}

// Reserve only when actually trying this candidate, never for unused backups.
// The third result is false if the candidate lost eligibility after ranking.
func (g *autoGroup) smartListenPacket(ctx context.Context, i int) (outbound.PacketConn, error, bool) {
	g.mu.Lock()
	if !g.fallbackUpLocked(i) || !g.members[i].UDP() {
		g.mu.Unlock()
		return nil, nil, false
	}
	r := &g.st[i].udpRecovery
	if !r.ready(g.clk.Now()) {
		g.mu.Unlock()
		return nil, errUDPTrialBusy, false
	}
	trial := r.failures != 0
	if trial {
		r.epoch++ // retire any unanswered trial before starting its replacement
		r.opening = true
	}
	epoch := r.epoch
	g.mu.Unlock()

	pc, err := g.members[i].ListenPacket(ctx)
	busy := udpTrialBusyOnly(err)
	if err != nil && !busy && !ignoredFailure(ctx, err) {
		g.udpResult(i, epoch, false)
	} else if trial {
		g.mu.Lock()
		if !g.closed && r.epoch == epoch {
			r.opening = false
			// Lease the trial through its first reply. Silence, caller close and
			// cancellation are not failures, but cannot block all future trials.
			// A busy child never opened a transport: release the permit
			// without renewing the parent's already elapsed lease.
			if !busy {
				r.retryAt = g.clk.Now().Add(recoveryDelay(r.failures - 1))
			}
		}
		g.mu.Unlock()
	}
	if err != nil {
		// A child that only declined its own trial opened nothing: it must not
		// use up the attempts meant for the members ranked after it.
		return nil, err, !busy
	}
	return &obsPacket{PacketConn: pc, clk: g.clk,
		report: func(ok bool) { g.udpResult(i, epoch, ok) },
		busy:   func() { g.udpTrialDeclined(i, epoch) }}, nil, true
}

// A nested member may open lazily and decline its trial only at the first
// write. Nothing was sent, so the lease taken at setup must not outlive it.
func (g *autoGroup) udpTrialDeclined(i int, epoch uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r := &g.st[i].udpRecovery; !g.closed && r.epoch == epoch && r.failures != 0 {
		r.retryAt = g.clk.Now()
	}
}

func (g *autoGroup) udpResult(i int, epoch uint64, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := &g.st[i].udpRecovery
	if g.closed || r.epoch != epoch {
		return
	}
	if ok {
		// obsPacket reports the first actual datagram only once. A single
		// long-lived association must be able to restore a one-member group.
		*r = udpRecovery{epoch: epoch}
		return
	}
	r.epoch++ // invalidate outstanding setups and callbacks from this cohort
	r.opening = false
	r.retryAt = g.clk.Now().Add(recoveryDelay(r.failures))
	r.failures++
}

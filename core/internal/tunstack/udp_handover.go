package tunstack

import "context"

// Called once at the end of a successful direct send, never at enqueue or
// while an outbound may still be selecting its physical socket.
func (c *sourceConn) DirectDatagramDone() { c.directDone.Add(1) }

// The immutable Flow held by the kernel predates a selective handover. Only
// the runtime that re-admitted this exact source can confirm the new epoch.
func (c *sourceConn) AdmittedUDPEpoch(epoch uint64) bool {
	c.r.mu.Lock()
	defer c.r.mu.Unlock()
	return c.key.epoch == epoch && c.currentLocked()
}

// QuiesceExceptDirect is used only after the manager proves one physical
// family unchanged. No new admissions until Resume. A removed source can
// still be running an external write, so drain active handlers, not just
// udpSources. Failure/disable still takes the ordinary full Quiesce path.
func (r *Runtime) QuiesceExceptDirect(ctx context.Context, keepIPv6 bool) error {
	r.mu.Lock()
	if r.stopping || r.paused || r.err != nil || r.ctx.Err() != nil {
		r.mu.Unlock()
		return context.Canceled
	}
	r.paused = true
	r.reasm.reset()
	var wait []<-chan struct{}
	for conn := range r.active {
		c, ok := conn.(*sourceConn)
		if !ok {
			continue
		}
		if c.key.source.Addr().Is6() == keepIPv6 && c.key.epoch == r.cfg.Epoch() &&
			r.udpSources[c.key] == c && c.admitted > 0 && c.directDone.Load() == c.admitted {
			c.carry = true
			continue
		}
		c.retired = make(chan struct{})
		wait = append(wait, c.retired)
		c.cancel()
	}
	r.mu.Unlock()
	for _, done := range wait {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return ctx.Err()
}

// Only completed direct sources remain, with both the local and OS gates
// still closed. Do not change the source address or any socket ownership.
func (r *Runtime) resumeDirectLocked() {
	for key, c := range r.udpSources {
		if !c.carry {
			continue
		}
		delete(r.udpSources, key)
		c.key.epoch = r.cfg.Epoch()
		c.carry = false
		r.udpSources[c.key] = c
	}
}

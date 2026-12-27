package direct

import (
	"context"
	"net"
	"net/netip"
	"time"
)

const tcpFallbackDelay = 250 * time.Millisecond

// candidateOrder preserves the preferred family and the order within each
// family. Never reorder the resolver/observer's slice or race the same IP twice.
func candidateOrder(ips []netip.Addr) []netip.Addr {
	var first, other []netip.Addr
	seen := make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		if seen[ip] {
			continue
		}
		seen[ip] = true
		if ip.Is4() == ips[0].Is4() {
			first = append(first, ip)
		} else {
			other = append(other, ip)
		}
	}
	order := make([]netip.Addr, 0, len(seen))
	for len(first) > 0 && len(other) > 0 {
		order = append(order, first[0], other[0])
		first, other = first[1:], other[1:]
	}
	return append(append(order, first...), other...)
}

// DialCandidates races only literal TCP sockets for one already routed hop.
// Policy checks and reports run on the caller, never on a losing goroutine.
// The dialer must honor context cancellation, like net.Dialer.DialContext.
func DialCandidates(ctx context.Context, ips []netip.Addr, port uint16,
	dial func(context.Context, string, string) (net.Conn, error),
	blocked func(context.Context, netip.AddrPort) bool, report func(error),
) (net.Conn, netip.Addr, error) {
	var none netip.Addr
	if len(ips) == 0 {
		return nil, none, errNoAddress
	}
	if len(ips) > 1 {
		ips = candidateOrder(ips)
	}
	// Avoid a goroutine and a timer on the common literal/single-IP path.
	if len(ips) == 1 {
		ap := netip.AddrPortFrom(ips[0], port)
		if blocked != nil && blocked(ctx, ap) {
			return nil, none, ErrBlocked
		}
		if err := ctx.Err(); err != nil {
			return nil, none, err
		}
		c, err := dial(ctx, "tcp", ap.String())
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err == nil {
			return c, ap.Addr(), nil
		}
		if c != nil {
			c.Close()
		}
		if report != nil {
			report(err)
		}
		return nil, none, err
	}

	type result struct {
		conn net.Conn
		ip   netip.Addr
		err  error
		id   int
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Unbuffered: ownership passes to the caller only if it receives the
	// result. Even a successful late dial after cancellation closes itself.
	results := make(chan result)
	deadline, bounded := ctx.Deadline()
	start := func(attempt context.Context, ap netip.AddrPort, id int) {
		if ctx.Err() != nil {
			return
		}
		c, err := dial(attempt, "tcp", ap.String())
		if attempt.Err() != nil {
			err = context.Cause(attempt)
		}
		select {
		case results <- result{c, ap.Addr(), err, id}:
		case <-ctx.Done():
			if c != nil {
				c.Close()
			}
		}
	}
	// One preferred dial keeps the full caller budget. Only the second slot
	// rotates, and only while another address is waiting for it. If the
	// preferred dial fails, the running fallback takes its place and budget.
	type slot struct {
		id     int
		cancel context.CancelCauseFunc
	}
	var preferred, fallback slot
	var staggerTimer, rotateTimer *time.Timer
	var stagger, rotate <-chan time.Time
	arm := func(t **time.Timer, d time.Duration) <-chan time.Time {
		if *t == nil {
			*t = time.NewTimer(d)
		} else {
			(*t).Reset(d)
		}
		return (*t).C
	}
	defer func() {
		for _, t := range []*time.Timer{staggerTimer, rotateTimer} {
			if t != nil {
				t.Stop()
			}
		}
		for _, s := range []slot{preferred, fallback} {
			if s.cancel != nil {
				s.cancel(nil)
			}
		}
	}()
	// Decide policy first: an address that may not be dialed must neither
	// shorten a running fallback's time nor push it out.
	if blocked != nil {
		allowed := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			if ctx.Err() != nil {
				break
			}
			if !blocked(ctx, netip.AddrPortFrom(ip, port)) {
				allowed = append(allowed, ip)
			}
		}
		ips = allowed
		if err := ctx.Err(); err != nil {
			if report != nil {
				report(err)
			}
			return nil, none, err
		}
	}
	last := ErrBlocked
	next := 0
	for preferred.id != 0 || fallback.id != 0 || len(ips) > 0 {
		if err := ctx.Err(); err != nil {
			if report != nil {
				report(err)
			}
			return nil, none, err
		}
		if stagger == nil && (preferred.id == 0 || fallback.id == 0) && len(ips) > 0 {
			ap := netip.AddrPortFrom(ips[0], port)
			ips = ips[1:]
			next++
			attempt, stop := context.WithCancelCause(ctx)
			if preferred.id == 0 {
				preferred = slot{next, stop}
			} else {
				fallback = slot{next, stop}
				rotate = nil
				if len(ips) > 0 {
					slice := tcpFallbackDelay
					if bounded {
						slice = time.Until(deadline) / time.Duration(len(ips)+1)
					}
					rotate = arm(&rotateTimer, slice)
				}
			}
			go start(attempt, ap, next)
			if fallback.id == 0 && len(ips) > 0 {
				delay := tcpFallbackDelay
				if bounded {
					delay = min(delay, time.Until(deadline)/2)
				}
				stagger = arm(&staggerTimer, delay)
			}
		}
		select {
		case <-ctx.Done():
			continue
		case <-stagger:
			stagger = nil
		case <-rotate:
			rotate = nil
			if fallback.id != 0 && len(ips) > 0 {
				fallback.cancel(context.DeadlineExceeded)
			}
		case r := <-results:
			if r.id == preferred.id {
				preferred.cancel(nil)
				preferred, fallback = fallback, slot{}
			} else {
				fallback.cancel(nil)
				fallback = slot{}
			}
			rotate = nil
			if r.err == nil && ctx.Err() == nil {
				return r.conn, r.ip, nil
			}
			if r.conn != nil {
				r.conn.Close()
			}
			last = r.err
			if ctx.Err() != nil {
				last = ctx.Err()
			}
			if report != nil {
				report(last)
			}
			if ctx.Err() != nil {
				return nil, none, ctx.Err()
			}
			// A real failure releases its slot immediately, without delay.
			stagger = nil
		}
	}
	return nil, none, last
}

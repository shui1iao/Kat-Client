package kernel

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"iter"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/shui1iao/Kat/internal/outbound/anytls"
	"github.com/shui1iao/Kat/internal/sniff"
)

// sniffResult is what sniffing learned about one connection or UDP target.
type sniffResult struct {
	proto        string // tls | http | quic ("" = unknown)
	host         string // sniffed domain ("" = none)
	override     bool   // replace an IP destination by host
	skipFallback bool   // raw SNI/Host hit skip_domain: forbid override and DNS map fallback
	uploadErr    error  // TCP only: completed upload handed to relay for reply drain
}

type sniffKey struct{}

func withSniff(ctx context.Context, r *sniffResult) context.Context {
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, sniffKey{}, r)
}

func sniffOf(ctx context.Context) *sniffResult {
	r, _ := ctx.Value(sniffKey{}).(*sniffResult)
	return r
}

func isECHOuterSNI(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "cloudflare-ech.com" || strings.HasSuffix(h, ".cloudflare-ech.com")
}

func (o *SniffOptions) applyResult(proto, rawHost string) *sniffResult {
	res := &sniffResult{proto: proto}
	if o != nil {
		res.override = o.OverrideDestination
	}
	trimmed := strings.TrimSuffix(strings.TrimSpace(rawHost), ".")
	h := strings.ToLower(trimmed)
	if h == "" || isECHOuterSNI(h) {
		res.override = false
		return res
	}
	if o.skipDomain(h) {
		res.override = false
		res.skipFallback = true
		if dom := sniff.DomainOnly(trimmed); dom != "" {
			if _, e := dnsName(dom); e == nil {
				res.host = dom
			}
		}
		return res
	}
	dom := sniff.DomainOnly(trimmed)
	if dom == "" {
		res.override = false
		return res
	}
	if _, e := dnsName(dom); e != nil {
		res.override = false
		return res
	}
	res.host = dom
	return res
}

// target applies override_destination: an IP destination becomes the
// sniffed domain (the server resolves it). A domain destination or a LAN /
// private IP destination is kept.
func (r *sniffResult) target(a Address) Address {
	if r == nil || !r.override || r.host == "" {
		return a
	}
	ip, e := netip.ParseAddr(a.Host)
	if e != nil || isLANTargetIP(ip) {
		return a
	}
	return Address{r.host, a.Port}
}

// sniffWanted reports whether the TCP stream to port must be sniffed. It is
// false without sniffing on the inbound, for ports not listed and when the
// result could not change anything (no rules and no override).
func (s *Server) sniffWanted(ctx context.Context, port uint16, udp bool) *SniffOptions {
	im := inboundMetaOf(ctx)
	if im == nil || im.sniff == nil || !im.sniff.Enabled {
		return nil
	}
	o := im.sniff
	l := o.tcp
	if udp {
		l = o.udp
	}
	if !l.Contains(port) {
		return nil
	}
	if !o.OverrideDestination && !s.networkPolicy() {
		return nil
	}
	return o
}

type readResult struct {
	b   []byte
	err error
}

// sniffStream reads the client's first data on a sniffed port, at most until
// the sniff timeout. It returns the context carrying the result, the client
// stream to relay from (wrapped only when a read is still pending at the
// timeout) and the bytes already read, which the caller forwards to the
// destination right after dialing. Reads run in a goroutine instead of using
// deadlines: a deadline error is sticky on some decoded streams.
func (s *Server) sniffStream(ctx context.Context, c net.Conn, target Address) (context.Context, net.Conn, []byte) {
	o := s.sniffWanted(ctx, target.Port, false)
	if o == nil {
		return ctx, c, nil
	}
	timer := time.NewTimer(o.Timeout.value())
	defer timer.Stop()
	var buf []byte
	res := &sniffResult{override: o.OverrideDestination}
	ch := make(chan readResult, 1)
	for {
		b := make([]byte, 4096)
		go func() {
			n, err := c.Read(b)
			ch <- readResult{b[:n], err}
		}()
		select {
		case r := <-ch:
			buf = append(buf, r.b...)
			proto, _, rawHost, st := sniff.StreamRaw(buf)
			if st == sniff.Done {
				res = o.applyResult(proto, rawHost)
			}
			if r.err != nil {
				return withSniff(ctx, res), &sniffedConn{Conn: c, err: r.err}, buf
			}
			if st != sniff.NeedMore || len(buf) >= sniff.MaxStream {
				return withSniff(ctx, res), c, buf
			}
		case <-timer.C:
			return withSniff(ctx, res), &sniffedConn{Conn: c, pending: ch}, buf
		}
	}
}

// sniffedConn delivers the outcome of the read that was still pending (or
// the error that ended sniffing) before reading from the stream again.
type sniffedConn struct {
	net.Conn
	mu      sync.Mutex
	pending chan readResult
	rest    []byte
	err     error
}

func (c *sniffedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending != nil {
		r := <-c.pending
		c.pending = nil
		c.rest, c.err = r.b, r.err
	}
	if len(c.rest) > 0 {
		n := copy(p, c.rest)
		c.rest = c.rest[n:]
		return n, nil
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

func (c *sniffedConn) CloseWrite() error { return closeWrite(c.Conn) }

// forwardSniffed writes the bytes read while sniffing to the destination.
func forwardSniffed(ctx context.Context, out io.Writer, b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Relay does not own the connection yet. Interrupt a blocked first
	// Write on flow cancellation, and disarm the hook before handoff.
	var stop func() bool
	var closed chan struct{}
	if c, ok := out.(net.Conn); ok && ctx.Done() != nil {
		closed = make(chan struct{})
		stop = context.AfterFunc(ctx, func() {
			c.Close()
			close(closed)
		})
	}
	n, e := out.Write(b)
	up, _ := meters(ctx)
	up.add(n)
	if stop != nil && !stop() {
		<-closed
		return ctx.Err()
	}
	if anytls.CanDrainReply(e) {
		// The sniffed TCP flow owns this result until relay starts. Hand
		// off the failed upload instead of retrying or dropping the reply.
		if sn := sniffOf(ctx); sn != nil {
			sn.uploadErr = e
			return ctx.Err()
		}
	}
	return e
}

// ---- UDP (QUIC) ----

// A single UDP association/peer can multiplex independent QUIC connections.
// Never reuse SNI on the basis of the remote endpoint alone. Keep only a
// bounded number of CID tuples and hold only identifiable handshake traffic.
type udpSniffer struct {
	opt *SniffOptions
	// Reply readers share only CID lookup, last and the published decision
	// with sendLoop. Never hold mu during sniffing or forwarding.
	mu      sync.Mutex
	targets map[Address][]*udpSniffState
	count   int
	held    int // bytes held over all targets
	timer   *time.Timer
}

type udpSniffState struct {
	key       quicConnectionID
	serverCID string // observed on a uniquely attributable subsequent long header

	res     *sniffResult // decided; nil while sniffing
	q       *sniff.QUIC
	quic    bool // at least one Initial was decrypted
	held    []packet
	expires time.Time
	last    time.Time
}

type quicConnectionID struct {
	version    uint32
	dcid, scid string
}

func quicIDs(p []byte) (quicConnectionID, bool) {
	if len(p) < 7 || p[0]&0xc0 != 0xc0 {
		return quicConnectionID{}, false
	}
	d := int(p[5])
	if d > 20 || len(p) < 7+d {
		return quicConnectionID{}, false
	}
	n := int(p[6+d])
	if n > 20 || len(p) < 7+d+n {
		return quicConnectionID{}, false
	}
	return quicConnectionID{binary.BigEndian.Uint32(p[1:5]), string(p[6 : 6+d]), string(p[7+d : 7+d+n])}, true
}

// A server Initial or Handshake echoes the client's SCID as its DCID,
// possibly empty. Learn its nonempty SCID only for a unique live connection.
func (u *udpSniffer) observeReply(peer Address, p []byte, idle time.Duration) {
	if u == nil || !u.opt.udp.Contains(peer.Port) {
		return
	}
	id, ok := quicIDs(p)
	if !ok || id.scid == "" {
		return
	}
	handshake := byte(0x20)       // v1 and draft-29
	if id.version == 0x6b3343cf { // v2
		handshake = 0x30
	}
	if !sniff.IsInitial(p) && p[0]&0x30 != handshake {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	now := time.Now()
	var found *udpSniffState
	for _, st := range u.targets[peer] {
		if st.key.version != id.version || st.key.scid != id.dcid || now.Sub(st.last) > idle {
			continue
		}
		if found != nil {
			return
		}
		found = st
	}
	if found != nil && found.res != nil && found.res.proto == sniff.ProtoQUIC && found.serverCID == "" {
		found.serverCID = id.scid
	}
}

func (u *udpSniffer) states() iter.Seq[*udpSniffState] {
	return func(yield func(*udpSniffState) bool) {
		for _, bucket := range u.targets {
			for _, st := range bucket {
				if !yield(st) {
					return
				}
			}
		}
	}
}
func (u *udpSniffer) connection(peer Address, p []byte, id quicConnectionID, long, initial bool, now time.Time, idle time.Duration) *udpSniffState {
	var found *udpSniffState
	short := len(p) > 1 && p[0]&0xc0 == 0x40
	for _, st := range u.targets[peer] {
		if st.res != nil && now.Sub(st.last) > idle {
			continue
		}
		k := st.key
		var match bool
		switch {
		case initial:
			// An Initial ACK can already use the CID selected by the server.
			// Unconfirmed Initials still get independent reassembly state.
			match = id == k || st.serverCID != "" && id.dcid == st.serverCID && id.scid == k.scid && id.version == k.version
		case long:
			match = id.version == k.version && id.scid == k.scid && (id.scid != "" || id.dcid == k.dcid || id.dcid == st.serverCID)
		case short:
			match = bytes.HasPrefix(p[1:], []byte(k.dcid)) || st.serverCID != "" && bytes.HasPrefix(p[1:], []byte(st.serverCID))
		}
		if match {
			if found != nil {
				return nil
			}
			found = st
		}
	}
	if found != nil && long && !initial && id.dcid != found.key.dcid {
		found.serverCID = id.dcid
	}
	return found
}

const (
	maxUDPSniffTargets = 256
	maxHeldDatagrams   = 8
	maxHeldBytes       = 32 << 10
)

// newUDPSniffer returns nil when the association is not sniffed.
func (a *udpAssociation) newUDPSniffer() *udpSniffer {
	im := inboundMetaOf(a.ctx)
	if im == nil || im.sniff == nil || !im.sniff.Enabled || len(im.sniff.udp) == 0 {
		return nil
	}
	if !im.sniff.OverrideDestination && !a.server.networkPolicy() {
		return nil
	}
	return &udpSniffer{opt: im.sniff, targets: map[Address][]*udpSniffState{}}
}

func (u *udpSniffer) timerC() <-chan time.Time {
	if u == nil || u.timer == nil {
		return nil
	}
	return u.timer.C
}

// Shutdown discards undecided datagrams without forwarding them.
func (u *udpSniffer) close() {
	if u.timer != nil {
		u.timer.Stop()
	}
	for st := range u.states() {
		for _, p := range st.held {
			releaseUDPPayload(p.payload)
		}
	}
}

func (u *udpSniffer) packetState(p packet, key quicConnectionID, long, initial bool, now time.Time, idle time.Duration) *udpSniffState {
	u.mu.Lock()
	defer u.mu.Unlock()
	st := u.connection(p.target, p.payload, key, long, initial, now, idle)
	if st == nil {
		// Only a client Initial starts sniffing: anything else (a QUIC
		// connection that predates the association, other UDP) is not held.
		if !initial {
			return nil
		}
		if u.count >= maxUDPSniffTargets {
			u.gc(now, idle)
		}
		if u.count >= maxUDPSniffTargets {
			return nil
		}
		st = &udpSniffState{key: key, q: &sniff.QUIC{}, expires: now.Add(u.opt.Timeout.value()), last: now}
		u.targets[p.target] = append(u.targets[p.target], st)
		u.count++
	}
	st.last = now
	return st
}

func (u *udpSniffer) packet(a *udpAssociation, p packet, idle time.Duration) {
	if !u.opt.udp.Contains(p.target.Port) {
		a.sendOwned(a.ctx, p, idle)
		return
	}
	now := time.Now()
	key, long := quicIDs(p.payload)
	long = long && key.dcid != "" // never index an empty client DCID as a short-header prefix
	initial := long && sniff.IsInitial(p.payload)
	st := u.packetState(p, key, long, initial, now, idle)
	if st == nil {
		a.sendOwned(a.ctx, p, idle)
		return
	}
	if st.res != nil {
		a.sendOwned(withSniff(a.ctx, st.res), p, idle)
		return
	}
	if initial {
		_, rawHost, status := st.q.AddRaw(p.payload)
		switch status {
		case sniff.Done:
			u.decide(a, st, u.opt.applyResult(sniff.ProtoQUIC, rawHost), p, idle)
			return
		case sniff.NeedMore:
			st.quic = true
		}
	}
	if len(st.held) >= maxHeldDatagrams || u.held+len(p.payload) > maxHeldBytes {
		u.decide(a, st, u.fallback(st), p, idle)
		return
	}
	st.held = append(st.held, p)
	u.held += len(p.payload)
	u.arm(now)
}

// fallback is the result when sniffing gives up on a target.
func (u *udpSniffer) fallback(st *udpSniffState) *sniffResult {
	if st.quic {
		return &sniffResult{proto: sniff.ProtoQUIC}
	}
	return &sniffResult{}
}

// decide fixes the target's result and sends the held datagrams, then p.
func (u *udpSniffer) decide(a *udpAssociation, st *udpSniffState, r *sniffResult, p packet, idle time.Duration) {
	u.mu.Lock()
	st.res, st.q = r, nil
	u.mu.Unlock()
	held := st.held
	st.held = nil
	ctx := withSniff(a.ctx, r)
	for _, h := range held {
		u.held -= len(h.payload)
		a.sendOwned(ctx, h, idle)
	}
	if p.payload != nil {
		a.sendOwned(ctx, p, idle)
	}
}

// expire gives up sniffing on targets past their timeout.
func (u *udpSniffer) expire(a *udpAssociation, now time.Time, idle time.Duration) {
	u.timer = nil
	for st := range u.states() {
		if st.res == nil && !now.Before(st.expires) {
			u.decide(a, st, u.fallback(st), packet{}, idle)
		}
	}
	u.arm(now)
}

// arm (re)starts the timer for the earliest pending target.
func (u *udpSniffer) arm(now time.Time) {
	var next time.Time
	for st := range u.states() {
		if st.res == nil && (next.IsZero() || st.expires.Before(next)) {
			next = st.expires
		}
	}
	if next.IsZero() {
		if u.timer != nil {
			u.timer.Stop()
			u.timer = nil
		}
		return
	}
	if u.timer == nil {
		u.timer = time.NewTimer(next.Sub(now))
		return
	}
	u.timer.Reset(next.Sub(now))
}

// gc drops decided targets idle for longer than udp_idle.
func (u *udpSniffer) gc(now time.Time, idle time.Duration) {
	for k, bucket := range u.targets {
		keep := bucket[:0]
		for _, st := range bucket {
			if st.res != nil && now.Sub(st.last) > idle {
				u.count--
				continue
			}
			keep = append(keep, st)
		}
		clear(bucket[len(keep):])
		if len(keep) == 0 {
			delete(u.targets, k)
		} else {
			u.targets[k] = keep
		}
	}

}

// sniffTCP sniffs a TCP stream before its destination is dialed. early, when
// not nil, is called before waiting for client data: protocols whose client
// waits for the server's reply (SOCKS5 CONNECT) are answered first. It
// returns the context carrying the result, the stream to relay from, the
// bytes already read (forward them right after the dial) and whether early
// was called. Without sniffing nothing changes and early is not called.
func (s *Server) sniffTCP(ctx context.Context, c net.Conn, target Address, early func() error) (context.Context, net.Conn, []byte, bool, error) {
	if s.sniffWanted(ctx, target.Port, false) == nil {
		return ctx, c, nil, false, nil
	}
	called := false
	if early != nil {
		if e := early(); e != nil {
			return ctx, c, nil, true, e
		}
		called = true
	}
	ctx, c, first := s.sniffStream(ctx, c, target)
	return ctx, c, first, called, nil
}

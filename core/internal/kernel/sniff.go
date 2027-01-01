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
	if canDrainReply(e) {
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
	opt           *SniffOptions // sender only; nil when TUN sniffing is disabled
	tunGeneration uint64
	tunContext    context.Context
	freshInitial  *udpSniffState // sender only: one self-contained decision, not cached attribution
	// Reply readers share only CID lookup, last and the published decision
	// with sendLoop. Never hold mu during sniffing or forwarding.
	mu      sync.Mutex
	targets map[Address][]*udpSniffState
	count   int
	held    int // bytes held over all targets
	timer   *time.Timer
}

type udpSniffState struct {
	key            quicConnectionID
	serverCID      string // observed on a uniquely attributable subsequent long header
	tunFlow        uint64 // mapping that sent this visit; no reference to its socket or generation
	scidReused     bool   // another untracked Initial precludes matching on the client SCID alone
	ambiguousReply bool   // the same mapping also sent that other Initial

	res     *sniffResult // immutable CID/visit identity; nil while sniffing
	current *sniffResult // sender only: decision input under the current TUN policy
	rawHost string       // sender only: reapply skip_domain and override after reload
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
	u.observeMappedReply(peer, p, idle, 0) // SOCKS has no TUN mapping.
}

func (u *udpSniffer) observeMappedReply(peer Address, p []byte, idle time.Duration, flowID uint64) {
	// A retained connection may learn a server CID on its own mapping even
	// after sniffing was disabled. A reply on another mapping proves nothing.
	if u == nil {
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
		if flowID != 0 && st.tunFlow != flowID {
			continue
		}
		if st.key.version != id.version || st.key.scid != id.dcid || now.Sub(st.last) > idle {
			continue
		}
		if st.ambiguousReply || found != nil {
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
			exact := id.dcid == k.dcid || st.serverCID != "" && id.dcid == st.serverCID
			// The TUN source may outlive both policy and owner. A client SCID
			// alone (including an early 0-RTT flight) is not a destination CID.
			proxyHint := u.tunContext == nil && st.tunFlow == 0 && id.scid != "" && !st.scidReused
			match = id.version == k.version && id.scid == k.scid && (exact || proxyHint)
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
	var o *SniffOptions
	if a.tunSend != nil {
		o = a.server.current().tunUDPOptions()
	} else if im := inboundMetaOf(a.ctx); im != nil {
		o = a.server.udpOptions(im.sniff)
	}
	if o == nil {
		return nil
	}
	return &udpSniffer{opt: o, targets: map[Address][]*udpSniffState{}}
}

func (s *Server) udpOptions(o *SniffOptions) *SniffOptions {
	if o == nil || !o.Enabled || len(o.udp) == 0 || !o.OverrideDestination && !s.networkPolicy() {
		return nil
	}
	return o
}

func (u *udpSniffer) wants(port uint16) bool {
	return u.opt != nil && u.opt.udp.Contains(port)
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
		u.timer = nil
	}
	for st := range u.states() {
		for _, p := range st.held {
			releaseUDPPayload(p.payload)
		}
		st.held, st.q = nil, nil
	}
	u.held = 0
}

func (u *udpSniffer) packetState(p packet, key quicConnectionID, long, initial bool, now time.Time, idle time.Duration) *udpSniffState {
	u.mu.Lock()
	defer u.mu.Unlock()
	st := u.connection(p.target, p.payload, key, long, initial, now, idle)
	if st == nil {
		// Only a client Initial starts sniffing: anything else (a QUIC
		// connection that predates the association, other UDP) is not held.
		if !initial || !u.wants(p.target.Port) {
			return nil
		}
		if u.count >= maxUDPSniffTargets {
			u.gc(now, idle)
		}
		if u.count >= maxUDPSniffTargets {
			return nil
		}
		if u.targets == nil {
			u.targets = make(map[Address][]*udpSniffState)
		}
		st = &udpSniffState{key: key, q: &sniff.QUIC{}, expires: now.Add(u.opt.Timeout.value()), last: now}
		u.targets[p.target] = append(u.targets[p.target], st)
		u.count++
	}
	st.last = now
	return st
}

func (u *udpSniffer) packet(a *udpAssociation, p packet, idle time.Duration) {
	now := time.Now()
	ctx := u.refreshTUN(a, now, idle)
	wanted := u.wants(p.target.Port)
	// Fence address-only visits before the packet can be held or dropped
	// (including a full CID table). Disabled ports never inspect the SNI.
	if a.tunState != nil && sniff.IsLongHeader(p.payload) {
		a.tunState.markMixed(p.target)
	}
	if !wanted && (a.tunSend == nil || len(u.targets[p.target]) == 0) {
		a.forwardOwned(ctx, p, idle)
		return
	}
	key, long := quicIDs(p.payload)
	long = long && key.dcid != "" // never index an empty client DCID as a short-header prefix
	initial := long && sniff.IsInitial(p.payload)
	st := u.packetState(p, key, long, initial, now, idle)
	if st == nil {
		if initial && wanted && a.tunSend != nil {
			// Retained CIDs can fill the bounded table. Don't turn a new
			// Initial into plain UDP merely because we can't track it.
			a.server.counters.Dropped.Add(1)
			releaseUDPPayload(p.payload)
			return
		}
		a.forwardOwned(ctx, p, idle)
		return
	}
	if st.res != nil {
		a.forwardOwned(st.context(ctx), p, idle)
		return
	}
	if initial {
		_, rawHost, status := st.q.AddRaw(p.payload)
		switch status {
		case sniff.Done:
			r := u.opt.applyResult(sniff.ProtoQUIC, rawHost)
			if a.tunSend != nil {
				st.rawHost = tunSniffName(rawHost)
				if len(rawHost) > 256 {
					r.host = strings.Clone(r.host)
				}
			}
			if a.tunSend != nil && len(st.held) == 0 {
				u.freshInitial = st
			}
			u.decide(a, st, r, p, idle)
			u.freshInitial = nil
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
	st.res, st.current, st.q = r, r, nil
	u.mu.Unlock()
	held := st.held
	st.held = nil
	ctx := a.ctx
	if u.tunContext != nil {
		ctx = u.tunContext
	}
	ctx = withSniff(ctx, r)
	for i, h := range held {
		u.held -= len(h.payload)
		a.forwardOwned(ctx, h, idle)
		// Owner revocation discards the table, but this batch has already
		// detached from it. Do not release a previous owner's queue twice.
		if a.tunSend != nil && u.tunContext == nil {
			for _, rest := range held[i+1:] {
				releaseUDPPayload(rest.payload)
			}
			dropped := int64(len(held) - i - 1)
			if p.payload != nil {
				releaseUDPPayload(p.payload)
				dropped++
			}
			a.server.counters.Dropped.Add(dropped)
			return
		}
	}
	if p.payload != nil {
		a.forwardOwned(ctx, p, idle)
	}
}

// expire gives up sniffing on targets past their timeout.
func (u *udpSniffer) expire(a *udpAssociation, now time.Time, idle time.Duration) {
	u.timer = nil
	u.refreshTUN(a, now, idle)
	for st := range u.states() {
		if st.res == nil && !now.Before(st.expires) {
			u.decide(a, st, u.fallback(st), packet{}, idle)
			if a.tunSend != nil && u.tunContext == nil {
				return
			}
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

// gc runs under mu. A pending Initial whose port is no longer sniffed
// must not time out into a new, unsniffed route after publication.
func (u *udpSniffer) gc(now time.Time, idle time.Duration) (dropped int64) {
	for k, bucket := range u.targets {
		keep := bucket[:0]
		for _, st := range bucket {
			if st.res == nil && !u.wants(k.Port) {
				for _, p := range st.held {
					u.held -= len(p.payload)
					releaseUDPPayload(p.payload)
					dropped++
				}
				u.count--
				continue
			}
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
	return dropped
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

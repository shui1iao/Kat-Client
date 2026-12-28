package ss

import (
	"bufio"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

const (
	maxChunk2017    = 0x3fff
	maxChunk2022    = 0xffff
	tagSize         = 16
	maxPadding      = 900
	readBufSize2017 = 32 << 10
	// Holds one max SS2022 ciphertext record (maxChunk2022 + tagSize) plus
	// response salt/fixed header or length header and lookahead headroom.
	readBufSize2022 = 68 << 10
	writeBatch2017  = 4 * maxChunk2017
	writeBatch2022  = 64 << 10
)

var (
	errAuth     = errors.New("shadowsocks: authentication failed (wrong key/password or not a shadowsocks server)")
	errFormat   = errors.New("shadowsocks: malformed server message")
	errTime     = errors.New("shadowsocks: server timestamp outside 30-second window")
	errSalt     = errors.New("shadowsocks: response does not echo the request salt")
	errAddress  = errors.New("shadowsocks: invalid address")
	errExhaust  = errors.New("shadowsocks: nonce exhausted")
	errTooLarge = errors.New("shadowsocks: datagram too large")
)

// Outbound is a Shadowsocks client.
type Outbound struct {
	name   string
	m      method
	key    []byte
	server outbound.Addr
	udp    bool
	under  outbound.Dialer
	obfs   *outbound.SSObfsOptions
	// SS2022 UDP: PSK-keyed header block (AES variants) / XChaCha AEAD (chacha).
	udpBlock cipher.Block
	udpX     cipher.AEAD
	now      func() time.Time
}

var _ outbound.Outbound = (*Outbound)(nil)

// New builds the outbound. It performs no network I/O.
func New(o outbound.Options, under outbound.Dialer) (outbound.Outbound, error) {
	m, key, e := parse(o)
	if e != nil {
		return nil, e
	}
	if under == nil {
		return nil, fmt.Errorf("%w: nil under dialer", errOptions)
	}
	s := &Outbound{name: o.Name, m: m, key: key, server: o.ServerAddr(), udp: o.UDPEnabled(), under: under, now: time.Now}
	if o.Obfs != nil {
		v := *o.Obfs
		s.obfs = &v
	}
	if m.v2022 {
		if m.chacha {
			s.udpX, e = newXChaCha(key)
		} else {
			s.udpBlock, e = newAESBlock(key)
		}
		if e != nil {
			return nil, e
		}
	}
	return s, nil
}

func (s *Outbound) Name() string { return s.name }
func (s *Outbound) Type() string { return typeName }
func (s *Outbound) Close() error { return nil }
func (s *Outbound) UDP() bool    { return s.udp && s.under.UDP() }

// DialTCP connects to the server through under. The request header is sent
// lazily with the first Write (or before the first Read/CloseWrite, for
// server-first protocols), so salt+headers+first payload share one write.
func (s *Outbound) DialTCP(ctx context.Context, dst outbound.Addr) (net.Conn, error) {
	diagnosticStarted := time.Now()
	addr, e := appendAddr(nil, dst)
	if e != nil {
		return nil, e
	}
	c, e := s.under.DialTCP(ctx, s.server)
	if e != nil {
		outbound.ReportError(ctx, "shadowsocks", "connect", e, diagnosticStarted)
		return nil, e
	}
	if s.obfs != nil {
		h := s.obfs.Host
		if _, _, e := net.SplitHostPort(h); e != nil && s.server.Port != 80 {
			h = net.JoinHostPort(h, strconv.Itoa(int(s.server.Port)))
		}
		c = &obfsHTTPConn{Conn: c, host: h}
	}
	return &tcpConn{Conn: c, s: s, addr: addr, sentCh: make(chan struct{})}, nil
}

// firstWriteWait is how long a Read issued before any Write waits for the
// first payload before sending a header-only request (server-first protocols).
const firstWriteWait = 200 * time.Millisecond

type nonce [12]byte

func (n *nonce) next() (bool, []byte) {
	cur := *n
	for i := range n {
		n[i]++
		if n[i] != 0 {
			return true, cur[:]
		}
	}
	// Wrapped: the value just returned was the last usable one.
	return false, cur[:]
}

type tcpConn struct {
	net.Conn
	s    *Outbound
	addr []byte

	wmu     sync.Mutex    // serialize whole Writes, including their trailing batches
	sendMu  sync.Mutex    // protects first-send state
	sent    bool          // complete first Write succeeded
	merged  bool          // first Write also contains a second record
	asked   bool          // the peer has the complete request, even if its tail failed
	sentCh  chan struct{} // closed once reqSalt is final and Read may start
	reqSalt []byte
	enc     cipher.AEAD
	wn      nonce
	wdead   bool
	werr    error
	wbuf    []byte

	rmu     sync.Mutex
	onRead  func()
	partial bool
	br      *bufio.Reader
	dec     cipher.AEAD
	rn      nonce
	rdead   bool
	pending []byte
	rbuf    []byte
	hbuf    [64]byte
	rerr    error
}

func (c *tcpConn) seal(dst, p []byte) ([]byte, error) {
	if c.wdead {
		return nil, errExhaust
	}
	ok, n := c.wn.next()
	c.wdead = !ok
	return c.enc.Seal(dst, n, p, nil), nil
}

func (c *tcpConn) open(p []byte) ([]byte, error) {
	if c.rdead {
		return nil, errExhaust
	}
	ok, n := c.rn.next()
	c.rdead = !ok
	out, e := c.dec.Open(p[:0], n, p, nil)
	if e != nil {
		return nil, errAuth
	}
	return out, nil
}

func (c *tcpConn) maxChunk() int {
	if c.s.m.v2022 {
		return maxChunk2022
	}
	return maxChunk2017
}

// appendChunks seals p as length-prefixed records.
func (c *tcpConn) appendChunks(w, p []byte) ([]byte, error) {
	for len(p) > 0 {
		n := min(len(p), c.maxChunk())
		if c.s.m.v2022 && len(p) > maxChunk2022 && len(p) <= 2*maxChunk2022 {
			n = len(p) / 2
		}
		var e error
		if w, e = c.seal(w, []byte{byte(n >> 8), byte(n)}); e != nil {
			return nil, e
		}
		if w, e = c.seal(w, p[:n]); e != nil {
			return nil, e
		}
		p = p[n:]
	}
	return w, nil
}

func randInt(lo, hi int) int {
	v, e := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	if e != nil {
		return hi
	}
	return lo + int(v.Int64())
}

// header builds salt+request header carrying as much of p as possible, and
// returns the wire and the number of payload bytes consumed. The caller holds sendMu.
func (c *tcpConn) header(p []byte) ([]byte, int, error) {
	m := c.s.m
	salt := make([]byte, m.keySize)
	if _, e := rand.Read(salt); e != nil {
		return nil, 0, e
	}
	var e error
	if c.enc, e = sessionAEAD(m, c.s.key, salt); e != nil {
		return nil, 0, e
	}
	c.reqSalt = salt
	w := make([]byte, 0, len(salt)+64+len(c.addr)+len(p)+(len(p)/maxChunk2017+2)*2*tagSize)
	w = append(w, salt...)
	if !m.v2022 {
		first := make([]byte, 0, len(c.addr)+len(p))
		first = append(append(first, c.addr...), p...)
		w, e = c.appendChunks(w, first)
		return w, len(p), e
	}
	padding := 0
	if len(p) == 0 {
		padding = randInt(1, maxPadding)
	}
	take := min(len(p), maxChunk2022-len(c.addr)-2-padding)
	variable := make([]byte, 0, len(c.addr)+2+padding+take)
	variable = append(variable, c.addr...)
	variable = binary.BigEndian.AppendUint16(variable, uint16(padding))
	if padding > 0 {
		pad := make([]byte, padding)
		if _, e = rand.Read(pad); e != nil {
			return nil, 0, e
		}
		variable = append(variable, pad...)
	}
	variable = append(variable, p[:take]...)
	now := c.s.now().Unix()
	if now < 0 {
		return nil, 0, errTime
	}
	fixed := make([]byte, 0, 11)
	fixed = append(fixed, 0)
	fixed = binary.BigEndian.AppendUint64(fixed, uint64(now))
	fixed = binary.BigEndian.AppendUint16(fixed, uint16(len(variable)))
	if w, e = c.seal(w, fixed); e != nil {
		return nil, 0, e
	}
	w, e = c.seal(w, variable)
	return w, take, e
}

func writeFull(w io.Writer, b []byte) error {
	_, e := writeCount(w, b)
	return e
}

// A nested connection marks its own tail failure. That says nothing about the
// request of this layer, whose bytes are the ones it lost.
func ownFailure(e error) error {
	if t, ok := e.(*tailWriteError); ok {
		return t.cause
	}
	return e
}

func writeCount(w io.Writer, b []byte) (total int, err error) {
	for total < len(b) {
		n, e := w.Write(b[total:])
		total += max(n, 0)
		if e != nil {
			return total, ownFailure(e)
		}
		if n <= 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// Write encrypts p. The first call sends salt+fixed+variable header (+payload)
// in exactly one underlying Write (SIP022 servers require the initial salt and
// fixed header in one read).
func (c *tcpConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	select {
	case <-c.sentCh:
	default:
		n, err := c.sendHeader(p, false)
		if err != nil || len(p) == 0 {
			return 0, err
		}
		total, p = n, p[n:]
	}
	if c.werr != nil {
		return 0, c.werr
	}
	batch := writeBatch2017
	if c.s.m.v2022 {
		batch = writeBatch2022
	}
	for len(p) > 0 {
		n := min(len(p), batch)
		need := n + (n/maxChunk2017+1)*(2+2*tagSize)
		if cap(c.wbuf) < need {
			c.wbuf = make([]byte, 0, need)
		}
		w, e := c.appendChunks(c.wbuf[:0], p[:n])
		if e == nil {
			e = writeFull(c.Conn, w)
		}
		if e != nil {
			c.werr = e
			c.wbuf = nil
			return total, e
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// A server-first Read waits only for the request, never for later upload
// batches: the peer may be waiting for us to consume its first response.
func (c *tcpConn) sendHeader(p []byte, force bool) (int, error) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.sent {
		return 0, nil
	}
	if c.merged || c.werr != nil || (!force && len(p) == 0) {
		return 0, c.werr
	}
	w, n, e := c.header(p)
	request := len(w)
	if e == nil && c.s.m.v2022 && len(p) > n && len(p) <= writeBatch2022 {
		w, e = c.appendChunks(w, p[n:])
		if e == nil {
			n = len(p)
			// Keep one transport Write, but let the peer reply after just
			// the header. wmu still excludes other writers and CloseWrite.
			c.merged = true
			close(c.sentCh)
			c.sendMu.Unlock()
			var written int
			written, e = writeCount(c.Conn, w)
			c.sendMu.Lock()
			c.asked = written >= request
			if e != nil && c.asked {
				e = &tailWriteError{e}
			} else if e != nil {
				// Read may already wait on the transport, but no peer can
				// answer an incomplete request. Publish the cause, then wake it.
				c.werr = e
				_ = c.Conn.Close()
			}
		}
	} else if e == nil {
		e = writeFull(c.Conn, w)
	}
	if e != nil {
		c.werr = e
		return 0, e
	}
	c.sent = true
	if !c.merged {
		close(c.sentCh)
	}
	return n, nil
}

// A merged send can still fail after publishing sentCh. It is fatal for Read
// only while the request itself is incomplete: a peer that received it may
// have answered already, whatever happened to the rest of the upload.
func (c *tcpConn) mergedSendError() error {
	if c.merged {
		c.sendMu.Lock()
		defer c.sendMu.Unlock()
		if !c.sent && !c.asked {
			return c.werr
		}
	}
	return nil
}

// tailWriteError is an upload that failed after the peer had the complete
// request: its reply may already be on the way. Keep the actual write failure.
type tailWriteError struct{ cause error }

func (e *tailWriteError) Error() string { return e.cause.Error() }
func (e *tailWriteError) Unwrap() error { return e.cause }

// CanDrainReply applies only to the connection that returned this Write error.
func CanDrainReply(err error) bool {
	_, ok := err.(*tailWriteError)
	return ok
}

// SetReadProgress is installed by the relay before copying and cleared
// after the copy stops. It signals transport activity, never payload bytes.
func (c *tcpConn) SetReadProgress(fn func()) {
	c.rmu.Lock()
	c.onRead = fn
	c.rmu.Unlock()
}

// Credit a fragment only when the same record needs another wire read.
// Complete records already advance the relay on plaintext delivery; neither
// buffered reads nor complete empty records should keep the drain alive.
type wireReader struct{ c *tcpConn }

func (r wireReader) Read(p []byte) (int, error) {
	if r.c.partial && r.c.onRead != nil {
		r.c.onRead()
	}
	n, err := r.c.Conn.Read(p)
	r.c.partial = n > 0
	return n, err
}

func (c *tcpConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	select {
	case <-c.sentCh:
	default:
		t := time.NewTimer(firstWriteWait)
		select {
		case <-c.sentCh:
			t.Stop()
		case <-t.C:
			// A merged Write may have finished with this timer. Whether its
			// error concerns the response is decided below.
			if _, e := c.sendHeader(nil, true); e != nil && !CanDrainReply(e) {
				return 0, e
			}
		}
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.pending) == 0 && c.rerr != nil {
		return 0, c.rerr
	}
	if c.br == nil {
		if e := c.mergedSendError(); e != nil {
			return 0, e
		}
		n := readBufSize2017
		if c.s.m.v2022 {
			n = readBufSize2022
		}
		c.br = bufio.NewReaderSize(wireReader{c}, n)
	}
	c.partial = false
	for len(c.pending) == 0 {
		if c.rerr != nil {
			return 0, c.rerr
		}
		// A complete empty record earns no credit, but the same wire
		// read may have supplied the beginning of the next record.
		c.partial = c.partial && c.br.Buffered() != 0
		if e := c.readRecord(); e != nil {
			if cause := c.mergedSendError(); cause != nil {
				e = cause // the read only noticed the failed request
			}
			c.rerr = e
			c.pending = nil
			c.rbuf = nil
			c.br = nil
			return 0, e
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *tcpConn) readFull(n int) ([]byte, error) {
	var b []byte
	if n <= len(c.hbuf) {
		b = c.hbuf[:n]
	} else {
		if cap(c.rbuf) < n {
			c.rbuf = make([]byte, n)
		}
		b = c.rbuf[:n]
	}
	_, e := io.ReadFull(c.br, b)
	return b, e
}

func eofUnexpected(e error) error {
	if e == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return e
}

// readRecord reads the response salt/header on first use, then one record.
func (c *tcpConn) readRecord() error {
	m := c.s.m
	if c.dec == nil {
		salt, e := c.readFull(m.keySize)
		if e != nil {
			return e
		}
		if c.dec, e = sessionAEAD(m, c.s.key, salt); e != nil {
			return e
		}
		if m.v2022 {
			b, e := c.readFull(1 + 8 + m.keySize + 2 + tagSize)
			if e != nil {
				return eofUnexpected(e)
			}
			h, e := c.open(b)
			if e != nil {
				return e
			}
			if h[0] != 1 {
				return errFormat
			}
			if !checkTime(binary.BigEndian.Uint64(h[1:9]), c.s.now()) {
				return errTime
			}
			// sendHeader published the immutable request salt before closing sentCh.
			if subtle.ConstantTimeCompare(h[9:9+m.keySize], c.reqSalt) != 1 {
				return errSalt
			}
			return c.readPayload(int(binary.BigEndian.Uint16(h[9+m.keySize:])))
		}
	}
	b, e := c.readFull(2 + tagSize)
	if e != nil {
		return e
	}
	h, e := c.open(b)
	if e != nil {
		return e
	}
	length := int(binary.BigEndian.Uint16(h))
	if length > c.maxChunk() {
		return errFormat
	}
	return c.readPayload(length)
}

func (c *tcpConn) readPayload(length int) error {
	b, e := c.readFull(length + tagSize)
	if e != nil {
		return eofUnexpected(e)
	}
	c.pending, e = c.open(b)
	return e
}

// Close closes the underlying transport and eagerly releases idle read/write buffers
// without blocking if a concurrent Read or Write is in progress.
func (c *tcpConn) Close() error {
	err := c.Conn.Close()
	if c.rmu.TryLock() {
		if c.rerr == nil {
			c.rerr = net.ErrClosed
		}
		c.pending = nil
		c.rbuf = nil
		c.br = nil
		c.rmu.Unlock()
	}
	if c.wmu.TryLock() {
		if c.sendMu.TryLock() {
			if c.werr == nil {
				c.werr = net.ErrClosed
			}
			c.sendMu.Unlock()
		}
		c.wbuf = nil
		c.wmu.Unlock()
	}
	return err
}

// CloseWrite sends the header if needed, then half-closes the transport.
func (c *tcpConn) CloseWrite() error {
	c.wmu.Lock()
	_, e := c.sendHeader(nil, true)
	c.wmu.Unlock()
	if e != nil {
		return e
	}
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return fmt.Errorf("shadowsocks: transport does not support CloseWrite: %w", errors.ErrUnsupported)
}

// appendAddr encodes SOCKS-style ATYP/ADDR/PORT.
func appendAddr(b []byte, a outbound.Addr) ([]byte, error) {
	if ip, ok := a.IP(); ok {
		if ip.Is4() {
			v := ip.As4()
			b = append(append(b, 1), v[:]...)
		} else {
			v := ip.As16()
			b = append(append(b, 4), v[:]...)
		}
	} else {
		if a.Host == "" || len(a.Host) > 255 || strings.ContainsRune(a.Host, 0) {
			return nil, errAddress
		}
		b = append(append(b, 3, byte(len(a.Host))), a.Host...)
	}
	return binary.BigEndian.AppendUint16(b, a.Port), nil
}

// parseAddr decodes one leading address from b.
func parseAddr(b []byte) (outbound.Addr, int, error) {
	if len(b) < 1 {
		return outbound.Addr{}, 0, errAddress
	}
	var host string
	var end int
	switch b[0] {
	case 1, 4:
		n := 4
		if b[0] == 4 {
			n = 16
		}
		if len(b) < 1+n+2 {
			return outbound.Addr{}, 0, errAddress
		}
		ip, _ := netip.AddrFromSlice(b[1 : 1+n])
		host, end = ip.Unmap().String(), 1+n
	case 3:
		if len(b) < 2 || b[1] == 0 || len(b) < 2+int(b[1])+2 {
			return outbound.Addr{}, 0, errAddress
		}
		host, end = strings.ToLower(string(b[2:2+int(b[1])])), 2+int(b[1])
	default:
		return outbound.Addr{}, 0, errAddress
	}
	return outbound.Addr{Host: host, Port: binary.BigEndian.Uint16(b[end:])}, end + 2, nil
}

// IsProxyFailure recognizes only typed/sentinel authentication or malformed proxy replies.
// Destination rejection and ambiguous EOF/timeouts deliberately do not match.
func IsProxyFailure(err error) bool {
	return errors.Is(err, errAuth) || errors.Is(err, errFormat) || errors.Is(err, errTime) || errors.Is(err, errSalt)
}

// SSReadIssue is queried by the relay only after a failed download Read.
// Read may first call sendHeader. Keep its sticky failure distinct from a
// response error, even when a merged first write published sentCh early.
func (c *tcpConn) SSReadIssue(e error) (issue, origin string) {
	if e == nil {
		return "", ""
	}
	firstSend := true
	select {
	case <-c.sentCh:
		firstSend = errors.Is(e, c.mergedSendError())
	default:
	}
	if firstSend {
		if errors.Is(e, io.ErrShortWrite) {
			return "first_send_short_write", ""
		}
		return "first_send", ""
	}
	// Only an actual preface error can identify its layer. Never infer
	// an upstream failure just because the current connection lacks obfs.
	var failure *obfsReadError
	if errors.As(e, &failure) {
		if ob, ok := c.Conn.(*obfsHTTPConn); ok && ob.local.Load() == failure {
			return failure.issue, "current"
		}
		return failure.issue, "underlay"
	}
	if ob, ok := c.Conn.(*obfsHTTPConn); ok && ob.rm.TryLock() {
		received := ob.received
		ob.rm.Unlock()
		if !received {
			return "obfs_header", ""
		}
	}
	switch {
	case errors.Is(e, io.ErrNoProgress):
		return "response_no_progress", ""
	case errors.Is(e, io.ErrShortBuffer):
		return "response_short_buffer", ""
	case errors.Is(e, io.ErrUnexpectedEOF):
		return "response_truncated", ""
	}
	var ne net.Error
	if errors.As(e, &ne) {
		return "response_network", ""
	}
	return "response_read", ""
}

func SafeFailure(e error) string {
	switch {
	case errors.Is(e, errObfsHTTP):
		// Includes a premature close, not necessarily a protocol violation.
		return "read_failed"
	case errors.Is(e, errAuth), errors.Is(e, errSalt):
		return "authentication_integrity"
	case errors.Is(e, errFormat), errors.Is(e, errTime), errors.Is(e, errAddress), errors.Is(e, errExhaust), errors.Is(e, errTooLarge):
		return "protocol"
	}
	return ""
}

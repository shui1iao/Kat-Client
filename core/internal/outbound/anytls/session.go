package anytls

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Frame commands (AnyTLS protocol): header is cmd(1) | streamID(4) | length(2).
const (
	cmdWaste byte = iota
	cmdSYN
	cmdPSH
	cmdFIN
	cmdSettings
	cmdAlert
	cmdUpdatePaddingScheme
	cmdSYNACK
	cmdHeartRequest
	cmdHeartResponse
	cmdServerSettings
)

const (
	headerSize = 7
	maxFrame   = 65535
	// Bytes coalesced into one physical write by the session writer.
	maxBatch = 256 << 10
	// Per-session FIFO admission bound (data writes are also chunked).
	maxQueuedWrites = 64
	// Leave space for the exclusive stream's open, data and FIN even if
	// the reader is paused waiting to enqueue another heartbeat response.
	responseHighWater = maxQueuedWrites - 3
	// A physical write that makes no progress for this long fails the session
	// (session-internal guard; an exclusive upload may be cancelled earlier).
	writeStall = 30 * time.Second
)

func appendFrame(b []byte, cmd byte, id uint32, data []byte) []byte {
	b = append(b, cmd)
	b = binary.BigEndian.AppendUint32(b, id)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

// sessionError marks a failure of the whole session (transport/protocol), as
// opposed to a per-stream rejection.
type sessionError struct{ cause error }

func (e *sessionError) Error() string { return "anytls: session failed: " + e.cause.Error() }
func (e *sessionError) Unwrap() error { return e.cause }

type writeReq struct {
	owner *stream // stream data, not session controls
	wire  []byte
	taken bool
	done  chan error // capacity 1; the writer never blocks
}

// maxRawWriteBatch bounds the synchronous per-writePadded buffer that coalesces
// multiple 16 KiB TLS records (and any framing tail record) produced within a
// single logical write into one underlying conn.Write call before immediate flush.
const (
	maxRawWriteBatch = 132 << 10
	largeRawWrite    = 32 << 10
	minUploadRate    = 2 << 10 // bytes per second still counted as progress
	stallRenew       = 5 * time.Second
	frameSlabSize    = 64 << 10
	maxSessionPool   = 16
)

var (
	activeSessions atomic.Int64
	activeStreams  atomic.Int64
)

// ActiveStats returns the current count of live AnyTLS client sessions (busy +
// idle/warm) and active logical streams across the process.
func ActiveStats() (sessions, streams uint64) {
	s := activeSessions.Load()
	if s < 0 {
		s = 0
	}
	st := activeStreams.Load()
	if st < 0 {
		st = 0
	}
	return uint64(s), uint64(st)
}

var sessionIOPools struct {
	mu    sync.Mutex
	slabs [][]byte
}

func acquireFrameSlab() []byte {
	sessionIOPools.mu.Lock()
	if n := len(sessionIOPools.slabs); n > 0 {
		b := sessionIOPools.slabs[n-1]
		sessionIOPools.slabs[n-1] = nil
		sessionIOPools.slabs = sessionIOPools.slabs[:n-1]
		sessionIOPools.mu.Unlock()
		return b
	}
	sessionIOPools.mu.Unlock()
	return make([]byte, frameSlabSize)
}

func releaseFrameSlab(b []byte) {
	if cap(b) != frameSlabSize {
		return
	}
	b = b[:frameSlabSize]
	sessionIOPools.mu.Lock()
	if len(sessionIOPools.slabs) < maxSessionPool {
		sessionIOPools.slabs = append(sessionIOPools.slabs, b)
	}
	sessionIOPools.mu.Unlock()
}

func trimSessionIOPools() int {
	sessionIOPools.mu.Lock()
	defer sessionIOPools.mu.Unlock()
	d := len(sessionIOPools.slabs)
	clear(sessionIOPools.slabs)
	sessionIOPools.slabs = nil
	return d
}

type bufferedWriteConn struct {
	net.Conn
	mu       sync.Mutex
	batching bool
	buf      []byte
	stall    time.Duration // set once the session writer owns the deadline
	armed    time.Time
}

type bufferedWriteConnCW struct {
	*bufferedWriteConn
	cw interface{ CloseWrite() error }
}

func (c *bufferedWriteConnCW) CloseWrite() error {
	if err := c.endBatchWrite(); err != nil {
		_ = c.cw.CloseWrite()
		return err
	}
	return c.cw.CloseWrite()
}

func wrapBufferedWriteConn(raw net.Conn) *bufferedWriteConn {
	return &bufferedWriteConn{Conn: raw}
}

func (c *bufferedWriteConn) asNetConn() net.Conn {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return &bufferedWriteConnCW{bufferedWriteConn: c, cw: cw}
	}
	return c
}

func (c *bufferedWriteConn) beginBatchWrite() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.batching = true
	c.mu.Unlock()
}

// flush writes one batch to the transport in one call. A Write in progress
// reports nothing, so a large batch gets the time a slow but moving path needs
// for it on top of the stall limit, instead of one interval for any size.
func (c *bufferedWriteConn) flush(b []byte) error {
	if c.stall > 0 {
		now := time.Now()
		if large := len(b) >= largeRawWrite; large || now.Sub(c.armed) >= stallRenew {
			limit := c.stall
			if large {
				limit += time.Duration(len(b)/minUploadRate) * time.Second
			}
			_ = c.Conn.SetWriteDeadline(now.Add(limit))
			c.armed = now
			if large {
				c.armed = time.Time{} // the next small write gets its own limit
			}
		}
	}
	return writeAll(c.Conn, b)
}

func (c *bufferedWriteConn) endBatchWrite() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.batching = false
	if len(c.buf) == 0 {
		return nil
	}
	err := c.flush(c.buf)
	c.buf = c.buf[:0]
	if cap(c.buf) > maxRawWriteBatch*2 {
		c.buf = nil
	}
	return err
}

func (c *bufferedWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.batching {
		if len(c.buf) > 0 {
			if err := writeAll(c.Conn, c.buf); err != nil {
				c.buf = c.buf[:0]
				return 0, err
			}
			c.buf = c.buf[:0]
		}
		return c.Conn.Write(p)
	}
	if len(c.buf) == 0 && len(p) >= maxRawWriteBatch {
		if err := c.flush(p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if len(c.buf)+len(p) > maxRawWriteBatch && len(c.buf) > 0 {
		if err := c.flush(c.buf); err != nil {
			c.buf = c.buf[:0]
			return 0, err
		}
		c.buf = c.buf[:0]
		if len(p) >= maxRawWriteBatch {
			if err := c.flush(p); err != nil {
				return 0, err
			}
			return len(p), nil
		}
	}
	if cap(c.buf) < maxRawWriteBatch {
		buf := make([]byte, len(c.buf), maxRawWriteBatch)
		copy(buf, c.buf)
		c.buf = buf
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}

type session struct {
	o            *Outbound
	conn         net.Conn // *tls.Conn over the under connection
	rawWrite     *bufferedWriteConn
	scheme       *paddingScheme
	packet       int   // writer-owned padding packet counter (auth was packet 0)
	lastDeadline int64 // writer-owned unix nanos of last SetWriteDeadline

	mu              sync.Mutex
	streams         map[uint32]*stream
	nextID          uint32
	writing         bool
	writer          *stream // owner of the active upload, protected by mu
	releaseOnFlush  bool    // peer ended writer's stream during its opening write
	queue           []*writeReq
	queueSpace      chan struct{} // non-nil only while the reader is backpressured
	pendingSettings []byte
	err             error
	peerVersion     int

	wake     chan struct{} // capacity 1
	done     chan struct{} // closed on failure
	ver      chan struct{} // closed when server settings arrive
	verOnce  sync.Once
	failOnce sync.Once
	failed   atomic.Bool
	partial  atomic.Bool   // recvLoop needs more bytes to complete a frame
	buffered atomic.Bool   // unparsed plaintext after a frame; not yet safe to borrow
	lastRecv atomic.Int64  // unix nanos of the last frame received
	frames   atomic.Uint64 // frames of any kind, including heartbeats
	wg       sync.WaitGroup

	// Pool bookkeeping, guarded by Outbound.mu.
	reserved  int
	usedCount uint64
	lastUsed  time.Time
	idleGen   uint64
	idleTimer *time.Timer

	// Immutable guards for the actual carrier path (nil for a static path).
	route []func() bool
}

func newSession(o *Outbound, conn net.Conn, rawWrite *bufferedWriteConn, scheme *paddingScheme, settings []byte) *session {
	activeSessions.Add(1)
	if rawWrite != nil {
		rawWrite.stall = writeStall // authentication kept its absolute limit
	}
	return &session{
		o: o, conn: conn, rawWrite: rawWrite, scheme: scheme, packet: 1, streams: make(map[uint32]*stream),
		pendingSettings: settings, wake: make(chan struct{}, 1), done: make(chan struct{}), ver: make(chan struct{}),
	}
}

func (s *session) start() {
	s.wg.Add(2)
	go s.recvLoop()
	go s.writeLoop()
}

func (s *session) stopIdleLocked() {
	s.idleGen++
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
}

func (s *session) cause() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// fail tears the session down once: transport closed, every stream errors,
// queued writes complete with the error, and the pool forgets the session.
func (s *session) fail(err error) {
	s.failOnce.Do(func() {
		activeSessions.Add(-1)
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		s.mu.Lock()
		se := s.err
		// A pre-marked failure cancels an exclusive write, including a
		// queued opening. TLS close_notify must not delay cancellation.
		interrupt := se != nil
		if se == nil {
			se = &sessionError{err}
			s.err = se
		}
		s.failed.Store(true)
		streams := s.streams
		s.streams = make(map[uint32]*stream)
		queue := s.queue
		s.queue = nil
		close(s.done)
		abortRaw := interrupt || s.writing || len(streams) == 0 && s.partial.Load()
		s.mu.Unlock()
		if abortRaw && s.rawWrite != nil {
			// TLS close_notify can block behind a raw batch flush or a peer
			// that stopped reading as well as writing.
			_ = s.rawWrite.Close()
		} else if s.conn != nil {
			_ = s.conn.Close()
		}
		for _, q := range queue {
			q.done <- se
		}
		for _, st := range streams {
			st.abort(se)
		}
		s.o.removeSession(s)
	})
}

// openStream registers a stream and queues [settings]+SYN+PSH(first). It does
// not wait; await observes the server's answer.
func (s *session) openStream(first []byte) (*stream, *writeReq, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, nil, s.err
	}
	if len(s.queue) >= maxQueuedWrites {
		return nil, nil, errQueueFull
	}
	s.nextID++
	st := newStream(s, s.nextID)
	s.streams[st.id] = st
	wire := s.pendingSettings
	s.pendingSettings = nil
	wire = appendFrame(wire, cmdSYN, st.id, nil)
	wire = appendFrame(wire, cmdPSH, st.id, first)
	st.sentTime = time.Now()
	st.sentAt = st.sentTime.UnixNano()
	st.openFrames = s.frames.Load()
	// A fresh stream may already have a caller waiting on its first upload
	// while the opening write is still in progress.
	req := &writeReq{owner: st, wire: wire, done: make(chan error, 1)}
	s.enqueueLocked(req)
	return st, req, nil
}

func (s *session) enqueueLocked(r *writeReq) {
	s.queue = append(s.queue, r)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// enqueue queues r unless the session failed.
func (s *session) enqueue(r *writeReq) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if len(s.queue) >= maxQueuedWrites {
		return errQueueFull
	}
	s.enqueueLocked(r)
	return nil
}

// Block the reader at a full FIFO instead of buffering arbitrary heartbeat
// responses. Writer pickup, withdrawal, and session shutdown resume the reader.
func (s *session) enqueueResponse(id uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.err == nil && len(s.queue) >= responseHighWater {
		if s.queueSpace == nil {
			s.queueSpace = make(chan struct{})
		}
		space := s.queueSpace
		s.mu.Unlock()
		select {
		case <-space:
		case <-s.done:
		}
		s.mu.Lock()
	}
	if s.err != nil {
		return s.err
	}
	s.enqueueLocked(&writeReq{wire: appendFrame(nil, cmdHeartResponse, id, nil), done: make(chan error, 1)})
	return nil
}
func (s *session) notifySpaceLocked() {
	if s.queueSpace != nil {
		close(s.queueSpace)
		s.queueSpace = nil
	}
}

// cancel withdraws r if the writer has not taken it yet (then nothing of it
// reached the wire).
func (s *session) cancel(r *writeReq) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.taken {
		return false
	}
	for i, q := range s.queue {
		if q == r {
			copy(s.queue[i:], s.queue[i+1:])
			s.queue[len(s.queue)-1] = nil
			s.queue = s.queue[:len(s.queue)-1]
			s.notifySpaceLocked()
			return true
		}
	}
	return false
}

// A fresh dial can return before the opening request is flushed. Do not
// publish a carrier still writing for a detached stream. An untaken open
// without settings can simply be withdrawn; no FIN is needed in that case.
func (s *session) detachStream(st *stream, local bool) (sendFIN, release bool) {
	s.mu.Lock()
	delete(s.streams, st.id)
	retire := s.err == nil && s.writer == st && len(s.streams) == 0
	if retire && !local {
		// Data writes already pin the stream in writeData. A peer FIN or
		// refusal can also beat the return of the opening Write. Let the
		// writer release the slot after flushing; never block recvLoop here.
		s.releaseOnFlush = true
		s.mu.Unlock()
		return false, false
	}
	withdrawn := false
	for i, req := range s.queue {
		if req.owner != st {
			continue
		}
		if len(req.wire) != 0 && req.wire[0] == cmdSettings {
			retire = len(s.streams) == 0
			break
		}
		copy(s.queue[i:], s.queue[i+1:])
		s.queue[len(s.queue)-1] = nil
		s.queue = s.queue[:len(s.queue)-1]
		s.notifySpaceLocked()
		req.done <- net.ErrClosed
		withdrawn = true
		break
	}
	if retire {
		// Fence writeLoop under the same lock as the queue check. fail
		// owns the queued request and will deliver the terminal result.
		s.err = &sessionError{net.ErrClosed}
	}
	s.mu.Unlock()
	if retire {
		s.fail(net.ErrClosed)
	}
	return local && !withdrawn && !retire, true
}

func (s *session) lookup(id uint32) *stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

// tryAcquireInlineWrite claims the writer token when the session has no active
// writer and no queued requests ahead of the caller, preserving strict FIFO
// ordering with queued control/FIN/other-stream frames.
func (s *session) tryAcquireInlineWrite() (bool, error) { return s.acquireInline(nil) }

func (s *session) acquireInline(owner *stream) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return false, s.err
	}
	if s.conn == nil || s.writing || len(s.queue) > 0 {
		return false, nil
	}
	s.writing = true
	s.writer = owner
	return true, nil
}

func (s *session) releaseInlineWrite() {
	s.mu.Lock()
	s.writing = false
	s.writer = nil
	hasQueued := len(s.queue) > 0 && s.err == nil
	s.mu.Unlock()
	if hasQueued {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

func (s *session) writeInline(wire []byte) error {
	e := s.writePadded(wire)
	if e != nil {
		// Fail the session (sets s.err, drains s.queue, closes s.done) BEFORE
		// releasing s.writing, and keep s.err non-nil so no concurrent stream or
		// writeLoop can acquire the token or emit another frame after a failed write.
		s.fail(e)
		s.mu.Lock()
		s.writing = false
		s.writer = nil
		cause := s.err
		s.mu.Unlock()
		return cause
	}
	s.releaseInlineWrite()
	return nil
}

func (s *session) writeLoop() {
	defer s.wg.Done()
	var (
		buf      []byte
		batchBuf [8]*writeReq
	)
	for {
		s.mu.Lock()
		for (len(s.queue) == 0 || s.writing) && s.err == nil {
			s.mu.Unlock()
			select {
			case <-s.wake:
			case <-s.done:
			}
			s.mu.Lock()
		}
		if s.err != nil {
			s.mu.Unlock()
			return
		}
		s.writing = true
		n, size := 0, 0
		for n < len(s.queue) && (n == 0 || size+len(s.queue[n].wire) <= maxBatch) {
			s.queue[n].taken = true
			if owner := s.queue[n].owner; owner != nil && len(s.streams) == 1 && s.streams[owner.id] == owner {
				s.writer = owner
			}
			size += len(s.queue[n].wire)
			n++
		}
		var batch []*writeReq
		if n <= len(batchBuf) {
			batch = batchBuf[:n]
			copy(batch, s.queue[:n])
		} else {
			batch = append([]*writeReq(nil), s.queue[:n]...)
		}
		remaining := copy(s.queue, s.queue[n:])
		clear(s.queue[remaining:])
		s.queue = s.queue[:remaining]
		s.notifySpaceLocked()
		s.mu.Unlock()

		var payload []byte
		if len(batch) == 1 {
			payload = batch[0].wire
		} else {
			buf = buf[:0]
			for _, r := range batch {
				buf = append(buf, r.wire...)
			}
			payload = buf
		}
		e := s.writePadded(payload)
		if e != nil {
			s.fail(e)
		}
		s.mu.Lock()
		s.writing = false
		s.writer = nil
		release := s.releaseOnFlush
		s.releaseOnFlush = false
		if e != nil {
			e = s.err
		}
		s.mu.Unlock()
		for i, r := range batch {
			r.done <- e
			batch[i] = nil
		}
		if release {
			s.o.release(s)
		}
		if e != nil {
			return
		}
		if cap(buf) > maxBatch*2 {
			buf = nil
		}
	}
}

// writePadded performs one session write ("packet"). While the packet counter is
// below the scheme's stop, the payload is cut into records of the sampled sizes;
// a record left with spare room is topped up with a waste frame, and a size
// with no payload left becomes a pure waste record. A checkpoint ends padding
// for this packet once the payload is exhausted.
func (s *session) writePadded(b []byte) (err error) {
	if now := time.Now(); s.rawWrite == nil && now.UnixNano()-s.lastDeadline >= int64(stallRenew) {
		_ = s.conn.SetWriteDeadline(now.Add(writeStall))
		s.lastDeadline = now.UnixNano()
	}
	if s.rawWrite != nil {
		s.rawWrite.beginBatchWrite()
		defer func() {
			if fe := s.rawWrite.endBatchWrite(); err == nil {
				err = fe
			}
		}()
	}
	packet := s.packet
	if s.scheme != nil && packet < s.scheme.stop {
		s.packet++
	}
	var sizes []int
	if s.scheme != nil {
		sizes = s.scheme.sizes(packet)
	}
	for _, size := range sizes {
		if size == checkMark {
			if len(b) == 0 {
				break
			}
			continue
		}
		switch {
		case len(b) > size:
			if e := writeAll(s.conn, b[:size]); e != nil {
				return e
			}
			b = b[size:]
		case len(b) > 0:
			record := b
			if pad := size - len(b) - headerSize; pad > 0 {
				record = appendFrame(append([]byte(nil), b...), cmdWaste, 0, make([]byte, pad))
			}
			if e := writeAll(s.conn, record); e != nil {
				return e
			}
			b = nil
		default:
			pad := max(size-headerSize, 0)
			if e := writeAll(s.conn, appendFrame(nil, cmdWaste, 0, make([]byte, pad))); e != nil {
				return e
			}
		}
	}
	if len(b) == 0 {
		return nil
	}
	return writeAll(s.conn, b)
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		b = b[n:]
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (s *session) recvLoop() {
	defer s.wg.Done()
	s.fail(s.readFrames())
}

func (s *session) readFrames() error {
	if s.rawWrite != nil {
		return s.readFramesFast()
	}
	r := s.conn
	var header [headerSize]byte
	var lastID uint32
	var lastSt *stream
	for {
		if _, e := io.ReadFull(r, header[:]); e != nil {
			return e
		}
		s.frames.Add(1)
		cmd := header[0]
		id := binary.BigEndian.Uint32(header[1:5])
		n := int(binary.BigEndian.Uint16(header[5:7]))
		switch cmd {
		case cmdPSH:
			var st *stream
			if id == lastID && lastSt != nil && !lastSt.stopped.Load() {
				st = lastSt
			} else {
				st = s.lookup(id)
				lastID, lastSt = id, st
			}
			if st == nil {
				if _, e := discardN(r, n); e != nil {
					return unexpected(e)
				}
				continue
			}
			if n == 0 {
				continue
			}
			ok, sessionDone := st.waitSpace(n)
			if !ok {
				if sessionDone {
					if e := s.cause(); e != nil {
						return e
					}
					return io.ErrUnexpectedEOF
				}
				if _, e := discardN(r, n); e != nil {
					return unexpected(e)
				}
				continue
			}
			data := st.acquireBuf(n)
			if _, e := io.ReadFull(r, data); e != nil {
				releaseRecvBuf(data)
				return unexpected(e)
			}
			st.pushPooled(data)
		case cmdFIN:
			s.lastRecv.Store(time.Now().UnixNano())
			if id == lastID {
				lastID, lastSt = 0, nil
			}
			if st := s.lookup(id); st != nil {
				st.remoteClose(io.EOF)
			}
			if _, e := discardN(r, n); e != nil {
				return unexpected(e)
			}
		case cmdSYNACK:
			s.lastRecv.Store(time.Now().UnixNano())
			if _, e := discardN(r, n); e != nil {
				return unexpected(e)
			}
			if st := s.lookup(id); st != nil {
				st.acknowledge(n == 0)
			}
		case cmdWaste, cmdHeartResponse:
			if _, e := discardN(r, n); e != nil {
				return unexpected(e)
			}
		case cmdHeartRequest:
			if _, e := discardN(r, n); e != nil {
				return unexpected(e)
			}
			if err := s.enqueueResponse(id); err != nil {
				return err
			}
		case cmdServerSettings:
			body, e := readBody(r, n)
			if e != nil {
				return e
			}
			s.verOnce.Do(func() {
				s.mu.Lock()
				s.peerVersion = parseVersion(body)
				s.mu.Unlock()
				close(s.ver)
			})
		case cmdUpdatePaddingScheme:
			body, e := readBody(r, n)
			if e != nil {
				return e
			}
			if p, e := parsePaddingScheme(string(body)); e == nil {
				s.o.scheme.Store(p)
				s.o.paddingUpdates.Add(1)
			}
		case cmdAlert:
			if _, e := discardN(r, n); e != nil {
				return unexpected(e)
			}
			return errServerAlert
		default:
			return fmt.Errorf("%w: command %d", errProtocol, cmd)
		}
	}
}

// readFramesFast reads TLS plaintext directly into a pooled 64 KiB slab and
// parses AnyTLS frame headers in-place. When a stream has an active direct
// WriteTo sink, PSH payloads are written directly from the slab to the sink
// without intermediate buffer allocation, copy, or goroutine wakeup.
func (s *session) readFramesFast() error {
	slab := acquireFrameSlab()
	defer releaseFrameSlab(slab)
	start, end := 0, 0
	var lastID uint32
	var lastSt *stream

	// The slab holds the largest possible body after consuming its header.
	// Wait for all of it BEFORE borrowing a sink. A stream deadline or Close
	// can then detach WriteTo while the session is still waiting on TLS.
	ensure := func(need int, body bool, st *stream) error {
		if end-start >= need {
			return nil
		}
		if start > 0 {
			end = copy(slab, slab[start:end])
			start = 0
		}
		// Only bytes belonging to an identified PSH count. The first part
		// may have arrived with the header. Never hold a sink across Read.
		if st != nil && end > 0 {
			st.bodyProgress()
		}
		for end < need {
			if body || end > 0 {
				s.partial.Store(true)
			}
			nr, err := s.conn.Read(slab[end:])
			end += nr
			if st != nil && nr > 0 {
				st.bodyProgress()
			}
			if end >= need {
				break
			}
			if err != nil {
				if body || end != 0 {
					return unexpected(err)
				}
				return err
			}
			if nr == 0 {
				return io.ErrUnexpectedEOF
			}
		}
		return nil
	}

	for {
		if start == end && s.buffered.Load() {
			s.buffered.Store(false)
		}
		if err := ensure(headerSize, false, nil); err != nil {
			return err
		}
		cmd := slab[start]
		id := binary.BigEndian.Uint32(slab[start+1 : start+5])
		n := int(binary.BigEndian.Uint16(slab[start+5 : start+7]))
		start += headerSize
		if cmd > cmdServerSettings || cmd == cmdSYN || cmd == cmdSettings {
			return fmt.Errorf("%w: command %d", errProtocol, cmd)
		}
		// Publish the incomplete body or unread tail before lookup or a
		// progress hook can block and let a concurrent Close release the slot.
		if end-start < n {
			s.partial.Store(true)
		} else if end-start > n {
			s.buffered.Store(true)
		}
		var st *stream
		if cmd == cmdPSH && n != 0 {
			if id == lastID && lastSt != nil && !lastSt.stopped.Load() {
				st = lastSt
			} else {
				st = s.lookup(id)
				lastID, lastSt = id, st
			}
			if st != nil && end-start >= n {
				st.bodyProgress()
			}
		}
		if err := ensure(n, true, st); err != nil {
			return err
		}
		body := slab[start : start+n]
		start += n
		// Publish before clearing partial or waking a FIN/refusal waiter. The
		// tail might be complete padding: fence pick until parsed, don't retire
		// the whole carrier just because multiple frames shared a TLS record.
		if start < end && !s.buffered.Load() {
			s.buffered.Store(true)
		}
		if s.partial.Load() {
			s.partial.Store(false)
		}
		s.frames.Add(1)
		switch cmd {
		case cmdPSH:
			if st == nil || n == 0 {
				continue
			}
			if sink := st.acquireDirectSink(); sink != nil {
				// Coalesce complete same-stream frames already in the slab only.
				const coalesceTarget = 59000
				if bw, ok := sink.w.(buffersWriter); ok && end-start >= headerSize && n < coalesceTarget {
					var vec [8][]byte
					vec[0] = body
					count, size := 1, n
					for count < len(vec) && end-start >= headerSize && slab[start] == cmdPSH {
						nid := binary.BigEndian.Uint32(slab[start+1 : start+5])
						nlen := int(binary.BigEndian.Uint16(slab[start+5 : start+7]))
						if nid != id || nlen == 0 || end-start < headerSize+nlen || size+nlen > coalesceTarget {
							break
						}
						start += headerSize
						vec[count] = slab[start : start+nlen]
						start += nlen
						count++
						size += nlen
					}
					if count > 1 {
						bufs := net.Buffers(vec[:count])
						nw, err := bw.WriteBuffers(&bufs)
						sink.written += nw
						if err == nil && nw != int64(size) {
							err = io.ErrShortWrite
						}
						st.releaseDirectSink(sink, err)
						continue
					}
				}
				var writeErr error
				for len(body) > 0 {
					nw, err := sink.w.Write(body)
					sink.written += int64(nw)
					if err != nil {
						writeErr = err
						break
					}
					if nw == 0 {
						writeErr = io.ErrShortWrite
						break
					}
					body = body[nw:]
				}
				st.releaseDirectSink(sink, writeErr)
				continue
			}
			ok, sessionDone := st.waitSpace(n)
			if !ok {
				if sessionDone {
					if e := s.cause(); e != nil {
						return e
					}
					return io.ErrUnexpectedEOF
				}
				continue
			}
			data := st.acquireBuf(n)
			copy(data, body)
			st.pushPooled(data)
		case cmdFIN:
			s.lastRecv.Store(time.Now().UnixNano())
			if id == lastID {
				lastID, lastSt = 0, nil
			}
			if st := s.lookup(id); st != nil {
				st.remoteClose(io.EOF)
			}
		case cmdSYNACK:
			s.lastRecv.Store(time.Now().UnixNano())
			if st := s.lookup(id); st != nil {
				st.acknowledge(n == 0)
			}
		case cmdWaste, cmdHeartResponse:
		case cmdHeartRequest:
			if err := s.enqueueResponse(id); err != nil {
				return err
			}
		case cmdServerSettings:
			s.verOnce.Do(func() {
				s.mu.Lock()
				s.peerVersion = parseVersion(body)
				s.mu.Unlock()
				close(s.ver)
			})
		case cmdUpdatePaddingScheme:
			if p, e := parsePaddingScheme(string(body)); e == nil {
				s.o.scheme.Store(p)
				s.o.paddingUpdates.Add(1)
			}
		case cmdAlert:
			return errServerAlert
		}
	}
}

func readBody(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return nil, unexpected(e)
	}
	return b, nil
}

func unexpected(e error) error {
	if e == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return e
}

// parseVersion reads "v=N" from the server settings; anything else is 0.
func parseVersion(b []byte) int {
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && k == "v" {
			if n, e := strconv.Atoi(v); e == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func (s *session) version() (int, bool) {
	select {
	case <-s.ver:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.peerVersion, true
	default:
		return 0, false
	}
}

func discardN(r io.Reader, n int) (int64, error) {
	if n <= 0 {
		return 0, nil
	}
	return io.CopyN(io.Discard, r, int64(n))
}

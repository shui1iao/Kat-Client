package kernel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shui1iao/Kat/internal/outbound/anytls"
	"github.com/shui1iao/Kat/internal/outbound/ss"
)

type bufferPool struct {
	size int
	free chan []byte
}

func newBufferPool(size, count int) *bufferPool { return &bufferPool{size, make(chan []byte, count)} }
func (p *bufferPool) get() []byte {
	select {
	case b := <-p.free:
		return b
	default:
		return make([]byte, p.size)
	}
}
func (p *bufferPool) put(b []byte) {
	if cap(b) != p.size {
		return
	}
	clear(b[:cap(b)])
	select {
	case p.free <- b[:p.size]:
	default:
	}
}
func (p *bufferPool) bytes() uint64 {
	if p == nil {
		return 0
	}
	return uint64(len(p.free)) * uint64(p.size)
}
func (p *bufferPool) drain() int {
	if p == nil {
		return 0
	}
	dropped := 0
	for {
		select {
		case <-p.free:
			dropped++
		default:
			return dropped
		}
	}
}

// TrimBuffers drops idle relay buffers cached in the generation pool so long
// idle periods return their spans to the OS.
// ActiveTraffic returns the current number of active logical TCP/UDP flows.
func (s *Server) ActiveTraffic() int64 {
	if s == nil || s.core == nil {
		return 0
	}
	return s.core.logical.Load()
}

func (s *Server) TrimBuffers() int {
	if s == nil {
		return 0
	}
	cur := s.current()
	if cur == nil || cur.pool == nil {
		return 0
	}
	return cur.pool.drain()
}

const (
	smallRelayBufSize      = 8 << 10
	smallRelayDemoteThresh = 4 << 10
)

var smallRelayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, smallRelayBufSize)
		return &b
	},
}

type readOnly struct{ io.Reader }
type writeOnly struct {
	io.Writer
	failed bool
}

func (w *writeOnly) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err != nil || n != len(p) {
		w.failed = true
	}
	return n, err
}

func (s *Server) copy(dst, src net.Conn) error { return s.copyM(dst, src, meter{}) }

// spliceChunk bounds one kernel splice while statistics are kept, so that
// counters and rates advance during long transfers.
const spliceChunk = 64 << 10

// copyM is copy with payload metering: m counts the bytes written to dst.
func (s *Server) copyM(dst, src net.Conn, m meter) error {
	_, err := s.copyStream(dst, src, m)
	return err
}

// Return the operation only when the copy loop itself observed it. Keep
// ReadFrom/splice and WriterTo (including WriteBuffers) unwrapped.
func (s *Server) copyStream(dst, src net.Conn, m meter) (string, error) {
	if !s.cfg.Limits.DisableFastPath {
		d, dstAct := spliceTCP(dst)
		r, srcAct := spliceTCP(src)
		if d != nil && r != nil {
			act := dstAct
			if act == nil {
				act = srcAct
			}
			if m.f == nil && act == nil {
				_, e := d.ReadFrom(r)
				return "", e
			}
			for {
				// LimitedReader over a TCPConn preserves Linux kernel splice(2)
				// while advancing flow statistics and idle activity timestamps.
				n, e := d.ReadFrom(&io.LimitedReader{R: r, N: spliceChunk})
				if n > 0 {
					m.add(int(n))
					if act != nil {
						act.Store(time.Now().UnixNano())
					}
				}
				if e != nil || n < spliceChunk {
					return "", e
				}
			}
		}
	}
	rawSrc := src
	if as, ok := src.(*activityStream); ok {
		rawSrc = as.Conn
	}
	if wt, ok := rawSrc.(io.WriterTo); ok {
		if _, isTCP := rawSrc.(*net.TCPConn); !isTCP {
			w := m.writer(dst)
			if _, ok := w.(interface {
				WriteBuffers(*net.Buffers) (int64, error)
			}); !ok {
				if _, isTCPDst := dst.(*net.TCPConn); isTCPDst {
					w = tcpBuffersWriter{dst}
				}
			}
			if a, ok := src.(*activityStream); ok {
				if framed, ok := rawSrc.(interface {
					WriteToWithProgress(io.Writer, func()) (int64, error)
				}); ok {
					_, e := framed.WriteToWithProgress(w, a.advance)
					return "", e
				}
			}
			_, e := wt.WriteTo(w)
			return "", e
		}
	}
	if s.pool.size <= smallRelayBufSize {
		b := s.pool.get()
		defer s.pool.put(b)
		w := &writeOnly{Writer: m.writer(dst)}
		_, e := io.CopyBuffer(w, readOnly{src}, b)
		if w.failed {
			return "write", e
		}
		if e != nil {
			return "read", e
		}
		return "", nil
	}
	return copyAdaptive(dst, src, m, s.pool)
}
func closeWrite(c net.Conn) error {
	if v, ok := c.(interface{ CloseWrite() error }); ok {
		err := v.CloseWrite()
		if errors.Is(err, errors.ErrUnsupported) {
			return nil
		}
		return err
	}
	return nil
}

// LimitedReader only reports progress on chunk completion. Without an independent
// kernel activity signal keep the wrappers on each Read/Write, even on raw TCP.
func spliceTCP(c net.Conn) (*net.TCPConn, *atomic.Int64) {
	var last *atomic.Int64
	if a, ok := c.(*activityStream); ok {
		if !a.kernelProgress {
			return nil, nil
		}
		c, last = a.Conn, a.last
	}
	tcp, _ := c.(*net.TCPConn)
	return tcp, last
}

type activityStream struct {
	net.Conn
	last           *atomic.Int64
	kernelProgress bool
	preserveWrites bool // outbound may map a single Write to a protocol record
	drain          *relayDrain
}

func (c *activityStream) advance() {
	if c.last != nil {
		c.last.Store(time.Now().UnixNano())
	}
	if c.drain != nil && c.drain.started.Load() {
		c.drain.refresh()
	}
}

func (c *activityStream) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	if n > 0 {
		c.advance()
	}
	return n, e
}
func (c *activityStream) Write(p []byte) (int, error) {
	if c.drain == nil || len(p) <= smallRelayBufSize {
		return c.write(p)
	}
	if c.preserveWrites {
		// One protocol record per Write. It cannot be split, so a running
		// drain grants this record the time of its size up front.
		size := int64(len(p))
		c.drain.pending.Add(size)
		if c.drain.started.Load() {
			c.drain.refresh()
		}
		n, e := c.transport(p)
		c.drain.pending.Add(-size)
		return c.credit(n, e)
	}
	if size := int64(len(p)); c.drain.reserve(size) {
		n, e := c.transport(p)
		c.drain.pending.Add(-size)
		return c.credit(n, e)
	}
	// Bound a drain write on the plain side only. Until a subwrite returns
	// there is no portable evidence of progress inside net.Conn.Write.
	total := 0
	for len(p) > 0 {
		n, err := c.write(p[:min(len(p), smallRelayBufSize)])
		total += n
		if err != nil {
			return total, err
		}
		p = p[n:]
	}
	return total, nil
}
func (c *activityStream) write(p []byte) (int, error) { return c.credit(c.transport(p)) }
func (c *activityStream) transport(p []byte) (int, error) {
	n, e := c.Conn.Write(p)
	if e == nil && n != len(p) {
		e = io.ErrShortWrite
	}
	return n, e
}
func (c *activityStream) credit(n int, e error) (int, error) {
	if e == nil && n > 0 {
		c.advance()
	}
	return n, e
}
func (c *activityStream) WriteBuffers(b *net.Buffers) (int64, error) {
	// Keep writev on the hot path. During drain, consume and credit each
	// completed segment; net.Buffers preserves the tail on a partial error.
	var size int64
	if c.drain != nil {
		for _, p := range *b {
			size += int64(len(p))
		}
		if !c.drain.reserve(size) {
			return b.WriteTo(c)
		}
	}
	var n int64
	var e error
	if bw, ok := c.Conn.(interface {
		WriteBuffers(*net.Buffers) (int64, error)
	}); ok {
		n, e = bw.WriteBuffers(b)
	} else if _, ok := c.Conn.(*net.TCPConn); ok {
		n, e = b.WriteTo(c.Conn)
	} else {
		if c.drain != nil {
			c.drain.pending.Add(-size)
			if c.drain.started.Load() {
				c.drain.refresh() // drop the time allowed for the whole batch
			}
		}
		return b.WriteTo(c)
	}
	if c.drain != nil {
		c.drain.pending.Add(-size)
	}
	if e == nil && n > 0 {
		c.advance()
	}
	return n, e
}
func (c *activityStream) CloseWrite() error { return closeWrite(c.Conn) }

type tcpBuffersWriter struct {
	io.Writer
}

func (w tcpBuffersWriter) WriteBuffers(b *net.Buffers) (int64, error) {
	return b.WriteTo(w.Writer)
}

// canDrainReply: the peer had the request before this upload error, so a
// complete reply can still be in flight to the client.
func canDrainReply(err error) bool { return anytls.CanDrainReply(err) || ss.CanDrainReply(err) }

func (s *Server) relay(ctx context.Context, a, b net.Conn) error {
	return s.relayIdle(ctx, a, b, s.cfg.Limits.TCPIdle.value())
}
func (s *Server) relayIdle(ctx context.Context, a, b net.Conn, idle time.Duration) error {
	return s.relayResult(ctx, a, b, idle).err
}
func (s *Server) relayResult(ctx context.Context, a, b net.Conn, idle time.Duration) (result streamResult) {
	observedStart := time.Now()
	defer func() {
		if !quietFailure(result.err) && s.cfg.clientLog != nil && !result.ordinaryClose() {
			s.runtimeFailure(ctx, "relay", "unknown", result.err, observedStart)
		}
	}()
	drain := relayDrain{a: a, b: b, timeout: s.cfg.Limits.DrainTimeout.value()}
	_, rawA := a.(*net.TCPConn)
	_, rawB := b.(*net.TCPConn)
	splice := rawA && rawB && !s.cfg.Limits.DisableFastPath
	var prevProgress uint64
	var hasProgress bool
	if idle > 0 || splice {
		prevProgress, hasProgress = tcpPairProgress(a, b)
	}
	splice = splice && hasProgress
	var activity *atomic.Int64
	if idle > 0 {
		var last atomic.Int64
		activity = &last
		last.Store(time.Now().UnixNano())
		stop := make(chan struct{})
		exited := make(chan struct{})
		defer func() { close(stop); <-exited }()
		originalA, originalB := a, b
		go func() {
			defer close(exited)
			timer := time.NewTimer(idle)
			defer timer.Stop()
			for {
				select {
				case <-stop:
					return
				case <-timer.C:
					remaining := idle - time.Since(time.Unix(0, last.Load()))
					if remaining <= 0 {
						if hasProgress {
							if cur, ok := tcpPairProgress(originalA, originalB); ok && cur != prevProgress {
								prevProgress = cur
								last.Store(time.Now().UnixNano())
								timer.Reset(idle)
								continue
							}
						}
						originalA.Close()
						originalB.Close()
						return
					}
					timer.Reset(remaining)
				}
			}
		}()
	}
	// Raw Linux TCP keeps splice. Otherwise track successful reads and writes,
	// including the WriterTo/WriteBuffers path, even when TCPIdle is disabled.
	if !splice || activity != nil {
		a = &activityStream{Conn: a, last: activity, kernelProgress: splice, drain: &drain}
		target := &activityStream{Conn: b, last: activity, kernelProgress: splice, drain: &drain, preserveWrites: !rawB}
		// A framed download may need many transport reads before any payload
		// is available to copy. Keep metering exclusively at the destination.
		if framed, ok := b.(interface{ SetReadProgress(func()) }); ok {
			framed.SetReadProgress(target.advance)
			defer framed.SetReadProgress(nil)
		}
		b = target
	}

	done := make(chan streamResult, 2)
	up, down := meters(ctx)
	transfer := func(dst, src net.Conn, m meter, direction string, sourceDeadlineSet *atomic.Bool) {
		op, e := s.copyStream(dst, src, m)
		if e == nil {
			op, e = "close", closeWrite(dst)
		}
		// Sample here: a second result already queued before the drain
		// deadlines were requested is not evidence of a drain failure.
		r := streamResult{err: e, direction: direction, op: op, drain: e != nil && drain.started.Load()}
		// Require success on this transfer's source already at copy return.
		// A later SetDeadline or time spent in the queue proves nothing.
		if r.drain && sourceDeadlineSet.Load() {
			now := time.Now()
			drain.mu.Lock()
			r.readDrainExpired = !now.Before(drain.deadline)
			drain.mu.Unlock()
		}
		if e != nil && s.cfg.clientLog != nil && direction == "download" && op == "read" {
			raw := src
			if a, ok := src.(*activityStream); ok {
				raw = a.Conn
			}
			if evidence, ok := raw.(interface{ SSReadIssue(error) (string, string) }); ok {
				r.ssIssue, r.ssOrigin = evidence.SSReadIssue(e)
			}
		}
		done <- r
	}
	// a is the client side, b the target: b->a is download, a->b upload.
	if sn := sniffOf(ctx); sn != nil && sn.uploadErr != nil {
		// The initial upload already failed. Do not read more client bytes
		// or replay the sniffed data. Keep its failure as the first result.
		done <- streamResult{err: sn.uploadErr, direction: "upload", op: "write"}
		go transfer(a, b, down, "download", &drain.targetSet)
	} else {
		go transfer(a, b, down, "download", &drain.targetSet)
		go transfer(b, a, up, "upload", &drain.clientSet)
	}
	select {
	case result = <-done:
	case <-ctx.Done():
		a.Close()
		b.Close()
		<-done
		<-done
		return streamResult{err: ctx.Err()}
	}
	// A peer-terminated stream can still have a PSH queued or in flight
	// to the client. Use the normal bounded drain, not an immediate Close.
	drainReply := result.direction == "upload" && canDrainReply(result.err)
	if result.err != nil && !drainReply {
		a.Close()
		b.Close()
	} else if splice {
		stop := drain.watchSplice(result.direction)
		defer stop()
	} else {
		drain.refresh()
	}
	select {
	case second := <-done:
		if (result.err == nil || drainReply) && !quietFailure(second.err) {
			result = second
		}
	case <-ctx.Done():
		a.Close()
		b.Close()
		<-done
		result = streamResult{err: ctx.Err(), drain: drain.started.Load()}
	}
	return result
}

// copyAdaptive starts with the full pool buffer (preserving single-write bulk
// framing such as 64 KiB SS2022 records) and demotes idle/small-frame streams
// (<= 4 KiB read) to an 8 KiB pooled buffer while blocked in Read, promoting
// immediately back to the full buffer as soon as a read fills 8 KiB.
func copyAdaptive(dst, src net.Conn, m meter, pool *bufferPool) (string, error) {
	w := m.writer(dst)
	large := pool.get()
	var smallPtr *[]byte
	cur := large
	defer func() {
		if large != nil {
			pool.put(large)
		}
		if smallPtr != nil {
			clear(*smallPtr)
			smallRelayBufPool.Put(smallPtr)
		}
	}()
	for {
		nr, er := src.Read(cur)
		if nr > 0 {
			nw, ew := w.Write(cur[:nr])
			if ew != nil {
				return "write", ew
			}
			if nr != nw {
				return "write", io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return "", nil
			}
			return "read", er
		}
		if large != nil && nr <= smallRelayDemoteThresh {
			pool.put(large)
			large = nil
			smallPtr = smallRelayBufPool.Get().(*[]byte)
			cur = *smallPtr
		} else if large == nil && nr == len(cur) {
			clear(*smallPtr)
			smallRelayBufPool.Put(smallPtr)
			smallPtr = nil
			large = pool.get()
			cur = large
		}
	}
}

package anytls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"github.com/shui1iao/Kat/internal/outbound"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type rv17outboundResult struct {
	n   int
	err error
}

func rv17outboundWrite(st *stream, p []byte) <-chan rv17outboundResult {
	done := make(chan rv17outboundResult, 1)
	go func() {
		n, err := st.Write(p)
		done <- rv17outboundResult{n, err}
	}()
	return done
}

type rv17outboundFixture struct {
	o       *Outbound
	s       *session
	st      *stream
	peer    net.Conn
	release func()
}

func rv17outboundOpen(t *testing.T, holdOpening bool) *rv17outboundFixture {
	t.Helper()
	raw, peer := net.Pipe()
	gate := make(chan error)
	release := sync.OnceFunc(func() { close(gate) })

	var transport net.Conn = raw
	if holdOpening {
		transport = delayedOpeningConn{raw, gate}
	} else {
		release()
	}

	o := &Outbound{
		idleMax:     1,
		idleTimeout: 2 * time.Minute,
	}
	bw := wrapBufferedWriteConn(transport)
	s := newSession(o, bw.asNetConn(), bw, nil, nil)
	s.reserved = 1
	s.usedCount = 1
	o.sessions = []*session{s}

	target, err := appendAddr(nil, outbound.Addr{
		Host: "127.0.0.1",
		Port: 8080,
	}, socksTypes)
	if err != nil {
		release()
		peer.Close()
		s.fail(err)
		t.Fatal("PRECOND encode stream target", err)
	}

	st, req, err := s.openStream(target)
	if err != nil {
		release()
		peer.Close()
		s.fail(err)
		t.Fatal("PRECOND openStream", err)
	}

	t.Cleanup(func() {
		release()
		peer.Close()
		raw.Close()
		st.Close()
		s.fail(net.ErrClosed)
		s.wg.Wait()
		o.Close()
	})

	if err := peer.SetDeadline(time.Now().Add(90 * time.Second)); err != nil {
		t.Fatal("PRECOND pipe deadline", err)
	}
	s.start()

	got := make([]byte, len(req.wire))
	if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, req.wire) {
		t.Fatal("PRECOND peer did not receive complete opening", err)
	}
	synctest.Wait()

	if holdOpening {
		s.mu.Lock()
		inFlight := s.writing && s.writer == st && req.taken
		s.mu.Unlock()
		if !inFlight || len(req.done) != 0 {
			t.Fatal("PRECOND opening flush is not held")
		}
	} else {
		select {
		case err := <-req.done:
			if err != nil {
				t.Fatal("PRECOND opening failed", err)
			}
		case <-time.After(time.Second):
			t.Fatal("PRECOND opening flush incomplete")
		}
	}

	if err := writeAll(peer, appendFrame(nil, cmdSYNACK, st.id, nil)); err != nil {
		t.Fatal("PRECOND send SYNACK", err)
	}
	synctest.Wait()

	st.mu.Lock()
	acked := st.acked && st.rerr == nil && !st.closed
	st.mu.Unlock()
	if !acked || s.failed.Load() {
		t.Fatal("PRECOND stream not acknowledged")
	}

	return &rv17outboundFixture{
		o:       o,
		s:       s,
		st:      st,
		peer:    peer,
		release: release,
	}
}

type rv17outboundTLSDialer struct {
	cert  tls.Certificate
	dials atomic.Int32
	serve func(int32, *tls.Conn, net.Conn)

	mu    sync.Mutex
	conns []net.Conn
}

func (d *rv17outboundTLSDialer) DialTCP(ctx context.Context, _ outbound.Addr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a, b := net.Pipe()
	id := d.dials.Add(1)

	d.mu.Lock()
	d.conns = append(d.conns, a, b)
	d.mu.Unlock()

	end := time.Now().Add(60 * time.Second)
	a.SetDeadline(end)
	b.SetDeadline(end)

	go func() {
		defer b.Close()
		server := tls.Server(b, &tls.Config{
			Certificates:           []tls.Certificate{d.cert},
			SessionTicketsDisabled: true,
		})
		if err := server.Handshake(); err != nil {
			return
		}
		d.serve(id, server, b)
	}()
	return a, nil
}

func (d *rv17outboundTLSDialer) ListenPacket(context.Context) (outbound.PacketConn, error) {
	return nil, outbound.ErrUDPUnsupported
}

func (d *rv17outboundTLSDialer) UDP() bool { return false }

func (d *rv17outboundTLSDialer) closeAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.conns {
		c.Close()
	}
}

func rv17outboundTLS(t *testing.T, cert testCert, warm int, serve func(int32, *tls.Conn, net.Conn)) (*Outbound, *rv17outboundTLSDialer) {
	t.Helper()
	d := &rv17outboundTLSDialer{
		cert:  cert.pair,
		serve: serve,
	}
	opt := baseOptions(
		outbound.Addr{Host: "127.0.0.1", Port: 443},
		testPassword,
		&outbound.TLSOptions{PinSHA256: cert.pin},
	)
	opt.MinIdleSessions = warm
	opt.IdleSessions = 2
	opt.IdleTimeout = outbound.Duration(30 * time.Second)

	x, err := New(opt, d)
	if err != nil {
		t.Fatal("PRECOND AnyTLS New", err)
	}
	o, ok := x.(*Outbound)
	if !ok {
		x.Close()
		t.Fatal("PRECOND unexpected AnyTLS outbound type")
	}

	// The certificate was generated outside the fake-clock bubble.
	if cert.pair.Leaf != nil {
		validAt := cert.pair.Leaf.NotBefore.Add(time.Minute)
		o.tls.Time = func() time.Time { return validAt }
	}

	t.Cleanup(func() {
		d.closeAll()
		o.Close()
	})
	return o, d
}

func rv17outboundAuth(r io.Reader) error {
	var header [34]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(testPassword))
	if !bytes.Equal(header[:32], digest[:]) {
		return errors.New("unexpected authentication digest")
	}
	_, err := io.CopyN(io.Discard, r, int64(binary.BigEndian.Uint16(header[32:])))
	return err
}

func rv17outboundFrame(r io.Reader) (byte, uint32, []byte, error) {
	var h [headerSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, 0, nil, err
	}
	body := make([]byte, int(binary.BigEndian.Uint16(h[5:7])))
	_, err := io.ReadFull(r, body)
	return h[0], binary.BigEndian.Uint32(h[1:5]), body, err
}

func TestSilentReuseAfterReadTimeout(t *testing.T) {
	cert := newTestCert(t)

	synctest.Test(t, func(t *testing.T) {
		dst := outbound.Addr{Host: "127.0.0.1", Port: 8080}
		target, err := appendAddr(nil, dst, socksTypes)
		if err != nil {
			t.Fatal("PRECOND destination encoding", err)
		}

		silentRequests := make(chan uint32, 8)

		o, d := rv17outboundTLS(t, cert, 0, func(carrier int32, c *tls.Conn, _ net.Conn) {
			if rv17outboundAuth(c) != nil {
				return
			}
			var current uint32
			for {
				cmd, id, body, err := rv17outboundFrame(c)
				if err != nil {
					return
				}
				switch cmd {
				case cmdSettings:
					if err := writeAll(c, appendFrame(nil, cmdServerSettings, 0, []byte("v=2"))); err != nil {
						return
					}
				case cmdSYN:
					current = id
				case cmdPSH:
					if id != current || !bytes.Equal(body, target) {
						continue
					}
					if carrier == 1 && id > 1 {
						select {
						case silentRequests <- id:
						default:
						}
						continue
					}
					response := appendFrame(nil, cmdSYNACK, id, nil)
					response = appendFrame(response, cmdPSH, id, []byte("ok"))
					response = appendFrame(response, cmdFIN, id, nil)
					if err := writeAll(c, response); err != nil {
						return
					}
				case cmdWaste, cmdFIN:
				default:
					return
				}
			}
		})

		dial := func() (net.Conn, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return o.DialTCP(ctx, dst)
		}

		first, err := dial()
		if err != nil {
			t.Fatal("PRECOND first TLS dial", err)
		}
		first.SetReadDeadline(time.Now().Add(3 * time.Second))
		reply, err := io.ReadAll(first)
		old := first.(*stream).s
		// A pipe delivers the reply before the opening write returned. Closing
		// now would interrupt that write and, rightly, its carrier.
		synctest.Wait()
		first.Close()
		synctest.Wait()

		if err != nil || string(reply) != "ok" || d.dials.Load() != 1 {
			t.Fatal("PRECOND first successful request", string(reply), err)
		}
		if busy, idle := o.sessionCount(); busy != 0 || idle != 1 {
			t.Fatal("PRECOND first session unavailable for reuse", busy, idle)
		}

		// Ensure the first stream's receipt timestamp precedes this opening.
		time.Sleep(time.Millisecond)

		second, err := dial()
		if err != nil {
			t.Fatal("PRECOND first pooled dial did not return a stream", err)
		}
		defer second.Close()
		secondStream := second.(*stream)
		if secondStream.s != old {
			t.Fatal("PRECOND silent carrier was not reused")
		}
		synctest.Wait()

		select {
		case id := <-silentRequests:
			if id != secondStream.id {
				t.Fatal("PRECOND unexpected silent stream ID", id)
			}
		case <-time.After(time.Second):
			t.Fatal("PRECOND silent peer did not receive complete opening")
		}

		second.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		n, err := second.Read(b[:])
		if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("PRECOND no stream read timeout", n, err)
		}

		secondStream.mu.Lock()
		answered := secondStream.acked || secondStream.hadPSH ||
			secondStream.synErr != nil || secondStream.rerr == io.EOF
		secondStream.mu.Unlock()
		if answered {
			t.Fatal("PRECOND timed-out stream had received a peer response")
		}

		second.Close()
		synctest.Wait()

		third, err := dial()
		if err != nil {
			t.Fatalf("dial following silent timeout failed, err=%v physical dials=%d",
				err, d.dials.Load())
		}
		defer third.Close()

		reused := third.(*stream).s == old
		third.SetReadDeadline(time.Now().Add(3 * time.Second))
		got, readErr := io.ReadAll(third)

		if reused || d.dials.Load() < 2 || readErr != nil || string(got) != "ok" {
			t.Fatalf("after unanswered stream timed out and closed, same carrier=%v physical dials=%d reply=%q err=%v",
				reused, d.dials.Load(), got, readErr)
		}
	})
}

func TestProgressingUpload(t *testing.T) {
	for _, tc := range []struct {
		name     string
		delay    time.Duration
		interval time.Duration
		stall    bool
	}{
		{"continuous", 0, time.Second, false},
		{"previous-deadline", 4 * time.Second, 875 * time.Millisecond, false},
		{"stalled", 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := rv17outboundOpen(t, false)

				if writeChunk != 2*tlsAlignedFrame || writeStall != 30*time.Second {
					t.Fatal("PRECOND unexpected upload framing or stall timeout")
				}

				payload := pattern(17, writeChunk)
				want := appendFrame(nil, cmdPSH, f.st.id, payload[:tlsAlignedFrame])
				want = appendFrame(want, cmdPSH, f.st.id, payload[tlsAlignedFrame:])
				if len(want) != 64<<10 {
					t.Fatal("PRECOND unexpected physical batch length", len(want))
				}

				time.Sleep(tc.delay)
				begin := time.Now()
				done := rv17outboundWrite(f.st, payload)
				synctest.Wait()

				f.s.mu.Lock()
				active := f.s.writing && f.s.writer == f.st
				f.s.mu.Unlock()
				if !active || len(done) != 0 {
					t.Fatal("PRECOND physical upload did not block")
				}

				if tc.stall {
					select {
					case wr := <-done:
						elapsed := time.Since(begin)
						if wr.err == nil || wr.n != 0 ||
							!errors.Is(wr.err, os.ErrDeadlineExceeded) ||
							elapsed < writeStall+31*time.Second || elapsed > writeStall+33*time.Second {
							t.Fatalf("stalled upload returned (%d,%v) after %v, expected bounded stall timeout",
								wr.n, wr.err, elapsed)
						}
					case <-time.After(writeStall + 40*time.Second): // plus 64 KiB at the minimum rate
						t.Fatalf("completely stalled upload still pending after %v", time.Since(begin))
					}
					return
				}

				got := make([]byte, len(want))
				received := 0
				var wireErr error

				// Keep every gap below one second or exactly one second.
				// Starting at a half interval avoids a deadline/read tie.
				time.Sleep(tc.interval / 2)
				for received < len(got) {
					end := min(received+2048, len(got))
					n, err := io.ReadFull(f.peer, got[received:end])
					received += n
					if err != nil {
						wireErr = err
						break
					}
					if received < len(got) {
						time.Sleep(tc.interval)
					}
				}

				if received < 2048 {
					t.Fatal("PRECOND no measurable forward progress", received, wireErr)
				}

				select {
				case wr := <-done:
					if wr.err != nil || wr.n != len(payload) ||
						wireErr != nil || received != len(want) ||
						!bytes.Equal(got, want) {
						t.Fatalf("progressing upload Write=(%d,%v), wire=%d/%d wireErr=%v elapsed=%v interval=%v prior delay=%v",
							wr.n, wr.err, received, len(want), wireErr,
							time.Since(begin), tc.interval, tc.delay)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("upload pending after receiving %d/%d bytes, elapsed=%v",
						received, len(want), time.Since(begin))
				}
			})
		})
	}
}

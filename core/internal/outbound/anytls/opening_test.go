package anytls

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

// EarlyReplyCertificate shares the loopback fixture with the kernel integration test.
func EarlyReplyCertificate(t *testing.T) (tls.Certificate, string) {
	cert := newTestCert(t)
	return cert.pair, cert.pin
}

// The peer receives the entire opening before the local Write returns.
type delayedOpeningConn struct {
	net.Conn
	finish chan error
}

func (c delayedOpeningConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err == nil {
		err = <-c.finish
	}
	return n, err
}

type noRedial struct{ countingDialer }

func (d *noRedial) DialTCP(context.Context, outbound.Addr) (net.Conn, error) {
	d.n.Add(1)
	return nil, errors.New("unexpected redial")
}

func TestPooledOpeningEarlyReply(t *testing.T) {
	for _, tc := range []struct {
		name                                      string
		plain, refused, flushErr, partial, cancel bool
		noFIN, incomplete                         bool
	}{
		{name: "fin"},
		{name: "refusal", refused: true},
		{name: "plain_fin", plain: true},
		{name: "plain_refusal", plain: true, refused: true},
		{name: "fin_flush_error", flushErr: true},
		{name: "psh_flush_error", flushErr: true, noFIN: true},
		{name: "unfinished_psh", flushErr: true, incomplete: true},
		{name: "refusal_flush_error", refused: true, flushErr: true},
		{name: "fin_partial_tail", partial: true},
		{name: "cancel", cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, peer := net.Pipe()
				finish := make(chan error, 1)
				under := &noRedial{}
				o := &Outbound{under: under, idleMax: 1, idleTimeout: time.Hour}
				// Cover both the simple pipe reader and the production slab parser
				// with a delayed raw batch flush.
				var conn net.Conn = delayedOpeningConn{client, finish}
				var raw *bufferedWriteConn
				if !tc.plain {
					raw = wrapBufferedWriteConn(conn)
					conn = raw.asNetConn()
				}
				s := newSession(o, conn, raw, nil, nil)
				s.peerVersion = 2
				s.verOnce.Do(func() { close(s.ver) })
				o.sessions = []*session{s}
				s.start()
				defer func() { close(finish); peer.Close(); s.fail(net.ErrClosed); s.wg.Wait() }()

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				dst := outbound.Addr{Host: "127.0.0.1", Port: 80}
				var c net.Conn
				var err error
				done := make(chan struct{})
				go func() { c, err = o.DialTCP(ctx, dst); close(done) }()
				target, _ := appendAddr(nil, dst, socksTypes)
				want := appendFrame(nil, cmdSYN, 1, nil)
				want = appendFrame(want, cmdPSH, 1, target)
				got := make([]byte, len(want))
				if _, e := io.ReadFull(peer, got); e != nil || !bytes.Equal(got, want) {
					t.Fatalf("opening: %x, %v", got, e)
				}
				reply := appendFrame(nil, cmdSYNACK, 1, []byte("rejected"))
				if !tc.refused {
					reply = appendFrame(nil, cmdSYNACK, 1, nil)
					reply = appendFrame(reply, cmdPSH, 1, []byte("hello"))
					if !tc.noFIN {
						reply = appendFrame(reply, cmdFIN, 1, nil)
					}
				}
				if tc.partial {
					reply = append(reply, cmdWaste, 0, 0)
				}
				if tc.incomplete {
					reply = appendFrame(nil, cmdPSH, 1, []byte("hello"))
					reply = reply[:len(reply)-1]
				}
				if _, e := peer.Write(reply); e != nil {
					t.Fatal(e)
				}
				synctest.Wait()
				if busy, idle := o.sessionCount(); busy != 1 || idle != 0 || s.failed.Load() {
					t.Errorf("before flush: busy=%d idle=%d failed=%v", busy, idle, s.failed.Load())
				}
				switch {
				case tc.cancel:
					cancel()
				case tc.flushErr:
					finish <- io.ErrClosedPipe
				default:
					finish <- nil
				}
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("opening did not resolve promptly")
				}
				if tc.incomplete {
					if c != nil || err == nil || under.n.Load() != 1 || !s.failed.Load() {
						t.Fatalf("partial PSH suppressed dead-carrier retry: %v, dials=%d", err, under.n.Load())
					}
					return
				}
				if under.n.Load() != 0 {
					t.Fatalf("redial after delivered opening: %v", err)
				}
				if tc.cancel {
					if c != nil || !errors.Is(err, context.Canceled) || !s.failed.Load() {
						t.Fatalf("cancel: conn=%v err=%v failed=%v", c, err, s.failed.Load())
					}
					return
				}
				if err != nil || c == nil {
					t.Fatalf("opening failed: %v", err)
				}
				defer c.Close()
				if !tc.refused {
					var cause error = errClosedByPeer
					if tc.noFIN {
						cause = io.ErrClosedPipe
					}
					if n, e := c.Write([]byte("first")); n != 0 || !errors.Is(e, cause) || !CanDrainReply(e) {
						t.Fatalf("write before draining reply: %d %v", n, e)
					}
				}
				b, e := io.ReadAll(c)
				if tc.refused {
					if len(b) != 0 || e != errStreamRefused {
						t.Fatalf("refusal: %q %v", b, e)
					}
					if n, e := c.Write([]byte("x")); n != 0 || e != errStreamRefused {
						t.Fatalf("write after refusal: %d %v", n, e)
					}
				} else if tc.noFIN {
					if string(b) != "hello" || !errors.Is(e, io.ErrClosedPipe) {
						t.Fatalf("short response + carrier failure: %q %v", b, e)
					}
				} else if string(b) != "hello" || e != nil {
					t.Fatalf("short response + EOF: %q %v", b, e)
				}
				picked, _ := o.pick()
				if tc.flushErr || tc.partial {
					if picked != nil || !s.failed.Load() {
						t.Fatal("unsound session survived opening")
					}
				} else {
					if picked != s {
						t.Fatal("healthy session not reusable after flush")
					}
					o.release(s)
				}
			})
		})
	}
}

func TestOpeningClosedDuringFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer peer.Close()
		o := &Outbound{idleMax: 1, idleTimeout: time.Hour}
		s := newSession(o, slowNotifyConn{client}, wrapBufferedWriteConn(client), nil, appendFrame(nil, cmdSettings, 0, []byte("settings")))
		s.reserved = 1
		o.sessions = []*session{s}
		st, _, err := s.openStream([]byte("target"))
		if err != nil {
			t.Fatal(err)
		}
		s.start()
		synctest.Wait()
		if s.writer != st {
			t.Fatal("opening not in flight")
		}
		start := time.Now()
		st.Close()
		s.wg.Wait()
		if time.Since(start) != 0 || !s.failed.Load() {
			t.Fatalf("cancel took %v, failed=%v", time.Since(start), s.failed.Load())
		}
		if picked, _ := o.pick(); picked != nil {
			t.Fatal("partially flushed fresh session returned to pool")
		}
	})
}

package anytls

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestAnyTLSPartialFrameOwnership(t *testing.T) {
	for _, mode := range []string{"header", "body", "deadline_resume", "other_owner", "idle_late_frame"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, peer := net.Pipe()
				o := &Outbound{idleMax: 1, idleTimeout: time.Minute}
				s := newSession(o, client, wrapBufferedWriteConn(client), nil, nil)
				s.reserved = 1
				o.sessions = []*session{s}
				st, _, err := s.openStream(nil)
				if err != nil {
					t.Fatal(err)
				}
				var other *stream
				if mode == "other_owner" {
					// Defensive coverage: normally a session is exclusive.
					s.reserved++
					other, _, err = s.openStream(nil)
					if err != nil {
						t.Fatal(err)
					}
					defer other.Close()
				}
				s.wg.Add(1)
				go s.recvLoop()
				defer func() { peer.Close(); st.Close(); s.wg.Wait(); o.Close() }()
				send := func(b []byte) {
					t.Helper()
					if _, err := peer.Write(b); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				payload := bytes.Repeat([]byte{42}, maxFrame)
				frame := appendFrame(nil, cmdPSH, st.id, payload)
				if mode == "idle_late_frame" {
					st.Close()
					send(frame[:16384])
					if picked, _ := o.pick(); picked != nil {
						t.Fatal("idle carrier with unfinished data was reused")
					}
					return
				}
				var dst bytes.Buffer
				done := make(chan error, 1)
				go func() { _, e := st.WriteTo(&dst); done <- e }()
				synctest.Wait()
				if mode == "header" {
					send(frame[:3])
				} else {
					send(frame[:16384])
				}
				if st.sinkActive || dst.Len() != 0 {
					t.Errorf("incomplete frame holds sink=%v delivered=%d", st.sinkActive, dst.Len())
				}
				if mode == "deadline_resume" {
					st.SetReadDeadline(time.Now().Add(time.Second))
					select {
					case e := <-done:
						if !errors.Is(e, os.ErrDeadlineExceeded) || s.failed.Load() {
							t.Fatalf("stream deadline affected carrier: %v", e)
						}
					case <-time.After(2 * time.Second):
						t.Fatal("deadline stuck behind a carrier read")
					}
					st.SetReadDeadline(time.Time{})
					send(frame[16384:])
					send(appendFrame(nil, cmdFIN, st.id, nil))
					got, e := io.ReadAll(st)
					if e != nil || !bytes.Equal(got, payload) || dst.Len() != 0 {
						t.Fatalf("late frame lost or sent to stale sink: %d %d %v", len(got), dst.Len(), e)
					}
					if picked, _ := o.pick(); picked != s {
						t.Fatal("healthy carrier was not reusable")
					}
					o.release(s)
					return
				}
				st.Close()
				synctest.Wait()
				select {
				case e := <-done:
					if !errors.Is(e, net.ErrClosed) {
						t.Fatalf("close: %v", e)
					}
				default:
					t.Fatal("WriteTo did not exit on Close")
				}
				if other != nil {
					if s.failed.Load() {
						t.Fatal("another stream still owns the carrier")
					}
					send(frame[16384:])
					send(appendFrame(nil, cmdPSH, other.id, []byte("ok")))
					var got [2]byte
					if _, e := io.ReadFull(other, got[:]); e != nil || string(got[:]) != "ok" {
						t.Fatalf("sibling broken: %q %v", got, e)
					}
				} else if busy, idle := o.sessionCount(); busy != 0 || idle != 0 || !s.failed.Load() {
					t.Fatalf("unfinished frame pooled: busy=%d idle=%d failed=%v", busy, idle, s.failed.Load())
				}
			})
		})
	}
}

type splitFrameWriter struct {
	bytes.Buffer
	vectors int
}

func (w *splitFrameWriter) WriteBuffers(b *net.Buffers) (int64, error) {
	w.vectors++
	return b.WriteTo(&w.Buffer)
}

func TestAnyTLSPartialFrameOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		s := newSession(&Outbound{}, client, wrapBufferedWriteConn(client), nil, nil)
		s.reserved = 1
		st, _, err := s.openStream(nil)
		if err != nil {
			t.Fatal(err)
		}
		s.wg.Add(1)
		go s.recvLoop()
		defer func() { peer.Close(); st.Close(); s.wg.Wait() }()
		send := func(b []byte) {
			t.Helper()
			if _, err := peer.Write(b); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		first := bytes.Repeat([]byte{1}, tlsAlignedFrame)
		frame := appendFrame(nil, cmdPSH, st.id, first)
		send(frame[:tlsMaxPlaintext])
		var dst splitFrameWriter
		done := make(chan error, 1)
		var written int64
		go func() {
			var e error
			written, e = st.WriteTo(&dst)
			done <- e
		}()
		synctest.Wait()
		send(frame[tlsMaxPlaintext:])
		if !bytes.Equal(dst.Bytes(), first) {
			t.Fatal("first frame did not cross the handoff immediately")
		}
		// Exercise the enqueue-vs-sink race independently of slab read timing.
		st.push([]byte("queued"))
		synctest.Wait()
		batch := appendFrame(nil, cmdPSH, st.id, []byte("second"))
		batch = appendFrame(batch, cmdPSH, st.id, []byte("third"))
		big := bytes.Repeat([]byte{4}, maxFrame)
		last := appendFrame(nil, cmdPSH, st.id, big)
		send(append(batch, last[:3]...))
		send(last[3:])
		send(appendFrame(nil, cmdFIN, st.id, nil))
		want := append(append(first, "queuedsecondthird"...), big...)
		select {
		case e := <-done:
			if e != nil || dst.vectors != 1 || written != int64(len(want)) || !bytes.Equal(dst.Bytes(), want) {
				t.Fatalf("stream order: written=%d vector writes=%d err=%v", written, dst.vectors, e)
			}
		case <-time.After(time.Second):
			t.Fatal("stuck during handoff")
		}
	})
}

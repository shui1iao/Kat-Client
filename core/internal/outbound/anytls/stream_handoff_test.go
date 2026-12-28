package anytls

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

// Force each download path separately. The consumer has left the stream's
// queue, but its write to the client is blocked when the inline upload fails.
func TestInlineFailureInFlightPSH(t *testing.T) {
	for _, mode := range []string{"read", "queued", "direct", "partial", "empty_fin", "refused"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw, peer := net.Pipe()
				finish := make(chan error, 1)
				bw := wrapBufferedWriteConn(delayedOpeningConn{raw, finish})
				s := newSession(&Outbound{}, bw.asNetConn(), bw, nil, nil)
				s.reserved = 1
				st := newStream(s, 1)
				s.streams[1] = st
				s.start()
				app, dst := net.Pipe()
				defer func() {
					close(finish)
					app.Close()
					dst.Close()
					peer.Close()
					st.Close()
					s.wg.Wait()
				}()
				upload := make(chan error, 1)
				go func() { _, err := st.Write([]byte("body")); upload <- err }()
				if _, err := io.CopyN(io.Discard, peer, headerSize+4); err != nil {
					t.Fatal(err)
				}
				if mode == "direct" || mode == "partial" {
					go st.WriteTo(dst)
					synctest.Wait()
				}
				frame := appendFrame(nil, cmdPSH, 1, []byte("hello"))
				switch mode {
				case "partial":
					frame = frame[:len(frame)-1]
				case "empty_fin":
					frame = appendFrame(nil, cmdFIN, 1, nil)
				case "refused":
					frame = appendFrame(nil, cmdSYNACK, 1, []byte("no"))
				default:
					frame = appendFrame(frame, cmdFIN, 1, nil)
				}
				if _, err := peer.Write(frame); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if mode == "read" {
					go io.Copy(dst, struct{ io.Reader }{st})
				} else if mode == "queued" {
					go st.WriteTo(dst)
				}
				synctest.Wait()
				if st.inBytes != 0 || st.sinkActive != (mode == "direct") || !st.writing {
					t.Fatalf("unexpected handoff: queue=%d direct=%v upload=%v", st.inBytes, st.sinkActive, st.writing)
				}
				finish <- io.ErrClosedPipe
				err := <-upload
				want := mode == "read" || mode == "queued" || mode == "direct"
				if !errors.Is(err, io.ErrClosedPipe) || CanDrainReply(err) != want {
					t.Fatalf("upload err=%v drain=%v, want %v", err, CanDrainReply(err), want)
				}
				if want {
					var got [5]byte
					if _, e := io.ReadFull(app, got[:]); e != nil || string(got[:]) != "hello" {
						t.Fatalf("download: %q %v", got, e)
					}
				}
			})
		})
	}
}

// A fresh DialTCP can return with the opening still flushing. Queue the
// first application PSH behind it, then fail only after the peer replies.
func TestQueuedFirstUploadReply(t *testing.T) {
	psh := appendFrame(nil, cmdPSH, 1, []byte("hello"))
	fin := appendFrame(nil, cmdFIN, 1, nil)
	reply := append(psh, fin...)
	for _, tc := range []struct {
		name    string
		reply   []byte
		cause   error
		drain   bool
		readErr error
	}{
		{"fin", reply, io.ErrClosedPipe, true, nil},
		{"psh", psh, io.ErrClosedPipe, true, io.ErrClosedPipe},
		{"empty_fin", fin, io.ErrClosedPipe, false, nil},
		{"partial", psh[:len(psh)-1], io.ErrClosedPipe, false, nil},
		{"silent", nil, io.ErrClosedPipe, false, nil},
		{"cancel", reply, context.Canceled, false, nil},
		{"close", reply, net.ErrClosed, false, nil},
		{"deadline", reply, os.ErrDeadlineExceeded, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw, peer := net.Pipe()
				finish := make(chan error, 1)
				bw := wrapBufferedWriteConn(delayedOpeningConn{raw, finish})
				s := newSession(&Outbound{}, bw.asNetConn(), bw, nil, nil)
				s.reserved = 1
				st, opening, err := s.openStream([]byte("target"))
				if err != nil {
					t.Fatal(err)
				}
				s.start()
				defer func() { close(finish); peer.Close(); st.Close(); s.wg.Wait() }()
				readWire := func(want []byte) {
					t.Helper()
					got := make([]byte, len(want))
					if _, e := io.ReadFull(peer, got); e != nil || !bytes.Equal(got, want) {
						t.Fatalf("wire=%x err=%v, want %x", got, e, want)
					}
				}
				readWire(opening.wire)
				var n int
				var writeErr error
				go func() { n, writeErr = st.Write([]byte("first")) }()
				synctest.Wait()
				if len(s.queue) != 1 || s.queue[0] != &st.wreq {
					t.Fatal("first upload not queued behind opening")
				}
				finish <- nil
				readWire(appendFrame(nil, cmdPSH, st.id, []byte("first")))
				if tc.reply != nil {
					if _, err := peer.Write(tc.reply); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				switch tc.cause {
				case net.ErrClosed:
					st.Close()
				case os.ErrDeadlineExceeded:
					st.SetWriteDeadline(time.Now())
				}
				finish <- tc.cause
				synctest.Wait()
				if n != 0 || !errors.Is(writeErr, tc.cause) || CanDrainReply(writeErr) != tc.drain {
					t.Fatalf("Write=%d, %v drain=%v; want 0, %v drain=%v", n, writeErr, CanDrainReply(writeErr), tc.cause, tc.drain)
				}
				if tc.drain {
					if got, e := io.ReadAll(st); string(got) != "hello" || !errors.Is(e, tc.readErr) {
						t.Fatalf("reply=%q err=%v, want hello and %v", got, e, tc.readErr)
					}
				}
			})
		})
	}
}

func TestWriteToDuringSplitFrame(t *testing.T) {
	for _, end := range []string{"fin", "deadline", "close"} {
		t.Run(end, func(t *testing.T) {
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
				defer func() { st.Close(); peer.Close(); s.wg.Wait() }()
				peer.SetWriteDeadline(time.Now().Add(time.Minute))
				send := func(b []byte) {
					t.Helper()
					if _, err := peer.Write(b); err != nil {
						t.Fatal(err)
					}
				}
				first := bytes.Repeat([]byte{1}, tlsAlignedFrame)
				frame := appendFrame(nil, cmdPSH, st.id, first)
				send(frame[:tlsMaxPlaintext])
				synctest.Wait() // recvLoop chose the queue, now waiting for the rest
				var dst bytes.Buffer
				type result struct {
					n   int64
					err error
				}
				done := make(chan result, 1)
				go func() { n, err := st.WriteTo(&dst); done <- result{n, err} }()
				synctest.Wait()
				if st.sink == nil {
					t.Fatal("expected a direct sink before the frame completed")
				}
				send(frame[tlsMaxPlaintext:])
				synctest.Wait()
				if !bytes.Equal(dst.Bytes(), first) {
					t.Fatal("queued frame must arrive before the next frame or FIN")
				}
				want := first
				var wantErr error
				switch end {
				case "fin":
					for i := 2; len(want) <= maxStreamBuffer; i++ {
						body := bytes.Repeat([]byte{byte(i)}, tlsAlignedFrame)
						send(appendFrame(nil, cmdPSH, st.id, body))
						want = append(want, body...)
					}
					send(appendFrame(nil, cmdFIN, st.id, nil))
				case "deadline":
					st.SetReadDeadline(time.Now().Add(time.Second))
					wantErr = os.ErrDeadlineExceeded
				case "close":
					st.Close()
					wantErr = net.ErrClosed
				}
				select {
				case got := <-done:
					if !errors.Is(got.err, wantErr) || got.n != int64(len(want)) || !bytes.Equal(dst.Bytes(), want) {
						t.Fatalf("WriteTo = (%d, %v), want %d ordered bytes and %v", got.n, got.err, len(want), wantErr)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("WriteTo stuck after handoff")
				}
			})
		})
	}
}

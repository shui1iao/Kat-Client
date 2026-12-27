package anytls

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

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

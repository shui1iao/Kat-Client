package kernel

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

func TestRelaySlowWrite(t *testing.T) {
	for _, mode := range []string{"scalar", "vector", "partial_error", "vector_error"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dst, peer := net.Pipe()
				defer dst.Close()
				defer peer.Close()
				src, other := net.Pipe()
				defer src.Close()
				defer other.Close()
				d := &relayDrain{a: dst, b: src, timeout: 5 * time.Second}
				c := &activityStream{Conn: dst, drain: d}
				d.refresh()
				start := time.Now()
				vec := net.Buffers{bytes.Repeat([]byte{1}, 8192), bytes.Repeat([]byte{2}, 8192), bytes.Repeat([]byte{3}, 8192)}
				data := bytes.Join(vec, nil)
				var written int64
				done := make(chan error, 1)
				go func() {
					var err error
					if mode == "vector" || mode == "vector_error" {
						written, err = c.WriteBuffers(&vec)
					} else {
						n, e := c.Write(data)
						written, err = int64(n), e
					}
					done <- err
				}()
				synctest.Wait()
				peer.SetReadDeadline(start.Add(time.Minute))
				if mode == "partial_error" || mode == "vector_error" {
					var got [1]byte
					if _, err := io.ReadFull(peer, got[:]); err != nil {
						t.Fatal(err)
					}
					err := <-done
					if !errors.Is(err, os.ErrDeadlineExceeded) || written != 1 || !d.deadline.Equal(time.Now()) || time.Since(start) != d.timeout {
						t.Fatalf("partial failed write refreshed drain: n=%d err=%v remaining=%s", written, err, time.Until(d.deadline))
					}
					if mode == "vector_error" && !bytes.Equal(bytes.Join(vec, nil), data[1:]) {
						t.Fatal("wrong unconsumed vector tail")
					}
					return
				}
				for i := 0; i < len(data); i += 8192 {
					time.Sleep(3 * time.Second)
					synctest.Wait()
					if len(done) > 0 {
						t.Fatalf("stopped after %d bytes: %v", i, <-done)
					}
					got := make([]byte, 8192)
					if _, e := io.ReadFull(peer, got); e != nil || !bytes.Equal(got, data[i:i+8192]) {
						t.Fatalf("chunk %d: %v", i, e)
					}
					synctest.Wait()
				}
				if e := <-done; e != nil || written != int64(len(data)) || mode == "vector" && len(vec) > 0 {
					t.Fatalf("wrote %d: %v", written, e)
				}
			})
		})
	}
}

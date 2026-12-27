package kernel

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

// Simulate the WriterTo fast path alternating scalar and vectored writes.
type drainWriterTo struct {
	net.Conn
	used bool
}

func (c *drainWriterTo) WriteTo(w io.Writer) (int64, error) {
	c.used = true
	var total int64
	var p [2]byte
	for {
		_, err := io.ReadFull(c.Conn, p[:])
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
		if total%4 == 0 {
			n, err := w.Write(p[:])
			total += int64(n)
			if err != nil {
				return total, err
			}
		} else {
			bufs := net.Buffers{p[:1], p[1:]}
			bw, ok := w.(interface {
				WriteBuffers(*net.Buffers) (int64, error)
			})
			if !ok {
				return total, errors.ErrUnsupported
			}
			n, err := bw.WriteBuffers(&bufs)
			total += n
			if err != nil {
				return total, err
			}
		}
	}
}

func TestRelayDrainTracksProgress(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		buffer                          int
		writerTo, upload, cancel, stall bool
	}{
		{name: "small_download", buffer: 4096},
		{name: "adaptive_upload", buffer: 65536, upload: true},
		{name: "writer_to", buffer: 65536, writerTo: true},
		{name: "stall_after_progress", buffer: 65536, stall: true},
		{name: "cancel_after_progress", buffer: 4096, upload: true, cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const drain = 5 * time.Second
				s := &Server{pool: newBufferPool(tc.buffer, 2)}
				s.cfg.Limits.DrainTimeout = Duration(drain)
				reader, dst, _, _ := newHalfClosePair()
				src, writer, _, _ := newHalfClosePair()
				defer reader.Close()
				defer writer.Close()
				defer src.Close()
				defer dst.Close()
				fast := &drainWriterTo{Conn: src}
				if tc.writerTo {
					src = fast
				}
				a, b := dst, src
				if tc.upload {
					a, b = b, a
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan streamResult, 1)
				go func() { done <- s.relayResult(ctx, a, b, 0) }()
				if err := closeWrite(reader); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				reader.SetReadDeadline(time.Now().Add(time.Minute))
				writer.SetWriteDeadline(time.Now().Add(time.Minute))
				for i := byte(0); i < 4; i++ {
					time.Sleep(3 * time.Second)
					want := [2]byte{i, i + 1}
					if _, err := writer.Write(want[:]); err != nil {
						t.Fatal(err)
					}
					var got [2]byte
					if _, err := io.ReadFull(reader, got[:]); err != nil || got != want {
						t.Fatalf("payload %v want %v, err=%v", got, want, err)
					}
					synctest.Wait()
				}
				if fast.used != tc.writerTo {
					t.Fatal("WriterTo bypassed")
				}
				switch {
				case tc.cancel:
					cancel()
					if r := <-done; !errors.Is(r.err, context.Canceled) || !r.drain {
						t.Fatalf("cancel: %+v", r)
					}
				case tc.stall:
					start := time.Now()
					r := <-done
					if time.Since(start) != drain || !errors.Is(r.err, os.ErrDeadlineExceeded) || !r.drain || r.direction != "download" {
						t.Fatalf("stall: %+v after %v", r, time.Since(start))
					}
				default:
					closeWrite(writer)
					if r := <-done; r.err != nil {
						t.Fatal(r.err)
					}
				}
			})
		})
	}
}

// A slow tail entirely below spliceChunk still has to advance the drain clock.
func TestRelayDrainRawTCPBelowChunk(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pair := func() (*net.TCPConn, *net.TCPConn) {
		c, e := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		p, e := ln.AcceptTCP()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { p.Close() })
		return c, p
	}
	client, a := pair()
	b, target := pair()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	target.SetDeadline(time.Now().Add(5 * time.Second))
	s := &Server{pool: newBufferPool(64<<10, 2)}
	s.cfg.Limits.DrainTimeout = Duration(250 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.relay(ctx, a, b) }()
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var p [1]byte
	if _, err := target.Read(p[:]); err != io.EOF {
		t.Fatalf("half-close: %v", err)
	}
	for i := byte(0); i < 10; i++ {
		time.Sleep(50 * time.Millisecond)
		if _, err := target.Write([]byte{i}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, p[:]); err != nil || p[0] != i {
			t.Fatalf("byte %d: %v, err=%v", i, p, err)
		}
	}
	target.CloseWrite()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

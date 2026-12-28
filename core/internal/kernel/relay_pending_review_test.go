package kernel

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func rv17tcpConfig() Config {
	return Config{
		Inbounds: []Inbound{{
			Name:     "kat-client",
			Protocol: "socks5",
			Listen:   "127.0.0.1:0",
		}},
		DNS:      &DNSOptions{Server: "system"},
		Security: &SecurityOptions{AllowLoopback: true},
		Limits: Limits{
			DialTimeout:      Duration(2 * time.Second),
			HandshakeTimeout: Duration(2 * time.Second),
		},
	}
}

type rv17tcpWriteObserver struct {
	net.Conn
	first chan int
	once  sync.Once
}

func (c *rv17tcpWriteObserver) Write(p []byte) (int, error) {
	c.once.Do(func() { c.first <- len(p) })
	return c.Conn.Write(p)
}

func (c *rv17tcpWriteObserver) WriteBuffers(b *net.Buffers) (int64, error) {
	return b.WriteTo(c)
}

func (c *rv17tcpWriteObserver) CloseWrite() error {
	return closeWrite(c.Conn)
}

// Exercise copyStream's WriterTo path with a real net.Pipe source.
// The vector carries only bytes actually obtained from the source.
type rv17tcpVectorSource struct {
	net.Conn
	used atomic.Bool
}

func (c *rv17tcpVectorSource) CloseWrite() error {
	return closeWrite(c.Conn)
}

func (c *rv17tcpVectorSource) WriteTo(w io.Writer) (int64, error) {
	var total int64
	buf := make([]byte, 64<<10)
	for {
		n, readErr := c.Conn.Read(buf)
		if n > 0 {
			var written int64
			var err error
			if bw, ok := w.(interface {
				WriteBuffers(*net.Buffers) (int64, error)
			}); ok {
				c.used.Store(true)
				mid := n / 2
				vec := net.Buffers{buf[:mid], buf[mid:n]}
				written, err = bw.WriteBuffers(&vec)
			} else {
				var nw int
				nw, err = w.Write(buf[:n])
				written = int64(nw)
			}
			total += written
			if err != nil {
				return total, err
			}
			if written != int64(n) {
				return total, io.ErrShortWrite
			}
		}
		if readErr == io.EOF {
			return total, nil
		}
		if readErr != nil {
			return total, readErr
		}
	}
}

func TestInFlightDrainProgress(t *testing.T) {
	for _, mode := range []string{"scalar", "vector"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const size = 64 << 10
				const step = 4 << 10
				cfg := rv17tcpConfig()
				cfg.Limits.BufferSize = size
				if err := cfg.Validate(); err != nil {
					t.Fatal("PRECOND configuration validation failed", err)
				}
				if cfg.Limits.DrainTimeout.value() != 5*time.Second {
					t.Fatal("PRECOND expected default five-second drain")
				}

				s := &Server{
					core: &core{},
					cfg:  cfg,
					pool: newBufferPool(size, 2),
				}

				client, relayClient, _, _ := newHalfClosePair()
				relayTarget, target, targetCW, _ := newHalfClosePair()
				defer client.Close()
				defer relayClient.Close()
				defer relayTarget.Close()
				defer target.Close()

				dst := &rv17tcpWriteObserver{
					Conn:  relayClient,
					first: make(chan int, 1),
				}
				var src net.Conn = relayTarget
				var vector *rv17tcpVectorSource
				if mode == "vector" {
					vector = &rv17tcpVectorSource{Conn: relayTarget}
					src = vector
				}
				if _, ok := tcpPairProgress(dst, src); ok {
					t.Fatal("PRECOND fixture unexpectedly has kernel progress")
				}

				ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
				defer cancel()
				if err := client.SetReadDeadline(time.Now().Add(35 * time.Second)); err != nil {
					t.Fatal("PRECOND cannot set client read deadline", err)
				}
				if err := target.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
					t.Fatal("PRECOND cannot set target write deadline", err)
				}

				want := make([]byte, size)
				for i := range want {
					want[i] = byte(i*31 + i/4096)
				}
				done := make(chan streamResult, 1)
				go func() {
					result := s.relayResult(ctx, dst, src, 0)
					_ = relayClient.Close()
					_ = relayTarget.Close()
					done <- result
				}()

				sent := make(chan error, 1)
				go func() {
					err := writeAll(target, want)
					if err == nil {
						err = closeWrite(target)
					}
					sent <- err
				}()
				synctest.Wait()

				var initial int
				select {
				case initial = <-dst.first:
					if initial <= 0 {
						t.Fatal("PRECOND empty initial download write")
					}
				default:
					t.Fatal("PRECOND download did not enter Write")
				}
				select {
				case err := <-sent:
					if err != nil {
						t.Fatal("PRECOND target did not supply full payload", err)
					}
				default:
					t.Fatal("PRECOND target payload has not been consumed")
				}
				if vector != nil && !vector.used.Load() {
					t.Fatal("PRECOND WriterTo did not reach WriteBuffers")
				}
				if len(done) != 0 || targetCW.Load() != 0 {
					t.Fatal("PRECOND relay ended or started drain before client EOF")
				}

				if err := closeWrite(client); err != nil {
					t.Fatal("PRECOND client half-close failed", err)
				}
				synctest.Wait()
				if targetCW.Load() != 1 {
					t.Fatal("PRECOND upload EOF has not propagated to target")
				}

				start := time.Now()
				got := make([]byte, size)
				received := 0
				var readErr error
				for received < size {
					if received == 0 {
						time.Sleep(500 * time.Millisecond)
					} else {
						time.Sleep(time.Second)
					}
					synctest.Wait()
					if len(done) != 0 {
						break
					}
					n, err := io.ReadFull(client, got[received:received+step])
					received += n
					if err != nil {
						readErr = err
						break
					}
					synctest.Wait()
				}

				var result streamResult
				select {
				case result = <-done:
				case <-time.After(10 * time.Second):
					t.Fatalf("relay still running after %v, received=%d/%d firstWrite=%d",
						time.Since(start), received, size, initial)
				}
				if received != size || !bytes.Equal(got[:received], want) ||
					readErr != nil || result.err != nil {
					t.Fatalf("mode=%s firstWrite=%d received=%d/%d elapsed=%v readErr=%v relayErr=%v direction=%q op=%q drain=%v",
						mode, initial, received, size, time.Since(start), readErr,
						result.err, result.direction, result.op, result.drain)
				}
			})
		})
	}
}

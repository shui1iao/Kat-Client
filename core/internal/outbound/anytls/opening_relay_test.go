package anytls_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/kernel"
	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/outbound/anytls"
)

// Gate the reused opening or the following application write. After a small TLS record,
// recvLoop's next raw Read proves the frames in that record have been handled.
type gatedCarrier struct {
	net.Conn
	gate         atomic.Int32
	expect       atomic.Bool
	next         bool
	parsed, sent chan struct{}
	finish       chan error
}

func (c *gatedCarrier) Read(b []byte) (int, error) {
	if c.next {
		c.parsed <- struct{}{}
	}
	n, err := c.Conn.Read(b)
	c.next = n > 0 && c.expect.Swap(false)
	return n, err
}

func (c *gatedCarrier) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err == nil && c.gate.Add(-1) == 0 {
		close(c.sent)
		err = <-c.finish
	}
	return n, err
}

type drainClient struct {
	net.Conn
	started chan struct{}
	writing chan struct{}
}

func (c drainClient) Write(p []byte) (int, error) {
	select {
	case c.writing <- struct{}{}:
	default:
	}
	return c.Conn.Write(p)
}

func (c drainClient) SetDeadline(d time.Time) error {
	select {
	case c.started <- struct{}{}:
	default:
	}
	return c.Conn.SetDeadline(d)
}

func TestEarlyReplyThroughKernel(t *testing.T) {
	cert, pin := anytls.EarlyReplyCertificate(t)
	for _, mode := range []string{"sniff", "raw", "flush_error", "raw_flush_error", "refused", "empty_fin", "stall", "upload_fin", "upload_psh", "upload_stall", "upload_cancel", "raw_upload", "raw_upload_stall"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			client, peer := net.Pipe()
			raw := &gatedCarrier{Conn: client, parsed: make(chan struct{}, 1), sent: make(chan struct{}), finish: make(chan error, 1)}
			server := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
			var seen bytes.Buffer
			readDone := make(chan struct{})
			go func() { defer close(readDone); io.Copy(&seen, server) }()
			inFlight := mode == "raw_upload" || mode == "raw_upload_stall"
			cfg := kernel.Config{
				Inbounds:  []kernel.Inbound{{Name: "kat-client", Protocol: "socks5", Listen: "127.0.0.1:0", Sniff: &kernel.SniffOptions{Enabled: !inFlight && mode != "raw" && mode != "raw_flush_error", OverrideDestination: true}}},
				Outbounds: []kernel.OutboundConfig{{Name: "test", Type: "anytls", MinIdleSessions: 1, Server: "127.0.0.1", Port: 443, Password: "test", TLS: &outbound.TLSOptions{PinSHA256: pin}}},
				Routing:   &kernel.RoutingOptions{Final: "test"},
				Stats:     &kernel.StatsOptions{Connections: true},
				Limits:    kernel.Limits{DrainTimeout: kernel.Duration(300 * time.Millisecond)},
			}
			var dials atomic.Int32
			cfg.SetClientEgress(&kernel.ClientEgress{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				// Count only the foreground flow's dial, not background warmers.
				if outbound.TimingObserverOf(ctx) == nil {
					return nil, errors.New("no standby in fixture")
				}
				if dials.Add(1) != 1 {
					return nil, errors.New("unexpected redial")
				}
				return raw, nil
			}})
			s, err := kernel.Start(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close(ctx)
			defer peer.Close()
			defer close(raw.finish)
			send := func(reply []byte) {
				t.Helper()
				raw.expect.Store(true)
				if _, e := server.Write(reply); e != nil {
					t.Fatal(e)
				}
				select {
				case <-raw.parsed:
				case <-ctx.Done():
					t.Fatal("reply not processed")
				}
			}
			const dst = "192.0.2.1:80"
			warm, err := s.DialHTTPDirect(ctx, dst, kernel.HTTPDirectParams{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = warm.Write([]byte("w")); err != nil {
				t.Fatal(err)
			}
			send([]byte{3, 0, 0, 0, 1, 0, 0})
			warm.Close()
			up, down := s.TrafficTotals()
			upload := inFlight || mode == "upload_fin" || mode == "upload_psh" || mode == "upload_stall" || mode == "upload_cancel"
			stall := mode == "stall" || mode == "upload_stall" || mode == "raw_upload_stall"
			if upload {
				raw.gate.Store(2) // let SYN + target finish before gating the first application PSH
			} else {
				raw.gate.Store(1)
			}
			app, relay := net.Pipe()
			defer app.Close()
			started := make(chan struct{}, 1)
			writing := make(chan struct{}, 1)
			done := make(chan error, 1)
			go func() {
				defer relay.Close()
				done <- s.ServeHTTPConnect(ctx, drainClient{relay, started, writing}, dst, kernel.HTTPDirectParams{}, nil)
			}()
			first := []byte("GET / HTTP/1.1\r\nHost: foo.invalid\r\n\r\n")
			go app.Write(first)
			select {
			case <-raw.sent:
			case <-ctx.Done():
				t.Fatal("gated write not sent")
			}
			psh := []byte{2, 0, 0, 0, 2, 0, 5, 'h', 'e', 'l', 'l', 'o'}
			fin := []byte{3, 0, 0, 0, 2, 0, 0}
			switch mode {
			case "raw_upload", "raw_upload_stall":
				// The download must have left the queue before the upload
				// fails. A direct sink also blocks the parser here, so wait
				// for the client write itself rather than the next raw read.
				if _, e := server.Write(append(psh, fin...)); e != nil {
					t.Fatal(e)
				}
				select {
				case <-writing:
				case <-ctx.Done():
					t.Fatal("download did not reach the blocked client")
				}
				if u, d := s.TrafficTotals(); u != up || d != down {
					t.Fatalf("premature credit: up=%d down=%d", u-up, d-down)
				}
			case "refused":
				send([]byte{7, 0, 0, 0, 2, 0, 2, 'n', 'o'})
			case "empty_fin":
				send(fin)
			case "flush_error", "raw_flush_error", "upload_psh":
				send(psh)
			default:
				send(append(psh, fin...))
			}
			writeErr := io.ErrClosedPipe
			if mode == "upload_cancel" {
				writeErr = context.Canceled
			}
			if upload || mode == "flush_error" || mode == "raw_flush_error" {
				raw.finish <- writeErr
			} else {
				raw.finish <- nil
			}
			// Hold the client read until upload ends. This forces the upload
			// error to win even if download has already popped the PSH.
			want := mode != "refused" && mode != "empty_fin" && mode != "upload_cancel"
			if want {
				select {
				case <-started:
				case err := <-done:
					t.Fatalf("closed before draining hello: %v", err)
				case <-ctx.Done():
					t.Fatal("no drain deadline")
				}
			}
			var got []byte
			if !stall {
				got, _ = io.ReadAll(app)
			}
			err = <-done
			if err == nil || ctx.Err() != nil || dials.Load() != 1 {
				t.Fatalf("err=%v ctx=%v dials=%d", err, ctx.Err(), dials.Load())
			}
			if upload {
				select {
				case <-readDone:
				case <-ctx.Done():
					t.Fatal("failed carrier still open")
				}
				if n := bytes.Count(seen.Bytes(), first); n != 1 {
					t.Fatalf("peer saw %d application writes, want exactly one", n)
				}
				if !stall && !errors.Is(err, writeErr) {
					t.Fatalf("lost application write failure: %v", err)
				}
			}
			if stall && !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expected drain deadline, got %v", err)
			}
			if mode == "refused" && anytls.SafeFailure(err) != "rejected" {
				t.Fatalf("lost refusal: %v", err)
			}
			wantData := ""
			if want && !stall {
				wantData = "hello"
			}
			u, d := s.TrafficTotals()
			t.Logf("foreground dials=%d, reply=%q, upload=%d, download=%d, result=%v", dials.Load(), got, u-up, d-down, err)
			if string(got) != wantData || u != up || d != down+uint64(len(wantData)) {
				t.Fatalf("got=%q upload=%d download=%d, err=%v", got, u-up, d-down, err)
			}
		})
	}
}

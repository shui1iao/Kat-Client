package kernel

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestHTTPConnectSniffWriteCancellation(t *testing.T) {
	for _, mode := range []string{"cancel", "half_close"} {
		t.Run(mode, func(t *testing.T) {
			out, dst, _, _ := newHalfClosePair()
			defer out.Close()
			defer dst.Close()
			s := startTest(t, Inbound{Name: "kat-client", Protocol: "socks5", Sniff: &SniffOptions{Enabled: true, TCPPorts: "80"}}, func(c *Config) {
				c.SetClientEgress(&ClientEgress{DialContext: func(context.Context, string, string) (net.Conn, error) {
					return out, nil
				}})
			})
			client, relay, _, _ := newHalfClosePair()
			defer client.Close()
			defer relay.Close()
			limit := time.Now().Add(3 * time.Second)
			client.SetDeadline(limit)
			dst.SetDeadline(limit)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ready := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- s.ServeHTTPConnect(ctx, relay, "192.0.2.11:80", HTTPDirectParams{}, func() error {
					close(ready)
					return nil
				})
			}()
			select {
			case <-ready:
			case err := <-done:
				t.Fatal(err)
			case <-time.After(time.Second):
				t.Fatal("no CONNECT response")
			}
			const first = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
			if _, err := io.WriteString(client, first); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, len(first))
			if _, err := io.ReadFull(dst, b[:2]); err != nil {
				t.Fatal(err)
			}
			want := uint64(2)
			if mode == "cancel" {
				cancel()
			} else {
				closeWrite(client)
				if _, err := io.ReadFull(dst, b[2:]); err != nil || string(b) != first {
					t.Fatalf("first write: %q %v", b, err)
				}
				if _, err := dst.Read(b); err != io.EOF {
					t.Fatal("missing half close", err)
				}
				go func() { io.WriteString(dst, "ok"); closeWrite(dst) }()
				if _, err := io.ReadFull(client, b[:2]); err != nil || string(b[:2]) != "ok" {
					t.Fatal("lost half-close reply", err)
				}
				want = uint64(len(first))
			}
			select {
			case err := <-done:
				if mode == "cancel" && !errors.Is(err, context.Canceled) || mode == "half_close" && err != nil {
					t.Fatal(err)
				}
				if s.trafficContext().Err() != nil || s.Stats().Active != 0 || s.reg.Total.Load().Up != want {
					t.Fatalf("traffic=%v active=%d up=%d", s.trafficContext().Err(), s.Stats().Active, s.reg.Total.Load().Up)
				}
			case <-time.After(time.Second):
				dst.Close()
				t.Fatal("CONNECT still blocked on sniffed first write")
			}
		})
	}
}

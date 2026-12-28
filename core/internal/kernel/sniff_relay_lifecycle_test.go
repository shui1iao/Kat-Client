package kernel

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

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/outbound/group"
	"github.com/shui1iao/Kat/internal/outbound/ss"
	"github.com/shui1iao/Kat/internal/stats"
)

func TestForwardSniffedCancellation(t *testing.T) {
	for _, mode := range []string{"cancel", "stop", "success", "already_canceled"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &Server{core: &core{reg: stats.New(nil, nil, nil, nil, time.Now()), flows: map[uint64]*flow{}}}
				s.detailsOn.Store(true)
				parent, stop := context.WithCancel(context.Background())
				defer stop()
				f, ctx := s.newFlow(parent, "tcp", Address{})
				defer f.end("ok")
				out, peer := net.Pipe()
				defer out.Close()
				defer peer.Close()
				if mode == "already_canceled" {
					f.cancel()
				}
				done := make(chan error, 1)
				go func() { done <- forwardSniffed(ctx, out, []byte("first")) }()
				synctest.Wait()
				var want uint64
				if mode != "already_canceled" {
					want = 2
					if mode == "success" {
						want = 5
					}
					b := make([]byte, want)
					if _, err := io.ReadFull(peer, b); err != nil || string(b) != "first"[:want] {
						t.Fatal(b, err)
					}
					synctest.Wait()
				}
				if mode == "stop" {
					stop()
				} else {
					f.cancel()
				}
				synctest.Wait()
				select {
				case err := <-done:
					if mode == "success" {
						if err != nil || out.SetDeadline(time.Time{}) != nil {
							t.Fatal("successful write left a cancellation hook", err)
						}
					} else if !errors.Is(err, context.Canceled) {
						t.Fatal(err)
					}
				default:
					t.Fatal("initial write remains blocked after cancellation")
				}
				if f.up.Load() != want || s.reg.Total.Load().Up != want {
					t.Fatalf("meter=%d want=%d", f.up.Load(), want)
				}
			})
		})
	}
}

// Use a separate SS2017 sender to produce a real record: its destination
// prefix is part of the plaintext from the receiving client's perspective.
func TestRelaySSFragmentDrain(t *testing.T) {
	for _, mode := range []string{"complete", "stall", "nested"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const drain = 5 * time.Second
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				connect := func(conn net.Conn) net.Conn {
					opts := outbound.Options{Name: "test", Type: "shadowsocks", Server: "127.0.0.1", Port: 1, Method: "aes-128-gcm", Password: "fixture"}
					node, err := ss.New(opts, ssOriginCarrier{conn: conn})
					if err != nil {
						t.Fatal(err)
					}
					var target outbound.Outbound = node
					if mode == "nested" {
						target = throughHealthGroups(t, node)
					}
					c, err := target.DialTCP(ctx, outbound.Addr{Host: "127.0.0.1", Port: 80})
					if err != nil {
						t.Fatal(err)
					}
					return c
				}
				payload := bytes.Repeat([]byte{42}, 8192)
				want := append([]byte{1, 127, 0, 0, 1, 0, 80}, payload...)
				enc, sink := net.Pipe()
				sender := connect(enc)
				defer sender.Close()
				defer sink.Close()
				go sender.Write(payload)
				wire := make([]byte, 16+18+len(want)+16)
				if _, err := io.ReadFull(sink, wire); err != nil {
					t.Fatal(err)
				}
				raw, peer, _, _ := newHalfClosePair()
				out := connect(raw)
				defer out.Close()
				defer peer.Close()
				go io.Copy(io.Discard, peer)
				client, relay, _, _ := newHalfClosePair()
				defer client.Close()
				defer relay.Close()
				s := &Server{core: &core{reg: stats.New(nil, nil, nil, nil, time.Now())}, pool: newBufferPool(65536, 2)}
				s.cfg.Limits.DrainTimeout = Duration(drain)
				f, ctx := s.newFlow(ctx, "tcp", Address{})
				defer f.end("ok")
				done := make(chan streamResult, 1)
				go func() { done <- s.relayResult(ctx, relay, out, 0) }()
				closeWrite(client)
				synctest.Wait()
				for _, part := range [][]byte{wire[:1024], wire[1024:4096]} {
					time.Sleep(2 * time.Second)
					if _, err := peer.Write(part); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				if f.down.Load() != 0 {
					t.Fatal("metered incomplete record")
				}
				if mode == "stall" {
					last := time.Now()
					r := <-done
					if elapsed := time.Since(last); elapsed != drain || !errors.Is(r.err, os.ErrDeadlineExceeded) || !r.drain {
						t.Fatalf("stall after last fragment: %s result=%+v", elapsed, r)
					}
					return
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if len(done) > 0 {
					t.Fatalf("timed out despite fragments: %+v", <-done)
				}
				if _, err := peer.Write(wire[4096:]); err != nil {
					t.Fatal(err)
				}
				closeWrite(peer)
				got, err := io.ReadAll(client)
				if r := <-done; err != nil || r.err != nil || !bytes.Equal(got, want) || f.down.Load() != uint64(len(want)) {
					t.Fatalf("delivery: %v result=%+v bytes=%d meter=%d", err, r, len(got), f.down.Load())
				}
			})
		})
	}
}

func throughHealthGroups(t *testing.T, target outbound.Outbound) outbound.Outbound {
	t.Helper()
	for _, kind := range []string{group.TypeSmart, group.TypeFallback} {
		g, err := group.New(group.Options{Name: "path-" + kind, Type: kind, Members: []string{target.Name()}, Fixed: target.Name(), Probe: &group.ProbeOptions{URL: "http://probe.invalid/"}}, []outbound.Outbound{target}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { g.Close() })
		target = g
	}
	return target
}

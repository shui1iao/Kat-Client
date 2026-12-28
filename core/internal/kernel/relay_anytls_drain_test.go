package kernel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/outbound/anytls"
	"github.com/shui1iao/Kat/internal/outbound/direct"
	"github.com/shui1iao/Kat/internal/stats"
)

// Real TLS records over net.Pipe. The first PSH straddles WriteTo registration;
// a second PSH stalls halfway through its body with the direct sink installed.
func TestRelayAnyTLSIncompleteFrame(t *testing.T) {
	cert, _ := makeTestDoTCert(t, []string{"localhost"}, nil)
	pin := sha256.Sum256(cert.Certificate[0])
	for _, mode := range []string{"half_close", "cancel", "stop", "unresponsive_peer", "slow", "nested", "slow_stall", "noise", "upload_deadline", "upload_cancel"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw, peer := net.Pipe()
				defer raw.Close()
				defer peer.Close()
				server := tls.Server(peer, &tls.Config{
					Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true,
					DynamicRecordSizingDisabled: true,
				})
				go io.Copy(io.Discard, server) // handshake and consume client auth/frames
				under := direct.New(direct.Options{DialContext: func(context.Context, string, string) (net.Conn, error) {
					return raw, nil
				}})
				ob, err := anytls.New(outbound.Options{Name: "test", Type: "anytls", Server: "127.0.0.1", Port: 443,
					Password: "test", TLS: &outbound.TLSOptions{PinSHA256: hex.EncodeToString(pin[:])}}, under)
				if err != nil {
					t.Fatal(err)
				}
				defer ob.Close()
				var target outbound.Outbound = ob
				if mode == "nested" {
					target = throughHealthGroups(t, ob)
				}
				st, err := target.DialTCP(context.Background(), outbound.Addr{Host: "target.invalid", Port: 443})
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				payload := bytes.Repeat([]byte{1}, 32761)
				frame := append([]byte{2, 0, 0, 0, 1, 0x7f, 0xf9}, payload...) // PSH, stream 1
				send := func(b []byte) {
					t.Helper()
					if _, err := server.Write(b); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				send(frame[:16384])
				s := &Server{core: &core{reg: stats.New(nil, nil, nil, nil, time.Now()), flows: map[uint64]*flow{}}, pool: newBufferPool(16384, 2)}
				s.cfg.Limits.DrainTimeout = Duration(5 * time.Second)
				s.detailsOn.Store(true)
				f, ctx := s.newFlow(context.Background(), "tcp", Address{})
				defer f.cancel()
				client, relay, _, _ := newHalfClosePair()
				defer client.Close()
				var dst bytes.Buffer
				readDone := make(chan struct{})
				go func() {
					defer close(readDone)
					io.Copy(&dst, client)
				}()
				start := time.Now()
				done := make(chan error, 1)
				var elapsed time.Duration
				go func() {
					r := s.relayResult(ctx, relay, st, 0)
					st.Close()
					relay.Close()
					<-readDone
					f.end("ok")
					elapsed = time.Since(start)
					done <- r.err
				}()
				synctest.Wait()
				send(frame[16384:])
				if mode == "upload_deadline" || mode == "upload_cancel" {
					defer raw.Close() // also unblock a broken implementation before Outbound.Close
					// No application reads (including TLS close_notify) from here.
					server.SetReadDeadline(time.Now())
					synctest.Wait()
					if _, err := client.Write(payload[:8192]); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					send([]byte{3, 0, 0, 0, 1, 0, 0}) // remote FIN while raw batch flush is blocked
					want, delay := os.ErrDeadlineExceeded, 5*time.Second
					if mode == "upload_cancel" {
						want, delay = context.Canceled, time.Second
					}
					time.Sleep(delay)
					if mode == "upload_cancel" {
						f.cancel()
					}
					synctest.Wait()
					select {
					case err := <-done:
						if !errors.Is(err, want) || elapsed != delay || s.tcpFlows.Load() != 0 {
							t.Fatalf("upload: err=%v elapsed=%v flows=%d", err, elapsed, s.tcpFlows.Load())
						}
					default:
						t.Fatalf("upload still blocked at %s", delay)
					}
					return
				}
				if mode == "slow" || mode == "nested" || mode == "slow_stall" || mode == "noise" {
					closeWrite(client)
					synctest.Wait()
					time.Sleep(time.Second)
					if mode == "noise" {
						send([]byte{
							0, 0, 0, 0, 0, 0, 1, 42, // padding
							9, 0, 0, 0, 1, 0, 0, // heartbeat
							2, 0, 0, 0, 2, 0, 3, 42, // another stream's partial PSH
						})
					} else {
						send(frame[:8192])
					}
					time.Sleep(3 * time.Second)
					if mode == "noise" {
						send([]byte{42})
					} else {
						send(frame[8192:16384])
					}
					if f.down.Load() != uint64(len(payload)) {
						t.Fatal("partial PSH delivered or metered")
					}
					if mode == "slow" || mode == "nested" {
						time.Sleep(3 * time.Second)
						synctest.Wait()
						if len(done) > 0 {
							t.Fatalf("timed out before final fragment: %v at %s", <-done, elapsed)
						}
						send(frame[16384:])
						send([]byte{3, 0, 0, 0, 1, 0, 0})
						if err := <-done; err != nil || !bytes.Equal(dst.Bytes(), bytes.Repeat(payload, 2)) || f.down.Load() != uint64(2*len(payload)) {
							t.Fatalf("delivery: %v bytes=%d meter=%d", err, dst.Len(), f.down.Load())
						}
					} else {
						want := 9 * time.Second
						if mode == "noise" {
							want = 5 * time.Second
						}
						if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) || elapsed != want {
							t.Fatalf("stall: %v after %s, want %s", err, elapsed, want)
						}
					}
					return
				}
				send(frame[:16384])
				if f.down.Load() != uint64(len(payload)) {
					t.Fatalf("first frame meter=%d", f.down.Load())
				}
				wantErr, wantDuration := context.Canceled, time.Duration(0)
				if mode == "half_close" {
					closeWrite(client)
					synctest.Wait()
					time.Sleep(time.Minute)
					synctest.Wait()
					t.Logf("t=60s down=%d returned=%v flows=%d", f.down.Load(), len(done) > 0, s.tcpFlows.Load())
					wantErr, wantDuration = os.ErrDeadlineExceeded, 5*time.Second
				} else if mode == "stop" {
					ob.Close() // stops pooling; the in-flight owner still cancels its stream
				} else if mode == "unresponsive_peer" {
					// A stalled peer need not read our TLS close_notify either.
					server.SetReadDeadline(time.Now())
					synctest.Wait()
				}
				f.cancel()
				time.Sleep(time.Second)
				synctest.Wait()
				t.Logf("cancel+1s returned=%v flows=%d", len(done) > 0, s.tcpFlows.Load())
				select {
				case e := <-done:
					if !errors.Is(e, wantErr) || elapsed != wantDuration || s.tcpFlows.Load() != 0 || !bytes.Equal(dst.Bytes(), payload) {
						t.Fatalf("err=%v elapsed=%v flows=%d bytes=%d", e, elapsed, s.tcpFlows.Load(), dst.Len())
					}
					t.Logf("relay ended at %v: %v", elapsed, e)
				default:
					t.Fatal("relay still waiting for carrier read")
				}
			})
		})
	}
}

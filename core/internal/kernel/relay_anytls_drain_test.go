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
	for _, mode := range []string{"half_close", "cancel", "stop", "unresponsive_peer"} {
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
				st, err := ob.DialTCP(context.Background(), outbound.Addr{Host: "target.invalid", Port: 443})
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
				go io.Copy(&dst, client)
				start := time.Now()
				done := make(chan error, 1)
				var elapsed time.Duration
				go func() {
					r := s.relayResult(ctx, relay, st, 0)
					st.Close()
					relay.Close()
					f.end("ok")
					elapsed = time.Since(start)
					done <- r.err
				}()
				synctest.Wait()
				send(frame[16384:])
				send(frame[:16384])
				if !bytes.Equal(dst.Bytes(), payload) || f.down.Load() != uint64(len(payload)) {
					t.Fatalf("first frame delivery=%d meter=%d", dst.Len(), f.down.Load())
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

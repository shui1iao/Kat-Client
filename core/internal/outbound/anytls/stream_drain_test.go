package anytls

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

func TestAnyTLSActiveUpload(t *testing.T) {
	for _, path := range []string{"inline", "taken", "opening"} {
		for _, action := range []string{"deadline", "cancel", "resume"} {
			t.Run(path+"/"+action, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					raw, peer := net.Pipe()
					o := &Outbound{idleMax: 1, idleTimeout: time.Minute}
					bw := wrapBufferedWriteConn(raw)
					s := newSession(o, bw.asNetConn(), bw, nil, nil)
					s.reserved = 1
					o.sessions = []*session{s}
					var st *stream
					var opening *writeReq
					if path == "opening" {
						// A fresh DialTCP returns before the SYN + target PSH flush.
						st, opening, _ = s.openStream([]byte("target"))
					} else {
						st = newStream(s, 1)
						s.streams[1] = st
					}
					s.start()
					synctest.Wait()
					defer func() { peer.Close(); st.Close(); s.wg.Wait(); o.Close() }()
					if path == "taken" {
						st.SetWriteDeadline(time.Now().Add(time.Hour))
					}
					done := make(chan error, 1)
					go func() { _, err := st.Write([]byte("body")); done <- err }()
					synctest.Wait()
					if !s.writing || st.wreq.taken != (path == "taken") {
						t.Fatal("unexpected write path")
					}
					if _, err := peer.Write(appendFrame(nil, cmdFIN, 1, nil)); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					if busy, idle := o.sessionCount(); busy != 1 || idle != 0 {
						t.Errorf("FIN pooled active upload: busy=%d idle=%d", busy, idle)
					}
					st.SetDeadline(time.Now().Add(5 * time.Second))
					time.Sleep(3 * time.Second)
					st.SetWriteDeadline(time.Now().Add(4 * time.Second))
					time.Sleep(3 * time.Second)
					synctest.Wait()
					if len(done) > 0 {
						t.Fatalf("stale deadline: %v", <-done)
					}
					want := os.ErrDeadlineExceeded
					switch action {
					case "resume":
						st.SetWriteDeadline(time.Time{})
						time.Sleep(2 * time.Second)
						wire := appendFrame(nil, cmdPSH, 1, []byte("body"))
						got := make([]byte, len(wire))
						if opening != nil {
							if _, e := io.CopyN(io.Discard, peer, int64(len(opening.wire))); e != nil {
								t.Fatal(e)
							}
						}
						if _, e := io.ReadFull(peer, got); e != nil || !bytes.Equal(got, wire) {
							t.Fatalf("resume: %x %v", got, e)
						}
						if err := <-done; err != nil {
							t.Fatal(err)
						}
						if picked, _ := o.pick(); picked != s {
							t.Fatal("completed upload not reusable")
						}
						// A late close or deadline from the old stream cannot affect the new owner.
						st.Close()
						st.SetWriteDeadline(time.Now())
						if s.failed.Load() {
							t.Fatal("old owner killed reused session")
						}
						o.release(s)
						return
					case "deadline":
						time.Sleep(time.Second)
					case "cancel":
						want = net.ErrClosed
						st.Close()
					}
					synctest.Wait()
					select {
					case e := <-done:
						if !errors.Is(e, want) || !s.failed.Load() {
							t.Fatalf("result=%v failed=%v", e, s.failed.Load())
						}
					default:
						t.Fatal("flush still blocked")
					}
				})
			})
		}
	}
}

// Park the parser *inside* release, after the idle list was published, by
// making the evicted older carrier's Close wait. No scheduling race needed.
type evictionBarrier struct {
	net.Conn
	gate chan struct{}
}

func (c evictionBarrier) Close() error { <-c.gate; return nil }
func TestAnyTLSBufferedTail(t *testing.T) {
	for _, mode := range []string{"fin_header", "refusal_body", "fin_complete"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw, peer := net.Pipe()
				o := &Outbound{idleMax: 1, idleTimeout: time.Minute}
				gate := make(chan struct{})
				old := newSession(o, evictionBarrier{gate: gate}, nil, nil, nil)
				s := newSession(o, raw, wrapBufferedWriteConn(raw), nil, nil)
				s.reserved = 1
				o.sessions = []*session{old, s}
				st := newStream(s, 1)
				s.streams[1] = st
				s.wg.Add(1)
				go s.recvLoop()
				defer func() { peer.Close(); st.Close(); s.wg.Wait(); o.Close() }()
				wire := appendFrame(nil, cmdFIN, 1, nil)
				tail := appendFrame(nil, cmdWaste, 0, []byte("waste"))
				cut := 3
				if mode == "refusal_body" {
					wire = appendFrame(nil, cmdSYNACK, 1, []byte("no"))
					cut = headerSize + 1
				}
				if mode == "fin_complete" {
					cut = len(tail)
				}
				if _, err := peer.Write(append(wire, tail[:cut]...)); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				picked, _ := o.pick()
				close(gate)
				synctest.Wait()
				if picked != nil {
					t.Fatalf("picked during release with %d unparsed bytes", cut)
				}
				if cut < len(tail) && !s.failed.Load() {
					if got, _ := o.pick(); got != nil {
						t.Fatal("picked blocked parser")
					}
					if _, e := peer.Write(tail[cut:]); e != nil {
						t.Fatal(e)
					}
					synctest.Wait()
				}
				if cut == len(tail) || !s.failed.Load() {
					if got, _ := o.pick(); got != s {
						t.Fatal("carrier with complete padding not reusable")
					}
					o.release(s)
				}
			})
		})
	}
}

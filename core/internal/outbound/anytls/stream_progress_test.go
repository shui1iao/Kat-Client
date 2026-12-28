package anytls

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

type slowNotifyConn struct{ net.Conn }

func (c slowNotifyConn) Close() error {
	time.Sleep(5 * time.Second) // TLS close_notify on an unresponsive peer
	return c.Conn.Close()
}

func TestOpeningClosedBeforeWriterPickup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, peer := net.Pipe()
		defer peer.Close()
		o := &Outbound{idleMax: 1, idleTimeout: time.Minute}
		defer o.Close()
		s := newSession(o, slowNotifyConn{raw}, wrapBufferedWriteConn(raw), nil, appendFrame(nil, cmdSettings, 0, []byte("settings")))
		s.reserved = 1
		o.sessions = []*session{s}
		st, _, err := s.openStream([]byte("target"))
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		st.Close()
		if time.Since(start) != 0 || len(s.queue) != 0 {
			t.Fatalf("cancel waited %v, queued=%d", time.Since(start), len(s.queue))
		}
		if picked, _ := o.pick(); picked != nil {
			o.release(picked)
			t.Fatal("unflushed initial request returned to pool")
		}
		if !s.failed.Load() {
			t.Fatal("cancelled fresh carrier not retired")
		}
	})
}

func TestProgressBeforeSink(t *testing.T) {
	for _, mode := range []string{"partial", "complete"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw, peer := net.Pipe()
				o := &Outbound{idleMax: 1, idleTimeout: time.Minute}
				s := newSession(o, raw, wrapBufferedWriteConn(raw), nil, nil)
				s.reserved = 1
				o.sessions = []*session{s}
				st := newStream(s, 1)
				s.streams[1] = st
				s.wg.Add(1)
				go s.recvLoop()
				defer func() { peer.Close(); st.Close(); s.wg.Wait(); o.Close() }()
				observed := make(chan bool, 1)
				resume := make(chan struct{})
				defer close(resume)
				go st.WriteToWithProgress(io.Discard, func() { observed <- s.partial.Load(); <-resume })
				synctest.Wait()
				wire := appendFrame(nil, cmdPSH, 1, []byte("body"))
				if mode == "partial" {
					wire = wire[:len(wire)-1]
				}
				if _, e := peer.Write(wire); e != nil {
					t.Fatal(e)
				}
				synctest.Wait()
				select {
				case partial := <-observed:
					if mode == "partial" {
						st.Close()
						if got, _ := o.pick(); got != nil || !partial {
							t.Fatalf("partial=%v borrowed=%v", partial, got != nil)
						}
					}
				default:
					t.Fatal("no receive progress before sink")
				}
			})
		})
	}
}

package group

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/outbound/socks5"
)

func TestNestedSmartCooldownNotParentFailure(t *testing.T) {
	clk := newFakeClock()
	a, b := newFake("a"), newFake("b")
	a.typ = "socks5"
	a.setErr(socks5.ReplyError(5))
	s := newAuto(t, Options{Name: "s", Type: TypeSmart, Fixed: "a"}, members(a), clk, nil, nil)
	lb := newAuto(t, Options{Type: TypeLoadBalance, Fixed: "s", MaxFailedTimes: 2}, members(s, b), clk, nil, nil)
	for range 2 {
		if got := dial(t, lb, "x.test"); got != "b" {
			t.Fatal("no parent fallback", got)
		}
		(<-b.peers).Close()
		clk.Advance(time.Second)
	}
	a.setErr(nil)
	got := dial(t, lb, "y.test")
	if got != "a" || a.dialCount() != 2 || b.dialCount() != 2 || lb.st[0].consec != 1 || lb.st[0].recovery.down {
		t.Fatalf("local cooldown changed parent health: y=%s a=%d b=%d failures=%d down=%v", got, a.dialCount(), b.dialCount(), lb.st[0].consec, lb.st[0].recovery.down)
	}
	(<-a.peers).Close()
	// A second real rejection at trial time still trips the parent's limit.
	a.setErr(socks5.ReplyError(5))
	clk.Advance(circuitBackoff(1))
	if dial(t, lb, "x.test") != "b" || a.dialCount() != 3 || lb.st[0].consec != 2 || !lb.st[0].recovery.down {
		t.Fatal("real second failure lost", a.dialCount(), lb.st[0].consec)
	}
	(<-b.peers).Close()
}

func TestNestedSmartCooldownJoinedWithRealFailure(t *testing.T) {
	clk := newFakeClock()
	a, b := newFake("a"), newFake("b")
	s := newAuto(t, Options{Name: "s", Type: TypeSmart, Fixed: "a"}, members(a), clk, nil, nil)
	s.smartAttemptFailure(0, siteKey("x.test", 443, "tcp"), false)
	b.setErr(socks5.ReplyError(5))
	mid := newAuto(t, Options{Name: "mid", Type: TypeFallback}, members(s, b), clk, nil, nil)
	lb := newAuto(t, Options{Type: TypeLoadBalance}, members(mid), clk, nil, nil)
	_, err := lb.DialTCP(context.Background(), outbound.Addr{Host: "x.test", Port: 443})
	if !errors.Is(err, outbound.ErrNoMember) || !errors.Is(err, socks5.ReplyError(5)) || lb.st[0].consec != 1 || mid.st[0].consec != 0 {
		t.Fatalf("mixed causes misattributed: parent=%d local=%d err=%v", lb.st[0].consec, mid.st[0].consec, err)
	}
}

func TestNestedSOCKS5UDPAdmissionBudget(t *testing.T) {
	for _, mode := range []string{"busy-after-associate", "rejected-after-associate", "rejected-before-control"} {
		t.Run(mode, func(t *testing.T) {
			clk := newFakeClock()
			c, d := newFake("c"), newFake("d")
			u := newAuto(t, Options{Name: "u", Type: TypeSmart, Fixed: "c"}, members(c), clk, nil, nil)
			var wg sync.WaitGroup
			completed := make(chan struct{}, 4)
			c.onDial = func(context.Context, outbound.Addr) (net.Conn, error) {
				if mode == "rejected-before-control" {
					return nil, outbound.ErrRejected
				}
				client, server := net.Pipe()
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer server.Close()
					var req [10]byte
					if _, err := io.ReadFull(server, req[:3]); err != nil || req[0] != 5 || req[1] != 1 || req[2] != 0 {
						return
					}
					if _, err := server.Write([]byte{5, 0}); err != nil {
						return
					}
					if _, err := io.ReadFull(server, req[:]); err != nil || req[0] != 5 || req[1] != 3 {
						return
					}
					if _, err := server.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 4, 1}); err == nil {
						completed <- struct{}{}
						// Keep the control channel alive until the client unwinds.
						_, _ = server.Read(req[:1])
					}
				}()
				return client, nil
			}
			c.lpErr = outbound.ErrRejected
			if mode == "busy-after-associate" {
				c.lpErr = errors.New("UDP unavailable") // starts U's UDP backoff
			}
			var ms []outbound.Outbound
			for _, name := range []string{"s1", "s2", "s3", "s4"} {
				s, err := socks5.New(outbound.Options{Name: name, Type: "socks5", Server: name + ".test", Port: 1080, Via: "u"}, u)
				if err != nil {
					t.Fatal(err)
				}
				ms = append(ms, s)
			}
			if mode == "rejected-before-control" {
				ms = append(ms, d)
			}
			g := newAuto(t, Options{Type: TypeFallback}, ms, clk, nil, nil)
			pc, err := g.ListenPacket(context.Background())
			if pc != nil {
				pc.Close()
			}
			wg.Wait()
			if mode == "rejected-before-control" {
				if err != nil || pc == nil || len(completed) != 0 || c.dialCount() != 4 || d.lps != 1 {
					t.Fatal("local denials exhausted budget", err, c.dialCount(), d.lps)
				}
				return
			}
			wantUDP := 3
			if mode == "busy-after-associate" {
				wantUDP = 1
			}
			if !errors.Is(err, c.lpErr) || pc != nil || c.dialCount() != 3 || len(completed) != 3 || c.lps != wantUDP {
				t.Fatalf("control=%d ASSOCIATE=%d UDP=%d err=%v", c.dialCount(), len(completed), c.lps, err)
			}
		})
	}
}

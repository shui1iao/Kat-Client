package group

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func TestSmartWaitsForFixedTCP(t *testing.T) {
	for _, mode := range []string{"success", "failure", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := newFake("a"), newFake("b")
				a.onDial = func(ctx context.Context, _ outbound.Addr) (net.Conn, error) {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(3 * time.Second): // past even the longest hedge delay
					}
					if mode == "failure" {
						return nil, errors.New("fixed dial failed")
					}
					c, peer := net.Pipe()
					peer.Close()
					return &fakeConn{Conn: c, owner: "a"}, nil
				}
				g := newAuto(t, Options{Type: TypeSmart, Fixed: "a", Probe: desktopProbe()}, members(b, a), realClock{}, nil, nil)
				timeout := 5 * time.Second
				if mode == "deadline" {
					timeout = 2 * time.Second
				}
				ctx, cancel := context.WithTimeout(context.Background(), timeout)
				defer cancel()
				start := time.Now()
				conn, err := g.DialTCP(ctx, outbound.Addr{Host: "slow.test", Port: 443})
				if conn != nil {
					defer conn.Close()
				}
				if mode == "deadline" {
					if !errors.Is(err, context.DeadlineExceeded) || conn != nil || b.dialCount() != 0 {
						t.Fatalf("caller deadline: err=%v backup attempts=%d", err, b.dialCount())
					}
					return
				}
				want, backups := "a", 0
				if mode == "failure" {
					want, backups = "b", 1
				}
				if err != nil || time.Since(start) != 3*time.Second || ownerOf(conn) != want || a.dialCount() != 1 || b.dialCount() != backups {
					t.Fatalf("elapsed=%v attempts a=%d b=%d err=%v", time.Since(start), a.dialCount(), b.dialCount(), err)
				}
			})
		})
	}
}

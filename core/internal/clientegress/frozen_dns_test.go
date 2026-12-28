package clientegress

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestSwitchFrozenSystemDNS(t *testing.T) {
	q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("test.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"before-query", "between-owners", "unfrozen"} {
		t.Run(mode, func(t *testing.T) {
			s := &Switch{}
			p := fixturePolicy(t, func(string, syscall.RawConn) error { return nil })
			var opens atomic.Int32
			p.dnsConnect = func(context.Context, string, string, func(context.Context, string, string, syscall.RawConn) error) (net.Conn, error) {
				if opens.Add(1) == 1 && mode == "between-owners" {
					s.FreezeNew()
				}
				return nil, errors.New("mock child")
			}
			if err := s.installSnapshot(EgressSnapshot{Generation: 7, Epoch: 2}, p); err != nil {
				t.Fatal(err)
			}
			if mode == "before-query" {
				s.FreezeNew()
			}
			ctx, cancel, _ := s.DNSContext(t.Context())
			defer cancel()
			if _, err := s.SystemQuery(ctx, wire); err == nil || !p.Ready() {
				t.Fatalf("expected refusal without lease destruction: %v", err)
			}
			want := map[string]int32{"before-query": 0, "between-owners": 1, "unfrozen": 2}[mode]
			if opens.Load() != want {
				t.Errorf("dnsConnect count=%d, want %d", opens.Load(), want)
			}
		})
	}
}

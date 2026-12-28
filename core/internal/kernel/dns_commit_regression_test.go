package kernel

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSPositiveTTLStartsPerFamily(t *testing.T) {
	for _, delay := range []time.Duration{750 * time.Millisecond, 2 * time.Second} {
		t.Run(delay.String(), func(t *testing.T) {
			var elapsed atomic.Int64
			var once sync.Once
			stamped := make(chan struct{})
			f := newDNSFixture(t, func(w []byte) []byte {
				q, _ := dnsRequest(w)
				if q.Questions[0].Type == dnsmessage.TypeA {
					return dnsReply(w, []string{"192.0.2.42"}, 1)
				}
				// Independent TCP connections: hold the second family until
				// the short-lived A answer has been timestamped.
				select {
				case <-stamped:
				case <-time.After(500 * time.Millisecond):
					t.Error("no timestamp at first family completion")
				}
				elapsed.Store(int64(delay))
				return dnsReply(w, []string{"2001:db8::42"}, 120)
			})
			r := chainDNS(t, "tcp://"+f.address())
			base := time.Now()
			r.now = func() time.Time {
				now := base.Add(time.Duration(elapsed.Load()))
				once.Do(func() { close(stamped) })
				return now
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			const name = "positive.example"
			if ips, err := r.lookup(ctx, name); err != nil || len(ips) != 2 {
				t.Fatal(ips, err)
			}
			_, _, rem, hit := r.cachedAnswerRem(name)
			if hit != (delay < time.Second) || rem != max(0, time.Second-delay) {
				t.Fatalf("delay=%v hit=%v remaining=%v", delay, hit, rem)
			}
		})
	}
}

func TestDNSCanceledFlightCannotOverwriteReplacement(t *testing.T) {
	r := configuredDNS(t, "system", 8)
	const name = "replacement.example"
	oldIP, newIP := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	var calls atomic.Int32
	var armed atomic.Bool
	checked, release := make(chan struct{}), make(chan struct{})
	var unblock sync.Once
	defer unblock.Do(func() { close(release) })
	r.bootstrap = func(context.Context, string, string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			armed.Store(true)
			return []netip.Addr{oldIP}, nil
		}
		return []netip.Addr{newIP}, nil
	}
	r.dnsContext = func(ctx context.Context) (context.Context, func(), uint64) {
		// Pause at the revision check after the worker's ctx.Err check.
		if armed.CompareAndSwap(true, false) {
			close(checked)
			<-release
		}
		return ctx, func() {}, 1
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := r.lookup(ctx, name); done <- err }()
	select {
	case <-checked:
	case <-time.After(time.Second):
		t.Fatal("worker did not reach admission check")
	}
	cancel()
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.inflight) == 0
	})
	if ips, err := r.lookup(t.Context(), name); err != nil || len(ips) != 1 || ips[0] != newIP {
		t.Fatal(ips, err)
	}
	unblock.Do(func() { close(release) })
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if cached, hit := r.cached(name); !hit || len(cached) != 1 || cached[0] != newIP {
		t.Fatalf("canceled flight replaced current answer: %v", cached)
	}
}

func TestDNSGatewayMixedAnswer(t *testing.T) {
	r := configuredDNS(t, "system", 8)
	wire := buildDNSQuery(t, 17, "mixed.example", dnsmessage.TypeA)
	q, _ := dnsRequest(wire)
	m := unpackDNSReply(t, dnsReply(wire, []string{"192.0.2.1", "192.0.2.2"}, 60))
	m.Answers[1].Header.Name = dnsmessage.MustNewName("unrelated.example.")
	mixed, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	a, err := parseDNSAnswer(mixed, q.ID, q.Questions[0])
	if err != nil || len(a.ips) != 1 || a.ips[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatal(a, err)
	}
	r.systemQuery = func(context.Context, []byte) ([]byte, error) { return mixed, nil }
	b, err := r.gateway(t.Context(), wire, false)
	if err != nil {
		t.Fatal(err)
	}
	out := unpackDNSReply(t, b)
	t.Logf("internal addresses=%v; gateway rcode=%v answers=%d", a.ips, out.RCode, len(out.Answers))
	if len(out.Answers) != 0 || len(r.wireCache) != 0 {
		t.Fatal("mixed answer escaped to gateway or cache")
	}
}

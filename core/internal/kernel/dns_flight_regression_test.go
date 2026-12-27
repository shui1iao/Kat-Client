package kernel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSJoinedFailureDoesNotReplayConsumedBudget(t *testing.T) {
	for _, mode := range []string{"nx", "empty", "fail", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			gate := make(chan struct{})
			fixture := newDNSFixture(t, func(w []byte) []byte {
				<-gate
				return familyReply(w, mode)
			})
			r := chainDNS(t, fixture.address())
			r.disableIPv6 = true
			var system atomic.Int32
			r.bootstrap = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
				system.Add(1)
				if mode == "timeout" {
					<-ctx.Done()
				}
				return nil, errDNS
			}
			ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
			defer cancel()
			long, stop := context.WithTimeout(t.Context(), 1600*time.Millisecond)
			defer stop()
			done := make(chan error, 2)
			lookup := func(c context.Context) { _, err := r.lookup(c, "flight.example"); done <- err }
			go lookup(ctx)
			func() {
				defer close(gate)
				waitFor(t, func() bool { return fixture.count.Load() == 1 })
				go lookup(long)
				waitFor(t, func() bool {
					r.mu.Lock()
					defer r.mu.Unlock()
					for _, f := range r.inflight {
						if f.waiters == 2 {
							return true
						}
					}
					return false
				})
			}()
			for range 2 {
				if err := <-done; !errors.Is(err, errDNS) {
					t.Fatalf("lookup: %v", err)
				}
			}
			wantSystem := int32(0)
			if mode == "fail" || mode == "timeout" {
				wantSystem = 1
			}
			if fixture.count.Load() != 1 || system.Load() != wantSystem {
				t.Fatalf("replayed chain: UDP=%d, system=%d", fixture.count.Load(), system.Load())
			}
		})
	}
}

// Force the narrow race where the first timer has already fired, but the
// upstream has not yet unwound. This is the one case that needs a retry.
func TestDNSJoinAfterShortTimerFired(t *testing.T) {
	fixture := newDNSFixture(t, func(w []byte) []byte { return familyReply(w, "ip") })
	r := chainDNS(t, fixture.address())
	r.policyOnly, r.disableIPv6 = true, true
	var dials atomic.Int32
	expired, release := make(chan struct{}), make(chan struct{})
	r.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			<-ctx.Done()
			close(expired)
			<-release
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	short, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
	defer cancel()
	long, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	done := make(chan error, 2)
	lookup := func(ctx context.Context) { _, err := r.lookup(ctx, "retry.example"); done <- err }
	go lookup(short)
	func() {
		defer close(release)
		select {
		case <-expired:
		case <-long.Done():
			t.Fatal("first step timer did not fire")
		}
		go lookup(long)
		waitFor(t, func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			for _, f := range r.inflight {
				if f.waiters == 2 {
					return true
				}
			}
			return false
		})
	}()
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if dials.Load() != 2 || fixture.count.Load() != 1 {
		t.Fatal("unexpected retry count", dials.Load(), fixture.count.Load())
	}
}

func wireTestServer(t *testing.T, epoch *atomic.Uint64, system func(context.Context, []byte) ([]byte, error)) *Server {
	t.Helper()
	return startTest(t, Inbound{Protocol: "socks5", Name: "kat-client"}, func(c *Config) {
		c.SetClientDNSConfig(nil, nil, "direct", "")
		c.SetClientIPv6(false)
		c.SetClientEgress(&ClientEgress{
			Active:      func() bool { return true },
			DNSContext:  func(ctx context.Context) (context.Context, func(), uint64) { return ctx, func() {}, epoch.Load() },
			SystemQuery: system,
		})
	})
}

type wireTestResult struct {
	b   []byte
	err error
}

func startWireQuery(ctx context.Context, s *Server, b []byte, tcp bool) <-chan wireTestResult {
	ch := make(chan wireTestResult, 1)
	go func() { out, err := s.answerDNS(ctx, b, tcp); ch <- wireTestResult{out, err} }()
	return ch
}

func TestTUNWireFlightPerCallerAndHotCache(t *testing.T) {
	var epoch atomic.Uint64
	var calls atomic.Int32
	gate := make(chan struct{})
	s := wireTestServer(t, &epoch, func(ctx context.Context, w []byte) ([]byte, error) {
		calls.Add(1)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-gate:
		}
		q, err := dnsRequest(w)
		if err != nil {
			return nil, err
		}
		m := dnsGatewayReply(q, dnsmessage.RCodeSuccess)
		for i := byte(1); i <= 45; i++ {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: 1, Type: dnsmessage.TypeA, TTL: 120}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, i}}})
		}
		return m.Pack()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	const name = "same-wire.example"
	request := func(id, size uint16) []byte { return buildDNSQueryEDNS(t, id, name, dnsmessage.TypeA, size) }
	leaderCtx, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	leaderWire := request(1, 512)
	leader := startWireQuery(leaderCtx, s, leaderWire, false)
	waitFor(t, func() bool { return calls.Load() == 1 })
	udp := startWireQuery(ctx, s, request(2, 512), false)
	tcp := startWireQuery(ctx, s, request(3, 512), true)
	waitFor(t, func() bool {
		s.dns.mu.Lock()
		defer s.dns.mu.Unlock()
		for _, f := range s.dns.wireFlights {
			if f.waiters == 3 {
				return true
			}
		}
		return false
	})
	large := startWireQuery(ctx, s, request(4, 1232), false)
	waitFor(t, func() bool { return calls.Load() == 2 })
	// Its own time ran out: an explicit failure, not a silent drop.
	if r := <-leader; r.err != nil || unpackDNSReply(t, r.b).RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("short caller: %v", r.err)
	}
	clear(leaderWire) // emulate packet pool reuse while the remaining waiters still need the query
	close(gate)
	check := func(r wireTestResult, id uint16, tc bool) {
		t.Helper()
		if r.err != nil {
			t.Fatal(r.err)
		}
		m := unpackDNSReply(t, r.b)
		if m.ID != id || m.Truncated != tc || !hasOPTRecord(m) || (tc && (len(r.b) > 512 || len(m.Answers) != 0)) || (!tc && len(m.Answers) != 45) {
			t.Fatalf("id=%d TC=%v answers=%d size=%d", m.ID, m.Truncated, len(m.Answers), len(r.b))
		}
	}
	check(<-udp, 2, true)
	full := <-tcp
	check(full, 3, false)
	clear(full.b)
	check(<-large, 4, false)
	for range cap(s.dns.slots) {
		s.dns.slots <- struct{}{}
	}
	defer func() {
		for range cap(s.dns.slots) {
			<-s.dns.slots
		}
	}()
	hot, release := context.WithTimeout(ctx, 150*time.Millisecond)
	defer release()
	check(<-startWireQuery(hot, s, request(5, 512), true), 5, false)
	if calls.Load() != 2 {
		t.Fatalf("unexpected wire requests: %d", calls.Load())
	}
}

func TestTUNWireCacheHonorsPolicyBeforeHit(t *testing.T) {
	var epoch atomic.Uint64
	var calls atomic.Int32
	s := wireTestServer(t, &epoch, func(ctx context.Context, w []byte) ([]byte, error) {
		calls.Add(1)
		q, err := dnsRequest(w)
		if err != nil {
			return nil, err
		}
		m := dnsGatewayReply(q, dnsmessage.RCodeSuccess)
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: 1, TTL: 120}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
		m.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeHTTPS, Class: 1, TTL: 120}, Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}}}}
		return m.Pack()
	})
	w := buildDNSQuery(t, 1, "controlled.example", dnsmessage.TypeA)
	b, err := s.dns.gateway(t.Context(), w, false)
	if err != nil || len(unpackDNSReply(t, b).Additionals) != 1 {
		t.Fatal("uncontrolled fixture failed", err)
	}
	for range 2 {
		b, err = s.answerDNS(t.Context(), w, false)
		if err != nil || len(unpackDNSReply(t, b).Additionals) != 0 {
			t.Fatal("unfiltered cache entry served to TUN", err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected requests", calls.Load())
	}
}

func TestTUNWireFlightClearAndRevision(t *testing.T) {
	for _, network := range []bool{false, true} {
		var epoch atomic.Uint64
		var calls atomic.Int32
		gate := make(chan struct{})
		s := wireTestServer(t, &epoch, func(ctx context.Context, w []byte) ([]byte, error) {
			if calls.Add(1) == 1 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-gate:
				}
				return dnsReply(w, []string{"192.0.2.1"}, 60), nil
			}
			return dnsReply(w, []string{"192.0.2.2"}, 60), nil
		})
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		w := buildDNSQuery(t, 1, "boundary.example", dnsmessage.TypeA)
		prior := startWireQuery(ctx, s, w, false)
		waitFor(t, func() bool { return calls.Load() == 1 })
		if network {
			epoch.Add(1)
		} else if _, err := s.ClearDNSCache(); err != nil {
			t.Fatal(err)
		}
		check := func() {
			b, err := s.answerDNS(ctx, w, false)
			if err != nil {
				t.Fatal(err)
			}
			m := unpackDNSReply(t, b)
			if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A[3] != 2 {
				t.Fatalf("stale reply: %+v", m)
			}
		}
		check()
		close(gate)
		old := <-prior
		if network && !errors.Is(old.err, context.Canceled) || !network && old.err != nil {
			t.Fatalf("network=%v old reply err=%v", network, old.err)
		}
		check()
		if calls.Load() != 2 {
			t.Fatal("unexpected refetch", calls.Load())
		}
	}
}

func TestTUNWireFlightBoundAndLastWaiter(t *testing.T) {
	var epoch atomic.Uint64
	var calls atomic.Int32
	s := wireTestServer(t, &epoch, func(ctx context.Context, w []byte) ([]byte, error) { calls.Add(1); <-ctx.Done(); return nil, ctx.Err() })
	s.dns.slots = make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := startWireQuery(ctx, s, buildDNSQuery(t, 1, "first.example", dnsmessage.TypeA), false)
	waitFor(t, func() bool { return calls.Load() == 1 })
	other, stop := context.WithCancel(t.Context())
	defer stop()
	blocked := startWireQuery(other, s, buildDNSQuery(t, 2, "second.example", dnsmessage.TypeA), true)
	waitFor(t, func() bool {
		s.dns.mu.Lock()
		defer s.dns.mu.Unlock()
		return s.dns.wireAvailable != nil && len(s.dns.wireFlights) == 1
	})
	stop()
	if e := (<-blocked).err; !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	cancel()
	if e := (<-first).err; !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	s.dns.mu.Lock()
	defer s.dns.mu.Unlock()
	if len(s.dns.wireFlights) != 0 || len(s.dns.slots) != 0 || calls.Load() != 1 {
		t.Fatal("abandoned upstream or unbounded admission")
	}
}

func testSOANodata(query dnsmessage.Message) dnsmessage.Message {
	m := dnsGatewayReply(query, dnsmessage.RCodeSuccess)
	m.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("proxy.example."), Class: 1, Type: dnsmessage.TypeSOA, TTL: 60}, Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example."), MBox: dnsmessage.MustNewName("admin.example."), MinTTL: 60}}}
	return m
}

func TestTUNProxyTCPDNSValidFamilyNodata(t *testing.T) {
	port, targets := startMockSOCKS5Server(t, func(_ string, _ uint16, c net.Conn) {
		var n [2]byte
		if _, e := io.ReadFull(c, n[:]); e != nil {
			return
		}
		w := make([]byte, binary.BigEndian.Uint16(n[:]))
		if _, e := io.ReadFull(c, w); e != nil {
			return
		}
		q, e := dnsRequest(w)
		if e != nil {
			return
		}
		out := dnsReply(w, []string{"192.0.2.6"}, 120)
		if q.Questions[0].Type == dnsmessage.TypeAAAA {
			r := testSOANodata(q)
			out, _ = r.Pack()
		}
		_ = writeAll(c, append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
	})
	s := startTest(t, Inbound{Protocol: "socks5", Name: "kat-client"}, func(c *Config) {
		c.Outbounds = []OutboundConfig{{Name: "proxy-out", Type: "socks5", Server: "127.0.0.1", Port: port}}
		c.Routing = &RoutingOptions{Rules: []RouteRule{{DomainSuffix: "proxy.example", Outbound: "proxy-out"}}, Final: "direct"}
		c.SetClientIPv6(true)
		c.SetClientDNSConfig(nil, nil, "rule", "proxy-out")
		c.SetClientEgress(&ClientEgress{
			Active:      func() bool { return true },
			Bootstrap:   func(context.Context, string, string) ([]netip.Addr, error) { return nil, errDNS },
			SystemQuery: func(_ context.Context, w []byte) ([]byte, error) { return familyReply(w, "nx"), nil },
		})
	})
	for i, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeAAAA} {
		w := buildDNSQuery(t, uint16(i+1), "host.proxy.example", typ)
		b, err := s.answerDNS(t.Context(), w, false)
		if err != nil {
			t.Fatal(err)
		}
		m := unpackDNSReply(t, b)
		if m.RCode != dnsmessage.RCodeSuccess || len(targets()) != i+1 || typ == dnsmessage.TypeA && len(m.Answers) != 1 || typ == dnsmessage.TypeAAAA && (len(m.Answers) != 0 || len(m.Authorities) != 1 || m.Authorities[0].Header.Type != dnsmessage.TypeSOA) {
			t.Fatalf("%v: %+v via %v", typ, m, targets())
		}
	}
}

func TestProxyDNSRejectsUnprovedOrMalformedReply(t *testing.T) {
	q, _ := dnsRequest(buildDNSQuery(t, 17, "host.proxy.example", dnsmessage.TypeAAAA))
	for _, mode := range []string{"wrong-id", "wrong-question", "tc", "rcode", "empty", "suffix", "non-in", "duplicate", "unrelated-answer", "extended-error", "trailing", "soa-length"} {
		t.Run(mode, func(t *testing.T) {
			m := testSOANodata(q)
			switch mode {
			case "wrong-id":
				m.ID++
			case "wrong-question":
				m.Questions = []dnsmessage.Question{q.Questions[0]}
				m.Questions[0].Type = dnsmessage.TypeA
			case "tc":
				m.Truncated = true
			case "rcode":
				m.RCode = dnsmessage.RCodeServerFailure
			case "empty":
				m.Authorities = nil
			case "suffix":
				m.Authorities[0].Header.Name = dnsmessage.MustNewName("roxy.example.")
			case "non-in":
				m.Authorities[0].Header.Class = 3
			case "duplicate":
				m.Authorities = append(m.Authorities, m.Authorities[0])
			case "unrelated-answer":
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("other.example."), Type: dnsmessage.TypeAAAA, Class: 1}, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}}}
			case "extended-error":
				m.Additionals = []dnsmessage.Resource{responseOPTRR()}
				m.Additionals[0].Header.TTL = 1 << 24
			}
			b, e := m.Pack()
			if e != nil {
				t.Fatal(e)
			}
			if mode == "trailing" || mode == "soa-length" {
				if mode == "soa-length" {
					slots, _ := scanDNSTTLSlotsInto(b, nil)
					length := b[int(slots[0].off)+4:]
					binary.BigEndian.PutUint16(length, binary.BigEndian.Uint16(length)+1)
				}
				b = append(b, 0)
			}
			if _, ok := proxyDNSReply(b, q.ID, q.Questions[0]); ok {
				t.Fatal("unsafe DNS fallback accepted")
			}
		})
	}
}

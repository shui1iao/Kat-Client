package kernel

import (
	"bytes"
	"context"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

const rv17dnsIP = "192.0.2.42"

func rv17dnsRecv[T any](t *testing.T, ch <-chan T, timeout time.Duration) T {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v := <-ch:
		return v
	case <-timer.C:
		t.Fatalf("operation still pending after %v", timeout)
		var zero T
		return zero
	}
}

func rv17dnsNoBootstrap(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errDNS
}

func rv17dnsResolver(t *testing.T, options *DNSOptions) *internalDNS {
	t.Helper()
	r, err := newInternalDNS(options)
	if err != nil {
		t.Fatalf("PRECOND cannot construct resolver: %v", err)
	}
	r.configureIO(false, rv17dnsNoBootstrap,
		func(context.Context, string, string) (net.Conn, error) {
			return nil, errDNS
		}, nil)
	t.Cleanup(r.close)
	return r
}

func rv17dnsRule(t *testing.T, name string, servers ...string) (*internalDNS, *internalDNS) {
	t.Helper()
	zero := 0
	r := rv17dnsResolver(t, &DNSOptions{
		Server:       "system",
		CacheEntries: &zero,
		Rules: []DNSRule{{
			Match:   "domain",
			Domain:  name,
			Servers: servers,
		}},
	})
	p := r.policy(name)
	if p == nil || p == r || !p.policyOnly || len(p.upstreams) != len(servers) {
		t.Fatal("PRECOND expected a dedicated DNS policy resolver")
	}
	for _, u := range p.upstreams {
		if u.ep.scheme != "udp" || u.ep.host != "127.0.0.1" {
			t.Fatal("PRECOND expected literal loopback UDP upstreams")
		}
	}
	return r, p
}

func rv17dnsQuery(t *testing.T, id uint16, name string, typ dnsmessage.Type, size int, do bool) []byte {
	t.Helper()
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		t.Fatalf("PRECOND invalid question name: %v", err)
	}
	m := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: n, Type: typ, Class: dnsmessage.ClassINET,
		}},
	}
	if size != 0 {
		var flags uint32
		if do {
			flags = 0x8000
		}
		m.Additionals = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName("."),
				Type:  dnsmessage.TypeOPT,
				Class: dnsmessage.Class(size),
				TTL:   flags,
			},
			Body: &dnsmessage.OPTResource{},
		}}
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatalf("PRECOND cannot pack question: %v", err)
	}
	q, err := dnsRequest(b)
	if err != nil || q.ID != id || q.Questions[0].Type != typ {
		t.Fatalf("PRECOND question round trip failed: %v", err)
	}
	if size != 0 && (len(q.Additionals) != 1 ||
		int(q.Additionals[0].Header.Class) != size ||
		(q.Additionals[0].Header.TTL&0x8000 != 0) != do) {
		t.Fatal("PRECOND incorrect EDNS question")
	}
	return b
}

// Each connection carries exactly one request and at most one response.
// Both writes fit in the corresponding production UDP read buffer.
func rv17dnsUDP(reply func(context.Context, string, []byte) []byte) dnsDial {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "udp" {
			return nil, errDNS
		}
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			_ = peer.SetDeadline(time.Now().Add(15 * time.Second))
			buf := make([]byte, maxDNSMessage+1)
			n, err := peer.Read(buf)
			if err != nil || n < 12 || n > maxDNSMessage {
				return
			}
			b := reply(ctx, address, buf[:n])
			if len(b) != 0 && ctx.Err() == nil {
				_, _ = peer.Write(b)
			}
		}()
		return client, nil
	}
}

type rv17dnsResult struct {
	wire []byte
	ips  []netip.Addr
	err  error
}

func rv17dnsGatewayAsync(r *internalDNS, ctx context.Context, w []byte, tcp bool) <-chan rv17dnsResult {
	done := make(chan rv17dnsResult, 1)
	go func() {
		b, err := r.gateway(ctx, w, tcp)
		done <- rv17dnsResult{wire: b, err: err}
	}()
	return done
}

func rv17dnsGateway(t *testing.T, r *internalDNS, w []byte, tcp bool) rv17dnsResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	return rv17dnsRecv(t, rv17dnsGatewayAsync(r, ctx, w, tcp), 4*time.Second)
}

func rv17dnsHasIP(b []byte, id uint16) bool {
	var m dnsmessage.Message
	if m.Unpack(b) != nil || !m.Response || m.Truncated ||
		m.ID != id || m.RCode != dnsmessage.RCodeSuccess {
		return false
	}
	for _, rr := range m.Answers {
		if a, ok := rr.Body.(*dnsmessage.AResource); ok &&
			netip.AddrFrom4(a.A).String() == rv17dnsIP {
			return true
		}
	}
	return false
}

func rv17dnsChain(t *testing.T, w []byte, hops int) []byte {
	t.Helper()
	q, err := dnsRequest(w)
	if err != nil || q.Questions[0].Type != dnsmessage.TypeA {
		t.Fatal("PRECOND expected an A question")
	}
	m := dnsGatewayReply(q, dnsmessage.RCodeSuccess)
	owner := q.Questions[0].Name
	for i := 1; i <= hops; i++ {
		next := dnsmessage.MustNewName(fmt.Sprintf("alias%d.example.", i))
		m.Answers = append(m.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name: owner, Type: dnsmessage.TypeCNAME,
				Class: dnsmessage.ClassINET, TTL: 60,
			},
			Body: &dnsmessage.CNAMEResource{CNAME: next},
		})
		owner = next
	}
	m.Answers = append(m.Answers, dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name: owner, Type: dnsmessage.TypeA,
			Class: dnsmessage.ClassINET, TTL: 60,
		},
		Body: &dnsmessage.AResource{A: netip.MustParseAddr(rv17dnsIP).As4()},
	})
	b, err := m.Pack()
	var check dnsmessage.Message
	if err != nil || check.Unpack(b) != nil ||
		!matchesWireReply(check, q.ID, q.Questions[0]) ||
		!validDNSResourceLengths(b) || len(check.Answers) != hops+1 ||
		!rv17dnsHasIP(b, q.ID) {
		t.Fatalf("PRECOND invalid %d-hop response: %v", hops, err)
	}
	seen := map[string]bool{}
	owner = q.Questions[0].Name
	for _, rr := range check.Answers[:hops] {
		cn, ok := rr.Body.(*dnsmessage.CNAMEResource)
		if !ok || seen[owner.String()] || rr.Header.Name != owner {
			t.Fatal("PRECOND disconnected or cyclic CNAME fixture")
		}
		seen[owner.String()] = true
		owner = cn.CNAME
	}
	if seen[owner.String()] || check.Answers[hops].Header.Name != owner {
		t.Fatal("PRECOND invalid terminal CNAME owner")
	}
	return b
}

func TestLongCNAME(t *testing.T) {
	const name = "long-chain.example"
	r, p := rv17dnsRule(t, name, "127.0.0.1:5301")
	if p.capacity != 0 {
		t.Fatal("PRECOND policy cache must be disabled")
	}

	q8 := rv17dnsQuery(t, 108, name, dnsmessage.TypeA, 0, false)
	q9 := rv17dnsQuery(t, 109, name, dnsmessage.TypeA, 0, false)
	a8 := rv17dnsChain(t, q8, 8)
	a9 := rv17dnsChain(t, q9, 9)

	var calls8, calls9 atomic.Int32
	p.dial = rv17dnsUDP(func(_ context.Context, addr string, w []byte) []byte {
		if addr != "127.0.0.1:5301" {
			return nil
		}
		switch {
		case bytes.Equal(w, q8):
			calls8.Add(1)
			return a8
		case bytes.Equal(w, q9):
			calls9.Add(1)
			return a9
		default:
			return nil
		}
	})

	control := rv17dnsGateway(t, r, q8, true)
	if control.err != nil || calls8.Load() != 1 || !rv17dnsHasIP(control.wire, 108) {
		t.Fatalf("PRECOND eight-hop control failed: calls=%d err=%v",
			calls8.Load(), control.err)
	}

	got := rv17dnsGateway(t, r, q9, true)
	if calls9.Load() == 0 {
		t.Fatal("PRECOND nine-hop response was never requested")
	}
	var m dnsmessage.Message
	decodeErr := m.Unpack(got.wire)
	if got.err != nil || decodeErr != nil || !rv17dnsHasIP(got.wire, 109) {
		t.Fatalf("9-hop gateway rcode=%v answers=%d bytes=%d upstream=%d err=%v decode=%v",
			m.RCode, len(m.Answers), len(got.wire), calls9.Load(), got.err, decodeErr)
	}
}

package kernel

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSReviewOrdinaryAnswer(t *testing.T) {
	for _, mode := range []string{"alias", "alias-soa", "unrelated", "cycle"} {
		t.Run(mode, func(t *testing.T) {
			r := configuredDNS(t, "system", 8)
			var event DNSEvent
			r.eventSink = func(e DNSEvent) { event = e }
			calls := 0
			r.systemQuery = func(_ context.Context, w []byte) ([]byte, error) {
				calls++
				if calls > 1 {
					return dnsReply(w, []string{"192.0.2.42"}, 60), nil
				}
				q, _ := dnsRequest(w)
				m := auditAliasNodata(q)
				m.Answers[0].Header.TTL = 300
				if mode != "alias-soa" {
					m.Authorities = nil
				}
				switch mode {
				case "unrelated":
					m.Answers[0].Header.Name = dnsmessage.MustNewName("other.example.")
					m.Answers[0].Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 8}}
				case "cycle":
					m.Answers[0].Body = &dnsmessage.CNAMEResource{CNAME: q.Questions[0].Name}
				}
				return m.Pack()
			}
			ask := func() dnsmessage.Message {
				b, err := r.gateway(t.Context(), buildDNSQuery(t, 42, "host.example", dnsmessage.TypeA), false)
				if err != nil {
					t.Fatal(err)
				}
				return unpackDNSReply(t, b)
			}
			first := ask()
			t.Logf("first rcode=%v event=%s addresses=%v cache=%d", first.RCode, event.Outcome, event.Addresses, len(r.wireCache))
			if event.Outcome == "ok" || len(event.Addresses) != 0 || len(r.wireCache) != 0 {
				t.Error("not a positive address answer")
			}
			if (mode == "alias" || mode == "alias-soa") && (event.Outcome != "nodata" || len(first.Answers) != 1) {
				t.Error("keep the alias but record the empty family")
			}
			m := ask()
			t.Logf("recovery calls=%d cached=%v event=%s addresses=%v", calls, event.Cached, event.Outcome, event.Addresses)
			if calls != 2 || event.Cached || event.Outcome != "ok" || len(m.Answers) != 1 || m.Answers[0].Header.Type != dnsmessage.TypeA {
				t.Fatalf("recovery: calls=%d event=%+v", calls, event)
			}
		})
	}
}

func TestDNSReviewEmptyFamilyTTL(t *testing.T) {
	for _, mode := range []string{"minimum", "soa", "cname", "missing", "zero", "wrong-zone", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			var ready atomic.Bool
			f := newDNSFixture(t, func(w []byte) []byte {
				q, _ := dnsRequest(w)
				if q.Questions[0].Type == dnsmessage.TypeA || ready.Load() {
					return dnsReply(w, []string{"192.0.2.42", "2001:db8::42"}, 300)
				}
				m := testSOANodata(q)
				switch mode {
				case "minimum":
					m.Authorities[0].Body.(*dnsmessage.SOAResource).MinTTL = 1
				case "soa":
					m.Authorities[0].Header.TTL = 1
				case "cname":
					m = auditAliasNodata(q)
					m.Answers[0].Header.TTL = 1
				case "missing":
					m.Authorities = nil
				case "zero":
					m.Authorities[0].Body.(*dnsmessage.SOAResource).MinTTL = 0
				case "wrong-zone":
					m.Authorities[0].Header.Name = dnsmessage.MustNewName("other.example.")
				case "duplicate":
					m.Authorities = append(m.Authorities, m.Authorities[0])
				}
				b, _ := m.Pack()
				return b
			})
			r := chainDNS(t, f.address())
			now := time.Now()
			r.now = func() time.Time { return now }
			const name = "host.proxy.example"
			if ips, err := lookupDNS(t, r, name); err != nil || len(ips) != 1 || !ips[0].Is4() {
				t.Fatal(ips, err)
			}
			_, _, rem, hit := r.cachedAnswerRem(name)
			want := mode == "minimum" || mode == "soa" || mode == "cname"
			t.Logf("combined hit=%v ttl=%v", hit, rem)
			if hit != want || hit && rem != time.Second {
				t.Error("wrong combined lifetime")
			}
			ready.Store(true)
			now = now.Add(2 * time.Second)
			if ips, err := lookupDNS(t, r, name); err != nil || len(ips) != 2 || ips[1] != netip.MustParseAddr("2001:db8::42") {
				t.Fatalf("stale set: %v %v", ips, err)
			}
		})
	}
}

func TestDNSReviewExtendedRCode(t *testing.T) {
	var epoch atomic.Uint64
	s := wireTestServer(t, &epoch, func(_ context.Context, w []byte) ([]byte, error) {
		q, _ := dnsRequest(w)
		m := dnsGatewayReply(q, dnsmessage.RCodeSuccess)
		m.Additionals = []dnsmessage.Resource{responseOPTRR()}
		m.Additionals[0].Header.TTL = 1 << 24 // BADVERS
		return m.Pack()
	})
	var event DNSEvent
	s.dns.eventSink = func(e DNSEvent) { event = e }
	q, _ := dnsRequest(buildDNSQueryEDNS(t, 42, "host.example", dnsmessage.TypeA, 1232))
	q.Additionals[0].Header.TTL = 1 << 16
	w, _ := q.Pack()
	f, ctx := s.newFlow(withInbound(t.Context(), 0), "udp", Address{})
	defer f.end("dns_query_failed")
	var m dnsmessage.Message
	err := s.tunDNSQuery(ctx, f, Address{"192.0.2.53", 53}, w, false, func(b []byte) error { return m.Unpack(b) })
	f.mu.Lock()
	code := f.details.DNSRCode
	f.mu.Unlock()
	if code == nil || len(m.Additionals) != 1 {
		t.Fatal("no TUN code or missing OPT")
	}
	t.Logf("TUN=%d extended=%d event=%s err=%v", *code, m.Additionals[0].Header.TTL>>24, event.Outcome, err)
	if m.ID != 42 || m.RCode != 0 || m.Additionals[0].Header.TTL>>24 != 1 || *code != 16 || err == nil || event.Outcome != "error" {
		t.Error("lost BADVERS")
	}
	b, err := s.answerDNS(t.Context(), buildDNSQuery(t, 43, "host.example", dnsmessage.TypeA), true)
	if err != nil || unpackDNSReply(t, b).RCode != dnsmessage.RCodeServerFailure || event.Outcome != "error" {
		t.Errorf("unrepresentable extended error: %v %s", err, event.Outcome)
	}
}

func TestDNSReviewAdditionalTTL(t *testing.T) {
	r := configuredDNS(t, "system", 8)
	now := time.Now()
	r.now = func() time.Time { return now }
	calls := 0
	r.systemQuery = func(_ context.Context, w []byte) ([]byte, error) {
		calls++
		q, _ := dnsRequest(w)
		m := dnsGatewayReply(q, dnsmessage.RCodeSuccess)
		target := dnsmessage.MustNewName("mail.example.")
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: 1, TTL: 120}, Body: &dnsmessage.MXResource{Pref: 10, MX: target}}}
		m.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: target, Class: 1, TTL: 1}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, byte(calls)}}}, responseOPTRR()}
		return m.Pack()
	}
	for i, want := range []int{1, 1, 2} {
		b, err := r.gateway(t.Context(), buildDNSQueryEDNS(t, uint16(i), "host.example", dnsmessage.TypeMX, 1232), false)
		if err != nil {
			t.Fatal(err)
		}
		m := unpackDNSReply(t, b)
		if !hasOPTRecord(m) || len(m.Additionals) != 2 {
			t.Fatal("lost additional")
		}
		a := m.Additionals[0]
		t.Logf("ask=%d calls=%d additional TTL=%d", i, calls, a.Header.TTL)
		if calls != want || a.Header.TTL != 1 || int(a.Body.(*dnsmessage.AResource).A[3]) != want {
			t.Fatalf("ask=%d calls=%d additional TTL=%d", i, calls, a.Header.TTL)
		}
		if i == 1 {
			now = now.Add(2 * time.Second)
		}
	}
}

package kernel

import (
	"context"
	"encoding/binary"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSTimeoutIsAnsweredAndKeepsTCP(t *testing.T) {
	var epoch atomic.Uint64
	var dead atomic.Bool
	dead.Store(true)
	s := wireTestServer(t, &epoch, func(ctx context.Context, w []byte) ([]byte, error) {
		if dead.Load() {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return dnsReply(w, []string{"192.0.2.10"}, 60), nil
	})
	s.cfg.Limits.DialTimeout = Duration(150 * time.Millisecond)
	c := s.dnsTCP(t.Context())
	defer c.Close()
	ask := func(id uint16) dnsmessage.Message {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		q := buildDNSQueryEDNS(t, id, "slow.example", dnsmessage.TypeA, 1232)
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			t.Fatal(err)
		}
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			t.Fatal("the connection ended with the query:", err)
		}
		b := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		return unpackDNSReply(t, b)
	}
	if m := ask(7); m.ID != 7 || m.RCode != dnsmessage.RCodeServerFailure || len(m.Questions) != 1 || !hasOPTRecord(m) {
		t.Fatalf("timeout reply: %+v", m.Header)
	}
	dead.Store(false)
	if m := ask(8); m.ID != 8 || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
		t.Fatalf("next query on the same connection: %+v", m.Header)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if b, err := s.answerDNS(ctx, buildDNSQuery(t, 9, "gone.example", dnsmessage.TypeA), false); err == nil {
		t.Fatalf("a canceled caller got %d bytes", len(b))
	}
}

func TestProxyDNSAcceptsSignedAliasNODATA(t *testing.T) {
	q, err := dnsRequest(buildDNSQuery(t, 3, "www.signed.example", dnsmessage.TypeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	name := func(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }
	owner := q.Questions[0].Name
	build := func(signed dnsmessage.Name) []byte {
		m := dnsGatewayReply(q, dnsmessage.RCodeSuccess)
		m.Answers = []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: owner, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.CNAMEResource{CNAME: name("host.signed.example.")}},
			{Header: dnsmessage.ResourceHeader{Name: signed, Type: typeRRSIG, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.UnknownResource{Type: typeRRSIG, Data: make([]byte, 24)}},
		}
		m.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name("signed.example."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 60},
			Body: &dnsmessage.SOAResource{NS: name("ns.signed.example."), MBox: name("hostmaster.signed.example."), Serial: 1, MinTTL: 60}}}
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if _, ok := proxyDNSReply(build(owner), q.ID, q.Questions[0]); !ok {
		t.Fatal("a signed alias without the family was rejected")
	}
	if _, ok := proxyDNSReply(build(name("other.example.")), q.ID, q.Questions[0]); ok {
		t.Fatal("an unrelated signature was accepted")
	}
}

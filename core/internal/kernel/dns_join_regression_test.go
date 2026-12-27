package kernel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/route"
	"golang.org/x/net/dns/dnsmessage"
)

// Exercise the real static-domain decision and TCP framing, without opening
// sockets. The fake resolver serves both configured fallback addresses.
type auditDNSOutbound struct {
	outbound.Outbound
	wg     sync.WaitGroup
	handle func([]byte) []byte
}

func (o *auditDNSOutbound) DialTCP(_ context.Context, _ outbound.Addr) (net.Conn, error) {
	c, s := net.Pipe()
	o.wg.Go(func() {
		defer s.Close()
		var n [2]byte
		if _, e := io.ReadFull(s, n[:]); e != nil {
			return
		}
		b := make([]byte, binary.BigEndian.Uint16(n[:]))
		if _, e := io.ReadFull(s, b); e != nil {
			return
		}
		r := o.handle(b)
		_, _ = s.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
	})
	return c, nil
}

func auditDNSServer(t *testing.T, budget time.Duration, h func([]byte) []byte) *Server {
	t.Helper()
	r, e := newInternalDNS(&DNSOptions{Server: "system"})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(r.close)
	s := &Server{dns: r}
	r.setOwner(s)
	s.cfg.Limits.DialTimeout = Duration(budget)
	s.cfg.SetClientDNSConfig(nil, nil, "rule", "mock")
	s.cfg.SetClientEgress(&ClientEgress{Active: func() bool { return true }})
	opt := route.Options{Rules: []route.Rule{{DomainSuffix: "proxy.example", Outbound: "mock"}}, Final: "direct"}
	if e := opt.Validate(); e != nil {
		t.Fatal(e)
	}
	engine, e := route.NewEngine(opt, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = engine.Close() })
	ob := &auditDNSOutbound{handle: h}
	t.Cleanup(ob.wg.Wait)
	s.rt = &routingRuntime{engine: engine, nodes: map[string]outbound.Outbound{"mock": ob}}
	if s.staticDomainProxy("host.proxy.example") != "mock" {
		t.Fatal("fixture routing")
	}
	r.systemQuery = func(ctx context.Context, w []byte) ([]byte, error) { return familyReply(w, "nx"), nil }
	return s
}

func auditAliasNodata(q dnsmessage.Message) dnsmessage.Message {
	m := dnsGatewayReply(q, dnsmessage.RCodeSuccess)
	m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: 1, Type: dnsmessage.TypeCNAME, TTL: 60}, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("ipv4.cdn.example.")}}}
	m.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("cdn.example."), Class: 1, Type: dnsmessage.TypeSOA, TTL: 60}, Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.cdn.example."), MBox: dnsmessage.MustNewName("admin.cdn.example."), MinTTL: 60}}}
	return m
}

func TestAuditDNSCnameSOA(t *testing.T) {
	var n atomic.Int32
	s := auditDNSServer(t, time.Second, func(w []byte) []byte {
		n.Add(1)
		q, _ := dnsRequest(w)
		m := auditAliasNodata(q)
		b, _ := m.Pack()
		return b
	})
	for i := 1; i <= 2; i++ {
		b, e := s.answerClientDNS(t.Context(), buildDNSQuery(t, uint16(16+i), "host.proxy.example", dnsmessage.TypeAAAA), false)
		if e != nil {
			t.Fatal(e)
		}
		m := unpackDNSReply(t, b)
		t.Logf("response rcode=%v answers=%d authority=%d attempts=%d", m.RCode, len(m.Answers), len(m.Authorities), n.Load())
		if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 || len(m.Authorities) != 1 || n.Load() != int32(i) {
			t.Fatal("expected alias NODATA, not NXDOMAIN or a positive cache hit")
		}
	}
}

func TestAuditDNSCnameProof(t *testing.T) {
	q, _ := dnsRequest(buildDNSQuery(t, 17, "host.proxy.example", dnsmessage.TypeAAAA))
	for _, mode := range []string{"wrong-zone", "unrelated", "loop", "conflict", "other-family", "non-in", "tc", "missing", "two-hop"} {
		t.Run(mode, func(t *testing.T) {
			m := auditAliasNodata(q)
			a := m.Answers[0]
			target := a.Body.(*dnsmessage.CNAMEResource).CNAME
			switch mode {
			case "wrong-zone":
				m.Authorities[0].Header.Name = dnsmessage.MustNewName("proxy.example.")
			case "unrelated":
				a.Header.Name = dnsmessage.MustNewName("other.proxy.example.")
				m.Answers = append(m.Answers, a)
			case "loop":
				a.Header.Name = target
				a.Body = &dnsmessage.CNAMEResource{CNAME: q.Questions[0].Name}
				m.Answers = append(m.Answers, a)
			case "conflict":
				a.Body = &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("foo.cdn.example.")}
				m.Answers = append(m.Answers, a)
			case "other-family":
				a.Header.Name = target
				a.Header.Type = dnsmessage.TypeA
				a.Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}
				m.Answers = append(m.Answers, a)
			case "non-in":
				m.Answers[0].Header.Class = 3
			case "tc":
				m.Truncated = true
			case "missing":
				m.Authorities = nil
			case "two-hop":
				a.Header.Name = target
				a.Body = &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("final.cdn.example.")}
				m.Answers = append([]dnsmessage.Resource{a}, m.Answers...)
			}
			b, e := m.Pack()
			if e != nil {
				t.Fatal(e)
			}
			if _, ok := proxyDNSReply(b, q.ID, q.Questions[0]); ok != (mode == "two-hop") {
				t.Fatalf("accepted=%v", ok)
			}
		})
	}
}

func TestAuditDNSProxyJoinCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var n atomic.Int32
		started := make(chan struct{})
		s := auditDNSServer(t, 1200*time.Millisecond, func(w []byte) []byte {
			if n.Add(1) == 1 {
				close(started)
			}
			time.Sleep(230 * time.Millisecond)
			return dnsReply(w, []string{"192.0.2.10"}, 60)
		})
		short, cancel := context.WithTimeout(t.Context(), 340*time.Millisecond)
		defer cancel()
		w := buildDNSQuery(t, 17, "host.proxy.example", dnsmessage.TypeA)
		done := make(chan error, 1)
		go func() { _, e := s.answerClientDNS(short, w, false); done <- e }()
		<-started
		long, stop := context.WithTimeout(t.Context(), 1200*time.Millisecond)
		defer stop()
		time.AfterFunc(70*time.Millisecond, cancel)
		start := time.Now()
		b, e := s.answerClientDNS(long, buildDNSQuery(t, 18, "host.proxy.example", dnsmessage.TypeA), true)
		if e != nil {
			t.Fatal(e)
		}
		m := unpackDNSReply(t, b)
		leader := <-done
		t.Logf("follower rcode=%v answers=%d attempts=%d elapsed=%v leader=%v follower.ctx=%v", m.RCode, len(m.Answers), n.Load(), time.Since(start), leader, long.Err())
		if leader != context.Canceled || m.ID != 18 || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
			t.Fail()
		}
	})
}

func TestAuditDNSCancelLong(t *testing.T) {
	for _, at := range []time.Duration{20 * time.Millisecond, 100 * time.Millisecond} {
		t.Run(at.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var n, local atomic.Int32
				started := make(chan struct{})
				s := auditDNSServer(t, 1200*time.Millisecond, func(w []byte) []byte {
					if n.Add(1) == 1 {
						time.Sleep(500 * time.Millisecond)
					}
					return dnsReply(w, []string{"192.0.2.10"}, 60)
				})
				s.dns.systemQuery = func(ctx context.Context, w []byte) ([]byte, error) {
					if local.Add(1) == 1 {
						close(started)
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(60 * time.Millisecond):
						return familyReply(w, "nx"), nil
					}
				}
				a, stopA := context.WithTimeout(t.Context(), 340*time.Millisecond)
				defer stopA()
				w := buildDNSQuery(t, 17, "host.proxy.example", dnsmessage.TypeA)
				done := make(chan error, 1)
				start := time.Now()
				go func() {
					b, e := s.answerClientDNS(a, w, false)
					if e == nil {
						var m dnsmessage.Message
						if m.Unpack(b) != nil || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
							e = errDNS
						}
					}
					done <- e
				}()
				<-started
				long, stop := context.WithTimeout(t.Context(), 1200*time.Millisecond)
				defer stop()
				time.AfterFunc(at, stop)
				_, e := s.answerClientDNS(long, buildDNSQuery(t, 18, "host.proxy.example", dnsmessage.TypeA), true)
				shortErr := <-done
				t.Logf("leader=%v canceledFollower=%v local=%d proxy=%d elapsed=%v", shortErr, e, local.Load(), n.Load(), time.Since(start))
				if shortErr != nil || e != context.Canceled || n.Load() != 2 {
					t.Fail()
				}
			})
		})
	}
}

func TestAuditDNSLateJoin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var n atomic.Int32
		started := make(chan struct{})
		budget := 500 * time.Millisecond
		s := auditDNSServer(t, budget, nil)
		s.dns.slots = make(chan struct{}, 1)
		answerAt := time.Now().Add(560 * time.Millisecond)
		s.dns.systemQuery = func(ctx context.Context, w []byte) ([]byte, error) {
			if n.Add(1) == 1 {
				close(started)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Until(answerAt)):
				return dnsReply(w, []string{"192.0.2.10"}, 60), nil
			}
		}
		a, stopA := context.WithTimeout(t.Context(), budget)
		defer stopA()
		w := buildDNSQuery(t, 17, "host.example", dnsmessage.TypeA)
		done := make(chan error, 1)
		go func() { _, e := s.answerClientDNS(a, w, false); done <- e }()
		<-started
		time.Sleep(250 * time.Millisecond)
		ctx, stop := context.WithTimeout(t.Context(), budget)
		defer stop()
		start := time.Now()
		b, e := s.answerClientDNS(ctx, buildDNSQuery(t, 18, "host.example", dnsmessage.TypeA), false)
		leader := <-done
		t.Logf("follower bytes=%d err=%v calls=%d elapsed=%v leader=%v follower.ctx=%v", len(b), e, n.Load(), time.Since(start), leader, ctx.Err())
		if leader != context.DeadlineExceeded || e != nil || len(b) == 0 || len(s.dns.slots) != 0 || n.Load() > 2 {
			t.FailNow()
		}
		m := unpackDNSReply(t, b)
		if m.ID != 18 || len(m.Answers) != 1 {
			t.Fatal("bad rejoined response")
		}
	})
}

func auditDNSPipe(t *testing.T, delay time.Duration) (net.Conn, error) {
	c, s := net.Pipe()
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)
	wg.Go(func() {
		defer s.Close()
		b := make([]byte, 512)
		nc, e := s.Read(b)
		if e != nil {
			return
		}
		time.Sleep(delay)
		_, _ = s.Write(dnsReply(b[:nc], []string{"192.0.2.10"}, 60))
	})
	return c, nil
}

func TestAuditDNSColdLateJoin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := chainDNS(t, "127.0.0.1:53")
		r.disableIPv6 = true
		var n, systems atomic.Int32
		started := make(chan struct{})
		r.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			n.Add(1)
			return auditDNSPipe(t, 250*time.Millisecond)
		}
		r.bootstrap = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
			if systems.Add(1) == 1 {
				close(started)
			}
			time.Sleep(60 * time.Millisecond)
			return nil, errDNS
		}
		a, stopA := context.WithTimeout(t.Context(), 600*time.Millisecond)
		defer stopA()
		done := make(chan error, 1)
		go func() { _, e := r.lookup(a, "host.example"); done <- e }()
		<-started
		ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
		defer stop()
		start := time.Now()
		ips, e := r.lookup(ctx, "host.example")
		leader := <-done
		t.Logf("follower ips=%v err=%v calls=%d system=%d elapsed=%v leader=%v follower.ctx=%v", ips, e, n.Load(), systems.Load(), time.Since(start), leader, ctx.Err())
		if e != nil || len(ips) == 0 || leader != nil || n.Load() != 2 || systems.Load() != 1 {
			t.Fail()
		}
	})
}

func TestAuditDNSUnwind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := chainDNS(t, "127.0.0.1:53")
		r.disableIPv6 = true
		var n, systems atomic.Int32
		expired, release := make(chan struct{}), make(chan struct{})
		start := time.Now()
		r.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			n.Add(1)
			select {
			case <-ctx.Done():
				close(expired)
				<-release
				return nil, ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
			return auditDNSPipe(t, 0)
		}
		r.bootstrap = func(ctx context.Context, _, _ string) ([]netip.Addr, error) { systems.Add(1); return nil, errDNS }
		a, stopA := context.WithTimeout(t.Context(), 600*time.Millisecond)
		defer stopA()
		done := make(chan error, 2)
		go func() { _, e := r.lookup(a, "host.example"); done <- e }()
		<-expired
		ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
		defer stop()
		go func() { _, e := r.lookup(ctx, "host.example"); done <- e }()
		synctest.Wait()
		t.Logf("after old timer, before unwind, joined at %v", time.Since(start))
		close(release)
		e1, e2 := <-done, <-done
		t.Logf("errors=%v,%v custom dials=%d system=%d elapsed=%v caller errors=%v,%v", e1, e2, n.Load(), systems.Load(), time.Since(start), a.Err(), ctx.Err())
		if e1 != nil || e2 != nil || n.Load() != 2 || systems.Load() != 1 {
			t.Fail()
		}
	})
}

func TestAuditDNSPartialRetry(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		t.Run(map[bool]string{false: "fast-fail", true: "NXDOMAIN"}[terminal], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := chainDNS(t, "127.0.0.1:53", "127.0.0.2:53")
				r.disableIPv6 = true
				var first, second, systems atomic.Int32
				started := make(chan struct{})
				r.dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
					if addr == "127.0.0.1:53" {
						first.Add(1)
						return auditDNSPipe(t, 180*time.Millisecond)
					}
					if second.Add(1) == 1 {
						close(started)
					}
					time.Sleep(30 * time.Millisecond)
					if !terminal {
						return nil, errDNS
					}
					c, s := net.Pipe()
					go func() {
						defer s.Close()
						b := make([]byte, 512)
						if n, e := s.Read(b); e == nil {
							_, _ = s.Write(familyReply(b[:n], "nx"))
						}
					}()
					return c, nil
				}
				r.bootstrap = func(ctx context.Context, _, _ string) ([]netip.Addr, error) { systems.Add(1); return nil, errDNS }
				a, stopA := context.WithTimeout(t.Context(), 600*time.Millisecond)
				defer stopA()
				done := make(chan error, 1)
				go func() { _, e := r.lookup(a, "host.example"); done <- e }()
				<-started
				ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
				defer stop()
				_, e := r.lookup(ctx, "host.example")
				leader := <-done
				if terminal {
					if !errors.Is(e, errDNS) || !errors.Is(leader, errDNS) || first.Load() != 1 || second.Load() != 1 || systems.Load() != 0 {
						t.Fatal("terminal negative replayed")
					}
				} else if e != nil || leader != nil || first.Load() != 2 || second.Load() != 1 || systems.Load() != 1 {
					t.Fatal("only expired step should retry", e, leader, first.Load(), second.Load(), systems.Load())
				}
			})
		})
	}
}

func TestAuditDNSSlowTXT(t *testing.T) {
	type key int
	tagged := context.WithValue(t.Context(), key(1), true)
	var n atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	s := auditDNSServer(t, time.Second, nil)
	r := s.dns
	r.slots = make(chan struct{}, 1)
	r.systemQuery = func(ctx context.Context, w []byte) ([]byte, error) {
		if n.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if ctx.Value(key(1)) != true {
			return nil, errDNS
		}
		q, e := dnsRequest(w)
		if e != nil {
			return nil, e
		}
		m := dnsGatewayReply(q, dnsmessage.RCodeSuccess)
		for i := 0; i < 3; i++ {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: 1, Type: dnsmessage.TypeTXT, TTL: 60}, Body: &dnsmessage.TXTResource{TXT: []string{string(make([]byte, 200))}}})
		}
		return m.Pack()
	}
	query := func(id uint16, cookie byte) []byte {
		m, _ := dnsRequest(buildDNSQuery(t, id, "_service._tcp.example", dnsmessage.TypeTXT))
		m.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 512}, Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 10, Data: []byte{cookie, 2, 3, 4, 5, 6, 7, 8}}}}}}
		b, e := m.Pack()
		if e != nil {
			t.Fatal(e)
		}
		var buf [255]byte
		if _, _, _, _, _, ok := parseDNSQueryFast(b, &buf); ok {
			t.Fatal("expected slow path")
		}
		return b
	}
	w := query(11, 1)
	lead, stop := context.WithCancel(tagged)
	defer stop()
	done := make(chan error, 1)
	go func() { _, e := s.answerClientDNS(lead, w, false); done <- e }()
	<-started
	out := make(chan []byte, 1)
	other := query(12, 1)
	go func() { b, _ := s.answerClientDNS(tagged, other, true); out <- b }()
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, f := range r.wireFlights {
			return f.waiters == 2
		}
		return false
	})
	stop()
	if <-done != context.Canceled {
		t.Fatal("leader not canceled")
	}
	clear(w)
	close(release)
	b := <-out
	m := unpackDNSReply(t, b)
	if m.ID != 12 || len(m.Answers) != 3 || m.Truncated || len(m.Additionals) != 1 {
		t.Fatal("bad TCP")
	}
	clear(b)
	r.slots <- struct{}{}
	hot, cancel := context.WithTimeout(tagged, 100*time.Millisecond)
	defer cancel()
	b, e := s.answerClientDNS(hot, query(13, 1), false)
	<-r.slots
	if e != nil {
		t.Fatal(e)
	}
	m = unpackDNSReply(t, b)
	if m.ID != 13 || !m.Truncated || len(m.Answers) != 0 || len(m.Additionals) != 1 || n.Load() != 1 {
		t.Fatal("bad UDP")
	}
	for i, ctx := range []context.Context{tagged, withDNSNoProxy(tagged)} {
		b, e = s.answerClientDNS(ctx, query(uint16(14+i), 2), true)
		if e != nil || len(b) < 513 {
			t.Fatal("bad variant")
		}
	}
	if n.Load() != 3 {
		t.Fatal("variant not isolated", n.Load())
	}
	t.Log("TXT EDNS slow path joined, leader canceled, TCP 3 RRs, UDP TC+OPT hot with full slot, changed cookie/noProxy isolated")
}

// A canceled first caller cannot pin the local system budget either. Its
// answer must remain preferable to consulting a public fallback unnecessarily.
func TestAuditDNSLocalJoin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var local, proxy atomic.Int32
		started := make(chan struct{})
		s := auditDNSServer(t, 1200*time.Millisecond, func(w []byte) []byte {
			proxy.Add(1)
			return dnsReply(w, []string{"192.0.2.20"}, 60)
		})
		s.dns.systemQuery = func(ctx context.Context, w []byte) ([]byte, error) {
			if local.Add(1) == 1 {
				close(started)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(230 * time.Millisecond):
				return dnsReply(w, []string{"192.0.2.10"}, 60), nil
			}
		}
		short, cancel := context.WithTimeout(t.Context(), 340*time.Millisecond)
		defer cancel()
		w := buildDNSQuery(t, 17, "host.proxy.example", dnsmessage.TypeA)
		done := make(chan error, 1)
		go func() { _, e := s.answerClientDNS(short, w, false); done <- e }()
		<-started
		long, stop := context.WithTimeout(t.Context(), 1200*time.Millisecond)
		defer stop()
		time.AfterFunc(70*time.Millisecond, cancel)
		b, e := s.answerClientDNS(long, buildDNSQuery(t, 18, "host.proxy.example", dnsmessage.TypeA), true)
		if e != nil {
			t.Fatal(e)
		}
		m := unpackDNSReply(t, b)
		if <-done != context.Canceled || len(m.Answers) != 1 || local.Load() != 1 || proxy.Load() != 0 {
			t.Fatal("local split stuck at first deadline", local.Load(), proxy.Load())
		}
	})
}

// Multiple waiters sharing a later absolute deadline must re-enter ONE
// flight. The old worker must be gone before either one can acquire its slot.
func TestAuditDNSSharedReentry(t *testing.T) {
	for _, mode := range []string{"success", "clear", "revision", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				budget := 500 * time.Millisecond
				s := auditDNSServer(t, budget, nil)
				r := s.dns
				r.slots = make(chan struct{}, 1)
				var epoch atomic.Uint64
				r.dnsContext = func(ctx context.Context) (context.Context, func(), uint64) { return ctx, func() {}, epoch.Load() }
				var n atomic.Int32
				r.systemQuery = func(ctx context.Context, w []byte) ([]byte, error) {
					if n.Add(1) == 1 || mode == "cancel" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					time.Sleep(60 * time.Millisecond)
					return dnsReply(w, []string{"192.0.2.10"}, 60), nil
				}
				ask := func(ctx context.Context, id uint16) <-chan wireTestResult {
					w := buildDNSQuery(t, id, "host.example", dnsmessage.TypeA)
					done := make(chan wireTestResult, 1)
					go func() { b, e := s.answerClientDNS(ctx, w, false); done <- wireTestResult{b, e} }()
					return done
				}
				a, stopA := context.WithTimeout(t.Context(), budget)
				defer stopA()
				leader := ask(a, 1)
				time.Sleep(250 * time.Millisecond)
				ctx, stop := context.WithTimeout(t.Context(), budget)
				defer stop()
				first, second := ask(ctx, 2), ask(ctx, 3)
				time.Sleep(100 * time.Millisecond)
				switch mode {
				case "revision":
					epoch.Add(1)
				case "clear":
					r.clearCache()
				case "cancel":
					time.AfterFunc(180*time.Millisecond, stop)
				}
				if e := (<-leader).err; e != context.DeadlineExceeded && !(mode == "revision" && e == context.Canceled) {
					t.Fatal(e)
				}
				for i, done := range []<-chan wireTestResult{first, second} {
					res := <-done
					if mode == "revision" || mode == "cancel" {
						if res.err != context.Canceled {
							t.Fatalf("follower %d: %v", i, res.err)
						}
						continue
					}
					if res.err != nil {
						t.Fatal(res.err)
					}
					m := unpackDNSReply(t, res.b)
					if m.ID != uint16(i+2) || len(m.Answers) != 1 {
						t.Fatal("wrong rejoined reply")
					}
				}
				synctest.Wait()
				wantCalls := int32(2)
				if mode == "revision" {
					wantCalls = 1
				}
				if n.Load() != wantCalls || len(r.slots) != 0 || len(r.wireFlights) != 0 || mode != "success" && len(r.wireCache) != 0 {
					t.Fatalf("calls=%d slots=%d flights=%d cache=%d", n.Load(), len(r.slots), len(r.wireFlights), len(r.wireCache))
				}
			})
		})
	}
}

func TestAuditDNSCanceledJoinNoRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := chainDNS(t, "127.0.0.1:53")
		r.disableIPv6 = true
		var n, system atomic.Int32
		r.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			n.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		r.bootstrap = func(ctx context.Context, _, _ string) ([]netip.Addr, error) { system.Add(1); return nil, errDNS }
		a, stopA := context.WithTimeout(t.Context(), 600*time.Millisecond)
		defer stopA()
		done := make(chan error, 1)
		go func() { _, e := r.lookup(a, "host.example"); done <- e }()
		synctest.Wait()
		long, stop := context.WithTimeout(t.Context(), 2*time.Second)
		defer stop()
		time.AfterFunc(180*time.Millisecond, stop)
		_, e := r.lookup(long, "host.example")
		leader := <-done
		if e != context.Canceled || !errors.Is(leader, errDNS) || a.Err() != nil || n.Load() != 1 || system.Load() != 1 {
			t.Fatal("departed joiner retained a budget", e, leader, a.Err(), n.Load(), system.Load())
		}
	})
}

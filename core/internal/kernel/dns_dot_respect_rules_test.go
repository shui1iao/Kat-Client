package kernel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"golang.org/x/net/dns/dnsmessage"
)

func TestParseDNSTLSAndRespectRulesOption(t *testing.T) {
	ep, err := parseDNS("tls://dns.google")
	if err != nil {
		t.Fatalf("parseDNS tls://dns.google failed: %v", err)
	}
	if ep.scheme != "tls" || ep.host != "dns.google" || ep.port != "853" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}

	ep2, err := parseDNS("tls://1.1.1.1:8530")
	if err != nil || ep2.scheme != "tls" || ep2.host != "1.1.1.1" || ep2.port != "8530" {
		t.Fatalf("unexpected tls ip endpoint: %+v %v", ep2, err)
	}

	ep3, err := parseDNS("tls://[2606:4700:4700::1111]")
	if err != nil || ep3.scheme != "tls" || ep3.host != "2606:4700:4700::1111" || ep3.port != "853" {
		t.Fatalf("unexpected tls ipv6 endpoint: %+v %v", ep3, err)
	}

	for _, bad := range []string{
		"tls://dns.google/dns-query",
		"tls://dns.google?foo=bar",
		"tls://user:pass@dns.google",
		"tls://dns.google#frag",
		"tls://dns.google:0",
		"tls://dns.google:99999",
	} {
		if _, err := parseDNS(bad); err == nil {
			t.Fatalf("expected parseDNS(%q) to fail", bad)
		}
	}

	var opts DNSOptions
	if err := json.Unmarshal([]byte(`{"servers":["tls://dns.google"],"respect_rules":true}`), &opts); err != nil {
		t.Fatalf("unmarshal DNSOptions with respect_rules failed: %v", err)
	}
	if !opts.RespectRules {
		t.Fatal("expected RespectRules=true")
	}
	cloned := cloneDNSOptions(&opts)
	if cloned == nil || !cloned.RespectRules {
		t.Fatal("cloneDNSOptions did not preserve RespectRules")
	}
}

func makeTestDoTCert(t *testing.T, dnsNames []string, ips []net.IP) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dot-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func startMockDoTServer(t *testing.T, cert tls.Certificate, answers map[string][4]byte) (int, *atomic.Int64, func()) {
	t.Helper()
	var queries atomic.Int64
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var sz [2]byte
				if _, err := io.ReadFull(c, sz[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint16(sz[:])
				req := make([]byte, n)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				var msg dnsmessage.Message
				if err := msg.Unpack(req); err != nil || len(msg.Questions) == 0 {
					return
				}
				queries.Add(1)
				q := msg.Questions[0]
				name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
				resp := dnsmessage.Message{
					Header: dnsmessage.Header{
						ID:                 msg.Header.ID,
						Response:           true,
						RecursionAvailable: true,
					},
					Questions: []dnsmessage.Question{q},
				}
				if q.Type == dnsmessage.TypeA {
					if ip, ok := answers[name]; ok {
						resp.Answers = []dnsmessage.Resource{{
							Header: dnsmessage.ResourceHeader{
								Name:  q.Name,
								Type:  dnsmessage.TypeA,
								Class: dnsmessage.ClassINET,
								TTL:   60,
							},
							Body: &dnsmessage.AResource{A: ip},
						}}
					}
				}
				wire, err := resp.Pack()
				if err != nil {
					return
				}
				frame := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
				frame = append(frame, wire...)
				_, _ = c.Write(frame)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &queries, func() { _ = ln.Close() }
}

func TestDoTQueryRawQueryAndCertVerification(t *testing.T) {
	cert, pool := makeTestDoTCert(t, []string{"dot.test"}, []net.IP{net.IPv4(127, 0, 0, 1)})
	port, queries, stop := startMockDoTServer(t, cert, map[string][4]byte{
		"hello.example": {203, 0, 113, 42},
	})
	defer stop()

	// 1. Valid DoT query with trusted CA + cache hit records dns_ms=0
	r, err := newInternalDNS(&DNSOptions{Servers: []string{"tls://dot.test:" + strconv.Itoa(port)}})
	if err != nil {
		t.Fatal(err)
	}
	r.disableIPv6 = true
	r.tlsRootCAs = pool
	r.bootstrap = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if host == "dot.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errDNS
	}

	var observed []time.Duration
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ctx = outbound.WithTimingObserver(ctx, func(stage outbound.TimingStage, d time.Duration) {
		if stage == outbound.StageDNS {
			observed = append(observed, d)
		}
	})

	ips, srv, cached, err := r.lookupAnswer(ctx, "hello.example")
	if err != nil {
		t.Fatalf("DoT lookup failed: %v", err)
	}
	if cached || len(ips) != 1 || ips[0].String() != "203.0.113.42" || !strings.HasPrefix(srv, "TLS ") {
		t.Fatalf("unexpected DoT result: ips=%v srv=%q cached=%v", ips, srv, cached)
	}
	// Second lookup hits cache and reports dns_ms == 0
	ips2, _, cached2, err := r.lookupAnswer(ctx, "hello.example")
	if err != nil || !cached2 || len(ips2) != 1 || ips2[0].String() != "203.0.113.42" {
		t.Fatalf("expected cache hit: ips=%v cached=%v err=%v", ips2, cached2, err)
	}
	if len(observed) != 2 || observed[1] != 0 {
		t.Fatalf("expected 2 DNS timing observations with cache hit = 0, got %v", observed)
	}

	// Verify rawQuery (DNS gateway wire path) also works over tls://
	wire, q, err := dnsQuestion("hello.example", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	rawResp, err := r.upstreams[0].rawQuery(ctx, wire, q, binary.BigEndian.Uint16(wire[:2]))
	if err != nil || len(rawResp) < 12 {
		t.Fatalf("DoT rawQuery failed: err=%v len=%d", err, len(rawResp))
	}
	if queries.Load() < 2 {
		t.Fatalf("expected at least 2 DoT queries (lookup + rawQuery), got %d", queries.Load())
	}

	// 2. Strict certificate validation: untrusted CA must fail
	rUntrusted, err := newInternalDNS(&DNSOptions{Servers: []string{"tls://dot.test:" + strconv.Itoa(port)}})
	if err != nil {
		t.Fatal(err)
	}
	rUntrusted.policyOnly = true
	rUntrusted.disableIPv6 = true
	rUntrusted.bootstrap = r.bootstrap
	if _, err := rUntrusted.lookup(ctx, "hello.example"); err == nil {
		t.Fatal("expected DoT with untrusted CA to fail certificate verification")
	}

	// 3. Strict ServerName verification: wrong hostname must fail even with trusted CA
	rWrongHost, err := newInternalDNS(&DNSOptions{Servers: []string{"tls://wrong.test:" + strconv.Itoa(port)}})
	if err != nil {
		t.Fatal(err)
	}
	rWrongHost.policyOnly = true
	rWrongHost.disableIPv6 = true
	rWrongHost.tlsRootCAs = pool
	rWrongHost.bootstrap = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, err := rWrongHost.lookup(ctx, "hello.example"); err == nil {
		t.Fatal("expected DoT with mismatched ServerName to fail verification")
	}
}

func startMockSOCKS5ForDNS(t *testing.T, remap map[string]string) (int, *atomic.Int64, func()) {
	t.Helper()
	var hits atomic.Int64
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var hdr [3]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				var req [4]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 1:
					var ip [4]byte
					if _, err := io.ReadFull(c, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 3:
					var n [1]byte
					if _, err := io.ReadFull(c, n[:]); err != nil {
						return
					}
					b := make([]byte, n[0])
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					host = string(b)
				default:
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(c, portBuf[:]); err != nil {
					return
				}
				port := int(portBuf[0])<<8 | int(portBuf[1])
				hits.Add(1)
				if mapped, ok := remap[host]; ok {
					host = mapped
				}
				dst, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
				if err != nil {
					_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer dst.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				go func() {
					_, _ = io.Copy(dst, c)
					_ = dst.Close()
				}()
				_, _ = io.Copy(c, dst)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &hits, func() { _ = ln.Close() }
}

func TestRespectRulesProxyDirectRejectAndNoSelfLoop(t *testing.T) {
	cert, pool := makeTestDoTCert(t, []string{"dot-upstream.test"}, []net.IP{net.IPv4(127, 0, 0, 1)})
	dotPort, dotQueries, stopDoT := startMockDoTServer(t, cert, map[string][4]byte{
		"app.example.test": {198, 51, 100, 7},
	})
	defer stopDoT()

	socksPort, proxyHits, stopProxy := startMockSOCKS5ForDNS(t, map[string]string{
		"dot-upstream.test": "127.0.0.1",
	})
	defer stopProxy()

	// Case 1: respect_rules=true routes DoT upstream via proxy whose own server is a DOMAIN (proxy-node.test).
	// Resolving proxy-node.test MUST use physical bootstrap without recursing into DoT/proxy.
	cfgJSON := `{
		"inbounds": [{"protocol": "socks5", "listen": "127.0.0.1:0"}],
		"security": {"allow_loopback": true},
		"dns": {
			"servers": ["tls://dot-upstream.test:` + strconv.Itoa(dotPort) + `"],
			"respect_rules": true
		},
		"outbounds": [
			{"name": "up-proxy", "type": "socks5", "server": "proxy-node.test", "port": ` + strconv.Itoa(socksPort) + `}
		],
		"routing": {
			"rules": [
				{"domain": "dot-upstream.test", "outbound": "up-proxy"}
			],
			"final": "up-proxy"
		}
	}`
	cfg, err := DecodeConfig([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())

	var bootstrapProxyCalls atomic.Int64
	cur := srv.current()
	cur.dns.tlsRootCAs = pool
	cur.dns.disableIPv6 = true
	cur.dns.policyOnly = true
	cur.dns.bootstrap = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if !isDNSNoProxy(ctx) {
			t.Errorf("expected dnsNoProxyKey on bootstrap resolution of %q", host)
		}
		if host == "proxy-node.test" {
			bootstrapProxyCalls.Add(1)
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errDNS
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := cur.lookup(ctx, "app.example.test")
	if err != nil {
		t.Fatalf("respect_rules proxy DoT lookup failed: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "198.51.100.7" {
		t.Fatalf("unexpected lookup result: %v", ips)
	}
	if proxyHits.Load() == 0 {
		t.Fatal("expected DoT upstream to dial through proxy outbound when respect_rules=true")
	}
	if bootstrapProxyCalls.Load() == 0 {
		t.Fatal("expected proxy server domain (proxy-node.test) to resolve via direct bootstrap without loop")
	}
	if dotQueries.Load() == 0 {
		t.Fatal("expected DoT mock server to receive query")
	}

	// Case 2: respect_rules=true with rule matching direct uses physical bootstrap + direct dial, NOT proxy.
	proxyHitsBefore := proxyHits.Load()
	cfgDirectJSON := `{
		"inbounds": [{"protocol": "socks5", "listen": "127.0.0.1:0"}],
		"security": {"allow_loopback": true},
		"dns": {
			"servers": ["tls://dot-upstream.test:` + strconv.Itoa(dotPort) + `"],
			"respect_rules": true
		},
		"outbounds": [
			{"name": "up-proxy", "type": "socks5", "server": "proxy-node.test", "port": ` + strconv.Itoa(socksPort) + `}
		],
		"routing": {
			"rules": [
				{"domain": "dot-upstream.test", "action": "direct"}
			],
			"final": "up-proxy"
		}
	}`
	cfgDirect, err := DecodeConfig([]byte(cfgDirectJSON))
	if err != nil {
		t.Fatal(err)
	}
	srvDirect, err := Start(cfgDirect)
	if err != nil {
		t.Fatal(err)
	}
	defer srvDirect.Close(context.Background())

	var bootstrapUpstreamCalls atomic.Int64
	curDirect := srvDirect.current()
	curDirect.dns.tlsRootCAs = pool
	curDirect.dns.disableIPv6 = true
	curDirect.dns.policyOnly = true
	curDirect.dns.bootstrap = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if !isDNSNoProxy(ctx) {
			t.Errorf("expected dnsNoProxyKey on direct DNS bootstrap of %q", host)
		}
		if host == "dot-upstream.test" {
			bootstrapUpstreamCalls.Add(1)
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errDNS
	}
	ips, err = curDirect.lookup(ctx, "app.example.test")
	if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.7" {
		t.Fatalf("respect_rules direct DoT lookup failed: ips=%v err=%v", ips, err)
	}
	if proxyHits.Load() != proxyHitsBefore {
		t.Fatalf("expected direct rule not to touch proxy outbound (before=%d after=%d)", proxyHitsBefore, proxyHits.Load())
	}
	if bootstrapUpstreamCalls.Load() == 0 {
		t.Fatal("expected DoT upstream domain bootstrap via direct path")
	}

	// Case 3: respect_rules=true with rule matching reject fails DNS upstream dial.
	cfgRejectJSON := `{
		"inbounds": [{"protocol": "socks5", "listen": "127.0.0.1:0"}],
		"security": {"allow_loopback": true},
		"dns": {
			"servers": ["tls://dot-upstream.test:` + strconv.Itoa(dotPort) + `"],
			"respect_rules": true
		},
		"routing": {
			"rules": [
				{"domain": "dot-upstream.test", "action": "reject"}
			],
			"final": "direct"
		}
	}`
	cfgReject, err := DecodeConfig([]byte(cfgRejectJSON))
	if err != nil {
		t.Fatal(err)
	}
	srvReject, err := Start(cfgReject)
	if err != nil {
		t.Fatal(err)
	}
	defer srvReject.Close(context.Background())
	curReject := srvReject.current()
	curReject.dns.tlsRootCAs = pool
	curReject.dns.disableIPv6 = true
	curReject.dns.policyOnly = true
	if _, err := curReject.lookup(ctx, "app.example.test"); err == nil {
		t.Fatal("expected respect_rules reject rule to fail DNS query")
	}
}

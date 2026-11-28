package kernel

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestFlowDetailsTimingJSONSerialization(t *testing.T) {
	// Omitted when nil
	empty, err := json.Marshal(FlowDetails{FlowID: "1:1"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(empty, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"dns_ms", "dial_ms", "handshake_ms"} {
		if _, ok := m[k]; ok {
			t.Fatalf("expected %s to be omitted when nil, got %s", k, string(empty))
		}
	}

	// Non-negative zero values are preserved (pointer distinguishes 0 from nil)
	zero := int64(0)
	dial := int64(15)
	hs := int64(28)
	raw, err := json.Marshal(FlowDetails{
		DNSMs:       &zero,
		DialMs:      &dial,
		HandshakeMs: &hs,
	})
	if err != nil {
		t.Fatal(err)
	}
	m = nil
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["dns_ms"] != float64(0) || m["dial_ms"] != float64(15) || m["handshake_ms"] != float64(28) {
		t.Fatalf("unexpected timing JSON: %s", string(raw))
	}
}

func TestFlowTimingDirectDNSAndProxyHandshake(t *testing.T) {
	// Start an echo TCP server on loopback
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	// Start an upstream SOCKS5 server (adds a small handshake delay so handshake_ms >= 0 is exercised)
	upSocksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upSocksLn.Close()
	go func() {
		for {
			c, err := upSocksLn.Accept()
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
				if host == "proxy-target.test" {
					host = "127.0.0.1"
				}
				time.Sleep(10 * time.Millisecond)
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
	upPort := upSocksLn.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	var events []ConnectionEvent
	cfgJSON := `{
		"inbounds": [{"protocol": "socks5", "listen": "127.0.0.1:0"}],
		"security": {"allow_loopback": true},
		"dns": {
			"server": "system",
			"hosts": {"direct-host.test": ["127.0.0.1"]}
		},
		"outbounds": [
			{"name": "up-socks", "type": "socks5", "server": "127.0.0.1", "port": ` + strconv.Itoa(upPort) + `}
		],
		"routing": {
			"rules": [
				{"domain": "proxy-target.test", "outbound": "up-socks"},
				{"domain": "direct-host.test", "action": "direct"}
			],
			"final": "direct"
		}
	}`
	cfg, err := DecodeConfig([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetConnectionSink(func(e ConnectionEvent) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	})
	srv, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())
	socksAddr := srv.Addresses()[0].String()

	socksConnect := func(host string, port int) {
		t.Helper()
		c, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte{5, 1, 0}); err != nil {
			t.Fatal(err)
		}
		var rep [2]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep != [2]byte{5, 0} {
			t.Fatalf("socks method failed: %v %v", rep, err)
		}
		req := []byte{5, 1, 0}
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
			req = append(req, 1)
			a4 := ip.As4()
			req = append(req, a4[:]...)
		} else {
			req = append(req, 3, byte(len(host)))
			req = append(req, host...)
		}
		req = append(req, byte(port>>8), byte(port))
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		var resp [10]byte
		if _, err := io.ReadFull(c, resp[:]); err != nil || resp[1] != 0 {
			t.Fatalf("socks connect failed: %v %v", resp, err)
		}
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		var buf [4]byte
		if _, err := io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "ping" {
			t.Fatalf("echo failed: %q %v", string(buf[:]), err)
		}
	}

	// 1. Direct IP: dial_ms >= 0, dns_ms == nil, handshake_ms == nil
	socksConnect("127.0.0.1", echoPort)
	// 2. Direct domain (local hosts): dns_ms >= 0, dial_ms >= 0, handshake_ms == nil
	socksConnect("direct-host.test", echoPort)
	// 3. Proxy domain (remote DNS + socks5 handshake): dns_ms == nil, dial_ms >= 0, handshake_ms >= 5
	socksConnect("proxy-target.test", echoPort)

	time.Sleep(50 * time.Millisecond)

	_, closed := srv.ClientConnections(20)
	var gotIP, gotDirectHost, gotProxy bool
	for _, c := range closed {
		switch {
		case c.Target == net.JoinHostPort("127.0.0.1", strconv.Itoa(echoPort)):
			gotIP = true
			if c.DialMs == nil || *c.DialMs < 0 {
				t.Fatalf("direct IP expected non-negative dial_ms, got %+v", c.FlowDetails)
			}
			if c.DNSMs != nil {
				t.Fatalf("direct IP expected nil dns_ms, got %d", *c.DNSMs)
			}
			if c.HandshakeMs != nil {
				t.Fatalf("direct IP expected nil handshake_ms, got %d", *c.HandshakeMs)
			}
		case c.Target == net.JoinHostPort("direct-host.test", strconv.Itoa(echoPort)):
			gotDirectHost = true
			if c.DNSMs == nil || *c.DNSMs < 0 {
				t.Fatalf("direct domain expected non-negative dns_ms, got %+v", c.FlowDetails)
			}
			if c.DialMs == nil || *c.DialMs < 0 {
				t.Fatalf("direct domain expected non-negative dial_ms, got %+v", c.FlowDetails)
			}
			if c.HandshakeMs != nil {
				t.Fatalf("direct domain expected nil handshake_ms, got %d", *c.HandshakeMs)
			}
		case c.Target == net.JoinHostPort("proxy-target.test", strconv.Itoa(echoPort)):
			gotProxy = true
			if c.DNSMs != nil {
				t.Fatalf("proxy remote-DNS flow expected nil dns_ms, got %d", *c.DNSMs)
			}
			if c.DialMs == nil || *c.DialMs < 0 {
				t.Fatalf("proxy flow expected non-negative dial_ms, got %+v", c.FlowDetails)
			}
			if c.HandshakeMs == nil || *c.HandshakeMs < 5 {
				t.Fatalf("proxy flow expected handshake_ms >= 5, got %+v", c.FlowDetails)
			}
		}
	}
	if !gotIP || !gotDirectHost || !gotProxy {
		t.Fatalf("missing closed connection samples: ip=%v directHost=%v proxy=%v (total=%d)", gotIP, gotDirectHost, gotProxy, len(closed))
	}

	// Verify logs.connections sink also receives timing fields
	mu.Lock()
	defer mu.Unlock()
	sawProxyEvent := false
	for _, ev := range events {
		if ev.Target == net.JoinHostPort("proxy-target.test", strconv.Itoa(echoPort)) && ev.Ended {
			sawProxyEvent = true
			if ev.DialMs == nil || ev.HandshakeMs == nil || *ev.DialMs < 0 || *ev.HandshakeMs < 5 {
				t.Fatalf("connection sink missing proxy timing: %+v", ev.FlowDetails)
			}
		}
	}
	if !sawProxyEvent {
		t.Fatalf("expected ended connection event for proxy-target.test")
	}
}

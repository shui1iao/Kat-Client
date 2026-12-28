package kernel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/clientegress"
)

func checkDirectEcho(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("echo")); err != nil {
		t.Fatal(err)
	}
	var b [4]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "echo" {
		t.Fatal(b, err)
	}
}

func TestDirectTCPSwitchLifecycle(t *testing.T) {
	target := Address{Host: "127.0.0.1", Port: rcEchoTCP(t)}
	for _, mode := range []string{"final", "rule", "control-only"} {
		t.Run(mode, func(t *testing.T) {
			var sw clientegress.Switch
			var dials, controls atomic.Int32
			egress := &ClientEgress{Active: func() bool { return true }, Bootstrap: sw.Bootstrap,
				Control: func(ctx context.Context, network, addr string, raw syscall.RawConn) error {
					controls.Add(1)
					return sw.Control(ctx, network, addr, raw)
				},
			}
			if mode != "control-only" {
				egress.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					dials.Add(1)
					return sw.DialContext(ctx, network, addr)
				}
			}
			s := startTest(t, Inbound{Protocol: "socks5", Name: "kat-client"}, func(c *Config) {
				c.Routing = &RoutingOptions{Final: "direct"}
				if mode == "rule" {
					c.Routing = &RoutingOptions{Final: "reject", Rules: []RouteRule{{Network: "tcp", Action: "direct"}}}
				}
				c.SetClientEgress(egress)
			})
			c, err := s.dial(t.Context(), target)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if mode == "control-only" {
				if controls.Load() != 1 {
					t.Fatal("lost legacy Control hook")
				}
			} else if dials.Load() != 1 {
				t.Errorf("direct TCP: Control=%d DialContext=%d", controls.Load(), dials.Load())
			}
			sw.FreezeNew()
			checkDirectEcho(t, c)
			if next, err := s.dial(t.Context(), target); err == nil {
				next.Close()
				t.Fatal("fenced dial fell back to ordinary direct")
			}
			if mode != "control-only" {
				sw.Pause()
				if _, err := c.Write([]byte("again")); !errors.Is(err, net.ErrClosed) {
					t.Errorf("switch did not revoke TCP connection: %v", err)
				}
			}
		})
	}
}

func TestDirectTCPSystemDNSOverrides(t *testing.T) {
	target := Address{Host: "echo.invalid", Port: rcEchoTCP(t)}
	for _, mode := range []string{"hosts", "policy"} {
		t.Run(mode, func(t *testing.T) {
			f := newDNSFixture(t, func(w []byte) []byte { return dnsReply(w, []string{"127.0.0.1"}, 60) })
			s := startTest(t, Inbound{Protocol: "socks5"}, func(c *Config) {
				c.DNS = &DNSOptions{Server: "system"}
				if mode == "hosts" {
					c.DNS.Hosts = DNSHosts{"*.invalid": {"127.0.0.1"}}
				} else {
					c.DNS.Rules = []DNSRule{{Match: "domain", Domain: target.Host, Servers: []string{f.address()}}}
				}
			})
			c, err := s.dial(t.Context(), target)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			checkDirectEcho(t, c)
			// Unmatched names still use the original system dialer, not a
			// newly enabled 45-second system cache.
			local, err := s.dial(t.Context(), Address{Host: "localhost", Port: target.Port})
			if err != nil {
				t.Fatal(err)
			}
			local.Close()
			if _, cached := s.dns.cached("localhost"); cached {
				t.Error("unmatched target lost the system fast path")
			}
			if (f.count.Load() > 0) != (mode == "policy") {
				t.Fatalf("unexpected policy server count: %d", f.count.Load())
			}
		})
	}
	t.Run("blocked", func(t *testing.T) {
		s := startTest(t, Inbound{Protocol: "socks5"}, func(c *Config) {
			c.Security = &SecurityOptions{AllowLoopback: false}
			c.DNS = &DNSOptions{Server: "system", Hosts: DNSHosts{target.Host: {"127.0.0.1"}}}
		})
		if c, err := s.dial(t.Context(), target); !errors.Is(err, errBlocked) {
			if c != nil {
				c.Close()
			}
			t.Fatalf("host override bypassed the destination guard: %v", err)
		}
	})
}

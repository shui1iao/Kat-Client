package kernel

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestSystemDNSUnmatchedUnderscore(t *testing.T) {
	for _, mode := range []string{"baseline", "unrelated-hosts", "unrelated-policy", "matched-policy"} {
		t.Run(mode, func(t *testing.T) {
			s := startTest(t, Inbound{Protocol: "socks5"}, func(c *Config) {
				c.DNS = &DNSOptions{Server: "system"}
				switch mode {
				case "unrelated-hosts":
					c.DNS.Hosts = DNSHosts{"other.example": {"127.0.0.1"}}
				case "unrelated-policy", "matched-policy":
					suffix := "example"
					if mode == "matched-policy" {
						suffix = "lan"
					}
					c.DNS.Rules = []DNSRule{{Match: "domain_suffix", Domain: suffix, Servers: []string{"127.0.0.1:5353"}}}
				}
			})
			// Do not depend on a LAN lookup or send a local name to a real resolver.
			for _, name := range []string{"db_node.lan", "DB_node.LAN."} {
				if s.dns.overridesSystemName(name) != (mode == "matched-policy") {
					t.Fatalf("wrong system fast path for %q", name)
				}
			}
			if mode == "matched-policy" {
				conn, err := s.dial(t.Context(), Address{Host: "db_node.lan", Port: 443})
				if conn != nil {
					conn.Close()
				}
				if !errors.Is(err, errDNS) {
					t.Fatalf("matched policy escaped strict validation: %v", err)
				}
			}
		})
	}
}

func TestGroupDirectPreservesResolvedCandidates(t *testing.T) {
	const host = "target.example"
	port := rcEchoTCP(t)
	for _, mode := range []string{"reject", "respect-rules-tcp", "different-group", "proxy", "same-host-carrier"} {
		t.Run(mode, func(t *testing.T) {
			viaProxy := mode == "proxy" || mode == "same-host-carrier"
			attempts := make(chan string, 8)
			proxyPort, targets := startMockSOCKS5Server(t, func(_ string, _ uint16, c net.Conn) { _, _ = io.Copy(c, c) })
			s := startTest(t, Inbound{Protocol: "socks5"}, func(c *Config) {
				c.DNS = &DNSOptions{Server: "system", Hosts: DNSHosts{host: {"127.0.0.2", "127.0.0.1"}}}
				c.Groups = []GroupConfig{{Name: "pick", Type: "select", Members: []string{"direct"}}}
				rule := RouteRule{IPCIDR: "127.0.0.2/32", Action: "reject"}
				if mode == "different-group" {
					rule = RouteRule{IPCIDR: "127.0.0.2/32", Outbound: "other"}
					c.Groups = append(c.Groups, GroupConfig{Name: "other", Type: "select", Members: []string{"direct"}})
					c.DNS.Hosts[host] = []string{"127.0.0.1", "127.0.0.2"}
				}
				if viaProxy {
					server := "127.0.0.1"
					if mode == "same-host-carrier" {
						server = host
					}
					c.Outbounds = []OutboundConfig{{Name: "socks", Type: "socks5", Server: server, Port: proxyPort}}
					c.Groups[0].Members = []string{"socks"}
				}
				c.Routing = &RoutingOptions{Rules: []RouteRule{rule}, Final: "pick"}
				c.SetClientEgress(&ClientEgress{Active: func() bool { return true }, Bootstrap: net.DefaultResolver.LookupNetIP, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					ip, _, _ := net.SplitHostPort(addr)
					attempts <- ip
					if mode == "different-group" || ip != "127.0.0.1" {
						return nil, errors.New("disallowed address reached the dialer")
					}
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				}})
			})
			dst := Address{Host: host, Port: port}
			var conn net.Conn
			var err error
			if mode == "respect-rules-tcp" {
				conn, err = s.respectRulesDial(t.Context(), "tcp", dst.String())
			} else {
				conn, err = s.dial(t.Context(), dst)
			}
			if mode == "different-group" {
				if conn != nil {
					conn.Close()
				}
				if err == nil || len(attempts) != 1 || <-attempts != "127.0.0.1" {
					t.Fatal("failed eligible address must not fall back to a different group's IP")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			checkDirectEcho(t, conn)
			if viaProxy {
				if remote := targets(); len(remote) != 1 || remote[0] != dst.String() {
					t.Fatalf("remote target changed: %v", remote)
				}
			}
			if mode == "same-host-carrier" {
				// The carrier should still see its own unfiltered bootstrap
				// result, then fall back to the working proxy listener.
				if len(attempts) != 2 || <-attempts != "127.0.0.2" {
					t.Fatal("target selection leaked into proxy carrier resolution")
				}
			}
			if len(attempts) != 1 {
				t.Fatalf("unexpected dial count: %d", len(attempts))
			}
			if got := <-attempts; got != "127.0.0.1" {
				t.Fatalf("group dialed %s before approved address", got)
			}
		})
	}
}

func TestProxyDNSMixedAddress(t *testing.T) {
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		t.Run(typ.String(), func(t *testing.T) {
			question := buildDNSQuery(t, 17, "mixed.example", typ)
			q, _ := dnsRequest(question)
			good := dnsReply(question, []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}, 60)
			m, ok := proxyDNSReply(good, q.ID, q.Questions[0])
			if !ok || len(m.Answers) != 2 {
				t.Fatal("valid answer refused")
			}
			m.Answers[1].Header.Name = dnsmessage.MustNewName("unrelated.example.")
			mixed, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := proxyDNSReply(mixed, q.ID, q.Questions[0]); ok {
				t.Error("unrelated address escaped in proxy DNS wire reply")
			}
		})
	}
}

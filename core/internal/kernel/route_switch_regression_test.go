package kernel

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReviewSameNameModeChange(t *testing.T) {
	s := c50Server(t, &c49DNSRecords{}, func(c *Config) {
		c.Outbounds = []OutboundConfig{{Name: "G", Type: "socks5", Server: "127.0.0.1", Port: 1080}}
		c.Routing = &RoutingOptions{Final: "G"}
	})
	dst := Address{"192.0.2.7", 443}
	old := switchTestFlow(t, s, t.Context(), dst)
	old.chain = []string{"G"}
	cfg := func(final string) Config {
		n := socksCfg("127.0.0.1:0")
		n.Groups = []GroupConfig{{Name: "G", Type: "select", Members: []string{"direct"}}, {Name: "B", Type: "select", Members: []string{"direct"}}}
		n.Routing = &RoutingOptions{Final: final}
		return n
	}
	if _, err := s.ApplyConfig(cfg("G")); err != nil {
		t.Fatal(err)
	}
	current := switchTestFlow(t, s.current(), t.Context(), dst)
	current.chain = []string{"G", "direct"}
	cap := s.ClientCaptureRouteSwitch()
	res, err := s.ApplyConfig(cfg("B"))
	if err != nil {
		t.Fatal(err)
	}
	fresh := switchTestFlow(t, s.current(), t.Context(), dst)
	n := cap.CloseChanged(res.Generation)
	t.Logf("closed=%d oldNode=%v currentGroup=%v fresh=%v", n, old.killed.Load(), current.killed.Load(), fresh.killed.Load())
	if old.killed.Load() || !current.killed.Load() || fresh.killed.Load() {
		t.Error("mode change targets do not match previous policy identities")
	}
}
func TestReviewSharedHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.txt")
	put := func(s string) {
		if e := os.WriteFile(path, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	put("IP-CIDR,192.0.2.1/32\n")
	conf := func(c *Config) {
		c.RuleSets = []RuleSetConfig{{Name: "local", Format: "classical", Path: path}}
		c.Routing = &RoutingOptions{Rules: []RouteRule{{RuleSet: "local", Action: "reject"}}, Final: "direct"}
	}
	s, u := switchTUNSource(t, conf)
	pc := newRecordUDPPacketConn()
	s.rt.nodes["direct"] = recordUDPOutbound{Outbound: s.rt.nodes["direct"], pc: pc}
	send := func(host string) { u.send(u.a.ctx, packet{Address{host, 4444}, []byte("x")}, time.Second) }
	a, b := "203.0.113.60", "203.0.113.61"
	send(a)
	send(b)
	if len(pc.snapshot()) != 2 {
		t.Fatal("fixture", pc.snapshot())
	}
	put("IP-CIDR,203.0.113.60/32\n")
	if err := s.RefreshResourceWithReader(t.Context(), "rule_set", "local", func(p string, _ int64) ([]byte, error) { return os.ReadFile(p) }, s.GenerationID()); err != nil {
		t.Fatal(err)
	}
	send(a)
	if len(pc.snapshot()) != 2 {
		t.Fatal("initial refresh not effective")
	}
	send(b)
	t.Log("after local refresh", pc.snapshot())
	next := socksCfg("127.0.0.1:0")
	conf(&next)
	if _, e := s.ApplyConfig(next); e != nil {
		t.Fatal(e)
	}
	g := s.current()
	p2 := newRecordUDPPacketConn()
	g.rt.nodes["direct"] = recordUDPOutbound{Outbound: g.rt.nodes["direct"], pc: p2}
	send(a)
	send(b)
	t.Log("after config reload", pc.snapshot(), p2.snapshot())
	if len(pc.snapshot()) != 4 || len(p2.snapshot()) != 0 || pc.snapshot()[3] != b+":4444" {
		t.Error("previously rejected A was sent again or unrelated B changed")
	}
}

func TestReviewSniffGeneration(t *testing.T) {
	s, u := switchTUNSource(t, func(c *Config) {
		c.Routing = &RoutingOptions{Rules: []RouteRule{{DstPort: "443", Action: "reject"}}, Final: "direct"}
	})
	pc := newRecordUDPPacketConn()
	s.rt.nodes["direct"] = recordUDPOutbound{Outbound: s.rt.nodes["direct"], pc: pc}
	u.a.tunSend = u.send
	u.a.ctx = withInboundMeta(u.a.ctx, &Inbound{Name: "tun", Protocol: "tun", Sniff: s.cfg.Inbounds[0].Sniff}, nil, nil)
	oldSn := u.a.newUDPSniffer()
	if oldSn != nil {
		t.Fatal("fixture sniff should start off")
	}
	u.send(u.a.ctx, packet{Address{"203.0.113.60", 4444}, []byte("x")}, time.Second)
	if len(pc.snapshot()) != 1 {
		t.Fatal("fixture")
	}
	next := socksCfg("127.0.0.1:0")
	next.Inbounds[0].Name = "kat-client"
	next.Inbounds[0].Sniff = &SniffOptions{Enabled: true, UDPPorts: "443"}
	next.Routing = &RoutingOptions{Rules: []RouteRule{{RouteRuleExt: RouteRuleExt{Protocol: "quic"}, Action: "reject"}}, Final: "direct"}
	if _, err := s.ApplyConfig(next); err != nil {
		t.Fatal(err)
	}
	g := s.current()
	p2 := newRecordUDPPacketConn()
	g.rt.nodes["direct"] = recordUDPOutbound{Outbound: g.rt.nodes["direct"], pc: p2}
	dest := Address{"203.0.113.77", 443}
	fresh := m2State(t, g)
	fresh.a.tunSend = fresh.send
	fresh.a.ctx = withInboundMeta(fresh.a.ctx, &Inbound{Name: "tun", Protocol: "tun", Sniff: g.cfg.Inbounds[0].Sniff}, nil, nil)
	sn := fresh.a.newUDPSniffer()
	if sn == nil {
		t.Fatal("fixture sniff should be on")
	}
	defer sn.close()
	packetFor := func() packet { return packet{dest, buildQUICInitialRawSNI(t, "test.example")} }
	before := s.counters.Dropped.Load()
	sn.packet(fresh.a, packetFor(), time.Second)
	if len(p2.snapshot()) != 0 || s.counters.Dropped.Load() != before+1 {
		t.Fatal("fresh handler control did not reject")
	}
	u.a.sendOwned(u.a.ctx, packetFor(), time.Second)
	t.Log("fresh handler rejected; writes from existing source", p2.snapshot())
	if len(p2.snapshot()) != 0 {
		t.Error("same current policy inconsistent between old and fresh handlers")
	}
}

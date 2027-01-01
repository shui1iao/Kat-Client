package kernel

import (
	"context"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/route"
)

func TestRouteSwitchSOCKSUDPOnlyCapturedUnambiguousFlows(t *testing.T) {
	change, keep := rcEchoUDP(t), rcEchoUDP(t)
	configure := func(c *Config) {
		c.Limits.UDPIdle = Duration(30 * time.Second)
		c.Groups = []GroupConfig{{Name: "G", Type: "select", Members: []string{"direct"}}}
		c.Routing = &RoutingOptions{Final: "G"}
	}
	s := c50Server(t, &c49DNSRecords{}, configure)
	open := func() outbound.PacketConn {
		t.Helper()
		pc, err := socksClient(t, s).ListenPacket(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		return pc
	}
	echo := func(pc outbound.PacketConn, port uint16) {
		t.Helper()
		to := outbound.Addr{Host: "127.0.0.1", Port: port}
		if _, err := pc.WriteTo([]byte("x"), to); err != nil {
			t.Fatal(err)
		}
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [8]byte
		if n, _, err := pc.ReadFrom(b[:]); n != 1 || err != nil || b[0] != 'x' {
			t.Fatal("unrelated association lost", err)
		}
	}
	old, stable, mixed, racing := open(), open(), open(), open()
	echo(old, change)
	echo(stable, keep)
	echo(mixed, keep)
	echo(mixed, change) // last chain/target is not proof for the entire flow
	echo(racing, change)
	waitFor(t, func() bool { return len(s.ClientCaptureRouteSwitch().flows) == 3 })
	capture := s.ClientCaptureRouteSwitch()
	late := open()
	echo(late, change)
	next := socksCfg("127.0.0.1:0")
	configure(&next)
	next.Routing.Rules = []RouteRule{{DstPort: strconv.Itoa(int(change)), Action: "direct"}}
	res, err := s.ApplyConfig(next)
	if err != nil {
		t.Fatal(err)
	}
	echo(racing, keep) // association became shared during the transaction
	fresh := open()
	echo(fresh, change)
	if n := capture.CloseChanged(res.Generation); n != 1 || capture.CloseChanged(res.Generation) != 0 {
		t.Fatal("expected exactly one cancellation", n)
	}
	waitFor(t, func() bool { return s.Stats().UDP == 5 && len(s.ClientGroupConnectionIDs([]string{"G"})) == 4 })
	echo(stable, keep)
	echo(mixed, keep)
	echo(racing, keep)
	echo(late, change)
	echo(fresh, change)
}

func TestRouteSwitchTUNUDPSharedMapping(t *testing.T) {
	old := lookupTUNApplication
	defer func() { lookupTUNApplication = old }()
	lookupTUNApplication = func(context.Context, procattr.Query) procattr.Identity {
		return procattr.Identity{Status: "known", PID: 11, Stamp: 22, Name: "app.exe"}
	}
	s := c50Server(t, &c49DNSRecords{}, func(c *Config) {
		c.Routing = &RoutingOptions{Rules: []RouteRule{{DstPort: "4444", Action: "direct"}}, Final: "direct"}
	})
	if !s.tryRef() { // m2State bypasses the ingress generation lease
		t.Fatal("missing generation")
	}
	t.Cleanup(s.unref)
	var pcs []*m2Packet
	s.rt.nodes["direct"] = m2Outbound{Outbound: s.rt.nodes["direct"], pcs: &pcs}
	u := m2State(t, s)
	for _, target := range []Address{{"203.0.113.60", 4444}, {"203.0.113.61", 4444}, {"203.0.113.60", 4445}} {
		u.send(u.a.ctx, packet{target, []byte("x")}, time.Second)
	}
	if len(pcs) != 2 {
		t.Fatal("expected two mappings", len(pcs))
	}
	capture := s.ClientCaptureRouteSwitch()
	next := socksCfg("127.0.0.1:0")
	next.Routing = &RoutingOptions{Final: "reject"}
	res, err := s.ApplyConfig(next)
	if err != nil {
		t.Fatal(err)
	}
	if capture.CloseChanged(res.Generation) != 1 {
		t.Fatal("only a single-target mapping may close")
	}
	waitFor(t, func() bool { return pcs[1].closes.Load() == 1 })
	if pcs[0].closes.Load() != 0 {
		t.Fatal("shared mapping lost")
	}
}

func TestRouteSwitchRouterEvidence(t *testing.T) {
	s := c50Server(t, &c49DNSRecords{}, func(c *Config) {
		c.Groups = []GroupConfig{{Name: "G", Type: "select", Members: []string{"direct"}}}
		c.Routing = &RoutingOptions{Final: "G"}
	})
	capture := func(target Address, sniff *sniffResult) capturedSwitchFlow {
		t.Helper()
		var input switchRoute
		ctx := withSniff(t.Context(), sniff)
		_, _, err := s.decide(ctx, "tcp", target, netip.MustParseAddr("192.0.2.24"), &input)
		m := input.meta
		if err != nil || input.head != "G" || m.ProcessLookup != nil || m.ProcessSkipped != nil || m.ProcessCause != nil || m.SkipUnavailableProcess {
			t.Fatal("capture kept callbacks or lost the policy", err)
		}
		return capturedSwitchFlow{input: &input}
	}
	sniffed := capture(Address{"203.0.113.9", 443}, &sniffResult{host: "site.example", proto: "tls", override: true})
	direct := capture(Address{"direct.example", 443}, nil)
	unknownIP := capture(Address{"remote.example", 443}, nil)
	unknownProcess := capture(Address{"192.0.2.1", 443}, nil)
	next := socksCfg("127.0.0.1:0")
	next.Routing = &RoutingOptions{Rules: []RouteRule{
		{RouteRuleExt: RouteRuleExt{And: []route.Rule{{Protocol: "tls"}, {SrcIPCIDR: "192.0.2.24/32"}, {Domain: "site.example"}}}, Action: "reject"},
		{Domain: "direct.example", Action: "direct"},
		{IPCIDR: "203.0.113.0/24", Action: "direct"},
		{RouteRuleExt: RouteRuleExt{ProcessName: "keep.exe"}, Action: "direct"},
	}, Final: "reject"}
	if _, err := s.ApplyConfig(next); err != nil {
		t.Fatal(err)
	}
	g := s.current()
	if sniffed.headIn(g) != "reject" || direct.headIn(g) != "direct" {
		t.Fatal("lost sniff, source or already-decided direct route")
	}
	unknownIP.process = "keep.exe"
	if unknownIP.headIn(g) != "" || unknownProcess.headIn(g) != "" {
		t.Fatal("guessed a route requiring DNS or process evidence")
	}
	unknownProcess.process = "keep.exe"
	if unknownProcess.headIn(g) != "direct" {
		t.Fatal("did not honor known process evidence")
	}
}

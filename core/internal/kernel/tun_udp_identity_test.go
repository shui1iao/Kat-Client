package kernel

import (
	"context"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
	"github.com/shui1iao/Kat/internal/procattr"
)

func TestTUNUDPReplyAdmissionWaitsForOwner(t *testing.T) {
	app := procattr.Identity{Status: "known", PID: 1, Stamp: 2}
	for _, proof := range []procattr.Identity{app, {Status: "ambiguous"}} {
		u := &tunUDPState{owner: app}
		v := &tunNATSession{u: u, pc: m2PC(false)}
		u.sessions = map[tunNATKey]*tunNATSession{v.key: v}
		started, admitted := make(chan struct{}), make(chan bool, 1)
		u.checkOwner(func() procattr.Identity {
			if u.mu.TryLock() {
				u.mu.Unlock()
				t.Error("reply admission was not fenced during the proof")
			}
			go func() {
				close(started)
				admitted <- v.replyCurrent()
			}()
			<-started
			return proof
		})
		if <-admitted != (proof == app) {
			t.Error("reply admission did not follow the final proof", proof)
		}
		v.close()
	}
}

func TestTUNUDPActiveOwnerOneProofPerPacket(t *testing.T) {
	old := lookupTUNApplication
	defer func() { lookupTUNApplication = old }()
	var records c49DNSRecords
	s := c50Server(t, &records, func(c *Config) {
		c.Routing = &RoutingOptions{Rules: []RouteRule{
			{RouteRuleExt: RouteRuleExt{ProcessName: "blocked.exe"}, Action: "reject"},
			{DstPort: "4445", Action: "direct"},
		}, Final: "direct"}
	})
	var pcs []*m2Packet
	s.rt.nodes["direct"] = m2Outbound{Outbound: s.rt.nodes["direct"], pcs: &pcs}
	u := m2State(t, s)
	app := procattr.Identity{Status: "known", Name: "app.exe", PID: 20, Stamp: 30}
	blocked := procattr.Identity{Status: "known", Name: "blocked.exe", PID: 21, Stamp: 31}
	recycled := app
	recycled.Stamp++
	before := flowstats.Snapshot()
	send := func(port uint16, active, result procattr.Identity) {
		t.Helper()
		if runtime.GOOS != "windows" {
			active = procattr.Identity{}
		}
		calls := 0
		var query procattr.Query
		lookupTUNApplication = func(_ context.Context, q procattr.Query) procattr.Identity {
			calls++
			query = q
			return result
		}
		dst := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.60"), port)
		u.send(u.a.ctx, packet{target: Address{dst.Addr().String(), port}, payload: []byte("x")}, time.Second)
		var gate *procattr.UDPRefreshGate
		if active.Status == "known" {
			gate = &u.refresh
		}
		if calls != 1 || query.Network != "udp" || query.Source != u.t.Source || query.Destination != dst || query.Target != dst || query.ActiveUDP != active.UDPContinuity() || query.Refresh != gate || u.owner != result {
			t.Fatal("owner, rules and display did not share the datagram proof", calls, query, u.owner)
		}
	}
	none := procattr.Identity{}
	send(4444, none, app)
	send(4444, app, app) // a fully recovered proof has no identity boundary
	if len(pcs) != 1 || pcs[0].closes.Load() != 0 {
		t.Fatal("verified owner rebuilt direct mapping")
	}
	send(4445, app, app)
	send(4444, app, blocked) // process rule must see the new proof, not the previous token
	if len(pcs) != 2 {
		t.Fatal("different policy not isolated or new owner bypassed reject", len(pcs))
	}
	for _, pc := range pcs {
		if pc.closes.Load() != 1 || pc.readers.Load() != 0 {
			t.Fatal("mapping survived an owner change")
		}
	}
	send(4444, none, blocked) // rejected owner has no mapping to recover
	send(4444, none, app)
	send(4444, app, recycled)
	send(4444, recycled, procattr.Identity{Status: "unknown"})
	send(4444, none, recycled)
	after := flowstats.Snapshot()
	if len(pcs) != 6 || after.MappingOpen-before.MappingOpen != 6 || after.OwnerChange-before.OwnerChange != 5 || after.OwnerRetire-before.OwnerRetire != 5 {
		t.Fatalf("mapping opens/owner flips/actual retirements: %d/%d/%d, sockets=%d", after.MappingOpen-before.MappingOpen, after.OwnerChange-before.OwnerChange, after.OwnerRetire-before.OwnerRetire, len(pcs))
	}
}

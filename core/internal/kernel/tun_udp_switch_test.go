package kernel

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/tunstack"
)

func switchTUNSource(t *testing.T, edit func(*Config)) (*Server, *tunUDPState) {
	t.Helper()
	old := lookupTUNApplication
	lookupTUNApplication = func(context.Context, procattr.Query) procattr.Identity {
		return procattr.Identity{Status: "known", PID: 11, Stamp: 22, Name: "game.exe"}
	}
	t.Cleanup(func() { lookupTUNApplication = old })
	s := c50Server(t, &c49DNSRecords{}, edit)
	if !s.tryRef() { // stand in for TUNIngress.begin's source lease
		t.Fatal("no source generation")
	}
	t.Cleanup(s.unref)
	return s, m2State(t, s)
}

func TestTUNUDPReopenOnCurrentGenerationKeepsOtherMappings(t *testing.T) {
	s, u := switchTUNSource(t, func(c *Config) {
		c.Groups = []GroupConfig{{Name: "G", Type: "select", Members: []string{"direct"}}}
		c.Routing = &RoutingOptions{Rules: []RouteRule{{DstPort: "4444", Outbound: "G"}}, Final: "direct"}
	})
	var group, original, replacement []*m2Packet
	s.rt.nodes["G"] = m2Outbound{Outbound: s.rt.nodes["G"], pcs: &group}
	s.rt.nodes["direct"] = m2Outbound{Outbound: s.rt.nodes["direct"], pcs: &original}
	send := func(port uint16) {
		u.send(u.a.ctx, packet{Address{"203.0.113.60", port}, []byte("x")}, time.Second)
	}
	mapping := func(port uint16) *tunNATSession {
		t.Helper()
		u.mu.Lock()
		defer u.mu.Unlock()
		v := u.visits[tunUDPTarget{target: Address{"203.0.113.60", port}}].v
		if v == nil || v.closed.Load() {
			t.Fatalf("no live mapping for %d", port)
		}
		return v
	}
	send(4444)
	send(4445)
	keep := mapping(4445)
	capture := s.ClientCaptureRouteSwitch()
	next := socksCfg("127.0.0.1:0")
	next.Routing = &RoutingOptions{Final: "direct"}
	r, err := s.ApplyConfig(next)
	if err != nil {
		t.Fatal(err)
	}
	g := s.current()
	g.rt.nodes["direct"] = m2Outbound{Outbound: g.rt.nodes["direct"], pcs: &replacement}
	if len(group) != 1 || capture.CloseChanged(r.Generation) != 1 {
		t.Fatal("expected only G to close")
	}
	// Do not wait for the asynchronous Close callback before the next send.
	send(4444)
	fresh := mapping(4444)
	if fresh.f.s != g || fresh == keep || fresh.key != keep.key || len(replacement) != 1 || len(group) != 1 {
		t.Fatal("replacement reused old policy/socket or did not collide with old direct key")
	}
	waitFor(t, func() bool { return group[0].closes.Load() == 1 })
	send(4445)
	send(4446)
	if mapping(4445) != keep || keep.f.up.Load() != 2 || mapping(4446) != fresh || fresh.f.up.Load() != 2 {
		t.Fatal("old traffic migrated or fresh EIM was split by destination")
	}

	// A publication without CloseChanged (e.g. close_on_switch=false) keeps
	// both old mappings but grants no old policy to new destinations.
	next = socksCfg("127.0.0.1:0")
	next.Routing = &RoutingOptions{Final: "reject"}
	if _, err := s.ApplyConfig(next); err != nil {
		t.Fatal(err)
	}
	send(4444)
	send(4445)
	dropped := s.counters.Dropped.Load()
	send(4447)
	if g.refs.Load() <= 0 || g.clientLife.Err() != nil || fresh.f.up.Load() != 3 || keep.f.up.Load() != 3 || s.counters.Dropped.Load() != dropped+1 {
		t.Fatal("lost a retained generation, or bypassed the new reject rule")
	}
	// Owner revocation and source cleanup must cover both colliding keys.
	u.identity(procattr.Identity{Status: "unknown"})
	if g.refs.Load() != 0 || g.clientLife.Err() == nil || replacement[0].closes.Load() != 1 || len(original) != 1 || original[0].closes.Load() != 1 || s.udpSlots.inUse() != 0 {
		t.Fatal("retained mappings, generation references or slots leaked")
	}
}

// Stall the first post-write snapshot, not the pre-registration one. A
// successful unsolicited reply must be able to publish its newer details.
type switchSnapshotPC struct {
	*tunMeterPacket
	calls           atomic.Int32
	started, resume chan struct{}
}

func (p *switchSnapshotPC) LocalEndpoints() []string {
	if p.calls.Add(1) == 2 {
		close(p.started)
		<-p.resume
	}
	return nil
}

type switchReplyGate struct {
	net.Conn
	started, resume chan struct{}
}

func (c *switchReplyGate) WriteFromGuarded(b []byte, _ netip.AddrPort, guard tunstack.ReplyGuard) (int, error) {
	close(c.started)
	<-c.resume
	if !guard.BeginWrite() {
		return 0, net.ErrClosed
	}
	guard.EndWrite()
	return len(b), nil
}

func TestTUNUDPUnvisitedReplyFencesSwitchBeforeDelivery(t *testing.T) {
	s, u := switchTUNSource(t, nil)
	device := &switchReplyGate{u.c, make(chan struct{}), make(chan struct{})}
	u.c = device
	pc := &switchSnapshotPC{tunMeterPacket: &tunMeterPacket{newRecordUDPPacketConn(), make(chan packet, 1)}, started: make(chan struct{}), resume: make(chan struct{})}
	s.rt.nodes["direct"] = tunMeterOutbound{s.rt.nodes["direct"], pc}
	done := make(chan struct{})
	go func() {
		defer close(done)
		u.send(u.a.ctx, packet{Address{"203.0.113.60", 4444}, []byte("x")}, time.Second)
	}()
	resumeReply := sync.OnceFunc(func() { close(device.resume) })
	resumeSnapshot := sync.OnceFunc(func() { close(pc.resume) })
	defer func() {
		resumeReply()
		resumeSnapshot()
		<-done
	}()
	select {
	case <-pc.started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing first write snapshot")
	}
	capture := s.ClientCaptureRouteSwitch()
	if capture == nil || len(capture.flows) != 1 {
		t.Fatal("single-target flow not captured")
	}
	f := capture.flows[0].f
	next := socksCfg("127.0.0.1:0")
	next.Routing = &RoutingOptions{Final: "reject"}
	r, err := s.ApplyConfig(next)
	if err != nil {
		t.Fatal(err)
	}
	peer := Address{"203.0.113.61", 4455}
	pc.replies <- packet{peer, []byte("eif")}
	select {
	case <-device.started:
	case <-time.After(3 * time.Second):
		t.Fatal("EIF did not reach the device")
	}
	if a := f.info(time.Now()).FlowDetails.UDPAssociation; a == nil || a.Shared || f.down.Load() != 0 {
		t.Fatal("expected a pending reply and still-unshared display snapshot")
	}
	if capture.CloseChanged(r.Generation) != 0 || f.killed.Load() {
		t.Fatal("pending unsolicited reply did not fence switch revalidation")
	}
	resumeReply()
	updated := func() bool {
		a := f.info(time.Now()).FlowDetails.UDPAssociation
		return a != nil && a.Shared && a.UnmatchedPeer && a.ReplyPeer == peer.String()
	}
	waitFor(t, updated)
	resumeSnapshot()
	<-done
	if !updated() || f.down.Load() != 3 || f.up.Load() != 1 || f.info(time.Now()).Target != "udp-association" {
		t.Fatal("late snapshot replaced shared reply or changed payload accounting")
	}
}

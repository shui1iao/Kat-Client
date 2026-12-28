package kernel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/tunplatform"
	"github.com/shui1iao/Kat/internal/tunstack"
)

func TestTUNUDPUnknownMappingOwnerFence(t *testing.T) {
	for _, tc := range []struct {
		name string
		port uint16
	}{{"ordinary", 4444}, {"dns", 53}} {
		t.Run(tc.name, func(t *testing.T) {
			old := lookupTUNApplication
			defer func() { lookupTUNApplication = old }()
			s := c50Server(t, nil, nil)
			var pcs []*m2Packet
			s.rt.nodes["direct"] = m2Outbound{Outbound: s.rt.nodes["direct"], pcs: &pcs}
			u := m2State(t, s)
			lookupTUNApplication = func(context.Context, procattr.Query) procattr.Identity {
				return procattr.Identity{Status: "unknown"}
			}
			p := packet{Address{"203.0.113.60", 4444}, []byte("x")}
			u.send(u.a.ctx, p, time.Second)
			if len(pcs) != 1 {
				t.Fatal("missing initial mapping")
			}
			next := procattr.Identity{Status: "known", PID: 12, Stamp: 34}
			calls := 0
			lookupTUNApplication = func(_ context.Context, q procattr.Query) procattr.Identity {
				calls++
				if q.Destination.Port() != tc.port || q.Refresh != nil || q.ActiveUDP != (procattr.UDPContinuity{}) {
					t.Error("unexpected proof", q)
				}
				if u.mu.TryLock() {
					u.mu.Unlock()
					t.Error("old mapping could admit a reply during lookup")
				}
				return next
			}
			p.target.Port = tc.port // malformed DNS still crosses the owner boundary before parsing
			u.send(u.a.ctx, p, time.Second)
			if calls != 1 || u.owner != next || pcs[0].closes.Load() != 1 || pcs[0].readers.Load() != 0 {
				t.Fatalf("calls=%d owner=%v old closes=%d", calls, u.owner, pcs[0].closes.Load())
			}
		})
	}
}

type udpFenceDevice struct {
	*c50Device
	probes   atomic.Int32
	ringFull bool
}

func (d *udpFenceDevice) TryWritePackets(pkts [][]byte, _ bool) (int, error) {
	if d.probes.Add(1) == 1 && d.ringFull {
		return 0, &tunplatform.WintunRingFullError{Cause: 111}
	}
	return 1, d.WritePacket(pkts[0])
}

type udpFenceIngress struct {
	*c50Callbacks
	source chan net.Conn
}

func (h udpFenceIngress) HandleUDP(ctx context.Context, _ tunstack.Flow, c net.Conn) error {
	h.source <- c
	<-ctx.Done()
	return ctx.Err()
}

// A real sourceConn hits ring-full. Start a mandatory lookup after EndWrite,
// in the runtime's current-source check for the retry. It must not commit or
// wait for the proof while holding the runtime-wide device writer.
func TestTUNUDPRecheckAtDeviceRetry(t *testing.T) {
	testTUNUDPProofAtWrite(t, true, true, false)
}

func TestTUNUDPProofBetweenReplyFragments(t *testing.T) {
	for _, tc := range []struct {
		name          string
		changed, ipv6 bool
	}{{"same", false, false}, {"same6", false, true}, {"recycled", true, false}} {
		t.Run(tc.name, func(t *testing.T) { testTUNUDPProofAtWrite(t, false, tc.changed, tc.ipv6) })
	}
}

func testTUNUDPProofAtWrite(t *testing.T, ringFull, changed, ipv6 bool) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := &udpFenceDevice{ringFull: ringFull, c50Device: newC50Device(ctx, cancel)}
	in := udpFenceIngress{source: make(chan net.Conn, 1)}
	u := &tunUDPState{a: &udpAssociation{server: &Server{}, ctx: ctx}, owner: procattr.Identity{Status: "known", PID: 1, Stamp: 2}}
	v := &tunNATSession{u: u, pc: m2PC(false)}
	u.sessions = map[tunNATKey]*tunNATSession{v.key: v}
	started, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var checking atomic.Bool
	proof := u.owner
	if changed {
		proof.Stamp++
	}
	admitting := func() bool {
		if d.probes.Load() == 1 && checking.CompareAndSwap(false, true) {
			go func() {
				defer close(done)
				u.checkOwner(func() procattr.Identity {
					close(started)
					<-resume
					return proof
				})
			}()
			<-started
		}
		return true
	}
	r, err := tunstack.StartReady(ctx, tunstack.Config{Device: d, Ingress: in, Admitting: admitting, Epoch: func() uint64 { return 1 }})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(t.Context())
	peer := netip.MustParseAddrPort("203.0.113.5:5005")
	if ipv6 {
		peer = netip.MustParseAddrPort("[2001:db8::5]:5005")
	}
	c := (&c50Peer{dev: d.c50Device}).udp(t, 41444, peer)
	defer c.Close()
	if _, err := c.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	select {
	case u.c = <-in.source:
	case <-time.After(time.Second):
		t.Fatal("missing runtime source")
	}
	payload := bytes.Repeat([]byte("fragmented"), 350)
	if ringFull {
		payload = []byte("old reply")
	}
	result := make(chan error, 1)
	go func() { result <- u.output(payload, peer, v) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		close(resume)
		t.Fatal("owner check did not start")
	}
	// The mapping is fenced, but a different writer must still get through.
	other := make(chan error, 1)
	go func() { other <- u.output([]byte("other"), peer, nil) }()
	select {
	case err := <-other:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Second):
		t.Error("device writer blocked by owner lookup")
	}
	if d.probes.Load() != 2 {
		t.Errorf("probes during lookup=%d", d.probes.Load())
	}
	close(resume)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("owner check did not finish")
	}
	select {
	case err = <-result:
	case <-time.After(time.Second):
		t.Fatal("reply blocked after proof")
	}
	if len(c.in) == 0 {
		t.Fatal("missing independent reply")
	}
	if got := <-c.in; string(got.data) != "other" {
		t.Fatalf("unfenced reply: %s", got.src)
	}
	if changed {
		if !errors.Is(err, net.ErrClosed) || d.probes.Load() != 2 || len(c.in) != 0 {
			t.Fatalf("retired mapping submitted reply: probes=%d err=%v", d.probes.Load(), err)
		}
		return
	}
	frames, e := tunstack.UDPReply(peer, c.local, payload, 1)
	if e != nil || err != nil || int(d.probes.Load()) != 1+len(frames) || len(c.in) != 1 {
		t.Fatalf("reply missing or repeated fragment: probes=%d got=%d err=%v", d.probes.Load(), len(c.in), err)
	}
	if got := <-c.in; got.src != peer || !bytes.Equal(got.data, payload) {
		t.Fatalf("incorrect reassembly: src=%v bytes=%d", got.src, len(got.data))
	}
}

func TestTUNUDPTableContentionBetweenFragments(t *testing.T) {
	u := &tunUDPState{}
	v := &tunNATSession{u: u}
	if !v.BeginWrite() {
		t.Fatal("first fragment refused")
	}
	v.EndWrite()
	u.mu.Lock() // another mapping is being registered, not an owner proof
	defer u.mu.Unlock()
	if !v.BeginWrite() {
		t.Fatal("ordinary table contention dropped second fragment")
	}
	v.EndWrite()
}

type udpDeadlinePC struct {
	*m2Packet
	deadline time.Time
}

func (p *udpDeadlinePC) SetReadDeadline(d time.Time) error { p.deadline = d; return nil }
func (p *udpDeadlinePC) ReadFrom([]byte) (int, outbound.Addr, error) {
	return 0, outbound.Addr{}, net.ErrClosed
}

func TestTUNUDPMonotonicReadDeadline(t *testing.T) {
	s := &Server{core: &core{}}
	s.cfg.Limits.UDPIdle = Duration(time.Minute)
	pc := &udpDeadlinePC{m2Packet: m2PC(false)}
	v := &tunNATSession{u: &tunUDPState{a: &udpAssociation{server: s, ctx: t.Context()}}, pc: pc}
	v.touch()
	v.close()
	v.read()
	// Round(0) strips only the monotonic reading. A wall-only deadline can
	// extend by an hour on rollback before it reaches SetReadDeadline.
	if pc.deadline == pc.deadline.Round(0) || time.Until(pc.deadline) > time.Minute {
		t.Fatalf("not a monotonic idle deadline: %v", pc.deadline)
	}
}

func TestTUNUDPInPortFollowsDatagram(t *testing.T) {
	s := c50Server(t, nil, func(c *Config) {
		c.Routing = &RoutingOptions{Rules: []RouteRule{{RouteRuleExt: RouteRuleExt{InPort: "4445"}, Action: "reject"}}, Final: "direct"}
	})
	u := m2State(t, s)
	ctx := withInboundMeta(u.a.ctx, &Inbound{Name: "tun", Protocol: "tun"}, net.UDPAddrFromAddrPort(u.t.Destination), net.UDPAddrFromAddrPort(u.t.Source))
	for _, port := range []uint16{4444, 4445, 4444} {
		p := packet{target: Address{u.t.Destination.Addr().String(), port}}
		_, _, _, _, err := s.routeUDP(u.packetContext(ctx, p), p.target, u.t.Source.Addr())
		if (port == 4445 && !errors.Is(err, errRouteReject)) || (port == 4444 && err != nil) {
			t.Fatalf("port=%d error=%v", port, err)
		}
	}
}

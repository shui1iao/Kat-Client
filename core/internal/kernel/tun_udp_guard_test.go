package kernel

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/tunstack"
)

type guardedReplyConn struct {
	net.Conn
	probes, commits int
}

func (c *guardedReplyConn) WriteFromGuarded(b []byte, _ netip.AddrPort, guard tunstack.ReplyGuard) (int, error) {
	if !guard.BeginWrite() {
		return 0, net.ErrClosed
	}
	c.probes++
	guard.EndWrite() // first probe found a full ring
	select {
	case <-guard.Revoked():
	case <-time.After(time.Millisecond):
	}
	if !guard.BeginWrite() {
		return 0, net.ErrClosed
	}
	c.commits++
	guard.EndWrite()
	return len(b), nil
}

type singleReplyPC struct{ *m2Packet }

func (*singleReplyPC) ReadFrom([]byte) (int, outbound.Addr, error) {
	return 88, outbound.Addr{Host: "203.0.113.5", Port: 5005}, nil
}

func TestTUNUDPRevokeDuringReplyWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &guardedReplyConn{}
		app := procattr.Identity{Status: "known", PID: 1, Stamp: 10}
		u := &tunUDPState{a: &udpAssociation{ctx: context.Background(), server: &Server{}}, c: source, owner: app,
			t: tunstack.Flow{Source: netip.MustParseAddrPort("198.18.0.1:51000")}}
		v := &tunNATSession{u: u, pc: &singleReplyPC{m2PC(false)}}
		u.sessions = map[tunNATKey]*tunNATSession{v.key: v}
		u.pcWG.Add(1)
		go func() { defer u.pcWG.Done(); v.read() }()
		synctest.Wait()
		start := time.Now()
		app.Stamp++
		u.identity(app)
		if source.probes != 1 || source.commits != 0 || time.Since(start) != 0 || v.endCode != "" || v.BeginWrite() {
			t.Fatalf("revoked reply: probes=%d commits=%d elapsed=%s failure=%q", source.probes, source.commits, time.Since(start), v.endCode)
		}
		next := &tunNATSession{u: u, pc: m2PC(false)}
		if !next.BeginWrite() {
			t.Fatal("successor inherited revocation")
		}
		next.EndWrite()
		next.close()
		select {
		case <-next.Revoked():
		default:
			t.Fatal("late subscriber missed mapping close")
		}
	})
}

func TestTUNUDPCommitExcludesRevocation(t *testing.T) {
	v := &tunNATSession{pc: m2PC(false)}
	done := v.Revoked()
	if !v.BeginWrite() || v.replyMu.TryLock() {
		t.Fatal("device submission not protected")
	}
	v.EndWrite()
	v.close()
	v.close()
	if v.BeginWrite() || v.Revoked() != done {
		t.Fatal("reopened a retired mapping")
	}
	select {
	case <-done:
	default:
		t.Fatal("waiter not woken")
	}
}

type admittedDirectConn struct {
	net.Conn
	epoch uint64
}

func (c *admittedDirectConn) AdmittedUDPEpoch(epoch uint64) bool { return epoch == c.epoch }

func TestTUNUDPInheritedMappingKeepsOnlyCreationEpoch(t *testing.T) {
	epoch, binding := uint64(44), "same-owner"
	s := c50Server(t, nil, func(c *Config) {
		c.SetClientEgress(&ClientEgress{UDPBinding: func(bool) (uint64, string, error) { return epoch, binding, nil }})
	})
	var pcs []*m2Packet
	s.rt.nodes["direct"] = m2Outbound{Outbound: s.rt.nodes["direct"], pcs: &pcs}
	u := m2State(t, s)
	conn := &admittedDirectConn{u.c, epoch}
	u.c = conn
	open := func(rule int) *tunNATSession {
		t.Helper()
		e, b, err := u.binding("direct")
		if err != nil {
			t.Fatal(err)
		}
		key := tunNATKey{"direct", rule, e, b}
		v, err := u.session(u.a.ctx, key, Address{"203.0.113.60", 4444})
		if err != nil || u.bindingCurrent(key) != nil {
			t.Fatal("failed to obtain live mapping", err)
		}
		return v
	}
	first := open(0)
	epoch++
	if _, _, err := u.binding("direct"); err == nil {
		t.Fatal("bypassed source re-admission")
	}
	conn.epoch = epoch
	if open(0) != first || first.key.epoch != 44 {
		t.Fatal("lost inherited mapping")
	}
	second := open(1)
	if second == first || second.key.epoch != 45 || second.f.info(time.Now()).FlowDetails.UDPAssociation.Epoch != 45 {
		t.Fatal("new policy recorded with old epoch", second.key)
	}
	epoch++
	conn.epoch = epoch
	if open(0) != first || open(1) != second {
		t.Fatal("second re-admission lost live mappings")
	}
	first.close()
	if replacement := open(0); replacement == first || replacement.key.epoch != 46 {
		t.Fatal("closed mapping lent its old epoch to a replacement", replacement.key)
	}
	binding = "other-owner"
	if replacement := open(1); replacement == second || replacement.key.binding != binding || replacement.key.epoch != 46 {
		t.Fatal("different physical binding inherited an old socket", replacement.key)
	}
}

// No uplink from the new occupant. Drive the outbound reader all the way
// to a guarded reply; the former association must not deliver its payload.
type receiveOnlyPC struct {
	*m2Packet
	read bool
}

func (p *receiveOnlyPC) ReadFrom(b []byte) (int, outbound.Addr, error) {
	if p.read {
		return 0, outbound.Addr{}, os.ErrDeadlineExceeded
	}
	p.read = true
	return copy(b, "old payload"), outbound.Addr{Host: "203.0.113.5", Port: 5005}, nil
}

type receiveOnlyConn struct {
	net.Conn
	delivered string
}

func (c *receiveOnlyConn) WriteFromGuarded(b []byte, _ netip.AddrPort, g tunstack.ReplyGuard) (int, error) {
	if !g.BeginWrite() {
		return 0, net.ErrClosed
	}
	c.delivered = string(b)
	g.EndWrite()
	return len(b), nil
}

func TestTUNUDPReceiveOnlyOwnerRecycled(t *testing.T) {
	app := procattr.Identity{Status: "known", PID: 1, Stamp: 2}
	for _, tc := range []struct {
		name string
		next procattr.Identity
		want string
	}{
		{"recycled", procattr.Identity{Status: "known", PID: 1, Stamp: 3}, ""},
		{"new", procattr.Identity{Status: "known", PID: 2, Stamp: 3}, ""},
		{"lost", procattr.Identity{Status: "unknown"}, ""},
		{"same", app, "old payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				old := lookupTUNApplication
				defer func() { lookupTUNApplication = old }()
				peer := netip.MustParseAddrPort("203.0.113.5:5005")
				source := &receiveOnlyConn{}
				u := &tunUDPState{a: &udpAssociation{ctx: t.Context(), server: &Server{core: &core{}}}, c: source, owner: app,
					t: tunstack.Flow{Source: netip.MustParseAddrPort("198.18.0.1:51000"), Destination: peer}}
				calls := 0
				lookupTUNApplication = func(_ context.Context, q procattr.Query) procattr.Identity {
					calls++
					if q.Source != u.t.Source || q.Destination != peer || q.ActiveUDP != app.UDPContinuity() || q.Refresh != nil {
						t.Fatal(q)
					}
					return tc.next
				}
				v := &tunNATSession{u: u, pc: &receiveOnlyPC{m2Packet: m2PC(false)}, routes: map[netip.AddrPort]tunPeerRoute{peer: {}}}
				other := &tunNATSession{u: u, pc: m2PC(false), key: tunNATKey{rule: 1}}
				defer other.close()
				u.sessions = map[tunNATKey]*tunNATSession{v.key: v, other.key: other}
				u.replyDeadline = func(netip.AddrPort, procattr.Identity) time.Time { return time.Now().Add(150 * time.Millisecond) }
				u.ownerUntil = u.replyDeadline(u.t.Source, app)
				if !v.replyCurrent() || calls != 0 {
					t.Fatal("live proof was not reused")
				}
				time.Sleep(time.Second)
				if v.BeginWrite() {
					v.EndWrite()
					t.Fatal("expired proof admitted at device")
				}
				u.pcWG.Add(1)
				v.read()
				u.pcWG.Done()
				if source.delivered != tc.want || calls != 1 || other.closed.Load() != (tc.next != app) {
					t.Fatalf("after 1s: payload=%q lookups=%d sibling retired=%v", source.delivered, calls, other.closed.Load())
				}
			})
		})
	}
}

func TestTUNUDPReceiveOnlyUnknownDeadline(t *testing.T) {
	for _, cacheable := range []bool{false, true} {
		t.Run(map[bool]string{false: "failed-recheck", true: "ordinary-unknown"}[cacheable], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				old := lookupTUNApplication
				defer func() { lookupTUNApplication = old }()
				unknown := procattr.Identity{Status: "unknown"}
				peer := netip.MustParseAddrPort("203.0.113.5:5005")
				source := &receiveOnlyConn{}
				u := &tunUDPState{a: &udpAssociation{ctx: t.Context(), server: &Server{core: &core{}}}, c: source, owner: unknown, t: tunstack.Flow{Source: netip.MustParseAddrPort("198.18.0.1:51000"), Destination: peer}}
				calls := 0
				lookupTUNApplication = func(context.Context, procattr.Query) procattr.Identity { calls++; return unknown }
				u.replyDeadline = func(netip.AddrPort, procattr.Identity) time.Time {
					if cacheable {
						return time.Now().Add(150 * time.Millisecond)
					}
					return time.Time{}
				}
				u.ownerUntil = time.Now().Add(150 * time.Millisecond)
				v := &tunNATSession{u: u, pc: &receiveOnlyPC{m2Packet: m2PC(false)}, routes: map[netip.AddrPort]tunPeerRoute{peer: {}}}
				u.sessions = map[tunNATKey]*tunNATSession{v.key: v}
				if !v.replyCurrent() || calls != 0 || !v.BeginWrite() {
					t.Fatal("blocked ordinary unknown")
				}
				v.EndWrite()
				time.Sleep(time.Second)
				if v.BeginWrite() {
					v.EndWrite()
					t.Error("expired unknown still writable")
				}
				v.read()
				if calls != 1 || (source.delivered == "old payload") != cacheable {
					t.Fatalf("recheck=%d cacheable=%v delivered=%q", calls, cacheable, source.delivered)
				}
			})
		})
	}
}

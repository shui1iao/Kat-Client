package kernel

import (
	"context"
	"net"
	"net/netip"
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

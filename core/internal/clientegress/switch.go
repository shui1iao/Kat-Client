package clientegress

// Switch is a Windows desktop instance's stable dispatch boundary. All current
// and retained kernel generations borrow it; swapping a lease never rebuilds
// groups/listeners. Socket ownership is exact Go objects, never numeric FDs.
import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
)

type switchMutex struct{ sync.Mutex }

func (m *switchMutex) Lock() {
	if m.TryLock() {
		return
	}
	start := time.Now()
	m.Mutex.Lock()
	flowstats.EgressLock.Observe(time.Since(start))
}

type Switch struct {
	mu           switchMutex
	current      *Policy
	epoch        uint64
	sockets      map[net.Conn]bool
	packets      map[*net.UDPConn]bool
	owners       map[net.Conn]SocketOwner
	packetOwners map[*net.UDPConn]SocketOwner
	snapshot     *EgressSnapshot
	generation   uint64
	frozen       bool
	ipv6Set      bool
	ipv6Enabled  bool

	packetPending map[*net.UDPConn]bool // true: checking, false: canceled or retiring
	packetFence   uint64
	sourceVersion uint64
	sourceSince   map[SocketOwner]uint64 // start of each continuously usable physical source (key omits epoch)
}

// PolicySnapshot borrows the current policy together with its physical
// generation and admission fence in one locked read. It does not change policy
// ownership or grant an admission lease. A frozen snapshot (including nil
// policy), or a non-nil policy with !Ready(), must never fall back to direct.
// A nil policy is not a direct-mode authorization either: controlled resource
// callers must reject nil; only Host's explicit ordinary mode may use direct.
// Callers must treat the returned policy as read-only and account for later
// cancellation/fencing; generation alone is not a lifecycle token.
func (s *Switch) PolicySnapshot() (*Policy, uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current, s.generation, s.frozen
}

func (s *Switch) policy() *Policy { s.mu.Lock(); defer s.mu.Unlock(); return s.current }
func (s *Switch) Enabled() bool   { return s.policy() != nil }
func (s *Switch) Replace(p *Policy) {
	s.mu.Lock()
	old := s.current
	s.current = p
	s.epoch++
	s.packetFence++
	s.sourceSince = nil
	s.snapshot = nil
	s.owners = nil
	s.frozen = false
	sockets := s.sockets
	packets := s.retirePacketsLocked(nil)
	s.sockets = map[net.Conn]bool{}
	s.mu.Unlock()
	if old != nil {
		old.Fail()
	}
	for c := range sockets {
		c.Close()
	}
	s.closePackets(packets)
}
func (s *Switch) Pause() {
	s.mu.Lock()
	p := s.current
	s.epoch++
	s.packetFence++
	s.sourceSince = nil
	s.snapshot = nil
	s.owners = nil
	s.frozen = true
	sockets := s.sockets
	packets := s.retirePacketsLocked(nil)
	s.sockets = map[net.Conn]bool{}
	s.mu.Unlock()
	if p != nil {
		p.Fail()
	}
	for c := range sockets {
		c.Close()
	}
	s.closePackets(packets)
}
func (s *Switch) Fail() {
	if p := s.policy(); p != nil {
		p.Fail()
	}
}
func (s *Switch) Control(ctx context.Context, n, a string, c syscall.RawConn) error {
	p, _, frozen := s.PolicySnapshot()
	if frozen {
		return errors.New("physical egress fenced")
	}
	if p == nil {
		return nil
	}
	return p.Control(ctx, n, a, c)
}

type switchConn struct {
	net.Conn
	s    *Switch
	once sync.Once
}

func (c *switchConn) Close() error {
	e := c.Conn.Close()
	c.once.Do(func() { c.s.mu.Lock(); delete(c.s.sockets, c); delete(c.s.owners, c); c.s.mu.Unlock() })
	return e
}

// Preserve the transport's optional half-close capability without changing
// the original switchConn ownership entry or full-close lifecycle.
type switchConnCW struct{ *switchConn }

func (c *switchConnCW) CloseWrite() error {
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}

func (s *Switch) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	s.mu.Lock()
	p, epoch, generation, snapshot, frozen := s.current, s.epoch, s.generation, s.snapshot, s.frozen
	version := s.sourceVersion
	s.mu.Unlock()
	if frozen {
		return nil, errors.New("physical egress fenced")
	}
	d := net.Dialer{}
	if p != nil {
		d.ControlContext = p.Control
	}
	var ownership SocketOwner
	if snapshot != nil {
		host, _, e := net.SplitHostPort(a)
		if e != nil {
			return nil, e
		}
		dest, e := netip.ParseAddr(host)
		if e != nil {
			return nil, errors.New("egress literal destination required")
		}
		if !dest.IsLoopback() {
			owner, e := snapshot.selected(dest.Is6())
			if e != nil {
				return nil, e
			}
			source, e := platformSelectSource(owner, dest, netip.Addr{})
			if e != nil {
				return nil, e
			}
			ownership = SocketOwner{Epoch: snapshot.Epoch, LUID: owner.LUID, IfIndex: owner.IfIndex, Family: owner.Family, Source: source.WithZone(""), Scope: sourceScope(source, owner.IfIndex)}
			if strings.HasPrefix(n, "udp") {
				d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(source, 0))
			} else {
				d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0))
			}
		}
	}
	c, e := d.DialContext(ctx, n, a)
	if e != nil {
		return nil, e
	}
	if ownership.LUID != 0 {
		if e = confirmLocal(ownership, c.LocalAddr()); e == nil {
			e = platformConfirmSource(OwnerState{LUID: ownership.LUID, IfIndex: ownership.IfIndex, Family: ownership.Family}, ownership.Source)
		}
		if e != nil {
			c.Close()
			return nil, e
		}
	}
	s.mu.Lock()
	stale := s.frozen
	if snapshot == nil {
		stale = stale || s.epoch != epoch || s.current != p || (p != nil && !p.Ready())
	} else {
		stale = stale || !s.current.Ready() || s.snapshot == nil || s.snapshot.Epoch != snapshot.Epoch || s.generation < generation
		if !stale && ownership.LUID != 0 {
			stale = !s.snapshot.valid(ownership) || !s.sourceContinuousLocked(ownership, version)
		}
	}
	if stale {
		s.mu.Unlock()
		c.Close()
		return nil, errors.New("egress revision superseded")
	}
	w := &switchConn{Conn: c, s: s}
	if s.sockets == nil {
		s.sockets = map[net.Conn]bool{}
	}
	s.sockets[w] = true
	if ownership.LUID != 0 {
		if s.owners == nil {
			s.owners = map[net.Conn]SocketOwner{}
		}
		s.owners[w] = ownership
	}
	s.mu.Unlock()
	if _, ok := c.(interface{ CloseWrite() error }); ok {
		return &switchConnCW{w}, nil
	}
	return w, nil
}

// A query admitted before FreezeNew may still be queued, try another owner,
// or retry over TCP. Carry the switch to each individual socket admission.
type dnsSwitchKey struct{}

func (s *Switch) Bootstrap(ctx context.Context, n, h string) ([]netip.Addr, error) {
	p, _, frozen := s.PolicySnapshot()
	if frozen {
		return nil, errors.New("physical egress fenced")
	}
	if p == nil {
		return net.DefaultResolver.LookupNetIP(ctx, n, h)
	}
	return p.Bootstrap(context.WithValue(ctx, dnsSwitchKey{}, s), n, h)
}
func (s *Switch) SystemQuery(ctx context.Context, b []byte) ([]byte, error) {
	p, _, frozen := s.PolicySnapshot()
	if frozen {
		return nil, errors.New("physical egress fenced")
	}
	if p == nil {
		return nil, errors.New("no controlled DNS lease")
	}
	return p.SystemQuery(context.WithValue(ctx, dnsSwitchKey{}, s), b)
}
func (s *Switch) DNSContext(ctx context.Context) (context.Context, func(), uint64) {
	s.mu.Lock()
	p, epoch := s.current, s.epoch
	s.mu.Unlock()
	if p == nil {
		return ctx, func() {}, epoch << 32
	}
	child, cancel, rev := p.DNSContext(ctx)
	return child, cancel, epoch<<32 | rev
}
func (s *Switch) Servers() []netip.Addr {
	p := s.policy()
	if p == nil {
		return nil
	}
	o, _ := p.DNSSnapshot()
	out := []netip.Addr{}
	for _, d := range o.DNS {
		if d.Scope == 0 {
			ip, _ := netip.ParseAddr(d.Address)
			out = append(out, ip)
		}
	}
	return out
}

// UDPBinding is a read-only NAT admission snapshot. Existing socket ownership
// is still revalidated by PacketSource/PacketControl and retired by reconcile.
func (s *Switch) UDPBinding(ipv6 bool) (uint64, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.frozen || s.current == nil || !s.current.Ready() || s.snapshot == nil {
		return 0, "", errors.New("physical UDP binding unavailable")
	}
	o, e := s.snapshot.selected(ipv6)
	if e != nil {
		return 0, "", e
	}
	return s.snapshot.Epoch, fmt.Sprintf("%d/%d/%d", o.LUID, o.IfIndex, o.Family), nil
}

// UDPAssociationBinding snapshots the physical domain for a destination-
// independent proxy association. Its transport family need not equal the
// inner application's family (e.g. IPv6 payload over an IPv4 SS server).
// Each actual socket is still independently bound/proved by the stable switch.
func (s *Switch) UDPAssociationBinding() (uint64, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.frozen || s.current == nil || !s.current.Ready() || s.snapshot == nil {
		return 0, "", errors.New("physical UDP binding unavailable")
	}
	var parts []string
	for _, ipv6 := range []bool{false, true} {
		o, err := s.snapshot.selected(ipv6)
		if err == nil {
			parts = append(parts, fmt.Sprintf("%d/%d/%d", o.LUID, o.IfIndex, o.Family))
		}
	}
	if len(parts) == 0 {
		return 0, "", errors.New("physical UDP binding unavailable")
	}
	return s.snapshot.Epoch, strings.Join(parts, ";"), nil
}

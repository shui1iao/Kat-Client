package clientegress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
)

type SocketOwner struct {
	Epoch   uint64
	LUID    uint64
	IfIndex uint32
	Family  uint16
	Source  netip.Addr
	Scope   uint32
}
type SourceState struct {
	Address netip.Addr
	Scope   uint32
	Usable  bool
}
type OwnerState struct {
	LUID     uint64
	IfIndex  uint32
	Family   uint16
	Up, Safe bool
	Sources  []SourceState
}
type EgressSnapshot struct {
	Generation, Epoch uint64
	Options           Options
	Owners            []OwnerState
}

func (e EgressSnapshot) clone() EgressSnapshot {
	e.Options = e.Options.Clone()
	e.Owners = append([]OwnerState(nil), e.Owners...)
	for i := range e.Owners {
		e.Owners[i].Sources = append([]SourceState(nil), e.Owners[i].Sources...)
	}
	return e
}
func (e *EgressSnapshot) selected(ipv6 bool) (OwnerState, error) {
	luid, index, family := e.Options.LUID4, e.Options.IPv4, uint16(2)
	if ipv6 {
		luid, index, family = e.Options.LUID6, e.Options.IPv6, 23
	}
	if luid == nil || index == nil {
		return OwnerState{}, errors.New("physical family unavailable")
	}
	for _, o := range e.Owners {
		if o.LUID == *luid && o.IfIndex == *index && o.Family == family {
			if !o.Up || !o.Safe {
				return OwnerState{}, errors.New("EGRESS_BIND_UNSAFE")
			}
			return o, nil
		}
	}
	return OwnerState{}, errors.New("physical owner unavailable")
}
func (e *EgressSnapshot) valid(p SocketOwner) bool {
	for _, o := range e.Owners {
		if o.LUID == p.LUID && o.IfIndex == p.IfIndex && o.Family == p.Family && o.Up && o.Safe {
			for _, s := range o.Sources {
				if s.Usable && s.Address.WithZone("") == p.Source && s.Scope == p.Scope {
					return true
				}
			}
		}
	}
	return false
}

// UsableUnicastSource is shared by Windows snapshotting and the live lookup
// before socket admission (DAD 3 = deprecated but valid, 4 = preferred).
func UsableUnicastSource(ip netip.Addr, skip uint8, dad, lifetime uint32) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() && !ip.Is4In6() && skip == 0 && (dad == 3 || dad == 4) && lifetime != 0
}
func sourceScope(ip netip.Addr, index uint32) uint32 {
	if ip.Is6() && ip.IsLinkLocalUnicast() {
		return index
	}
	return 0
}
func addrIP(a net.Addr) (netip.Addr, error) {
	switch a := a.(type) {
	case *net.TCPAddr:
		return a.AddrPort().Addr(), nil
	case *net.UDPAddr:
		return a.AddrPort().Addr(), nil
	}
	return netip.Addr{}, errors.New("socket local tuple unavailable")
}
func confirmLocal(o SocketOwner, a net.Addr) error {
	ip, e := addrIP(a)
	if e != nil {
		return e
	}
	if ip.IsUnspecified() || ip.WithZone("") != o.Source || sourceScope(ip, o.IfIndex) != o.Scope {
		return errors.New("socket actual source mismatch")
	}
	return nil
}

// FreezeNew blocks new sockets without destroying any known-valid old socket.
func (s *Switch) FreezeNew() {
	s.mu.Lock()
	s.packetFence++
	s.frozen = true
	s.mu.Unlock()
}

// Reconcile never calls Replace/Pause. Actual proof controls retirement, not
// whole-address digest or DNS order. Old-owner sockets survive a safe owner
// switch while new dials use the new epoch; no TCP migration is promised.
func (s *Switch) Reconcile(next EgressSnapshot) error { return s.reconcile(next, NewRevision) }
func (s *Switch) reconcile(next EgressSnapshot, makePolicy func(Options, uint64) (*Policy, error)) error {
	next = next.clone()
	if next.Generation == 0 || next.Epoch == 0 {
		return errors.New("physical generation required")
	}
	s.mu.Lock()
	if next.Generation <= s.generation {
		s.mu.Unlock()
		return errors.New("physical stale generation")
	}
	s.mu.Unlock()
	p, e := makePolicy(next.Options, next.Generation)
	if e != nil {
		return e
	}
	return s.installSnapshot(next, p)
}
func (s *Switch) installSnapshot(next EgressSnapshot, p *Policy) error {
	s.mu.Lock()
	if next.Generation <= s.generation {
		s.mu.Unlock()
		if p != nil {
			p.Fail()
		}
		return errors.New("physical stale generation")
	}
	old := s.current
	if p != nil {
		if s.ipv6Set {
			p.SetIPv6(s.ipv6Enabled)
		} else if old != nil {
			p.SetIPv6(!old.disableIPv6.Load())
		}
	}
	// A DNS-only refresh can replace and fail the old policy without
	// invalidating a still-proven physical binding. Never bridge a loss
	// of authority or an owner transition, even across a later switch back.
	takeover := s.snapshot == nil
	if takeover || !old.Ready() || next.Epoch != s.epoch || next.Options.Identity != s.snapshot.Options.Identity {
		s.packetFence++
	}
	s.observeSourcesLocked(next.Owners)
	s.current = p
	s.generation = next.Generation
	s.epoch = next.Epoch
	s.snapshot = &next
	s.frozen = false
	var sockets []net.Conn
	for c, o := range s.owners {
		if !next.valid(o) {
			sockets = append(sockets, c)
			delete(s.owners, c)
			delete(s.sockets, c)
		}
	}
	if takeover {
		// A connected UDP dial is tracked separately from PacketControl.
		// Only ordinary remote UDP lacks authority after takeover. Keep
		// loopback, ordinary TCP and every still-proven physical socket.
		for c := range s.sockets {
			w, dialed := c.(*switchConn)
			if _, proven := s.owners[c]; proven || !dialed {
				continue
			}
			if peer, udp := w.RemoteAddr().(*net.UDPAddr); udp && !peer.IP.IsLoopback() {
				sockets = append(sockets, c)
				delete(s.sockets, c)
			}
		}
	}
	packets := s.retirePacketsLocked(&next)
	s.mu.Unlock()
	if old != nil && old != p {
		old.Fail()
	}
	for _, c := range sockets {
		c.Close()
	}
	s.closePackets(packets)
	return nil
}

// A source can disappear and return while an OS check runs outside mu,
// even without an epoch or policy change. Keep only currently usable tuples;
// reappearance starts a new interval. This is a veto, not binding authority.
func (s *Switch) observeSourcesLocked(owners []OwnerState) {
	s.sourceVersion++
	next := make(map[SocketOwner]uint64)
	for _, o := range owners {
		if !o.Up || !o.Safe {
			continue
		}
		for _, src := range o.Sources {
			if !src.Usable {
				continue
			}
			k := SocketOwner{LUID: o.LUID, IfIndex: o.IfIndex, Family: o.Family, Source: src.Address.WithZone(""), Scope: src.Scope}
			since, ok := s.sourceSince[k]
			if !ok {
				since = s.sourceVersion
			}
			next[k] = since
		}
	}
	s.sourceSince = next
}

func (s *Switch) sourceContinuousLocked(proof SocketOwner, started uint64) bool {
	if s.sourceVersion == 0 { // no observations yet; the installed snapshot still has to validate the proof
		return true
	}
	proof.Epoch = 0 // policy/epoch fences are checked independently
	since, ok := s.sourceSince[proof]
	return ok && since <= started
}

// RetireObserved accepts only a complete successful owner/source reread. It can
// retire unsafe/down/deleted-source proofs while retaining the current new-flow
// policy until a stable validated candidate is committed. Query failure callers
// must FreezeNew instead of passing an invented empty observation.
func (s *Switch) RetireObserved(owners []OwnerState) {
	next := EgressSnapshot{Owners: owners}.clone()
	s.mu.Lock()
	if s.snapshot != nil {
		s.observeSourcesLocked(next.Owners)
	}
	var sockets []net.Conn
	for c, o := range s.owners {
		if !next.valid(o) {
			sockets = append(sockets, c)
			delete(s.owners, c)
			delete(s.sockets, c)
		}
	}
	packets := s.retirePacketsLocked(&next)
	s.mu.Unlock()
	for _, c := range sockets {
		c.Close()
	}
	s.closePackets(packets)
}
func (s *Switch) OwnedSockets() []SocketOwner {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SocketOwner
	for _, o := range s.owners {
		out = append(out, o)
	}
	for _, o := range s.packetOwners {
		out = append(out, o)
	}
	return out
}
func chooseSnapshotSource(o OwnerState, dest, configured netip.Addr) (netip.Addr, error) {
	if !o.Up || !o.Safe {
		return netip.Addr{}, errors.New("EGRESS_BIND_UNSAFE")
	}
	wanted := configured.IsValid() && !configured.IsUnspecified()
	for _, s := range o.Sources {
		if !s.Usable || s.Address.IsUnspecified() || s.Address.IsLoopback() || s.Address.Is4() != (o.Family == 2) {
			continue
		}
		if wanted && configured.WithZone("") != s.Address.WithZone("") {
			continue
		}
		if !wanted && s.Address.IsLinkLocalUnicast() && (!dest.IsValid() || !dest.IsLinkLocalUnicast()) {
			continue
		}
		ip := s.Address
		if s.Scope != 0 {
			ip = ip.WithZone(strconv.FormatUint(uint64(s.Scope), 10))
		}
		return ip, nil
	}
	return netip.Addr{}, errors.New("physical source unavailable")
}

// SetIPv6 preserves Host business-family intent across physical/DNS policy
// replacement. It does not remove the registered physical IPv6 DNS exception.
func (s *Switch) SetIPv6(enabled bool) {
	s.mu.Lock()
	s.ipv6Set = true
	s.ipv6Enabled = enabled
	if s.current != nil {
		s.current.SetIPv6(enabled)
	}
	s.mu.Unlock()
}

// ReleasePhysical is called only after owned routes/settings and DATA have
// closed successfully. Ordinary proxy mode resumes unbound new dialing; it
// does not kill unrelated established proxy sockets or fake successful cleanup.
func (s *Switch) ReleasePhysical() {
	s.mu.Lock()
	old := s.current
	s.current = nil
	s.packetFence++
	s.sourceSince = nil
	s.snapshot = nil
	s.epoch++
	s.generation = 0
	s.frozen = false
	s.mu.Unlock()
	if old != nil {
		old.Fail()
	}
}

// IsPhysicalSource reports whether ip is a currently active physical source
// address, preventing any OS weak-host loop from re-entering TUN ICMP handling.
func (s *Switch) IsPhysicalSource(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snapshot == nil {
		return false
	}
	for _, o := range s.snapshot.Owners {
		for _, src := range o.Sources {
			if src.Usable && src.Address.WithZone("").Unmap() == ip {
				return true
			}
		}
	}
	return false
}

// PingPhysical sends a real ICMP/ICMPv6 Echo Request bound to the proven
// physical egress source address for dst. It fails closed whenever physical
// egress is fenced, unready, or IPv6 business traffic is disabled.
func (s *Switch) PingPhysical(ctx context.Context, dst netip.Addr, ttl, tos uint8, df bool, payload []byte) ([]byte, uint8, error) {
	if !dst.IsValid() || dst.Zone() != "" || dst.IsUnspecified() || dst.IsLoopback() || dst.IsMulticast() {
		return nil, 0, errors.New("invalid physical ping destination")
	}
	dst = dst.Unmap()
	s.mu.Lock()
	if s.frozen || s.snapshot == nil || (s.current != nil && !s.current.Ready()) {
		s.mu.Unlock()
		return nil, 0, errors.New("physical egress unavailable")
	}
	if dst.Is6() && s.ipv6Set && !s.ipv6Enabled {
		s.mu.Unlock()
		return nil, 0, errors.New("IPv6 disabled")
	}
	owner, err := s.snapshot.selected(dst.Is6())
	if err != nil {
		s.mu.Unlock()
		return nil, 0, err
	}
	gen, epoch, version := s.generation, s.epoch, s.sourceVersion
	s.mu.Unlock()

	src, err := platformSelectSource(owner, dst, netip.Addr{})
	if err != nil {
		return nil, 0, err
	}
	s.mu.Lock()
	proof := SocketOwner{LUID: owner.LUID, IfIndex: owner.IfIndex, Family: owner.Family, Source: src.WithZone(""), Scope: sourceScope(src, owner.IfIndex)}
	valid := !s.frozen && s.snapshot != nil && s.generation == gen && s.epoch == epoch && (s.current == nil || s.current.Ready()) && s.sourceContinuousLocked(proof, version)
	s.mu.Unlock()
	if !valid {
		return nil, 0, errors.New("physical egress changed")
	}
	return platformPing(ctx, owner, src, dst, ttl, tos, df, payload)
}

package clientegress

import (
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
)

// Reconcile deep-copies its input before publication and never edits an
// installed snapshot. Its selected owner (including Sources) can be borrowed
// throughout an OS check, but is not by itself permission to admit the result.
type packetPlan struct {
	policy       *Policy
	snapshot     *EgressSnapshot
	owner        OwnerState
	epoch, fence uint64
	version      uint64
	ipv6         bool
}

func (s *Switch) packetPlanLocked(network string) (packetPlan, error) {
	plan := packetPlan{policy: s.current, snapshot: s.snapshot, epoch: s.epoch, fence: s.packetFence, version: s.sourceVersion, ipv6: network == "udp6"}
	if s.frozen {
		return packetPlan{}, errors.New("physical egress fenced")
	}
	if plan.policy == nil && plan.snapshot == nil {
		return plan, nil // ordinary mode only
	}
	if !plan.policy.Ready() {
		return packetPlan{}, errors.New("physical lease unavailable")
	}
	if plan.ipv6 && plan.policy.disableIPv6.Load() {
		return packetPlan{}, errors.New("ipv6_disabled")
	}
	if plan.snapshot != nil {
		owner, err := plan.snapshot.selected(plan.ipv6)
		if err != nil {
			return packetPlan{}, err
		}
		plan.owner = owner
	}
	return plan, nil
}

func (plan packetPlan) proof(ip netip.Addr) SocketOwner {
	o := plan.owner
	return SocketOwner{Epoch: plan.snapshot.Epoch, LUID: o.LUID, IfIndex: o.IfIndex, Family: o.Family, Source: ip.WithZone(""), Scope: sourceScope(ip, o.IfIndex)}
}

func (s *Switch) packetValidLocked(plan packetPlan, proof SocketOwner) bool {
	if s.frozen || s.packetFence != plan.fence || s.epoch != plan.epoch || !s.current.Ready() || plan.ipv6 && s.current.disableIPv6.Load() {
		return false
	}
	if plan.snapshot == nil {
		return s.snapshot == nil && s.current == plan.policy
	}
	if s.snapshot == nil || s.snapshot.Epoch != plan.snapshot.Epoch || s.snapshot.Generation < plan.snapshot.Generation {
		return false
	}
	// valid alone is insufficient: the previous NIC may still be safe for
	// established sockets while no longer selected for a new socket.
	o, err := s.snapshot.selected(plan.ipv6)
	return err == nil && o.LUID == proof.LUID && o.IfIndex == proof.IfIndex && o.Family == proof.Family &&
		s.snapshot.valid(proof) && s.sourceContinuousLocked(proof, plan.version)
}

// PacketSource runs before net.ListenUDP. PacketControl must independently
// prove the actual local address after the bind.
func (s *Switch) PacketSource(network string, configured netip.Addr) (netip.Addr, error) {
	return s.packetSource(network, configured, platformSelectSource)
}

func (s *Switch) packetSource(network string, configured netip.Addr, selectSource func(OwnerState, netip.Addr, netip.Addr) (netip.Addr, error)) (netip.Addr, error) {
	s.mu.Lock()
	plan, err := s.packetPlanLocked(network)
	s.mu.Unlock()
	if err != nil {
		return netip.Addr{}, err
	}
	if plan.snapshot == nil {
		return configured, nil
	}
	start := time.Now()
	ip, err := selectSource(plan.owner, netip.Addr{}, configured)
	flowstats.EgressCheck.Observe(time.Since(start))
	if err != nil {
		return netip.Addr{}, err
	}
	s.mu.Lock()
	valid := s.packetValidLocked(plan, plan.proof(ip))
	s.mu.Unlock()
	if !valid {
		return netip.Addr{}, errors.New("egress revision superseded")
	}
	return ip, nil
}

func (s *Switch) PacketControl(network string, c *net.UDPConn) error {
	return s.packetControl(network, c, platformConfirmSource)
}

func (s *Switch) packetControl(network string, c *net.UDPConn, confirm func(OwnerState, netip.Addr) error) error {
	s.mu.Lock()
	if _, pending := s.packetPending[c]; pending || s.packets[c] {
		s.mu.Unlock()
		return errors.New("UDP socket already controlled")
	}
	plan, err := s.packetPlanLocked(network)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	if plan.policy != nil {
		s.reservePacketLocked(c, true)
		s.mu.Unlock()

		start := time.Now()
		proof, err := plan.check(network, c, confirm)
		flowstats.EgressCheck.Observe(time.Since(start))

		s.mu.Lock()
		active := s.packetPending[c]
		delete(s.packetPending, c)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		if !active || !s.packetValidLocked(plan, proof) {
			s.mu.Unlock()
			return errors.New("egress revision superseded")
		}
		if plan.snapshot != nil {
			if s.packetOwners == nil {
				s.packetOwners = make(map[*net.UDPConn]SocketOwner)
			}
			s.packetOwners[c] = proof
		}
	}
	if s.packets == nil {
		s.packets = make(map[*net.UDPConn]bool)
	}
	s.packets[c] = true
	s.mu.Unlock()
	return nil
}

func (plan packetPlan) check(network string, c *net.UDPConn, confirm func(OwnerState, netip.Addr) error) (SocketOwner, error) {
	if err := plan.policy.PacketControl(network, c); err != nil || plan.snapshot == nil {
		return SocketOwner{}, err
	}
	local, err := addrIP(c.LocalAddr())
	if err != nil || local.IsUnspecified() {
		return SocketOwner{}, errors.New("physical UDP source must be resolved before ListenUDP")
	}
	proof := plan.proof(local)
	if !plan.snapshot.valid(proof) {
		return SocketOwner{}, errors.New("UDP actual source no longer owned")
	}
	return proof, confirm(plan.owner, proof.Source)
}

func (s *Switch) PacketRelease(c *net.UDPConn) {
	s.mu.Lock()
	// Keep the slot reserved until the original OS callback exits. A second
	// caller must not rebind the same object or resurrect a released check.
	if s.packetPending[c] {
		s.packetPending[c] = false
	}
	delete(s.packets, c)
	delete(s.packetOwners, c)
	s.mu.Unlock()
}

func (s *Switch) reservePacketLocked(c *net.UDPConn, checking bool) {
	if s.packetPending == nil {
		s.packetPending = make(map[*net.UDPConn]bool)
	}
	s.packetPending[c] = checking
}

// Keep a retiring object reserved across the unlocked Close. Otherwise a
// duplicate control could register it under a new lease just before old Close.
func (s *Switch) retirePacketsLocked(next *EgressSnapshot) []*net.UDPConn {
	var closing []*net.UDPConn
	retire := func(c *net.UDPConn) {
		delete(s.packetOwners, c)
		delete(s.packets, c)
		s.reservePacketLocked(c, false)
		closing = append(closing, c)
	}
	// PacketControl registers remote sockets only. Ordinary mode has no
	// proof; a mere observation there is not a takeover. A committed
	// physical snapshot must close those sockets before routes go live.
	for c := range s.packets {
		proof, proven := s.packetOwners[c]
		if next == nil || proven && !next.valid(proof) || !proven && s.snapshot != nil {
			retire(c)
		}
	}
	return closing
}

func (s *Switch) closePackets(closing []*net.UDPConn) {
	if len(closing) == 0 {
		return
	}
	for _, c := range closing {
		c.Close()
	}
	s.mu.Lock()
	for _, c := range closing {
		delete(s.packetPending, c)
	}
	s.mu.Unlock()
}

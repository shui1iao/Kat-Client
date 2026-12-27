package clientegress

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestPacketSourceRevokedThenRestored(t *testing.T) {
	for _, step := range []string{"source", "bind", "confirm"} {
		for _, update := range []string{"observed", "installed", "unrelated"} {
			t.Run(step+"/"+update, func(t *testing.T) {
				s, c, snap := packetFixture(t)
				err := duringPacketCheck(t, func(block func()) error {
					if step == "source" {
						_, err := s.packetSource("udp4", netip.Addr{}, func(o OwnerState, dst, configured netip.Addr) (netip.Addr, error) {
							block()
							return chooseSnapshotSource(o, dst, configured)
						})
						return err
					}
					if step == "bind" {
						s.current.bind = func(string, syscall.RawConn) error { block(); return nil }
					}
					return s.packetControl("udp4", c, func(OwnerState, netip.Addr) error {
						if step == "confirm" {
							block()
						}
						return nil
					})
				}, func() {
					missing := snap.clone()
					sources := missing.Owners[0].Sources
					switch {
					case update == "unrelated":
						sources[1].Usable = false
					case step == "source":
						missing.Owners[0].Sources = sources[1:]
					default:
						missing.Owners[0].Sources = sources[:2]
					}
					for _, next := range []EgressSnapshot{missing, snap} {
						if update == "installed" {
							next.Generation = s.generation + 1
							p := fixturePolicy(t, func(string, syscall.RawConn) error { return nil })
							if err := s.installSnapshot(next, p); err != nil {
								t.Fatal(err)
							}
						} else {
							s.RetireObserved(next.Owners)
						}
					}
				})
				accepted := update == "unrelated"
				if (err == nil) != accepted || s.packets[c] != (accepted && step != "source") || len(s.packetPending) != 0 {
					t.Fatal("incorrect admission across address revocation", err, s.OwnedSockets())
				}
				// A fresh check may use the restored source, unlike the stale one.
				s.PacketRelease(c)
				s.current.bind = func(string, syscall.RawConn) error { return nil }
				if err := s.packetControl("udp4", c, func(OwnerState, netip.Addr) error { return nil }); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestPhysicalTakeoverClosesOrdinaryRemoteUDPOnly(t *testing.T) {
	s, proven, next := packetFixture(t)
	if err := s.packetControl("udp4", proven, func(OwnerState, netip.Addr) error { return nil }); err != nil {
		t.Fatal(err)
	}
	s.ReleasePhysical()
	ordinary, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer ordinary.Close()
	if err := s.PacketControl("udp4", ordinary); err != nil {
		t.Fatal(err)
	}
	s.RetireObserved(next.Owners)
	if err := ordinary.SetDeadline(time.Time{}); err != nil {
		t.Fatal("a mere observation ended ordinary mode", err)
	}
	next.Generation++
	next.Epoch++
	p := fixturePolicy(t, func(string, syscall.RawConn) error { return nil })
	if err := s.installSnapshot(next, p); err != nil {
		t.Fatal(err)
	}
	s.RetireObserved(next.Owners)
	if !errors.Is(ordinary.SetDeadline(time.Time{}), net.ErrClosed) || s.packets[ordinary] || len(s.packetPending) != 0 {
		t.Fatal("ordinary remote socket survived physical takeover", ordinary.LocalAddr(), s.packets[ordinary])
	}
	if err := proven.SetDeadline(time.Time{}); err != nil || !s.packets[proven] || len(s.OwnedSockets()) != 1 || s.packetOwners[proven].Epoch != 7 {
		t.Fatal("proven old socket closed or migrated", err, s.OwnedSockets())
	}
}

type dialedUDPFixture struct {
	proofConn
	peer *net.UDPAddr
}

func (c *dialedUDPFixture) RemoteAddr() net.Addr { return c.peer }

func TestPhysicalTakeoverDialedRemoteUDP(t *testing.T) {
	s := &Switch{sockets: make(map[net.Conn]bool)}
	remote := &dialedUDPFixture{peer: &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443}}
	local := &dialedUDPFixture{peer: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443}}
	tcp := &proofConn{}
	for _, c := range []net.Conn{remote, local, tcp} {
		s.sockets[&switchConn{Conn: c, s: s}] = true
	}
	next := EgressSnapshot{Generation: 1, Epoch: 7, Options: fixtureOptions(), Owners: []OwnerState{ownerFixture()}}
	if err := s.installSnapshot(next, fixturePolicy(t, func(string, syscall.RawConn) error { return nil })); err != nil {
		t.Fatal(err)
	}
	if remote.closed != 1 || local.closed != 0 || tcp.closed != 0 || len(s.sockets) != 2 {
		t.Fatal("wrong connected socket retirement", remote.closed, local.closed, tcp.closed, len(s.sockets))
	}
}

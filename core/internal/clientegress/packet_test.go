package clientegress

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
)

func packetFixture(t *testing.T) (*Switch, *net.UDPConn, EgressSnapshot) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	// No remote packets. The fixture accepts only this actual local socket
	// address in addition to the two simulated physical source addresses.
	o := ownerFixture()
	ip, err := addrIP(c.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	o.Sources = append(o.Sources, SourceState{Address: ip, Usable: true})
	snap := EgressSnapshot{Generation: 1, Epoch: 7, Options: fixtureOptions(), Owners: []OwnerState{o}}
	s := new(Switch)
	p := fixturePolicy(t, func(string, syscall.RawConn) error { return nil })
	if err := s.installSnapshot(snap.clone(), p); err != nil {
		t.Fatal(err)
	}
	return s, c, snap
}

// The callback remains blocked until the competing work completes. The timer
// is a deadlock watchdog, not a scheduler-dependent latency assertion.
func duringPacketCheck(t *testing.T, run func(block func()) error, during func()) error {
	t.Helper()
	started, resume := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- run(func() {
			close(started)
			select {
			case <-resume:
			case <-time.After(3 * time.Second):
				t.Error("slow packet check blocked concurrent switch work")
			}
		})
	}()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("check did not reach platform callback: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("check failed to start")
	}
	func() {
		defer close(resume)
		during()
	}()
	return <-result
}

func TestSlowPacketChecksLeaveExistingUDPBindingsAvailable(t *testing.T) {
	for _, step := range []string{"source", "owner", "bind", "confirm"} {
		t.Run(step, func(t *testing.T) {
			s, c, _ := packetFixture(t)
			p := s.current
			before := flowstats.Snapshot().EgressCheck.Count
			err := duringPacketCheck(t, func(block func()) error {
				switch step {
				case "source":
					_, err := s.packetSource("udp4", netip.Addr{}, func(o OwnerState, dst, configured netip.Addr) (netip.Addr, error) {
						block()
						return chooseSnapshotSource(o, dst, configured)
					})
					return err
				case "owner":
					p.owner = func(DNSEndpoint) error { block(); return nil }
				case "bind":
					p.bind = func(string, syscall.RawConn) error { block(); return nil }
				}
				return s.packetControl("udp4", c, func(OwnerState, netip.Addr) error {
					if step == "confirm" {
						block()
					}
					return nil
				})
			}, func() {
				if !s.Enabled() {
					t.Error("lease disappeared")
				}
				if epoch, owner, err := s.UDPBinding(false); err != nil || epoch != 7 || owner != "14/4/2" {
					t.Error(epoch, owner, err)
				}
				if _, _, err := s.UDPAssociationBinding(); err != nil || len(s.OwnedSockets()) != 0 {
					t.Error("unproved socket exposed or association fenced", err)
				}
			})
			if err != nil || flowstats.Snapshot().EgressCheck.Count <= before {
				t.Fatal("check not admitted or timed", err)
			}
			if step != "source" {
				if err := s.packetControl("udp4", c, func(OwnerState, netip.Addr) error { return nil }); err == nil || len(s.OwnedSockets()) != 1 {
					t.Fatal("duplicate admission or lost original owner")
				}
				s.PacketRelease(c)
			}
		})
	}
}

func TestPacketAdmissionRechecksFences(t *testing.T) {
	for _, operation := range []string{"source", "control"} {
		for _, change := range []string{"freeze", "pause", "release", "replace", "failed", "retire", "epoch", "selection", "source-loss", "freeze-resume", "dns"} {
			t.Run(operation+"/"+change, func(t *testing.T) {
				s, c, next := packetFixture(t)
				err := duringPacketCheck(t, func(block func()) error {
					if operation == "source" {
						ip, err := s.packetSource("udp4", netip.Addr{}, func(o OwnerState, dst, configured netip.Addr) (netip.Addr, error) {
							block()
							return chooseSnapshotSource(o, dst, configured)
						})
						if err != nil && ip.IsValid() {
							t.Error("stale source returned", ip)
						}
						return err
					}
					return s.packetControl("udp4", c, func(OwnerState, netip.Addr) error { block(); return nil })
				}, func() {
					switch change {
					case "freeze":
						s.FreezeNew()
						return
					case "pause":
						s.Pause()
						return
					case "release":
						s.ReleasePhysical()
						return
					case "replace":
						s.Replace(nil)
						return
					case "failed":
						s.Fail()
						return
					case "retire":
						s.RetireObserved(nil)
						return
					case "epoch":
						next.Epoch++
					case "selection":
						// Old proof remains safe, even at the same epoch and index.
						other := next.Owners[0]
						other.LUID++
						next.Owners = append(next.Owners, other)
						next.Options.LUID4 = &other.LUID
					case "source-loss":
						next.Owners[0].Sources = nil
					case "freeze-resume":
						s.FreezeNew()
					case "dns":
						dns := next.Options.DNS
						dns[0], dns[1] = dns[1], dns[0]
					}
					next.Generation++
					p := fixturePolicy(t, func(string, syscall.RawConn) error { return nil })
					p.Options = next.Options.Clone()
					if err := s.installSnapshot(next, p); err != nil {
						t.Fatal(err)
					}
				})
				accepted := change == "dns"
				registered := accepted && operation == "control"
				if (err == nil) != accepted || s.packets[c] != registered || (len(s.OwnedSockets()) != 0) != registered || len(s.packetPending) != 0 {
					t.Fatal("wrong admission or leaked registration", err, s.OwnedSockets())
				}
			})
		}
	}
}

func TestPacketReleaseCancelsPendingAndRejectsConcurrentRebind(t *testing.T) {
	s, c, _ := packetFixture(t)
	p := s.current
	err := duringPacketCheck(t, func(block func()) error {
		return s.packetControl("udp4", c, func(OwnerState, netip.Addr) error { block(); return nil })
	}, func() {
		s.PacketRelease(c)
		if err := s.packetControl("udp4", c, func(OwnerState, netip.Addr) error { return nil }); err == nil {
			t.Error("released but still checking socket rebound")
		}
	})
	if err == nil || len(s.packetPending)+len(s.packets)+len(s.packetOwners) != 0 || !p.Ready() {
		t.Fatal("released socket resurrected or lease damaged", err)
	}
	p.bind = func(string, syscall.RawConn) error { return errors.New("bind rejected") }
	if err := s.PacketControl("udp4", c); err == nil || p.Ready() || len(s.packetPending) != 0 {
		t.Fatal("failed check did not retire its own policy or clear reservation")
	}
}

type blockedPacketRetirement struct {
	net.Conn
	block func()
}

func (c *blockedPacketRetirement) Close() error { c.block(); return nil }

func TestPacketCannotBeRegisteredWhileOldGenerationCloses(t *testing.T) {
	s, c, _ := packetFixture(t)
	if err := s.packetControl("udp4", c, func(OwnerState, netip.Addr) error { return nil }); err != nil {
		t.Fatal(err)
	}
	_ = duringPacketCheck(t, func(block func()) error {
		// Hold Replace after detaching the sockets and before closing UDP.
		s.sockets = map[net.Conn]bool{&blockedPacketRetirement{block: block}: true}
		s.Replace(nil)
		return nil
	}, func() {
		s.PacketRelease(c)
		if err := s.PacketControl("udp4", c); err == nil {
			t.Error("ordinary mode readmitted a socket awaiting old-generation close")
		}
	})
	if len(s.packetPending)+len(s.packets)+len(s.packetOwners) != 0 || !errors.Is(c.SetDeadline(time.Time{}), net.ErrClosed) {
		t.Fatal("retiring socket or reservation leaked")
	}
}

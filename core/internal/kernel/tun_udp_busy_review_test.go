package kernel

import (
	"context"
	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/tunstack"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Delay the first deadline propagation inside the real tuple budget.
// The parent remains live. The child exhausts its own lookup budget.
type rv17udpDelayedDeadline struct {
	context.Context
	once sync.Once
}

func (c *rv17udpDelayedDeadline) Deadline() (time.Time, bool) {
	c.once.Do(func() {
		time.Sleep(30 * time.Millisecond)
	})
	return c.Context.Deadline()
}

func TestTransientOwnerTimeout(t *testing.T) {
	src := netip.MustParseAddrPort("198.18.0.1:51401")
	peer := netip.MustParseAddrPort("203.0.113.5:5005")
	app := procattr.Identity{
		Status: "known",
		PID:    111,
		Stamp:  222,
		Name:   "game.exe",
	}

	q := procattr.Query{
		Network:     "udp",
		Source:      src,
		Destination: peer,
		Target:      peer,
		ActiveUDP:   app.UDPContinuity(),
	}

	// Obtain an actual timeout identity, including its private diagnostic
	// stage. An ordinary unknown owner is a different test case.
	parent, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	result := make(chan procattr.Identity, 1)
	go func() {
		result <- procattr.LookupTuple(
			&rv17udpDelayedDeadline{Context: parent}, q,
		)
	}()

	var timeoutID procattr.Identity
	select {
	case timeoutID = <-result:
	case <-parent.Done():
		t.Fatal("PRECOND could not obtain a bounded tuple lookup result")
	}

	stage, method := timeoutID.FailureDetails(true)
	if timeoutID.Status != "unknown" ||
		timeoutID.PID != 0 ||
		timeoutID.Stamp != 0 ||
		stage != "tuple_timeout" ||
		method != "tun_tuple" ||
		parent.Err() != nil {
		t.Fatalf("PRECOND real lookup did not produce tuple_timeout: status=%q stage=%q method=%q",
			timeoutID.Status, stage, method)
	}

	synctest.Test(t, func(t *testing.T) {
		old := lookupTUNApplication
		defer func() { lookupTUNApplication = old }()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		s := &Server{core: &core{}}
		s.cfg.Limits.UDPIdle = Duration(2 * time.Second)

		source := &receiveOnlyConn{}
		u := &tunUDPState{
			a: &udpAssociation{
				server: s,
				ctx:    ctx,
				cancel: cancel,
			},
			c:     source,
			owner: app,
			t: tunstack.Flow{
				Source:      src,
				Destination: peer,
				Protocol:    tunstack.UDP,
			},
			sessions: make(map[tunNATKey]*tunNATSession),
		}

		u.replyDeadline = func(ap netip.AddrPort, id procattr.Identity) time.Time {
			if ap == src && sameUDPOwner(id, app) {
				return time.Now().Add(150 * time.Millisecond)
			}
			return time.Time{}
		}
		u.ownerUntil = u.replyDeadline(src, app)

		var calls atomic.Int32
		var invalidQuery atomic.Bool
		lookupTUNApplication = func(_ context.Context, got procattr.Query) procattr.Identity {
			if got.Network != "udp" ||
				got.Source != src ||
				got.Destination != peer ||
				got.Target != peer ||
				got.ActiveUDP != app.UDPContinuity() {
				invalidQuery.Store(true)
			}
			if calls.Add(1) == 1 {
				time.Sleep(20 * time.Millisecond)
				return timeoutID
			}
			return app
		}

		var sessions [2]*tunNATSession
		var pcs [2]*tunMeterPacket
		var done [2]chan string

		for i := range sessions {
			pc := &tunMeterPacket{
				recordUDPPacketConn: newRecordUDPPacketConn(),
				replies:             make(chan packet, 4),
			}
			key := tunNATKey{
				name:    "direct",
				rule:    i,
				binding: "standalone",
			}
			v := &tunNATSession{
				u:   u,
				key: key,
				pc:  pc,
				routes: map[netip.AddrPort]tunPeerRoute{
					peer: {},
				},
			}
			v.touch()
			u.sessions[key] = v
			sessions[i] = v
			pcs[i] = pc
			done[i] = make(chan string, 1)
		}

		defer func() {
			cancel()
			for _, v := range sessions {
				v.close()
			}
			synctest.Wait()
		}()

		for i, v := range sessions {
			go func() {
				done[i] <- v.read()
			}()
		}
		synctest.Wait()

		inject := func(i int, text string) {
			pcs[i].replies <- packet{
				target:  Address{peer.Addr().String(), peer.Port()},
				payload: []byte(text),
			}
			synctest.Wait()
		}

		inject(0, "initial-a")
		if source.delivered != "initial-a" {
			t.Fatal("PRECOND first mapping cannot deliver a guarded reply")
		}
		inject(1, "initial-b")
		if source.delivered != "initial-b" ||
			calls.Load() != 0 ||
			len(done[0]) != 0 ||
			len(done[1]) != 0 {
			t.Fatal("PRECOND two live mappings were not established")
		}

		source.delivered = ""
		time.Sleep(160 * time.Millisecond)

		if u.proofLive() || sessions[0].closed.Load() ||
			sessions[1].closed.Load() {
			t.Fatal("PRECOND proof did not expire independently of mapping lifetime")
		}

		before := sessions[0].last.ticks.Load()
		inject(0, "unverified")
		time.Sleep(25 * time.Millisecond)
		synctest.Wait()

		if calls.Load() == 0 || invalidQuery.Load() {
			t.Fatal("PRECOND expired reply did not issue the expected owner query")
		}

		if source.delivered != "" {
			t.Fatalf("unverified reply reached device: payload=%q lookups=%d",
				source.delivered, calls.Load())
		}

		if sessions[0].last.ticks.Load() != before {
			t.Fatalf("failed owner proof renewed mapping activity: before=%d after=%d",
				before, sessions[0].last.ticks.Load())
		}

		if sessions[0].closed.Load() || sessions[1].closed.Load() ||
			len(done[0]) != 0 || len(done[1]) != 0 {
			var reasons [2]string
			for i := range done {
				select {
				case reasons[i] = <-done[i]:
				default:
				}
			}
			t.Fatalf("transient tuple timeout retired original mappings: closed=%v/%v readerResults=%q lookups=%d",
				sessions[0].closed.Load(), sessions[1].closed.Load(),
				reasons, calls.Load())
		}

		inject(0, "recovered-a")
		time.Sleep(25 * time.Millisecond)
		synctest.Wait()
		if source.delivered != "recovered-a" || calls.Load() < 2 {
			t.Fatalf("original mapping failed to recover after matching proof: payload=%q lookups=%d",
				source.delivered, calls.Load())
		}

		inject(1, "recovered-b")
		if source.delivered != "recovered-b" ||
			sessions[0].closed.Load() ||
			sessions[1].closed.Load() {
			t.Fatalf("sibling mapping did not survive transient timeout: payload=%q closed=%v/%v",
				source.delivered, sessions[0].closed.Load(), sessions[1].closed.Load())
		}
	})
}

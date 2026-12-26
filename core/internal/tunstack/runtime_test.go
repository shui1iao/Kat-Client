package tunstack

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the linearization point directly: a pre-fence handshake reservation
// cannot become a new callback once Quiesce has returned, even if the OS gate
// happens to be open. This test is bounded, not a stress test.
func TestC50AdmissionLinearization(t *testing.T) {
	var gate atomic.Bool
	gate.Store(true)
	var epoch atomic.Uint64
	epoch.Store(1)
	r := &Runtime{ctx: context.Background(), cfg: Config{Admitting: gate.Load, Epoch: epoch.Load}, active: map[net.Conn]struct{}{}}
	if !r.reserve() {
		t.Fatal("initial handshake reserve")
	}
	r.Quiesce()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	f := Flow{Source: netip.MustParseAddrPort("10.50.0.2:1234"), Destination: netip.MustParseAddrPort("203.0.113.50:443"), Protocol: TCP, Epoch: 1}
	if r.enter(a, &f) {
		t.Fatal("pre-fence handshake entered after ACK")
	}
	r.release(nil)
	var wg sync.WaitGroup
	for j := 0; j < 16; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r.reserve() {
				r.release(nil)
				t.Error("new admission after ACK")
			}
		}()
	}
	wg.Wait()
	gate.Store(false)
	epoch.Store(2)
	if e := r.Resume(); e != nil {
		t.Fatal(e)
	}
	if r.reserve() || r.enter(a, &f) {
		t.Fatal("Resume bypassed OS gate")
	}
	gate.Store(true)
	if r.enter(a, &f) || f.Epoch != 1 {
		t.Fatal("pending handshake carried into a different epoch")
	}
	f.Epoch = 2
	if !r.reserve() || !r.enter(a, &f) || f.Epoch != 2 {
		t.Fatal("new epoch admission failed")
	}
	r.release(a)
	// An epoch change sampled in the OS hooks must invalidate this admission.
	r.cfg.Epoch = func() uint64 { return epoch.Add(1) }
	if r.enter(b, &f) {
		t.Fatal("torn OS epoch admitted")
	}
}

func TestSystemStackListenerReadyAndClose(t *testing.T) {
	d := newScriptedDevice(4)
	ing := &testIngress{udpCh: make(chan struct {
		flow Flow
		conn DatagramConn
	}, 1)}
	rt, err := StartReady(context.Background(), Config{
		Device:    d,
		Ingress:   ing,
		Admitting: func() bool { return true },
		Epoch:     func() uint64 { return 1 },
	})
	if err != nil {
		t.Fatalf("StartReady: %v", err)
	}
	if rt.TCPListenPort4() == 0 {
		t.Fatal("expected non-zero IPv4 TCP listener port")
	}
	if err := rt.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestTCPAcceptLoopErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Runtime{ctx: ctx, cancel: cancel, cfg: Config{Device: newScriptedDevice(1)}, failed: make(chan struct{}), done: make(chan struct{})}
	s := &tcpSystemStack{r: r}
	attempts := 0
	start := time.Now()
	s.acceptLoop(func() (*net.TCPConn, error) {
		attempts++
		if attempts <= 2 {
			return nil, &net.DNSError{IsTemporary: true}
		}
		return nil, net.ErrClosed
	}, false)
	if attempts != 3 || time.Since(start) < 15*time.Millisecond || r.Err() != nil {
		t.Fatalf("Accept retries=%d elapsed=%s err=%v", attempts-1, time.Since(start), r.Err())
	}
	cause := errors.New("private listener error")
	s.acceptLoop(func() (*net.TCPConn, error) { return nil, cause }, true)
	select {
	case <-r.Failed():
		if err := r.Err(); !errors.Is(err, cause) || err.Error() != "TUN_TCP_ACCEPT_FAILED" {
			t.Fatalf("wrong permanent failure: %v", err)
		}
	default:
		t.Fatal("permanent Accept failure was not reported")
	}
	if err := r.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSystemStackPendingSYNReplacement(t *testing.T) {
	var epoch atomic.Uint64
	r := &Runtime{ctx: context.Background(), cfg: Config{Admitting: func() bool { return true }, Epoch: epoch.Load}}
	s := &tcpSystemStack{r: r, byTuple: make(map[tcpTuple]*tcpNATEntry), port4: 9000}
	r.tcpSys = s
	tuple := tcpTuple{netip.MustParseAddrPort("198.18.0.1:40000"), netip.MustParseAddrPort("203.0.113.4:443")}
	syn := func() *tcpNATEntry {
		t.Helper()
		if len(r.dispatchPacket(buildTestSYNPacket(tuple.src, tuple.dst))) == 0 || s.byTuple[tuple] == nil {
			t.Fatal("SYN not mapped")
		}
		return s.byTuple[tuple]
	}
	old := syn()
	if syn() != old {
		t.Fatal("same epoch retransmission replaced pending mapping")
	}
	epoch.Add(1)
	current := syn()
	if old == current || current.epoch != 1 || s.byPort4[old.natPort] != nil {
		t.Fatal("stale pending mapping retained after epoch change")
	}
	current.accepted.Store(true)
	epoch.Add(1)
	if syn() != current {
		t.Fatal("active mapping disrupted by epoch change")
	}
}

func TestManagedAcceptFatalHoldsDeviceUntilExplicitClose(t *testing.T) {
	d := newScriptedDevice(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := StartManaged(ctx, Config{Device: d, Ingress: &testIngress{}, Admitting: func() bool { return true }, Epoch: func() uint64 { return 1 }})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(context.Background())
	cause := errors.New("permanent accept failure")
	r.tcpSys.acceptLoop(func() (*net.TCPConn, error) { return nil, cause }, false)
	select {
	case <-r.Failed():
	default:
		t.Fatal("failure not published")
	}
	if !errors.Is(r.Err(), cause) || r.reserve() || r.Resume() == nil {
		t.Fatal("fatal did not latch the admission fence")
	}
	cancel()
	select {
	case <-d.closed:
		t.Fatal("destroyed Wintun before manager withdrawal")
	case <-time.After(25 * time.Millisecond):
	}
	closeCtx, done := context.WithTimeout(context.Background(), time.Second)
	defer done()
	if err := r.Close(closeCtx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-d.closed:
	default:
		t.Fatal("explicit Close did not destroy device")
	}
}

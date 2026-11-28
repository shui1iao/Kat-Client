package clientcore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/tunplatform"
)

type trackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackingConn) Close() error {
	c.closed.Store(true)
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

func TestPushListenerCloseNoDeadlockWhenFull(t *testing.T) {
	ln := newPushListener(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 17892})

	const capSize = 64
	queued := make([]*trackingConn, 0, capSize)
	for i := 0; i < capSize; i++ {
		c1, c2 := net.Pipe()
		defer c2.Close()
		tc := &trackingConn{Conn: c1}
		if !ln.push(tc) {
			t.Fatalf("push %d unexpectedly returned false before buffer full", i)
		}
		queued = append(queued, tc)
	}

	// Now channel buffer (64) is full; push #65 must block until Close() unblocks it.
	extra1, extra2 := net.Pipe()
	defer extra2.Close()
	blockedConn := &trackingConn{Conn: extra1}

	pushStarted := make(chan struct{})
	pushResult := make(chan bool, 1)
	go func() {
		close(pushStarted)
		pushResult <- ln.push(blockedConn)
	}()
	<-pushStarted
	// Give the goroutine a brief moment to enter the blocking select in push().
	time.Sleep(15 * time.Millisecond)

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- ln.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pushListener.Close deadlocked while push() was blocked on full channel")
	}

	select {
	case ok := <-pushResult:
		if ok {
			t.Fatal("blocked push() returned true after Close(), expected false")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked push() did not return after Close()")
	}

	for i, tc := range queued {
		if !tc.closed.Load() {
			t.Fatalf("queued unaccepted conn %d was not closed by pushListener.Close()", i)
		}
	}

	// Subsequent pushes after Close() must immediately return false.
	after1, after2 := net.Pipe()
	defer after2.Close()
	defer after1.Close()
	if ln.push(&trackingConn{Conn: after1}) {
		t.Fatal("push() after Close() must return false")
	}
}

type writeFailConn struct {
	net.Conn
	readUnblock chan struct{}
	closeOnce   sync.Once
}

func (c *writeFailConn) Read(p []byte) (int, error) {
	<-c.readUnblock
	return 0, io.EOF
}

func (c *writeFailConn) Write(p []byte) (int, error) {
	return 0, errors.New("injected downstream write failure")
}

func (c *writeFailConn) Close() error {
	c.closeOnce.Do(func() { close(c.readUnblock) })
	return nil
}

func TestMixedForwardSOCKSSymmetricCloseOnDownstreamError(t *testing.T) {
	upLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()

	go func() {
		conn, err := upLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var b [1]byte
		_, _ = io.ReadFull(conn, b[:])
		// Write back bytes so forwardSOCKS copyHTTPBridge(client, up) triggers Write error.
		_, _ = conn.Write([]byte("trigger-downstream-write-err"))
		_, _ = io.Copy(io.Discard, conn)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mb := &mixedBridge{ctx: ctx, cancel: cancel}
	mb.socksAddr.Store(upLn.Addr().String())

	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	client := &writeFailConn{Conn: p1, readUnblock: make(chan struct{})}

	done := make(chan struct{})
	go func() {
		defer close(done)
		mb.forwardSOCKS(client, []byte{0x05})
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = client.Close()
		t.Fatal("forwardSOCKS hung instead of symmetrically closing on downstream copy error")
	}
}

func TestRetiredMixedBridgesGarbageCollected(t *testing.T) {
	hp := reserveFreeTCPPort(t)
	sp := reserveFreeTCPPort(t)
	ports := make([]int, 6)
	for i := range ports {
		ports[i] = reserveFreeTCPPort(t)
	}

	ws := t.TempDir()
	h, err := Open(ws)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	makeDoc := func(mp int) string {
		return fmt.Sprintf(`{
			"schema_version":1,
			"client":{
				"mode":"direct",
				"global_group":"",
				"probe_url":"https://www.gstatic.com/generate_204",
				"http_port":%d,
				"socks_port":%d,
				"allow_lan":false,
				"mixed_port":%d,
				"ipv6":false
			},
			"kernel":{"security":{"allow_loopback":true}}
		}`, hp, sp, mp)
	}

	if _, aerr := h.Apply(makeDoc(ports[0])); aerr != nil {
		t.Fatal(aerr)
	}
	if _, serr := h.Start(); serr != nil {
		t.Fatal(serr)
	}

	for i := 1; i < len(ports); i++ {
		if _, aerr := h.Apply(makeDoc(ports[i])); aerr != nil {
			t.Fatalf("reload %d failed: %v", i, aerr)
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			h.mu.Lock()
			allClosed := true
			for _, rm := range h.retiredMixed {
				if !rm.isClosed() {
					allClosed = false
					break
				}
			}
			h.mu.Unlock()
			if allClosed {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	h.mu.Lock()
	retiredLen := len(h.retiredMixed)
	h.mu.Unlock()
	if retiredLen > 1 {
		t.Fatalf("retiredMixed was not pruned across reloads: len=%d, want <= 1", retiredLen)
	}
}

func TestSameMixedPortHostSwapFailureRollsBackHTTPBridge(t *testing.T) {
	hp := reserveFreeTCPPort(t)
	sp := reserveFreeTCPPort(t)
	mp := reserveFreeTCPPort(t)

	ws := t.TempDir()
	h, err := Open(ws)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	makeDoc := func(allowLAN bool) string {
		return fmt.Sprintf(`{
			"schema_version":1,
			"client":{
				"mode":"direct",
				"global_group":"",
				"probe_url":"https://www.gstatic.com/generate_204",
				"http_port":%d,
				"socks_port":%d,
				"allow_lan":%v,
				"mixed_port":%d,
				"ipv6":false
			},
			"kernel":{"security":{"allow_loopback":true}}
		}`, hp, sp, allowLAN, mp)
	}

	if _, aerr := h.Apply(makeDoc(false)); aerr != nil {
		t.Fatalf("initial Apply failed: %v", aerr)
	}
	if _, serr := h.Start(); serr != nil {
		t.Fatalf("Start failed: %v", serr)
	}

	// Occupy 127.0.0.2:mp so binding 0.0.0.0:mp fails while 127.0.0.1:mp stays bindable.
	blocker, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.2:%d", mp))
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2:%d on this host: %v", mp, err)
	}
	defer blocker.Close()

	if _, aerr := h.Apply(makeDoc(true)); aerr == nil {
		t.Fatal("expected Apply(allow_lan=true) to fail due to blocked 0.0.0.0:mixed_port")
	}

	h.mu.Lock()
	httpAddr := h.bridge.listener.Addr().String()
	mixedAddr := ""
	if h.mixed != nil {
		mixedAddr = h.mixed.listener.Addr().String()
	}
	allowLAN := h.doc.client.AllowLAN
	h.mu.Unlock()

	wantHTTP := fmt.Sprintf("127.0.0.1:%d", hp)
	wantMixed := fmt.Sprintf("127.0.0.1:%d", mp)
	if allowLAN {
		t.Fatal("h.doc.client.AllowLAN should remain false after rollback")
	}
	if httpAddr != wantHTTP {
		t.Fatalf("h.bridge listener after rollback = %q, want %q (must NOT remain on 0.0.0.0)", httpAddr, wantHTTP)
	}
	if mixedAddr != wantMixed {
		t.Fatalf("h.mixed listener after rollback = %q, want %q", mixedAddr, wantMixed)
	}

	// Prove 0.0.0.0:hp is not held by binding 127.0.0.2:hp cleanly.
	probeBind, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.2:%d", hp))
	if err != nil {
		t.Fatalf("127.0.0.2:%d could not bind -> HTTP listener still exposed on 0.0.0.0: %v", hp, err)
	}
	_ = probeBind.Close()

	if !probeHTTPReady(wantHTTP) {
		t.Fatalf("restored HTTP bridge on %s is not ready", wantHTTP)
	}
	if !probeHTTPReady(wantMixed) || !probeSOCKS5Ready(wantMixed) {
		t.Fatalf("restored mixed bridge on %s is not ready", wantMixed)
	}
}

type fakeTUNManager struct {
	mu      sync.Mutex
	calls   [][]netip.Prefix
	failErr error
}

func (f *fakeTUNManager) Prepare(context.Context) (tunplatform.Prepared, error) {
	return tunplatform.Prepared{}, nil
}
func (f *fakeTUNManager) Commit(context.Context, uint64) (tunplatform.Status, error) {
	return tunplatform.Status{Enabled: true, State: "on"}, nil
}
func (f *fakeTUNManager) Disable(context.Context) (tunplatform.Status, error) {
	return tunplatform.Status{State: "off", CleanupComplete: true}, nil
}
func (f *fakeTUNManager) Status() tunplatform.Status {
	return tunplatform.Status{Enabled: true, State: "on"}
}
func (f *fakeTUNManager) Close() error { return nil }
func (f *fakeTUNManager) DataPlaneMemoryStats() (uint64, uint64, uint64, bool) {
	return 0, 0, 0, false
}
func (f *fakeTUNManager) SetExcludeCIDRs(_ context.Context, excludes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := append([]netip.Prefix(nil), excludes...)
	f.calls = append(f.calls, cp)
	return f.failErr
}

func TestApplyPropagatesTUNSetExcludeCIDRsErrorAndRollsBack(t *testing.T) {
	hp := reserveFreeTCPPort(t)
	sp := reserveFreeTCPPort(t)
	mp := reserveFreeTCPPort(t)

	ws := t.TempDir()
	h, err := Open(ws)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	makeDoc := func(allowLAN bool, exclJSON string) string {
		return fmt.Sprintf(`{
			"schema_version":1,
			"client":{
				"mode":"direct",
				"global_group":"",
				"probe_url":"https://www.gstatic.com/generate_204",
				"http_port":%d,
				"socks_port":%d,
				"allow_lan":%v,
				"mixed_port":%d,
				"ipv6":false,
				"tun_exclude_cidrs":%s
			},
			"kernel":{"security":{"allow_loopback":true}}
		}`, hp, sp, allowLAN, mp, exclJSON)
	}

	if _, aerr := h.Apply(makeDoc(false, `[]`)); aerr != nil {
		t.Fatalf("initial Apply failed: %v", aerr)
	}
	if _, serr := h.Start(); serr != nil {
		t.Fatalf("Start failed: %v", serr)
	}

	beforeDisk, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: SetExcludeCIDRs fails -> Apply MUST propagate error and restore disk + h.doc.
	ft := &fakeTUNManager{failErr: tunplatform.At("route_exclude", "JOURNAL_LIMIT", errors.New("injected WAL limit"))}
	h.mu.Lock()
	h.tun = ft
	h.mu.Unlock()

	if _, aerr := h.Apply(makeDoc(false, `["10.0.0.0/8"]`)); aerr == nil {
		t.Fatal("expected Apply to propagate SetExcludeCIDRs error, got nil")
	}
	h.mu.Lock()
	gotExcl := append([]string(nil), h.doc.client.TUNExcludeCIDRs...)
	h.mu.Unlock()
	if len(gotExcl) != 0 {
		t.Fatalf("h.doc.client.TUNExcludeCIDRs mutated despite SetExcludeCIDRs error: %v", gotExcl)
	}
	afterDisk, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterDisk) != string(beforeDisk) {
		t.Fatalf("disk document was not rolled back after SetExcludeCIDRs error")
	}

	// Case 2: SetExcludeCIDRs succeeds, then sameMixedPortHostSwap fails -> TUN excludes must be rolled back!
	ft.mu.Lock()
	ft.failErr = nil
	ft.calls = nil
	ft.mu.Unlock()

	blocker, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.2:%d", mp))
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2:%d on this host: %v", mp, err)
	}
	defer blocker.Close()

	if _, aerr := h.Apply(makeDoc(true, `["10.0.0.0/8"]`)); aerr == nil {
		t.Fatal("expected Apply to fail on blocked mixed_port host swap")
	}

	ft.mu.Lock()
	calls := append([][]netip.Prefix(nil), ft.calls...)
	ft.mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("expected 2 SetExcludeCIDRs calls (apply + rollback), got %d: %v", len(calls), calls)
	}
	if len(calls[0]) != 1 || calls[0][0].String() != "10.0.0.0/8" {
		t.Fatalf("unexpected first SetExcludeCIDRs call: %v", calls[0])
	}
	if len(calls[1]) != 0 {
		t.Fatalf("expected rollback SetExcludeCIDRs call to restore empty slice, got %v", calls[1])
	}

	h.mu.Lock()
	h.tun = nil
	h.mu.Unlock()
}

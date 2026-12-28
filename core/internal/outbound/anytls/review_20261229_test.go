package anytls

import (
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

func TestReturnedSessionServesWarmWaiter(t *testing.T) {
	cert, ks := katFixture(t)
	echo := tcpEchoServer(t)
	opt := baseOptions(ks.addr, testPassword, &outbound.TLSOptions{PinSHA256: cert.pin})
	opt.IdleSessions = 4
	o := newTestOutbound(t, opt, &countingDialer{})
	c, err := o.DialTCP(ctxTimeout(t, 5*time.Second), echo)
	if err != nil {
		t.Fatal(err)
	}
	if err := echoRoundTrip(c, []byte("ready")); err != nil {
		t.Fatal(err)
	}
	// One standby handshake hangs while the only live session is returned.
	o.mu.Lock()
	target, warming := o.warmTarget, o.warming
	o.warmTarget, o.warming = 1, 1
	o.mu.Unlock()
	defer func() { o.mu.Lock(); o.warmTarget, o.warming = target, warming; o.mu.Unlock() }()
	ch := o.waitWarmingChan()
	if ch == nil {
		t.Fatal("no waiter registered")
	}
	_ = c.Close()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("waiter kept waiting for the hung handshake")
	}
}

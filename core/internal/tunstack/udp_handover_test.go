package tunstack

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestCarryOnlyFullySentSameFamilyDirectUDP(t *testing.T) {
	epoch := uint64(11)
	admit := true
	r := &Runtime{ctx: context.Background(), cfg: Config{Admitting: func() bool { return admit }, Epoch: func() uint64 { return epoch }}, active: map[net.Conn]struct{}{}, udpSources: map[sourceKey]*sourceConn{}, udpDrained: make(chan struct{})}
	mk := func(endpoint string, completed bool) *sourceConn {
		key := sourceKey{netip.MustParseAddrPort(endpoint), epoch}
		life, cancel := context.WithCancel(r.ctx)
		c := &sourceConn{r: r, key: key, cancel: cancel, closed: make(chan struct{}), admitted: 1}
		if completed {
			c.DirectDatagramDone()
		}
		r.udpSources[key] = c
		r.active[c] = struct{}{}
		r.udpHandlers++
		r.pending++
		r.wg.Add(1)
		go func() { <-life.Done(); r.release(c) }()
		return c
	}
	keep := mk("198.18.0.1:5000", true)
	busy := mk("198.18.0.1:5001", false)
	changed := mk("[fd4b:6174::1]:5000", true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	admit = false
	if err := r.QuiesceExceptDirect(ctx, false); err != nil {
		t.Fatal(err)
	}
	if keep.DatagramCurrent() || r.udpHandlers != 1 {
		t.Fatal("admitted while paused or old handler still running")
	}
	epoch++
	if err := r.Resume(); err != nil {
		t.Fatal(err)
	}
	if keep.AdmittedUDPEpoch(epoch) {
		t.Fatal("resume bypassed OS gate")
	}
	admit = true
	if !keep.AdmittedUDPEpoch(epoch) || keep.AdmittedUDPEpoch(epoch-1) || busy.DatagramCurrent() || changed.DatagramCurrent() {
		t.Fatal("wrong source survived handover")
	}
	r.Quiesce()
	if err := r.DrainUDP(ctx); err != nil {
		t.Fatal(err)
	}
	r.wg.Wait()
}

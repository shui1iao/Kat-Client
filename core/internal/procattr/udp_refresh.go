package procattr

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"
)

// UDPRefreshGate belongs to one TUN source. Only an early positive-cache
// refresh may open it. It never supplies an identity for routing a packet.
type UDPRefreshGate struct{ active atomic.Pointer[udpRefresh] }

type udpRefresh struct {
	gate   *UDPRefreshGate
	ctx    context.Context
	source netip.AddrPort
	until  time.Time // monotonic upper bound pinned to the original cache deadline
}

// The native syscall can outlive its caller. A late failure from an older
// lookup must not revoke a later window on the same source.
func (r *udpRefresh) stop() {
	if r != nil {
		r.gate.active.CompareAndSwap(r, nil)
	}
}

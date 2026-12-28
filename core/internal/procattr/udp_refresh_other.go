//go:build !windows

package procattr

import (
	"context"
	"net/netip"
	"time"
)

func UDPReplyDeadline(netip.AddrPort, Identity) time.Time { return time.Time{} }

func (*UDPRefreshGate) PermitReply() bool { return false }

func cachedOrRefresh(_ context.Context, q Query) (Identity, bool, *udpRefresh) {
	id, ok := cachedUDPTuple(q)
	return id, ok, nil
}

func publishUDPTuple(ctx context.Context, q Query, id Identity) Identity {
	if ctx.Err() == nil {
		storeUDPTuple(q, id)
	}
	return id
}

//go:build !linux

package kernel

import "net"

func tcpConnProgress(_ net.Conn) (received, acked uint64, ok bool) {
	return 0, 0, false
}

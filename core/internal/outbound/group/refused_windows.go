//go:build windows

package group

import (
	"errors"
	"syscall"
)

// Winsock codes. On Windows a failed connect reports these, which errors.Is
// does not equate with the syscall.E* names.
const (
	wsaenetdown     = syscall.Errno(10050)
	wsaenetunreach  = syscall.Errno(10051)
	wsaeconnrefused = syscall.Errno(10061)
)

func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, wsaeconnrefused)
}

// isNetUnavailable reports that this device has no route right now, which says
// nothing about the member. WSAEHOSTUNREACH is left out: the network can also
// report it for a server that is really gone.
func isNetUnavailable(err error) bool {
	return errors.Is(err, wsaenetunreach) || errors.Is(err, wsaenetdown) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.ENETDOWN)
}

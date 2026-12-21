package kernel

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestClientCloseWinsockSide(t *testing.T) {
	for _, code := range []syscall.Errno{10053, 10054} {
		for _, tc := range []struct {
			dir, op string
			local   bool
		}{
			{"upload", "read", true}, {"upload", "write", false},
			{"download", "read", false}, {"download", "write", true},
			{"response", "write", false}, {"upload", "unknown", false},
		} {
			err := &net.OpError{Op: "readfrom", Err: &net.OpError{Op: tc.op, Err: os.NewSyscallError("tcp", code)}}
			r := streamResult{err: err, direction: tc.dir}
			if r.clientClose() != (runtime.GOOS == "windows" && tc.local) {
				t.Fatalf("wrong classification: %s %s %d", tc.dir, tc.op, code)
			}
		}
	}
}

func TestClientReadDrainOnly(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	s := &Server{pool: newBufferPool(4096, 2)}
	s.cfg.Limits.DrainTimeout = Duration(10 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r := s.relayResult(ctx, streamTestConn{Conn: client}, streamTestConn{Conn: peer, readErr: io.EOF}, 0)
	if !errors.Is(r.err, os.ErrDeadlineExceeded) || !r.clientClose() {
		t.Fatalf("drain outcome: %+v", r)
	}
	for _, bad := range []streamResult{
		{direction: "upload", op: "read", err: r.err, drain: true},
		{direction: "download", op: "read", err: r.err, drain: true, clientDrainExpired: true},
		{direction: "upload", op: "write", err: r.err, drain: true, clientDrainExpired: true},
		{direction: "upload", op: "read", err: context.DeadlineExceeded, drain: true, clientDrainExpired: true},
		{direction: "upload", op: "read", err: syscall.Errno(10060), drain: true, clientDrainExpired: true},
	} {
		if bad.clientClose() {
			t.Fatalf("masked a real failure: %+v", bad)
		}
	}
}

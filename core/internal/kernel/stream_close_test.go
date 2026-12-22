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
			{"download", "close", false}, // inferred inside a bulk copy, not CloseWrite
		} {
			err := &net.OpError{Op: "readfrom", Err: &net.OpError{Op: tc.op, Err: os.NewSyscallError("tcp", code)}}
			r := streamResult{err: err, direction: tc.dir}
			if r.clientClose() != (runtime.GOOS == "windows" && tc.local) {
				t.Fatalf("wrong classification: %s %s %d", tc.dir, tc.op, code)
			}
		}
		for _, dir := range []string{"upload", "download"} {
			err := &net.OpError{Op: "shutdown", Err: os.NewSyscallError("tcp", code)}
			r := streamResult{err: err, direction: dir, op: "close", drain: true}
			if r.clientClose() != (runtime.GOOS == "windows" && dir == "download") {
				t.Fatalf("wrong CloseWrite classification: %s %d", dir, code)
			}
		}
	}
}

// A partial deadline installation can wake a read even if SetDeadline
// reports failure. An earlier timeout is not proof of drain expiry either.
type streamDeadlineConn struct {
	streamTestConn
	fail, early bool
}

func (c streamDeadlineConn) SetDeadline(d time.Time) error {
	if c.early {
		d = time.Now().Add(-time.Second)
	}
	if err := c.Conn.SetDeadline(d); err != nil {
		return err
	}
	if c.fail {
		return errors.ErrUnsupported
	}
	return nil
}

func TestClientReadDrainOnly(t *testing.T) {
	for _, dir := range []string{"upload", "download"} {
		for _, tc := range []struct {
			name                                    string
			sourceFailed, otherFailed, early, quiet bool
		}{
			{name: "expired", quiet: true},
			{name: "other_failed", otherFailed: true, quiet: true},
			{name: "source_failed", sourceFailed: true},
			{name: "early", early: true},
		} {
			t.Run(dir+"/"+tc.name, func(t *testing.T) {
				a, b := net.Pipe()
				defer a.Close()
				defer b.Close()
				client := streamDeadlineConn{streamTestConn: streamTestConn{Conn: a}, fail: tc.sourceFailed, early: tc.early}
				target := streamDeadlineConn{streamTestConn: streamTestConn{Conn: b, readErr: io.EOF}, fail: tc.otherFailed}
				if dir == "download" {
					client, target = target, client
				}
				var warnings int
				log := &failureLog{write: func([]byte) error { warnings++; return nil }}
				s := &Server{pool: newBufferPool(4096, 2), core: &core{failures: log}}
				s.cfg.Limits.DrainTimeout = Duration(20 * time.Millisecond)
				if tc.early {
					s.cfg.Limits.DrainTimeout = Duration(time.Minute)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				r := s.relayResult(ctx, client, target, 0)
				if !errors.Is(r.err, os.ErrDeadlineExceeded) || !r.drain || r.direction != dir || r.op != "read" || r.clientClose() != tc.quiet {
					t.Fatalf("drain outcome: %+v", r)
				}
				s.cfg.SetClientLogSink(func(ClientLogEvent) {})
				s.tcpFailure("http", -1, nil, r)
				if (warnings == 0) != tc.quiet {
					t.Fatalf("client warning count: %d", warnings)
				}
				if tc.quiet {
					s.cfg.SetClientLogSink(nil)
					s.tcpFailure("http", -1, nil, r)
					if warnings != 1 {
						t.Fatal("ordinary server warning suppressed")
					}
				}
			})
		}
		for _, bad := range []streamResult{
			{direction: dir, op: "read", err: os.ErrDeadlineExceeded, drain: true},
			{direction: dir, op: "read", err: os.ErrDeadlineExceeded, readDrainExpired: true},
			{direction: dir, op: "write", err: os.ErrDeadlineExceeded, drain: true, readDrainExpired: true},
			{direction: dir, op: "read", err: context.DeadlineExceeded, drain: true, readDrainExpired: true},
			{direction: dir, op: "read", err: syscall.Errno(10060), drain: true, readDrainExpired: true},
			{direction: dir, op: "read", err: errors.Join(os.ErrDeadlineExceeded, io.ErrUnexpectedEOF), drain: true, readDrainExpired: true},
			{direction: "download", op: "read", err: syscall.Errno(10054), drain: true, readDrainExpired: true},
		} {
			if bad.clientClose() {
				t.Fatalf("masked a real failure: %+v", bad)
			}
		}
	}
}

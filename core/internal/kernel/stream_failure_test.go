package kernel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	oss "github.com/shui1iao/Kat/internal/outbound/ss"
)

func startStreamFailureTest(t *testing.T) (*Server, *KernelLogEvent) {
	t.Helper()
	var warning KernelLogEvent
	s := startTest(t, Inbound{Protocol: "socks5"}, func(c *Config) {
		c.SetClientLogSink(func(ClientLogEvent) {})
		c.SetKernelLogSink(func(e KernelLogEvent) {
			if strings.Contains(e.Message, "reason=stream_io") {
				warning = e
			}
		})
	})
	return s, &warning
}

func TestStreamFailureHTTPResponse(t *testing.T) {
	s, warning := startStreamFailureTest(t)
	target := sinkTCP(t, "tcp4", "127.0.0.1:0", func(net.Conn) {})
	a, b := net.Pipe()
	defer b.Close()
	want := fmt.Errorf("secret.example: %w", context.DeadlineExceeded)
	if got := s.ServeHTTPConnect(context.Background(), a, target.String(), HTTPDirectParams{}, func() error { return want }); got != want {
		t.Fatalf("response error changed: %v", got)
	}
	if warning.Level != "warn" || warning.Message != "kat event=failure stage=relay reason=stream_io protocol=other inbound=-1 suppressed=0 in_kind=http out_kind=direct direction=response io_op=write category=timeout" {
		t.Fatalf("unexpected response warning: %+v", warning)
	}
}

// Fail the first read after the SOCKS greeting and CONNECT request. The
// handler must use the relay result, not the outer successful parse error.
type streamSOCKSConn struct{ recordChunkConn }

func (c *streamSOCKSConn) Read(p []byte) (int, error) {
	n, err := c.recordChunkConn.Read(p)
	if err == io.EOF {
		return 0, context.DeadlineExceeded
	}
	return n, err
}

func TestStreamFailureSOCKSRelay(t *testing.T) {
	s, warning := startStreamFailureTest(t)
	target := sinkTCP(t, "tcp4", "127.0.0.1:0", func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	c := &streamSOCKSConn{}
	c.readChunks = [][]byte{appendAddress([]byte{5, 1, 0, 5, 1, 0}, target)}
	in := s.cfg.Inbounds[0]
	if !s.tryRef() {
		t.Fatal("server unavailable")
	}
	if !s.admit(c, in) {
		s.unref()
		t.Fatal("connection refused")
	}
	s.handle(c, in)
	if warning.Level != "warn" || !strings.HasSuffix(warning.Message, " in_kind=socks5 out_kind=direct direction=upload io_op=read category=timeout") {
		t.Fatalf("unexpected relay warning: %+v", warning)
	}
}

type streamTestLeaf struct {
	outbound.Outbound
	kind string
}

func (l streamTestLeaf) Type() string { return l.kind }

func TestStreamFailureSafeReadCategory(t *testing.T) {
	// Obtain a real SS sentinel via local address validation, before any dial.
	_, invalid := new(oss.Outbound).DialTCP(context.Background(), outbound.Addr{})
	if invalid == nil || oss.SafeFailure(invalid) != "protocol" {
		t.Fatal("expected typed SS validation error")
	}
	wrapped := fmt.Errorf("secret.example 203.0.113.42: %w", invalid)
	s := &Server{rt: &routingRuntime{nodes: map[string]outbound.Outbound{"private": streamTestLeaf{kind: "shadowsocks"}}}}
	f := &flow{s: s, chain: []string{"private"}}
	for _, tc := range []struct {
		op       string
		err      error
		category string
	}{
		{"read", wrapped, "protocol"},
		{"read", errors.Join(wrapped, os.ErrDeadlineExceeded), "timeout"},
		{"read", errors.New("secret.example 203.0.113.42"), "unknown"},
		{"write", wrapped, "unknown"},
	} {
		r := streamResult{direction: "download", op: tc.op, err: tc.err, drain: true}
		line := (streamFailure{f, r}).appendFields([]byte("kat event=failure stage=relay reason=stream_io protocol=other inbound=-1 suppressed=0"), "http")
		if strings.Contains(string(line), "secret") || strings.Contains(string(line), "203.0.113.42") || strings.Contains(string(line), "private") {
			t.Fatal("private data reached the failure log")
		}
		e, ok := safeClientLog(time.Now(), levelWarn, line)
		want := StreamEvidence{Inbound: "http", Outbound: "shadowsocks", Direction: "download", Operation: tc.op, Category: tc.category, Drain: true}
		if !ok || e.Detail == nil || e.Detail.Stream == nil || *e.Detail.Stream != want {
			t.Fatalf("wrong stream projection: %s", line)
		}
	}
}

func TestStreamFailurePrivateAndRateLimited(t *testing.T) {
	var buf bytes.Buffer
	enabled := false
	l := &failureLog{allow: func() bool { return enabled }, write: func(p []byte) error { _, e := buf.Write(p); return e }}
	s := &Server{core: &core{failures: l}, rt: &routingRuntime{nodes: map[string]outbound.Outbound{
		"socks5": relayOutbound{Outbound: streamTestLeaf{kind: "trojan"}},
		"bad":    streamTestLeaf{kind: "password=secret"},
	}}}
	f := &flow{s: s, chain: []string{"private-group", "socks5"}}
	readErr := &net.OpError{Op: "read", Net: "secret", Err: syscall.EINVAL}
	r := streamResult{direction: "download", drain: true, err: &net.OpError{Op: "readfrom", Err: readErr}}
	now := time.Unix(200, 0)
	l.emit(failTCPIO, "socks5", 1, now, streamFailure{f, r})
	enabled = true
	l.emit(failTCPIO, "socks5", 1, now, streamFailure{f, r})
	l.emit(failTCPIO, "http", -1, now.Add(time.Second), streamFailure{f, r})
	want := fmt.Sprintf("kat event=failure stage=relay reason=stream_io protocol=socks5 inbound=1 suppressed=0 in_kind=socks5 out_kind=trojan direction=download io_op=read category=os_error native=%d drain=true\n", uint32(syscall.EINVAL))
	if buf.String() != want {
		t.Fatalf("wrong winner or suppression: %q", buf.String())
	}
	buf.Reset()
	f.chain = []string{"bad"}
	bad := streamResult{direction: "secret", err: &net.OpError{Op: "secret", Err: errors.New("203.0.113.42")}}
	l.emit(failTCPIO, "secret", 1, now.Add(5*time.Second), streamFailure{f, bad})
	if buf.String() != "kat event=failure stage=relay reason=stream_io protocol=other inbound=1 suppressed=1 in_kind=unknown out_kind=unknown direction=unknown io_op=unknown category=unknown\n" {
		t.Fatalf("unsafe or missing fields: %q", buf.String())
	}
	buf.Reset()
	s.tcpFailure("http", -1, f, streamResult{err: io.EOF})
	s.tcpFailure("http", -1, f, r)
	if buf.String() != "kat event=failure stage=relay reason=stream_io protocol=other inbound=-1 suppressed=0\n" || l.buckets[failTCPIO].suppressed.Load() != 0 {
		t.Fatalf("ordinary server output changed: %q", buf.String())
	}
}

// One transfer is scripted; the reverse read stays blocked until the original
// relay closes the connection or applies its drain deadline.
type streamTestConn struct {
	net.Conn
	readErr, writeErr, halfErr error
	payload                    bool
}

func (c streamTestConn) Read(p []byte) (int, error) {
	if c.payload {
		p[0] = 1
		return 1, io.EOF
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	return c.Conn.Read(p)
}
func (c streamTestConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.Conn.Write(p)
}
func (c streamTestConn) CloseWrite() error { return c.halfErr }

func TestStreamRelayErrorIdentityAndDirection(t *testing.T) {
	want := errors.New("stream error")
	for _, tc := range []struct {
		name, direction, op string
		client, target      streamTestConn
		drain               bool
	}{
		{"upload_read", "upload", "read", streamTestConn{readErr: want}, streamTestConn{}, false},
		{"download_write", "download", "write", streamTestConn{writeErr: want}, streamTestConn{payload: true}, false},
		{"upload_half_close", "upload", "close", streamTestConn{readErr: io.EOF}, streamTestConn{halfErr: want}, false},
		{"download_half_close", "download", "close", streamTestConn{halfErr: want}, streamTestConn{readErr: io.EOF}, false},
		{"download_drain", "download", "read", streamTestConn{readErr: io.EOF}, streamTestConn{}, true},
	} {
		for _, size := range []int{4 << 10, 64 << 10} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, size), func(t *testing.T) {
				s := &Server{pool: newBufferPool(size, 2)}
				s.cfg.Limits.DrainTimeout = Duration(time.Millisecond)
				client, target := tc.client, tc.target
				client.Conn, target.Conn = net.Pipe()
				defer client.Close()
				defer target.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				r := s.relayResult(ctx, client, target, 0)
				if r.direction != tc.direction || r.op != tc.op || r.drain != tc.drain {
					t.Fatalf("wrong relay metadata: %+v", r)
				}
				if (!tc.drain && r.err != want) || (tc.drain && !errors.Is(r.err, os.ErrDeadlineExceeded)) {
					t.Fatalf("wrong original error: %v", r.err)
				}
			})
		}
	}
}

type ssReadProbe struct {
	streamTestConn
	issue string
}

func (c ssReadProbe) SSReadIssue(error) (string, string) { return c.issue, "" }
func TestSSFailurePhaseAndPrivacy(t *testing.T) {
	s := &Server{pool: newBufferPool(4096, 2), rt: &routingRuntime{nodes: map[string]outbound.Outbound{"private": streamTestLeaf{kind: "shadowsocks"}}}}
	s.cfg.SetClientLogSink(func(ClientLogEvent) {})
	f := &flow{s: s, chain: []string{"private"}}
	for _, tc := range []struct{ issue, category string }{{"obfs_invalid", "protocol"}, {"obfs_limit", "frame_limit"}, {"obfs_incomplete", "read_failed"}, {"obfs_transport", "read_failed"}, {"first_send", "write_failed"}, {"response_read", "unknown"}, {"private.example", "unknown"}} {
		a, b := net.Pipe()
		want := errors.New("secret.example")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		r := s.relayResult(ctx, a, ssReadProbe{streamTestConn{Conn: b, readErr: want}, tc.issue}, time.Minute)
		cancel()
		a.Close()
		b.Close()
		if r.err != want || r.ssIssue != tc.issue {
			t.Fatal("diagnostics altered relay result", r)
		}
		line := (streamFailure{f, r}).appendFields([]byte("kat event=failure stage=relay reason=stream_io protocol=other inbound=-1 suppressed=0"), "http")
		e, ok := safeClientLog(time.Now(), levelWarn, line)
		if !ok || e.Detail == nil || e.Detail.Stream == nil || e.Detail.Stream.Category != tc.category || bytes.Contains(line, []byte("example")) {
			t.Fatal(string(line))
		}
		if tc.issue != "private.example" && e.Detail.Stream.SSIssue != tc.issue {
			t.Fatal("missing issue", e.Detail.Stream)
		}
	}
	r := streamResult{err: os.ErrDeadlineExceeded, direction: "download", op: "read", ssIssue: "first_send", drain: true, readDrainExpired: true}
	if r.clientClose() {
		t.Fatal("first send hidden as drain read")
	}
}

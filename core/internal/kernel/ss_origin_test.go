package kernel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/outbound/group"
	"github.com/shui1iao/Kat/internal/outbound/ss"
)

// The only simulated part is the carrier below the first SS hop. No real
// remote endpoint, timers racing a server, or synthetic SS issue labels.
type ssOriginCarrier struct {
	outbound.Dialer
	conn net.Conn
}

func (c ssOriginCarrier) DialTCP(context.Context, outbound.Addr) (net.Conn, error) {
	return c.conn, nil
}
func (c ssOriginCarrier) UDP() bool { return false }

type ssOriginWire struct {
	net.Conn
	input io.Reader
	err   error
}

func (c ssOriginWire) Write(p []byte) (int, error) { return len(p), nil }
func (c ssOriginWire) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	return c.input.Read(p)
}

func TestSSReadIssueAcrossLayers(t *testing.T) {
	for _, path := range []struct {
		name            string
		prior, leafObfs bool
		groups          int
		origin          string
	}{
		{"single", false, true, 0, "current"},
		{"via", true, false, 0, "underlay"},
		{"via-smart", true, false, 1, "underlay"},
		{"both-nested-smart", true, true, 2, "underlay"},
		{"single-nested-smart", false, true, 2, "current"},
	} {
		for _, tc := range []struct {
			name, header    string
			err             error
			issue, category string
		}{
			{"invalid", "private.example\r\n\r\n", nil, "obfs_invalid", "protocol"},
			{"limit", strings.Repeat("x", 8192), nil, "obfs_limit", "frame_limit"},
			{"partial", "HTTP/1.1 10", nil, "obfs_incomplete", "read_failed"},
			{"reset", "", &net.OpError{Op: "read", Net: "tcp", Err: syscall.Errno(10054)}, "obfs_transport", "read_failed"},
			{"other", "", errors.New("private.example"), "obfs_transport", "read_failed"},
		} {
			t.Run(path.name+"/"+tc.name, func(t *testing.T) {
				client, peer := net.Pipe()
				wire, remote := net.Pipe()
				defer client.Close()
				defer peer.Close()
				defer wire.Close()
				defer remote.Close()
				var via outbound.Dialer = ssOriginCarrier{conn: ssOriginWire{wire, strings.NewReader(tc.header), tc.err}}
				hop := func(name string, obfs bool) outbound.Outbound {
					opts := outbound.Options{Name: name, Type: "shadowsocks", Server: "127.0.0.1", Port: 1, Method: "aes-128-gcm", Password: "fixture"}
					if obfs {
						opts.Obfs = &outbound.SSObfsOptions{Mode: "http", Host: "example.com"}
					}
					node, err := ss.New(opts, underlay{via})
					if err != nil {
						t.Fatal(err)
					}
					return node
				}
				if path.prior {
					via = hop("first", true)
				}
				leaf := hop("leaf", path.leafObfs)
				node := leaf
				for i := range path.groups {
					name := []string{"inner", "outer"}[i]
					g, err := group.New(group.Options{Name: name, Type: group.TypeSmart, Members: []string{node.Name()}, Fixed: node.Name(), Probe: &group.ProbeOptions{URL: "http://probe.test/"}}, []outbound.Outbound{node}, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer g.Close()
					node = g
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				out, err := node.DialTCP(ctx, outbound.Addr{Host: "example.org", Port: 443})
				if err != nil {
					t.Fatal(err)
				}
				defer out.Close()
				// Send before relay so this test concerns only response reads.
				if n, err := out.Write([]byte{1}); err != nil || n != 1 {
					t.Fatal(n, err)
				}
				s := &Server{pool: newBufferPool(65536, 2), rt: &routingRuntime{nodes: map[string]outbound.Outbound{"leaf": leaf}}}
				s.cfg.SetClientLogSink(func(ClientLogEvent) {})
				r := s.relayResult(ctx, client, out, time.Minute)
				if ss.SafeFailure(r.err) != "read_failed" || r.ssIssue != tc.issue || r.ssOrigin != path.origin || r.drain {
					t.Fatalf("unexpected relay result: %+v", r)
				}
				f := &flow{s: s, chain: []string{"leaf"}}
				line := (streamFailure{f, r}).appendFields([]byte("kat event=failure stage=relay reason=stream_io protocol=other inbound=-1 suppressed=0"), "http")
				e, ok := safeClientLog(time.Now(), levelWarn, line)
				if !ok || e.Detail == nil || e.Detail.Stream == nil || bytes.Contains(line, []byte("private.example")) {
					t.Fatal("invalid or unsafe stream evidence")
				}
				got := e.Detail.Stream
				if got.SSOrigin != path.origin || got.SSIssue != tc.issue || got.Category != tc.category {
					t.Fatalf("wrong attribution: %+v", got)
				}
			})
		}
	}
}

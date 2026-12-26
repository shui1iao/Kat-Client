package kernel

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

func freeTCPPortForReloadTest(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestRebindTCPSkipsRetainedInboundKeys(t *testing.T) {
	entries := map[string]*tcpEntry{
		"127.0.0.1:17891": {key: "127.0.0.1:17891"},
		"127.0.0.1:17892": {key: "127.0.0.1:17892"},
	}

	// Retained key in keepKeys must NEVER be selected as a rebind conflict target.
	keepBoth := map[string]bool{
		"0.0.0.0:17891":   true,
		"127.0.0.1:17891": true,
	}
	if got := findRebindConflictKey(entries, keepBoth, map[string]bool{}, "0.0.0.0:17891"); got != "" {
		t.Fatalf("expected empty conflictKey when oldKey is retained in keepKeys, got %q", got)
	}

	// Already-rebound key must NEVER be claimed twice.
	keepNewOnly := map[string]bool{"0.0.0.0:17891": true}
	if got := findRebindConflictKey(entries, keepNewOnly, map[string]bool{"127.0.0.1:17891": true}, "0.0.0.0:17891"); got != "" {
		t.Fatalf("expected empty conflictKey when oldKey already claimed in reboundOld, got %q", got)
	}

	// Ephemeral port 0 must never match.
	if got := findRebindConflictKey(entries, map[string]bool{}, map[string]bool{}, "0.0.0.0:0"); got != "" {
		t.Fatalf("expected empty conflictKey for port 0, got %q", got)
	}

	// Retired same-port old key not in keepKeys IS matched cleanly.
	if got := findRebindConflictKey(entries, keepNewOnly, map[string]bool{}, "0.0.0.0:17891"); got != "127.0.0.1:17891" {
		t.Fatalf("expected conflictKey 127.0.0.1:17891, got %q", got)
	}

	// End-to-end single-inbound host swap (127.0.0.1:P <-> 0.0.0.0:P) works in both directions.
	port := freeTCPPortForReloadTest(t)
	loopbackAddr := fmt.Sprintf("127.0.0.1:%d", port)
	wildcardAddr := fmt.Sprintf("0.0.0.0:%d", port)

	srv, err := Start(socksCfg(loopbackAddr))
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	}()

	if _, err := srv.ApplyConfig(socksCfg(wildcardAddr)); err != nil {
		t.Fatalf("host swap %s -> %s failed: %v", loopbackAddr, wildcardAddr, err)
	}
	if c, err := net.DialTimeout("tcp4", loopbackAddr, time.Second); err != nil {
		t.Fatalf("swapped wildcard listener not accepting on loopback: %v", err)
	} else {
		_ = c.Close()
	}

	if _, err := srv.ApplyConfig(socksCfg(loopbackAddr)); err != nil {
		t.Fatalf("host swap %s -> %s failed: %v", wildcardAddr, loopbackAddr, err)
	}
	if c, err := net.DialTimeout("tcp4", loopbackAddr, time.Second); err != nil {
		t.Fatalf("restored loopback listener not accepting: %v", err)
	} else {
		_ = c.Close()
	}
}

func TestCanceledCommitReleasesPreparedClient(t *testing.T) {
	s := c50Server(t, nil, nil)
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	g, p, err := s.core.prepare(s.CurrentConfig(), s.current())
	if err != nil {
		t.Fatal(err)
	}
	defer p.state.abort() // also release saveMu if an assertion fails before commit
	if g.clientLife == nil || g.clientLife.Err() != nil {
		t.Fatal("candidate has no live traffic scope")
	}
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if err := s.core.commitContext(canceled, g, p); err != context.Canceled {
		t.Fatalf("commit: %v", err)
	}
	if g.clientLife.Err() != context.Canceled || s.current() != s || s.clientLife.Err() != nil {
		t.Fatalf("aborted client=%v live client=%v", g.clientLife.Err(), s.clientLife.Err())
	}
}

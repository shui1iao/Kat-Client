package kernel

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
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

func TestRebindFailurePreservesSelection(t *testing.T) {
	dir := t.TempDir()
	stats := filepath.Join(dir, "x.stats.json")
	base := selectCfg(stats, "direct", "direct", "reject", "h")
	port := freeTCPPortForReloadTest(t)
	old := fmt.Sprintf("127.0.0.1:%d", port)
	base.Inbounds[0].Listen = old
	next := selectCfg(stats, "reject", "direct", "reject", "h")
	next.Inbounds[0].Listen = fmt.Sprintf("0.0.0.0:%d", port)
	s := startReloadable(t, base, &next)
	if err := s.Select("g", "h"); err != nil {
		t.Fatal(err)
	}
	path := selectStatePath(stats)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The other loopback address keeps the wildcard busy even after the
	// original listener closes. This reaches the deferred commit-time bind.
	busy, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.2:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	gen := s.GenerationID()
	if r, err := s.Reload("test"); err == nil || r.Stage != "bind_tcp" {
		t.Fatalf("expected bind_tcp, got %+v, %v", r, err)
	}
	if cur, src := currentOf(t, s, "g"); cur != "h" || src != "runtime" || s.GenerationID() != gen {
		t.Fatalf("generation=%d choice=%s source=%s", s.GenerationID(), cur, src)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Errorf("selection changed on failed bind: %s -> %s (%v)", before, after, err)
	}
	if leftovers, err := filepath.Glob(filepath.Join(dir, ".kat-reload-*")); err != nil || len(leftovers) != 0 {
		t.Errorf("reload leftovers: %v (%v)", leftovers, err)
	}
	c, err := net.DialTimeout("tcp4", old, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	_ = busy.Close()
	if _, err := s.Reload("retry"); err != nil {
		t.Fatal(err)
	}
	if cur, src := currentOf(t, s, "g"); cur != "reject" || src != "config" {
		t.Fatal(cur, src)
	}
}

func TestRebindStateInstallFailureRestoresListener(t *testing.T) {
	port := freeTCPPortForReloadTest(t)
	base := socksCfg(fmt.Sprintf("127.0.0.1:%d", port))
	next := socksCfg(fmt.Sprintf("0.0.0.0:%d", port))
	next.Stats = &StatsOptions{File: filepath.Join(t.TempDir(), "y.stats.json")}
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}
	s := startReloadable(t, base, &next)
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	previous := s.current()
	g, p, err := s.core.prepare(next, previous)
	if err != nil {
		t.Fatal(err)
	}
	// A newly appeared state file refuses publication after the host swap.
	path := selectStatePath(next.Stats.File)
	if err := os.WriteFile(path, []byte("external"), 0600); err != nil {
		p.abort()
		g.closeGenerationResources()
		t.Fatal(err)
	}
	err = s.core.commit(g, p)
	if pe, ok := err.(*prepareError); !ok || pe.stage != "stats" || len(p.rebindTCP) != 1 || s.current() != previous {
		t.Fatalf("expected rolled-back swap: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "external" {
		t.Fatalf("replaced concurrent state: %q %v", got, err)
	}
	other, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.2:%d", port))
	if err != nil {
		t.Fatal("wildcard listener leaked:", err)
	}
	defer other.Close()
	c, err := net.DialTimeout("tcp4", base.Inbounds[0].Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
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

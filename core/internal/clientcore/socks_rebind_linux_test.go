package clientcore

import (
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestSOCKSRebindListenerOwnership(t *testing.T) {
	h := newHost(t)
	hp, sp, mp := freePort(t), freePort(t), freePort(t)
	for hp == sp || hp == mp || sp == mp {
		hp, sp, mp = freePort(t), freePort(t), freePort(t)
	}
	doc := func(lan bool) string {
		return fmt.Sprintf(`{"schema_version":1,"client":{"mode":"direct","global_group":"","probe_url":"http://127.0.0.1:1/probe","http_port":%d,"socks_port":%d,"mixed_port":%d,"allow_lan":%v,"ipv6":false},"kernel":{}}`, hp, sp, mp, lan)
	}
	if _, e := h.Apply(doc(false)); e != nil {
		t.Fatal(e)
	}
	if _, e := h.Start(); e != nil {
		t.Fatal(e)
	}
	before, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}
	gen := h.server.GenerationID()
	check := func(state string, ready bool) {
		t.Helper()
		v := h.Status().(map[string]any)
		local := v["local"].(map[string]any)
		got := v["runtime"].(map[string]any)["state"]
		t.Logf("state=%v local=%v", got, local)
		if got != state {
			t.Errorf("want state=%s", state)
		}
		for _, name := range []string{"http", "socks", "mixed"} {
			if local[name].(map[string]any)["ready"] != ready {
				t.Errorf("want %s.ready=%v", name, ready)
			}
		}
	}
	// Occupy only the second loopback address. The wildcard bind fails,
	// but restoring 127.0.0.1 still works and must leave mixed usable.
	block, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.2:%d", sp))
	if err != nil {
		t.Fatal(err)
	}
	defer block.Close()
	if _, e := h.Apply(doc(true)); e == nil || e.Code != "apply_failed" {
		t.Fatal(e)
	}
	check("running", true)
	if !probeSOCKS5Ready(portAddress(mp)) {
		t.Fatal("restored mixed proxy failed")
	}

	// Compete only for our own temporary test listener during the gap
	// between close and restore. Never assume that a particular attempt wins.
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sp}
	claimed := make(chan *net.TCPListener)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if ln, err := net.ListenTCP("tcp4", addr); err == nil {
				select {
				case claimed <- ln:
				case <-stop:
					_ = ln.Close()
				}
				return
			}
		}
	}()
	var other *net.TCPListener
	var failure *Error
	for i := 0; i < 32 && other == nil; i++ {
		_, failure = h.Apply(doc(true))
		select {
		case other = <-claimed:
			t.Logf("loopback occupied on attempt %d; apply=%v", i+1, failure)
		default:
		}
	}
	if other == nil {
		t.Fatal("did not exercise lost listener")
	}
	defer other.Close()
	if failure == nil || failure.Code != "rollback_failed" {
		t.Errorf("lost listener: want rollback_failed, got %v", failure)
	}
	if got, err := os.ReadFile(h.path); err != nil || string(got) != string(before) || h.server.GenerationID() != gen {
		t.Fatal("accepted file or generation changed", err)
	}
	check("error", false)
	// A foreign listener capable of answering the ready handshake is not ours.
	var calls atomic.Int32
	go func() {
		for {
			c, e := other.Accept()
			if e != nil {
				return
			}
			calls.Add(1)
			_ = c.SetDeadline(time.Now().Add(time.Second))
			var hello [3]byte
			if _, e := io.ReadFull(c, hello[:]); e == nil {
				_, _ = c.Write([]byte{5, 0})
			}
			_ = c.Close()
		}
	}()
	if _, e := h.Start(); e == nil || e.Code != "not_ready" {
		t.Errorf("start reported success despite missing listener: %v", e)
	}
	if _, e := h.Reload(); e == nil || e.Code != "reload_failed" {
		t.Errorf("reload succeeded with port still occupied: %v", e)
	}
	check("error", false)
	if probeSOCKS5Ready(portAddress(mp)) {
		t.Error("mixed accepted a foreign SOCKS reply")
	}
	// Verify that the other listener really answers, and drain any earlier
	// connects before asserting that the direct control probe was the only one.
	if !probeSOCKS5Ready(portAddress(sp)) {
		t.Fatal("foreign SOCKS control probe failed")
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("unexpected connections to foreign listener: %d", n-1)
	}
	_ = other.Close()
	if _, e := h.Reload(); e != nil {
		t.Fatal(e)
	}
	check("running", true)
	if !probeSOCKS5Ready(portAddress(mp)) {
		t.Fatal("mixed proxy did not recover after reacquiring the listener")
	}
}

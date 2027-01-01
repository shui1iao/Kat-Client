package clientcore

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

func TestManualRouteSwitchScope(t *testing.T) {
	for _, before := range []string{"rule", "global", "direct"} {
		for _, after := range []string{"rule", "global", "direct"} {
			want := before != "direct" && after != "direct" && (before == "global" || after == "global")
			if manualRouteSwitch(Client{Mode: before, GlobalGroup: "A"}, Client{Mode: after, GlobalGroup: "B"}) != want {
				t.Errorf("unexpected scope: %s -> %s", before, after)
			}
		}
	}
	g := Client{Mode: "global", GlobalGroup: "A"}
	if manualRouteSwitch(g, g) {
		t.Fatal("unchanged policy")
	}
}

func TestDocumentApplySelectiveRouteSwitch(t *testing.T) {
	listen := func() string {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); io.Copy(c, c) }()
			}
		}()
		return ln.Addr().String()
	}
	download, other := listen(), listen()
	_, port, _ := net.SplitHostPort(download)
	k := settingsKernel(t) // real loopback SOCKS hop p
	k["groups"] = []any{
		map[string]any{"name": "A", "type": "select", "members": []string{"p"}},
		map[string]any{"name": "B", "type": "select", "members": []string{"direct"}},
	}
	k["routing"] = map[string]any{"rules": []any{map[string]any{"dst_port": port, "outbound": "A"}}, "final": "direct"}
	h := newHost(t)
	if _, e := h.Apply(fixture(t, k)); e != nil {
		t.Fatal(e)
	}
	if _, e := h.Start(); e != nil {
		t.Fatal(e)
	}
	d, err := proxy.SOCKS5("tcp", portAddress(h.doc.client.SOCKSPort), nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	echo := func(c net.Conn) {
		t.Helper()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'x' {
			t.Fatal("unaffected stream lost", err)
		}
	}
	open := func(addr string) net.Conn {
		t.Helper()
		c, err := d.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		echo(c)
		return c
	}
	closed := func(c net.Conn) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := c.Read(make([]byte, 1))
		if n != 0 || !(errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.Errno(10054))) {
			t.Fatalf("expected EOF/reset, got %d, %v", n, err)
		}
	}
	apply := func(patch map[string]any) {
		t.Helper()
		params := rawJSON(map[string]any{"text": settingsText(t, h.doc.text, patch)})
		if _, e := h.Request(t.Context(), "document.apply", params); e != nil {
			t.Fatal(e)
		}
	}
	keep, direct := open(download), open(other)
	apply(map[string]any{"global_group": "B"}) // dormant preference; both streams now retained from an older generation
	toA := map[string]any{"mode": "global", "global_group": "A"}
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx := &boundaryContext{Context: parent, cancel: cancel, site: ".commitContext", nth: 1}
	if _, e := h.applyContext(ctx, settingsText(t, h.doc.text, toA)); e == nil || !ctx.fired || e.Code != "request_canceled" {
		t.Fatal("expected rollback at kernel admission", e)
	}
	echo(direct)
	echo(keep)
	apply(toA)
	closed(direct)
	echo(keep) // rule #1 -> global final, but still A
	viaA := open(other)
	apply(map[string]any{"mode": "rule"})
	closed(viaA)
	echo(keep)
	apply(toA)
	apply(map[string]any{"close_on_switch": false, "global_group": "B"})
	echo(keep)
	viaB := open(other)
	apply(map[string]any{"close_on_switch": true})
	echo(viaB)
	apply(map[string]any{"global_group": "A"})
	closed(viaB)
	echo(keep)

	// Capturing old flows is still pre-admission. A late cancellation, by
	// contrast, must not strand the accepted switch without its closures.
	toB := settingsText(t, h.doc.text, map[string]any{"global_group": "B"})
	parent, cancel = context.WithCancel(t.Context())
	defer cancel()
	ctx = &boundaryContext{Context: parent, cancel: cancel, site: ".ClientCaptureRouteSwitchContext", nth: 2}
	if _, e := h.applyContext(ctx, toB); e == nil || e.Code != "request_canceled" || !ctx.fired || h.doc.client.GlobalGroup != "A" {
		t.Fatal("canceled capture changed policy", e)
	}
	echo(keep)
	parent, cancel = context.WithCancel(t.Context())
	defer cancel()
	ctx = &boundaryContext{Context: parent, cancel: cancel, site: ".commitContext", nth: 1, after: true}
	if _, e := h.applyContext(ctx, toB); e != nil || !ctx.fired || h.doc.client.GlobalGroup != "B" {
		t.Fatal("late cancellation undid accepted switch", e)
	}
	closed(keep)
}

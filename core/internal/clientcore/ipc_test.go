package clientcore

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestIPCRejectAmbiguousControlParams(t *testing.T) {
	h := newHost(t)
	for _, tc := range []struct{ method, params string }{
		{"diagnostics.network", `{"kind":"unlock","run":false,"Run":true}`},
		{"diagnostics.network", `{"kind":"exit","run":false,"\u0052un":true}`},
		{"diagnostics.network", `{"kind":"exit","kind":"unlock"}`},
		{"diagnostics.network", `{"kind":"connectivity","Kind":"unlock"}`},
		{"probe.node", `{"name":"a","Name":"b"}`},
		{"network.egress.set", `{"schema":3,"enabled":false,"system_dns":[{"address":"a","Address":"b"}]}`},
		{"network.egress.pause", `null`},
		{"network.egress.pause", `[]`},
		{"network.egress.pause", `{"enabled":false}`},
	} {
		if _, e := h.Request(t.Context(), tc.method, []byte(tc.params)); e == nil || e.Code != "invalid_params" {
			t.Errorf("%s %s: got %v, want invalid_params", tc.method, tc.params, e)
		}
	}
	if h.egress != nil {
		t.Fatal("invalid pause changed egress")
	}
	if _, e := h.Request(t.Context(), "diagnostics.network", []byte(`{"kind":"unlock","Run":false}`)); e != nil {
		t.Fatal("single alias no longer accepted:", e)
	}
	if err := uniqueJSON([]byte(`{"A":1,"a":2}`)); err != nil {
		t.Fatal("control key folding leaked into case-sensitive document keys:", err)
	}
	for _, raw := range []json.RawMessage{nil, []byte(`{}`)} {
		if _, e := h.Request(t.Context(), "network.egress.pause", raw); e != nil || h.egress == nil {
			t.Fatalf("valid pause: %v", e)
		}
	}
}

func TestProbeRoundFrameBudget(t *testing.T) {
	original := probeOutcome{ID: "r", Failed: 4, Interrupted: 2, InterruptedNames: []string{"a", "b"}}
	makeReply := func(result *probeOutcome) Response {
		return Response{ID: "h1", OK: true, Result: map[string]any{
			"probe_round_result": result, "probe_group_results": map[string]probeOutcome{"g": *result},
		}}
	}
	for _, want := range []probeOutcome{original, {ID: "r", Failed: 4, Interrupted: 2}, {ID: "r", Failed: 4}} {
		wire, err := json.Marshal(makeReply(&want))
		if err != nil {
			t.Fatal(err)
		}
		got, err := encodeReply("status", makeReply(&original), len(wire))
		if err != nil || !bytes.Equal(got, wire) || bytes.Contains(got, []byte(":null")) || original.Interrupted != 2 || len(original.InterruptedNames) != 2 {
			t.Fatalf("unexpected budget fallback: %s, %v, host %+v", got, err, original)
		}
	}
}

func TestSmartUsageFrameFallback(t *testing.T) {
	makeReply := func(usage bool) Response {
		p, q := map[string]any{"name": "p"}, map[string]any{"name": "q"}
		if usage {
			p["tcp_dials_10m"], q["tcp_dials_10m"] = 12, 0
		}
		return Response{ID: "h1", OK: true, Result: map[string]any{"groups": []any{
			map[string]any{"type": "smart", "most_used_member": "p", "members": []any{p, q}},
			map[string]any{"type": "select", "members": []any{map[string]any{"name": "p"}}},
		}, "runtime": map[string]any{"state": "running"}}}
	}
	full, _ := json.Marshal(makeReply(true))
	legacy, _ := json.Marshal(makeReply(false))
	for _, method := range []string{"status", "core.start", "core.reload", "core.stop", "document.get"} {
		for _, limit := range []int{len(full), len(full) - 1, len(legacy), len(legacy) - 1} {
			want := full
			if limit < len(full) && method != "document.get" {
				want = legacy
			}
			got, err := encodeReply(method, makeReply(true), limit)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%s limit=%d: %s, %v", method, limit, got, err)
			}
		}
	}
}

func TestIPCBoundedInflightProbeConcurrencyAndEOF(t *testing.T) {
	var active, peak atomic.Int32
	started := make(chan struct{}, 32)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer target.Close()
	h := newHost(t)
	k := settingsKernel(t)
	base := k["outbounds"].([]any)[0].(map[string]any)
	outs := make([]any, 16)
	for i := range outs {
		node := map[string]any{}
		for k, v := range base {
			node[k] = v
		}
		node["name"] = fmt.Sprintf("n-%d", i)
		outs[i] = node
	}
	text := settingsText(t, fixture(t, map[string]any{"dns": map[string]any{"server": "system"}, "security": map[string]any{"allow_loopback": true}, "outbounds": outs}), map[string]any{"probe_concurrency": 4})
	if _, e := h.Apply(text); e != nil {
		t.Fatal(e)
	}
	if _, e := h.Start(); e != nil {
		t.Fatal(e)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer outR.Close()
	defer inW.Close()
	done := make(chan error, 1)
	go func() { e := h.Serve(context.Background(), inR, outW); outW.Close(); done <- e }()
	responses := make(chan map[string]json.RawMessage, 32)
	go func() {
		s := bufio.NewScanner(outR)
		s.Buffer(make([]byte, 64<<10), MaxFrame+2)
		for s.Scan() {
			var r map[string]json.RawMessage
			if json.Unmarshal(s.Bytes(), &r) == nil {
				responses <- r
			}
		}
		close(responses)
	}()
	for i := 0; i < 16; i++ {
		b, _ := json.Marshal(map[string]any{"id": fmt.Sprint(i), "method": "probe.node", "params": map[string]any{"name": fmt.Sprintf("n-%d", i), "url": target.URL}})
		if _, e := inW.Write(append(b, '\n')); e != nil {
			t.Fatal(e)
		}
	}
	for range 4 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("4 probes not started")
		}
	}
	if peak.Load() != 4 {
		t.Fatal("probe concurrency not bounded at four")
	}
	fmt.Fprintln(inW, `{"id":"overflow","method":"hello"}`)
	select {
	case r := <-responses:
		if string(r["id"]) != `"overflow"` || string(r["ok"]) != "false" {
			t.Fatal("inflight limit not enforced")
		}
	case <-time.After(time.Second):
		t.Fatal("overflow blocked input")
	}
	inW.Close()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("EOF leaked inflight workers")
	}
	count := 0
	for range responses {
		count++
	}
	if count != 16 {
		t.Fatal("EOF response correlation lost")
	}
	if peak.Load() > 4 {
		t.Fatal("manual probes exceeded 4")
	}
}
func TestExactFrameAndInvalidUTF8(t *testing.T) {
	h := newHost(t)
	input, output := io.Pipe()
	reader, writer := io.Pipe()
	defer reader.Close()
	done := make(chan error, 1)
	go func() { done <- h.Serve(context.Background(), input, writer); writer.Close() }()
	go func() {
		prefix := `{"id":"edge","method":"hello","padding":"`
		suffix := `"}`
		frame := make([]byte, MaxFrame)
		copy(frame, prefix)
		for i := len(prefix); i < len(frame)-len(suffix); i++ {
			frame[i] = 'x'
		}
		copy(frame[len(frame)-len(suffix):], suffix)
		output.Write(append(frame, '\n'))
		output.Write([]byte{'{', 0xff, '}', '\n'})
		output.Close()
	}()
	s := bufio.NewScanner(reader)
	s.Buffer(make([]byte, 64<<10), MaxFrame+2)
	n := 0
	for s.Scan() {
		var r Response
		if json.Unmarshal(s.Bytes(), &r) != nil || r.OK || r.Error == nil {
			t.Fatal("invalid input accepted")
		}
		if n == 0 && r.Error.Code == "frame_too_large" {
			t.Fatal("exact frame rejected as oversized")
		}
		n++
	}
	if n != 2 {
		t.Fatal("frame synchronization")
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}

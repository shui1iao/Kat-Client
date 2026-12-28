package route

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"weak"
)

func TestPreviewTargetDualStackCandidateOrder(t *testing.T) {
	const v4, v6 = "192.0.2.1", "2001:db8::1"
	for _, tc := range []struct {
		name, first, second, v4Policy, v6Policy, final string
	}{
		{"first-address", v4, v6, "direct", "v6-proxy", "reject"},
		{"reverse", v6, v4, "direct", "v6-proxy", "reject"},
		{"skip-reject", v6, v4, "direct", "reject", "reject"},
		{"first-final", v4, v6, "", "v6-proxy", "direct"},
		{"reject-final", v4, v6, "", "v6-proxy", "reject"},
		{"all-rejected", v4, v6, "reject", "reject", "direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{Final: tc.final, Rules: []Rule{{IPCIDR: "2001:db8::/32", Outbound: tc.v6Policy}}}
			if tc.v4Policy != "" {
				opts.Rules = append(opts.Rules, Rule{IPCIDR: "192.0.2.0/24", Outbound: tc.v4Policy})
			}
			e := mustEngine(t, opts, nil)
			dns := &fakeDNS{ips: addrs(tc.first, tc.second)}
			p, err := e.PreviewTarget(t.Context(), opts, "target.example", dns.resolve)
			if err != nil || dns.calls.Load() != 1 || len(p.Target.Addresses) != 2 || p.Target.Addresses[0] != tc.first {
				t.Fatal(p, err)
			}
			d, err := decideHost(t, e, "target.example", 443, dns)
			want := d.Kind.String()
			if d.Kind == Proxy {
				want = d.Outbound
			}
			index := 0
			if p.Matched.Index != nil {
				index = *p.Matched.Index
			}
			if err != nil || p.Matched.Policy != want || index != d.Rule {
				t.Fatalf("preview=%+v actual=%+v err=%v", p, d, err)
			}
		})
	}
}

func TestRuleSetProcessTriKeepsRoot(t *testing.T) {
	// No real mapping in this probe: early reclamation of d is visible through
	// weak, but won't cause a real unmap while evaluating the nested ports.
	rs := &ruleSet{}
	subs := make([]*cond, 1<<19)
	leaf := &cond{kind: kDstPort, ports: []portRange{{443, 443}}}
	for i := range subs {
		subs[i] = leaf
	}
	rs.data.Store(&setData{extra: []*cond{{kind: kAnd, subs: subs}}})
	weakOwner := weak.Make(rs.data.Load())
	e := &Engine{}
	done := make(chan int8, 1)
	go func() { done <- e.dataProcessTri(rs.data.Swap(&setData{}), &query{port: 443}, nil, false, false) }()
	for rs.data.Load().extra != nil {
		runtime.Gosched()
	}
	for {
		runtime.GC()
		gone := weakOwner.Value() == nil
		select {
		case result := <-done:
			if result != triTrue {
				t.Fatal(result)
			}
			return
		default:
		}
		if gone {
			t.Error("owner collected during nested match")
			<-done
			return
		}
	}
}

func TestNestedMmapRuleSetDuringRefresh(t *testing.T) {
	t.Setenv("KAT_ROUTE_INDEX_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	const rule = "AND,((PROCESS-NAME,app.exe),(DST-PORT,443))\n"
	path := writeFile(t, "nested.txt", rule)
	e := mustEngine(t, Options{Rules: []Rule{{RuleSet: "nested", Outbound: "hit"}}, RuleSets: []RuleSetOptions{{Name: "nested", Format: FormatClassical, Path: path}}}, nil)
	rs := e.sets[0]
	if !rs.data.Load().mmapBacked {
		t.Fatal("expected mapped rule set")
	}
	stop, done := make(chan struct{}), make(chan struct{})
	defer func() { close(stop); <-done }()
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			d, err := e.Decide(t.Context(), Metadata{IP: ip("192.0.2.1"), Port: 443, ProcessName: "app.exe", ProcessStatus: "known"}, nil)
			if err != nil || d.Outbound != "hit" {
				t.Error(d, err)
				return
			}
		}
	}()
	for i := range 12 {
		body := rule
		if i%2 == 0 {
			body += "DOMAIN,refresh.example\n"
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		old := weak.Make(rs.data.Load())
		e.mu.Lock()
		e.loadLocal(rs.src)
		e.mu.Unlock()
		if !rs.data.Load().mmapBacked || weak.Make(rs.data.Load()) == old {
			t.Fatal("mapped resource not replaced")
		}
		runtime.GC()
	}
}

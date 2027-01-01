package route

import "testing"

func TestReplayPolicyPreservesLazyProcessDNSOrder(t *testing.T) {
	e := mustEngine(t, Options{Rules: []Rule{
		{And: []Rule{{ProcessName: "other.exe"}, {IPCIDR: "192.0.2.0/24"}}, Action: "reject"},
		{IPCIDR: "192.0.2.0/24", NoResolve: true, Outbound: "keep"},
	}, Final: "reject"}, nil)
	calls := 0
	m := Metadata{Network: "tcp", Host: "site.example", ProcessLookup: func() (string, string) {
		calls++
		return "app.exe", "known"
	}}
	dns := &fakeDNS{ips: addrs("192.0.2.8")}
	d, err := e.Decide(t.Context(), m, dns.resolve)
	if err != nil || d.Outbound != "keep" || dns.calls.Load() != 1 || calls != 1 {
		t.Fatalf("unexpected live decision: %+v %v", d, err)
	}
	// A prefilled non-matching identity bypasses rule DNS here, making the
	// no_resolve condition false and the final rejection appear conclusive.
	if d, known, _ := e.ReplayPolicy(m, "app.exe"); known || calls != 1 {
		t.Fatalf("guessed policy or called live attribution: %+v calls=%d", d, calls)
	}
	m.IP = ip("192.0.2.8")
	if d, known, _ := e.ReplayPolicy(m, "app.exe"); !known || d.Outbound != "keep" || calls != 1 {
		t.Fatalf("known IP could not replay captured attribution: %+v calls=%d", d, calls)
	}
	m.SkipUnavailableProcess = true
	m.ProcessName, m.ProcessStatus = "app.exe", "known"
	if _, known, _ := e.ReplayPolicy(m, ""); known || calls != 1 {
		t.Fatal("unknown identity must not be replaced by a live query or guessed fallback")
	}
}

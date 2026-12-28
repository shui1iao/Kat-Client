package route

import (
	"context"
	"net/netip"
	"testing"
)

func TestRuleSetSnapshotAcrossDNS(t *testing.T) {
	path := writeFile(t, "rules.txt", "DOMAIN,other.example\n")
	e := mustEngine(t, Options{Rules: []Rule{
		{RuleSet: "R", Action: "reject"},
		{IPCIDR: "203.0.113.1/32", Action: "reject"},
		{Not: &Rule{RuleSet: "R"}, Action: "reject"},
	}, Final: "direct", RuleSets: []RuleSetOptions{{Name: "R", Format: FormatClassical, Path: path}}}, nil)
	next, err := parseRuleSetAs("classical", "", []byte("DOMAIN,target.example\n"), 100, fullEnv)
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"old", "during", "new"} {
		calls := 0
		d, err := e.Decide(t.Context(), Metadata{Host: "target.example", Network: "tcp"}, func(context.Context, string) ([]netip.Addr, error) {
			calls++
			if phase == "during" {
				e.sets[0].data.Store(next)
			}
			return addrs("192.0.2.1"), nil
		})
		wantRule, wantCalls := 3, 1
		if phase == "new" {
			wantRule, wantCalls = 1, 0
		}
		if err != nil || d.Kind != Reject || d.Rule != wantRule || calls != wantCalls {
			t.Errorf("%s: decision=%+v err=%v DNS=%d", phase, d, err, calls)
		}
	}
}

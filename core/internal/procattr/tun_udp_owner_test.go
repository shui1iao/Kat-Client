package procattr

import "testing"

func TestTUNUDPSameOwnerRequiresStableEvidence(t *testing.T) {
	for _, pair := range [][2]string{{"198.18.0.1:6000", "0.0.0.0:6000"}, {"[fd4b:6174::1]:6000", "[::]:6000"}} {
		q := Query{Network: "udp", Source: ap(pair[0]), tunUDP: true}
		a := Row{Source: q.Source, PID: 11}
		w := Row{Source: ap(pair[1]), PID: 11}
		b := w
		b.PID = 12
		for _, tc := range []struct {
			name          string
			first, second []Row
			alive         bool
			want          string
			proof         udpProofKind
		}{
			{"one wildcard", []Row{w}, []Row{w}, true, "known", proofWildcard},
			{"shared same owner", []Row{a, w}, []Row{w, a}, true, "known", proofSamePID},
			{"two exact", []Row{a, a}, []Row{a, a}, true, "known", proofSamePID},
			{"two owners", []Row{a, b}, nil, true, "ambiguous", 0},
			{"shared wildcard same owner", []Row{w, w}, []Row{w, w}, true, "known", proofSamePID},
			{"wildcard owners differ", []Row{w, b}, nil, true, "ambiguous", 0},
			{"wildcard count changed", []Row{w, w}, []Row{w}, true, "changed", 0},
			{"PID unavailable", []Row{a, {Source: w.Source}}, nil, true, "ambiguous", 0},
			{"same PID changed bind", []Row{a}, []Row{w}, true, "changed", 0},
			{"owner replaced", []Row{w}, []Row{b}, true, "changed", 0},
			{"became shared", []Row{w}, []Row{w, a}, true, "changed", 0},
			{"new conflict", []Row{a, w}, []Row{a, b}, true, "ambiguous", 0},
			{"process exited", []Row{w}, []Row{w}, false, "changed", 0},
		} {
			t.Run(pair[0]+"/"+tc.name, func(t *testing.T) {
				calls, closes := 0, 0
				id := resolveCurrent(q, func(Query) ([]Row, string) {
					calls++
					if calls == 1 {
						return tc.first, "known"
					}
					return tc.second, "known"
				}, func(pid uint32) (Identity, func() bool, func()) {
					if pid != 11 || tc.second == nil {
						t.Fatal("unproven process query", pid)
					}
					return Identity{PID: pid, Stamp: 75, Status: "known", Name: "app.exe"}, func() bool { return tc.alive }, func() { closes++ }
				})
				if id.Status != tc.want || id.udpProof != tc.proof || calls != closes+1 {
					t.Fatal(id, calls, closes)
				}
				if id.Status != "known" && (id.PID != 0 || id.Name != "" || id.Stamp != 0) {
					t.Fatal("identity retained", id)
				}
			})
		}
		q.tunUDP = false
		if _, s := tunCandidate([]Row{w}, q); s != "unknown" {
			t.Fatal("proxy attribution widened", s)
		}
	}
}

func TestTUNUDPForwardedAndDualStackConflict(t *testing.T) {
	q := Query{Network: "udp", Source: ap("192.0.2.1:6000"), tunUDP: true}
	wild := Row{Source: ap("0.0.0.0:6000"), PID: 1}
	if _, s := tunCandidate([]Row{wild}, q); s != "unknown" {
		t.Fatal("forwarded traffic inherited a local wildcard", s)
	}
	q.Source = ap("198.18.0.1:6000")
	for _, addr := range []string{"[::]:6000", "[::ffff:198.18.0.1]:6000"} {
		v6 := Row{Source: ap(addr), PID: 2}
		if !competingDualStack([]Row{v6}, q, 1) || competingDualStack([]Row{v6}, q, 2) {
			t.Fatal(addr)
		}
	}
}

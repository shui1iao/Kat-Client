package procattr

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestFailureDetailsAtProofBoundary(t *testing.T) {
	q := Query{Network: "udp", Source: ap("192.0.2.1:5000")}
	row := Row{Source: q.Source, PID: 1}
	for _, tc := range []struct {
		stage, status     string
		snapshots, proofs int
	}{
		{"owner_table", "denied", 1, 0},
		{"owner_match", "closed", 1, 0},
		{"owner_ambiguous", "ambiguous", 1, 0},
		{"read_image", "denied", 1, 1},
		{"recheck_table", "denied", 2, 1},
		{"recheck", "changed", 2, 1},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			snapshots, proofs := 0, 0
			id := resolveCurrent(q, func(Query) ([]Row, string) {
				snapshots++
				switch tc.stage {
				case "owner_table":
					return nil, "denied"
				case "owner_match":
					return nil, "known"
				case "owner_ambiguous":
					return []Row{row, row}, "known"
				case "recheck_table":
					if snapshots == 2 {
						return nil, "denied"
					}
				}
				return []Row{row}, "known"
			}, func(pid uint32) (Identity, func() bool, func()) {
				proofs++
				if tc.stage == "read_image" {
					return Identity{Status: "denied", Cause: "local_denied", Win32: 5, PID: pid, Name: "stale", stage: stageReadImage}, nil, nil
				}
				return Identity{Status: "known", PID: pid, Stamp: 1}, func() bool { return false }, nil
			})
			if stage, method := id.FailureDetails(true); stage != tc.stage || method != "tun_tuple" || id.Status != tc.status || snapshots != tc.snapshots || proofs != tc.proofs {
				t.Fatal(stage, method, id.Status, snapshots, proofs)
			}
			if id.PID != 0 || id.Name != "" || tc.stage == "read_image" && (id.Win32 != 5 || id.Cause != "local_denied") {
				t.Fatal("proof leaked stale evidence or dropped the error")
			}
		})
	}
}

func TestFailureDetailsClosedVocabularyAndWireShape(t *testing.T) {
	stages, methods := strings.Fields(DiagnosticStages), strings.Fields(DiagnosticMethods)
	for i, want := range stageNames {
		id := Identity{Status: "denied", stage: failureStage(i)}
		if stage, method := id.FailureDetails(false); stage != want || !slices.Contains(stages, stage) || !slices.Contains(methods, method) {
			t.Fatal(i, stage, method)
		}
	}
	bad := Identity{Status: "denied", Cause: "service:untrusted text", stage: 255}
	if stage, method := bad.FailureDetails(true); stage != "unknown" || method != "tun_tuple" {
		t.Fatal(stage, method)
	}
	for _, cause := range []string{"scm", "session_closed", "service:FLOW_QUERY"} {
		id := failureIdentity(&AttributionError{Cause: cause, Win32: 5})
		if stage, method := id.FailureDetails(false); stage != "service" || method != "service" || id.Win32 != 5 || id.Cause != cause {
			t.Fatal(stage, method)
		}
	}
	o := NewOrigin(nil, nil)
	o.once.Do(func() {
		o.identity = Identity{Status: "denied", Cause: "local_denied", Win32: 5, stage: stageOpenProcess}
	})
	id := withoutProcessEvidence(o.Lookup(context.Background()))
	if stage, method := id.FailureDetails(false); stage != "open_process" || method != "http_origin" || id.Win32 != 5 || id != o.Lookup(context.Background()) {
		t.Fatal(stage, method)
	}
	if b, err := json.Marshal(id); err != nil || string(b) != `{"name":"","status":"denied"}` {
		t.Fatal("internal diagnostics changed the wire format")
	}
}

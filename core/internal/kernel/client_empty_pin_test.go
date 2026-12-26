package kernel

import (
	"context"
	"testing"

	"github.com/shui1iao/Kat/internal/outbound/group"
)

func TestEmptyDynamicGroupCanUnpinWithoutInventingAnExit(t *testing.T) {
	cfg := socksCfg("127.0.0.1:0")
	cfg.Groups = []GroupConfig{{Name: "empty", Type: "url-test", IncludeAllProxies: true, Fixed: "gone", Probe: &group.ProbeOptions{URL: "http://127.0.0.1:9/"}}}
	s := groupsStart(t, cfg)
	gen := s.GenerationID()
	snap := s.GroupSnapshots()[0]
	if snap.Fixed != "gone" || snap.Current != "" || snap.Members == nil || len(snap.Members) != 0 {
		t.Fatalf("empty group projected its preference as a route: %+v", snap)
	}
	if err := s.ClientApplySelections(context.Background(), []GroupConfig{{Name: "empty", Type: "url-test"}}); err != nil {
		t.Fatal(err)
	}
	if snap = s.GroupSnapshots()[0]; snap.Fixed != "" || snap.Current != "" || s.GenerationID() != gen {
		t.Fatalf("unpin changed the route or generation: %+v", snap)
	}
}

package clientcore

import (
	"time"

	"github.com/shui1iao/Kat/internal/kernel"
	"github.com/shui1iao/Kat/internal/outbound/group"
)

// A failed round can retain healthy routing state. Both live and carried
// measurements must reflect the observation, not that routing decision.
func memberObservation(m group.MemberSnapshot) kernel.ProbeResult {
	p := kernel.ProbeResult{Name: m.Name, At: m.ProbeAt}
	if m.ProbeFailed {
		p.ErrorCode = "PROBE_FAILED"
	} else {
		ms := float64(m.ProbeLatency) / float64(time.Millisecond)
		p.ProbeMS = &ms
	}
	return p
}

type probeKey struct {
	name  string
	scope kernel.ProbeScope
}

func groupProbeScope(g kernel.GroupConfig, fallback string) kernel.ProbeScope {
	scope := kernel.ProbeScope{URL: fallback}
	if g.Probe != nil {
		if g.Probe.URL != "" {
			scope.URL = g.Probe.URL
		}
		scope.Expected = g.Probe.ExpectedStatus
	}
	return scope
}

func isTargetProbe(p kernel.ProbeResult) bool {
	return !p.At.IsZero() && p.ErrorStage != "queue" && p.ErrorStage != "dependency" &&
		p.ErrorCode != "PROBE_CANCELED" && (p.ProbeMS != nil || p.ErrorCode != "")
}

func (h *Host) resetProbeResultsLocked(generation uint64) {
	h.probeGeneration = generation
	h.probes = map[string]kernel.ProbeResult{}
	h.groupProbes = nil
}

// A provider rebuild can change the kernel generation without a Host Apply.
func (h *Host) syncProbeGenerationLocked(generation uint64) {
	if h.probeGeneration != generation {
		h.resetProbeResultsLocked(generation)
	}
}

// Call only after checking the manual epoch and generation. Each configured
// member/target pair gets one slot. Arbitrary diagnostic URL overrides can
// update the latest node observation, but never grow the group cache.
func (h *Host) storeProbeResultsLocked(generation uint64, results []kernel.ProbeResult) {
	h.syncProbeGenerationLocked(generation)
	if h.groupProbes == nil {
		h.groupProbes = make(map[probeKey]*kernel.ProbeResult)
		for _, g := range h.server.CurrentConfig().Groups {
			scope := groupProbeScope(g, h.doc.client.ProbeURL)
			for _, name := range g.Members {
				h.groupProbes[probeKey{name, scope}] = nil
			}
		}
	}
	for _, p := range results {
		if !isTargetProbe(p) {
			continue
		}
		if !p.At.Before(h.probes[p.Name].At) {
			h.probes[p.Name] = p
		}
		// Other scopes may have finished later. Compare only within this slot.
		key := probeKey{p.Name, p.Scope}
		if old, ok := h.groupProbes[key]; ok && (old == nil || !p.At.Before(old.At)) {
			h.groupProbes[key] = &p
		}
	}
}

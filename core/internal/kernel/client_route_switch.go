package kernel

import (
	"context"
	"net/netip"

	"github.com/shui1iao/Kat/internal/route"
)

// Keep the router's actual inputs, not a reconstruction from the display
// target, truncated source, current DNS map or the last UDP event. The head is
// the policy outbound; neither the rule number nor a Smart member is a policy.
type switchRoute struct {
	target   Address
	meta     route.Metadata
	head     string
	revision uint64
	process  switchProcess
}

type switchProcess struct {
	name    string
	queried bool // a failed route lookup is not replaceable by display data
}

// All inputs read by ReplayPolicy. Never key solely on the destination.
type routeReplayKey struct {
	network, host, sniffHost, protocol, inName, inType, process string
	ip, source                                                  netip.Addr
	port, srcPort, inPort                                       uint16
	anySrcPort                                                  bool
}

func (r *switchRoute) key(process string) routeReplayKey {
	m := &r.meta
	return routeReplayKey{
		network: m.Network, host: m.Host, sniffHost: m.SniffHost, protocol: m.Protocol,
		inName: m.InName, inType: m.InType, process: process, ip: m.IP, source: m.Source,
		port: m.Port, srcPort: m.SrcPort, inPort: m.InPort,
	}
}

var ambiguousRoute = &switchRoute{}

// One immutable record per logical flow. A SOCKS association or TUN mapping
// cannot be canceled per destination. Once its decision inputs diverge, leave
// the whole flow alone, even if a later packet revisits the first target.
func (f *flow) noteSwitchRoute(next *switchRoute) {
	if f == nil || f.s == nil || f.s.core == nil || f.s.connectionSink == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	prev := f.switchRoute
	switch {
	case prev == ambiguousRoute:
		return
	case next == nil || next.head == "":
		f.switchRoute = ambiguousRoute
	case prev == nil:
		first := *next
		f.switchRoute = &first
	case prev.target != next.target || prev.head != next.head || prev.process != next.process || prev.key("") != next.key(""):
		f.switchRoute = ambiguousRoute
	}
}

type capturedSwitchFlow struct {
	f       *flow
	input   *switchRoute
	process string
}

// Called under f.mu both before publication and just before cancellation.
func (f *flow) switchCandidateLocked() capturedSwitchFlow {
	r := f.switchRoute
	if r == nil || r == ambiguousRoute || f.diagnostic != nil || f.cancel == nil || f.ended.Load() || f.killed.Load() {
		return capturedSwitchFlow{}
	}
	if f.network == "udp" {
		if a := f.details.UDPAssociation; f.up.Load() == 0 || a != nil && a.Shared {
			return capturedSwitchFlow{}
		}
	}
	c := capturedSwitchFlow{f: f, input: r, process: r.process.name}
	// SOCKS UDP's display identity may belong to a previous datagram.
	if !r.process.queried && f.socksUDP == nil && f.details.ProcessStatus == "known" {
		c.process = f.details.ProcessName
	}
	return c
}

// One cache per engine per transaction, including inconclusive results.
// Only a decision that never consulted src_port can cover different ports.
type switchHeads map[routeReplayKey]policyIdentity

// The group namespace is generation-local. The immutable expanded graph also
// includes relays, which aren't in rt.groups. Built-in names are reserved.
type policyIdentity struct {
	name  string
	group bool
}

func (g *Server) policyIdentity(name string) policyIdentity {
	if name == "" || g == nil || g.rt == nil || g.rt.nodes[name] == nil {
		return policyIdentity{}
	}
	if name == "direct" || name == "reject" {
		return policyIdentity{name: name}
	}
	if g.rt.probeDeps == nil {
		return policyIdentity{}
	}
	_, group := g.rt.probeDeps.groups[name]
	return policyIdentity{name: name, group: group}
}

func (c capturedSwitchFlow) headIn(g *Server) string {
	return switchHeads(nil).head(g, c).name
}

func (cache switchHeads) head(g *Server, c capturedSwitchFlow) policyIdentity {
	if g.rt == nil || g.rt.engine == nil || g.controlledDNS(c.input.target) {
		return policyIdentity{}
	}
	if d, ok := g.rt.engine.ConstantDecision(); ok {
		return switchHead(g, d)
	}
	key := c.input.key(c.process)
	anyPort := key
	anyPort.srcPort, anyPort.anySrcPort = 0, true
	if head, ok := cache[anyPort]; ok {
		return head
	}
	if head, ok := cache[key]; ok {
		return head
	}
	d, known, readPort := g.rt.engine.ReplayPolicy(c.input.meta, c.process)
	var head policyIdentity
	if known {
		head = switchHead(g, d)
	}
	if cache != nil {
		if !readPort {
			key = anyPort
		}
		cache[key] = head
	}
	return head
}

func switchHead(g *Server, d route.Decision) policyIdentity {
	return g.policyIdentity(decisionHead(d))
}

// ClientRouteSwitch is scoped to one accepted document transaction, not to
// a generation's own connections. Capture immutable evidence only; neither
// the registry nor the host document lock needs to cover rule evaluation.
type ClientRouteSwitch struct {
	before   *Server
	revision uint64
	flows    []capturedSwitchFlow
}

func (s *Server) ClientCaptureRouteSwitch() *ClientRouteSwitch {
	return s.ClientCaptureRouteSwitchContext(context.Background())
}

func (s *Server) ClientCaptureRouteSwitchContext(ctx context.Context) *ClientRouteSwitch {
	g := s.current()
	if ctx.Err() != nil || !g.tryRef() {
		return nil
	}
	defer g.unref()
	c := &ClientRouteSwitch{before: g, revision: g.rt.engine.ResourceRevision()}
	if c.revision&1 != 0 {
		return nil
	}
	list, _ := s.snapshotFlows(0)
	c.flows = make([]capturedSwitchFlow, 0, len(list))
	for _, f := range list {
		if ctx.Err() != nil {
			return nil
		}
		f.mu.Lock()
		v := f.switchCandidateLocked()
		f.mu.Unlock()
		if v.f != nil {
			c.flows = append(c.flows, v)
		}
	}
	return c
}

// A provider generation or a live resource publication on either side of
// commit is a separate change. Never attribute it to the user's selection.
func (c *ClientRouteSwitch) current(g *Server) bool {
	return g.current() == g && c.before.rt.engine.ResourceRevision() == c.revision && g.rt.engine.ResourceRevision() == 0
}

// CloseChanged runs only after host acceptance. The old engine's immutable
// rules and loaded data remain usable after Engine.Close; no old dialer runs.
func (c *ClientRouteSwitch) CloseChanged(generation uint64) int {
	g := c.before.current()
	if generation != c.before.id+1 || g.id != generation || !g.tryRef() {
		return 0
	}
	defer g.unref()
	before, after := switchHeads{}, switchHeads{}
	// On entry into global mode an unchanged head also rules out the
	// expensive old-policy replay for retained generations.
	var constant policyIdentity
	if d, ok := g.rt.engine.ConstantDecision(); ok {
		constant = switchHead(g, d)
	}
	closed := 0
	for _, v := range c.flows {
		if !c.current(g) {
			break
		}
		f := v.f
		original := f.s.policyIdentity(v.input.head)
		if original.name == "" || original == constant || f.ended.Load() || f.killed.Load() {
			continue
		}
		// A flow from the exact previous engine and resource revision has
		// the live verdict already (even if it needed DNS). Revalidate all
		// others, including same-generation flows predating a local refresh.
		if (f.s != c.before || v.input.revision != c.revision) && before.head(c.before, v) != original {
			continue
		}
		if next := after.head(g, v); next.name == "" || next == original {
			continue
		}
		f.mu.Lock()
		// Display attribution may have completed since capture. A verdict
		// reached without process evidence was already independent of it.
		now := f.switchCandidateLocked()
		kill := now.input == v.input && (v.process == "" || now.process == v.process) && c.current(g) && !f.killed.Swap(true)
		f.mu.Unlock()
		if kill {
			f.cancel()
			closed++
		}
	}
	return closed
}

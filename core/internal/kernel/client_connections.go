package kernel

import (
	"context"
	"golang.org/x/net/publicsuffix"
	"net"
	"net/netip"
	"time"
)

// ConnectionEvent is a private, memory-only client hook. It is deliberately
// separate from ClientLogEvent: logs.get keeps its existing privacy boundary.
type ConnectionEvent struct {
	FlowDetails
	Start      time.Time  `json:"start"`
	End        *time.Time `json:"end,omitempty"`
	Up         uint64     `json:"up"`
	Down       uint64     `json:"down"`
	DurationMS int64      `json:"duration_ms"`
	Ended      bool       `json:"ended,omitempty"`
	Time       time.Time  `json:"time"`
	Network    string     `json:"network"`
	Source     string     `json:"source"`
	Target     string     `json:"target"`
	Host       string     `json:"host,omitempty"`
	Rule       string     `json:"rule"`
	Chain      []string   `json:"chain"`
	Outcome    string     `json:"outcome"`
	Code       string     `json:"code,omitempty"`
}

func (c *Config) SetConnectionSink(sink func(ConnectionEvent)) { c.clientConnections = sink }

type ClosedConn struct {
	ConnInfo
	End time.Time `json:"end"`
}

func (f *flow) info(now time.Time) ConnInfo {
	f.mu.Lock()
	details := f.details
	// PSL eTLD+1, never a hand-maintained suffix list in the UI.
	details.DomainSuffix, _ = publicsuffix.EffectiveTLDPlusOne(details.DestHost)
	details.DestIPs = append([]string(nil), details.DestIPs...)
	details.DNSMs = cloneInt64Ptr(details.DNSMs)
	details.DialMs = cloneInt64Ptr(details.DialMs)
	details.HandshakeMs = cloneInt64Ptr(details.HandshakeMs)
	ci := ConnInfo{FlowDetails: details, ID: f.id, Network: f.network, Inbound: f.inKey, Source: truncateSource(f.src), Target: f.target, Host: f.host, Rule: f.ruleKey, Chain: append([]string{}, f.chain...), Start: f.start, DurationMS: now.Sub(f.start).Milliseconds()}
	f.mu.Unlock()
	ci.Up, ci.Down = f.up.Load(), f.down.Load()
	if f.diagnostic != nil {
		f.diagnostic.set(ci)
	}
	return ci
}

// TotalConnections counts logical proxied flows (TCP and UDP), not inbound
// transport sockets (Accepted also includes SOCKS handshakes and multiplexers).
func (s *Server) TotalConnections() uint64 { return s.flowID.Load() }

func (s *Server) ClientConnections(limit int) ([]ConnInfo, []ClosedConn) {
	list, closed := s.snapshotFlows(limit)
	active := connectionInfos(list)
	for i := range closed {
		v := &closed[i]
		v.DestIPs = append([]string(nil), v.DestIPs...)
		v.Chain = append([]string{}, v.Chain...)
		v.DNSMs = cloneInt64Ptr(v.DNSMs)
		v.DialMs = cloneInt64Ptr(v.DialMs)
		v.HandshakeMs = cloneInt64Ptr(v.HandshakeMs)
	}
	return active, closed
}

func (f *flow) emitConnection(target, rule string, chain []string, outcome, code string) {
	if f == nil || f.s.connectionSink == nil {
		return
	}
	f.mu.Lock()
	host, source := f.host, truncateSource(f.src)
	f.eventRecorded = true
	f.lastOutcome, f.lastCode = outcome, code
	f.mu.Unlock()
	ci := f.info(time.Now())
	f.s.connectionSink(ConnectionEvent{FlowDetails: ci.FlowDetails, Start: ci.Start, Up: ci.Up, Down: ci.Down, DurationMS: ci.DurationMS, Time: time.Now(), Network: f.network, Source: source, Target: target, Host: host, Rule: rule, Chain: append([]string{}, chain...), Outcome: outcome, Code: code})
}
func isProxyRemoteDNSTarget(chain []string, targetHost string) bool {
	if len(chain) == 0 || targetHost == "" {
		return false
	}
	leaf := chain[len(chain)-1]
	if leaf == "direct" || leaf == "reject" || leaf == "dns" {
		return false
	}
	_, err := netip.ParseAddr(targetHost)
	return err != nil
}

func (f *flow) setRemoteDNS(chain []string, targetHost string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.details.RemoteDNS = isProxyRemoteDNSTarget(chain, targetHost)
	f.mu.Unlock()
}

func (f *flow) clearSharedUDPTarget() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.target = "udp-association"
	f.host = ""
	f.details.DestIP = ""
	f.details.DestHost = ""
	f.details.Sniffed = false
	f.mu.Unlock()
}

func (f *flow) connectionOutcome(err error, establishedStage ...string) {
	if f == nil {
		return
	}
	f.setError(err)
	f.mu.Lock()
	if len(f.chain) == 0 || f.chain[len(f.chain)-1] == "direct" || f.chain[len(f.chain)-1] == "reject" || f.chain[len(f.chain)-1] == "dns" {
		f.details.RemoteDNS = false
	}
	f.mu.Unlock()
	outcome, code := "ok", ""
	if err != nil {
		code = dialResult(err)
		if len(establishedStage) > 0 {
			switch establishedStage[0] {
			case "response", "initial_write", "relay":
				code = establishedStage[0] + "_failed"
				f.mu.Lock()
				f.details.ErrorStage = establishedStage[0]
				f.mu.Unlock()
			}
		}
		outcome = "error"
		if code == "rejected" || code == "blocked" {
			outcome = "rejected"
		}
	}
	ci := f.info(time.Now())
	f.emitConnection(ci.Target, ci.Rule, ci.Chain, outcome, code)
}

// Return the packet's accounting host even if the shared mapping can no longer
// display a single target. Never infer a domain from the association label.
func (f *flow) sniffHost(ctx context.Context, targets ...Address) string {
	if f == nil {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var hostStr string
	if len(targets) > 0 && targets[0].Host != "" {
		hostStr = targets[0].Host
	} else if h, _, err := net.SplitHostPort(f.target); err == nil {
		hostStr = h
	}
	ip, _ := netip.ParseAddr(hostStr)
	sn := sniffOf(ctx)
	var host string
	sniffed := sn != nil && sn.host != ""
	if sniffed {
		host = sn.host
	} else if (sn == nil || !sn.skipFallback) && f.s != nil && ip.IsValid() && !isLANTargetIP(ip) {
		host = f.s.lookupDNSHost(ip)
	}
	if f.target != "udp-association" {
		f.host = host
		f.details.Sniffed = sniffed
		if ip.IsValid() {
			f.details.DestIP = ip.Unmap().String()
			f.details.DestHost = ""
		} else if hostStr != "" {
			f.details.DestHost = hostStr
		}
		if host != "" {
			f.details.DestHost = host
		}
	}
	if host != "" {
		return host
	}
	return hostStr
}

func (f *flow) udpFailure(target Address, rule int, chain []string, code string, errs ...error) {
	if len(errs) > 0 {
		f.setError(errs[0])
	}
	if f == nil {
		return
	}
	_, key := f.s.ruleCounter(rule)
	f.mu.Lock()
	if f.target == "" && target.Port != 0 {
		f.target = target.String()
	}
	if f.ruleKey == "" && key != "" {
		f.ruleKey = key
	}
	if len(f.chain) == 0 && len(chain) > 0 {
		f.chain = append([]string(nil), chain...)
	}
	f.mu.Unlock()
	outcome := "error"
	if code == "blocked" || code == "rejected" {
		outcome = "rejected"
	}
	f.emitConnection(target.String(), key, chain, outcome, code)
}

// ClientCloseConnections cancels only the captured logical flows. The same
// cancellation path already owns TCP relay ends, UDP associations and TUN flows.
// Duplicate, ended and already requested ids never inflate the actual count.
func (s *Server) ClientCloseConnections(ids []uint64) int {
	s.flowMu.Lock()
	list := make([]*flow, 0, len(ids))
	for _, id := range ids {
		if f := s.flows[id]; f != nil && !f.ended.Load() && !f.killed.Swap(true) {
			list = append(list, f)
		}
	}
	s.flowMu.Unlock()
	for _, f := range list {
		f.cancel()
	}
	return len(list)
}

// Capture once before publishing a user selection; new connections created
// during/after commit are not accidentally closed. Matching includes nested
// strategy chains, not just their first group, and never closes other groups.
func (s *Server) ClientGroupConnectionIDs(groups []string) []uint64 {
	return s.ClientGroupConnectionIDsContext(context.Background(), groups)
}

func (s *Server) ClientGroupConnectionIDsContext(ctx context.Context, groups []string) []uint64 {
	if len(groups) == 0 || ctx.Err() != nil {
		return nil
	}
	changed := map[string]bool{}
	for _, g := range groups {
		changed[g] = true
	}
	// A retained flow may have traversed an ordinary node whose name is
	// now used by a group. Check the namespace of the actual flow, including
	// provider-expanded groups, before matching any part of its chain.
	byGeneration := map[*Server]map[string]bool{}
	list, _ := s.snapshotFlows(0)
	ids := []uint64{}
	for _, f := range list {
		if ctx.Err() != nil {
			return nil
		}
		wanted, ok := byGeneration[f.s]
		if !ok {
			wanted = map[string]bool{}
			for _, g := range f.s.cfg.Groups {
				if changed[g.Name] {
					wanted[g.Name] = true
				}
			}
			byGeneration[f.s] = wanted
		}
		if len(wanted) == 0 {
			continue
		}
		f.mu.Lock()
		a := f.socksUDP
		match := a == nil && matchesGroup(f.chain, wanted)
		f.mu.Unlock()
		if a != nil {
			match = a.matchesGroup(wanted)
		}
		if match && !f.ended.Load() {
			ids = append(ids, f.id)
		}
	}
	return ids
}

func matchesGroup(chain []string, wanted map[string]bool) bool {
	for _, g := range chain {
		if wanted[g] {
			return true
		}
	}
	return false
}

// A SOCKS UDP association owns one flow but can keep several outbound
// sessions alive. Reuse that bounded set, not a history of visited groups.
func (a *udpAssociation) matchesGroup(wanted map[string]bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ses := range a.proxies {
		if matchesGroup(ses.chain, wanted) {
			return true
		}
		// A load balancer opens member channels after ListenPacket returns.
		if h := ses.hops; h != nil {
			h.mu.Lock()
			match := matchesGroup(h.names, wanted)
			h.mu.Unlock()
			if match {
				return true
			}
		}
	}
	return false
}

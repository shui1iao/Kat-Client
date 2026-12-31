package clientcore

import (
	"bufio"
	"github.com/shui1iao/Kat/internal/kernel"
	anytlsout "github.com/shui1iao/Kat/internal/outbound/anytls"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"time"
)

func probeSOCKS5Ready(addr string) bool {
	c, e := net.DialTimeout("tcp", addr, time.Second)
	if e != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	_, e = c.Write([]byte{5, 1, 0})
	var b [2]byte
	if e == nil {
		_, e = io.ReadFull(c, b[:])
	}
	return e == nil && b == [2]byte{5, 0}
}

func probeHTTPReady(addr string) bool {
	c, e := net.DialTimeout("tcp", addr, time.Second)
	if e != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	_, e = io.WriteString(c, "OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	if e != nil {
		return false
	}
	r, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode == 204 && r.Header.Get("Kat-Client-Proxy") == "1"
}

func localStatusMap(allowLAN bool, httpPort, socksPort, mixedPort int, ready bool) map[string]any {
	host := listenHost(allowLAN)
	out := map[string]any{
		"http":  map[string]any{"host": host, "port": httpPort, "ready": ready},
		"socks": map[string]any{"host": host, "port": socksPort, "ready": ready},
	}
	if mixedPort > 0 {
		out["mixed"] = map[string]any{"host": host, "port": mixedPort, "ready": ready}
	}
	return out
}

// Protocol-level loopback checks, never a bare connect or a remote test.
func (h *Host) checkLocal() bool {
	sp := portAddress(h.doc.client.SOCKSPort)
	hp := portAddress(h.doc.client.HTTPPort)
	mp := h.doc.client.MixedPort
	socksDone := make(chan bool, 1)
	go func() {
		socksDone <- probeSOCKS5Ready(sp)
	}()
	httpOK := probeHTTPReady(hp)
	if !(<-socksDone && httpOK) {
		return false
	}
	if mp > 0 {
		maddr := portAddress(mp)
		return probeSOCKS5Ready(maddr) && probeHTTPReady(maddr)
	}
	return true
}
func (h *Host) Status() any {
	if h.mu.TryLock() {
		defer h.mu.Unlock()
		return h.statusLocked()
	}
	if h.starting.Load() {
		if snap := h.fastSnap.Load(); snap != nil {
			return map[string]any{
				"memory_recent":       []recentMemoryPoint{},
				"probe_round":         nil,
				"probe_group_rounds":  map[string]any{},
				"probe_round_result":  nil,
				"probe_group_results": map[string]probeOutcome{},
				"runtime": map[string]any{
					"state":        "starting",
					"core_version": kernel.Version,
					"uptime_ms":    int64(0),
					"pid":          nil,
					"memory_bytes": nil,
				},
				"mode":   snap.mode,
				"groups": []any{},
				"nodes":  []any{},
				"traffic": map[string]any{
					"up_rate":           float64(0),
					"rate_sample":       nil,
					"down_rate":         float64(0),
					"total_up":          snap.totalUp,
					"total_down":        snap.totalDown,
					"today_up":          uint64(0),
					"today_down":        uint64(0),
					"today_direct_up":   uint64(0),
					"today_direct_down": uint64(0),
					"today_proxy_up":    uint64(0),
					"today_proxy_down":  uint64(0),
					"direct_up":         uint64(0),
					"direct_down":       uint64(0),
					"hourly":            []hourly{},
					"domains":           []kernel.DomainTrafficView{},
					"daily":             []daily{},
					"groups":            []any{},
					"rules":             []any{},
					"rule_targets":      []map[string]any{},
					"rules_since":       nil,
				},
				"connections": map[string]any{
					"active": int64(0),
					"items":  []any{},
					"total":  nil,
					"tcp":    nil,
					"udp":    nil,
				},
				"providers": []kernel.ProviderView{},
				"local":     localStatusMap(snap.allowLAN, snap.httpPort, snap.socksPort, snap.mixedPort, false),
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.statusLocked()
}
func (h *Host) statusLocked() any {
	currentRound := h.allRound
	if currentRound != nil && (currentRound.server != h.server || currentRound.epoch != h.manualCtx || currentRound.epoch.Err() != nil || h.server.GenerationID() != currentRound.generation) {
		currentRound = nil
	}
	progress, liveProbes := currentRound.projection()
	// Keep concurrent rounds separate until their target criteria are known.
	measurements := []map[string]kernel.ProbeResult{h.probes, liveProbes}
	groupProgress := map[string]any{}
	for name, round := range h.groupRounds {
		if round.server != h.server || round.epoch != h.manualCtx || round.epoch.Err() != nil || h.server.GenerationID() != round.generation {
			continue
		}
		p, probes := round.projection()
		groupProgress[name] = p
		measurements = append(measurements, probes)
	}
	groups := []any{}
	trafficGroups := []any{}
	trafficRules := any([]any{})
	policyHits := []map[string]any{}
	var rulesSince, total, tcp, udp any
	nodes := []any{}
	providers := []kernel.ProviderView{}
	items := any([]any{})
	active := int64(0)
	uptime := int64(0)
	var pid any
	var memory any
	var memoryBreakdown any
	upRate, downRate := float64(0), float64(0)
	if h.server != nil {
		v := h.server.ClientStatusView()
		trafficRules = v.Cumulative.Rules
		byTarget := map[string]uint64{}
		order := []string{}
		targets := h.server.RuleTargets()
		for _, rr := range v.Cumulative.Rules {
			dest := targets[rr.Name]
			if dest == "" {
				continue
			}
			if _, ok := byTarget[dest]; !ok {
				order = append(order, dest)
			}
			byTarget[dest] += rr.Hits
		}
		for _, dest := range order {
			policyHits = append(policyHits, map[string]any{"name": dest, "hits": byTarget[dest]})
		}
		if !v.Cumulative.Since.IsZero() {
			rulesSince = v.Cumulative.Since
		}
		total = h.server.TotalConnections()
		for _, g := range v.Cumulative.Groups {
			trafficGroups = append(trafficGroups, map[string]any{"name": g.Name, "up": g.Up, "down": g.Down})
		}
		uptime = v.UptimeMS
		pid = os.Getpid()
		bd := readRuntimeMemoryBreakdown()
		if priv, ws, ok := processMemorySnapshot(); ok {
			memory = ws
			if priv != nil {
				bd["private_bytes"] = *priv
			}
			bd["working_set_bytes"] = ws
		}
		if n, ok := processHandleCount(); ok {
			bd["handles"] = n
		}
		if n := processStaticDataBytes(); n != 0 {
			bd["static_data_bytes"] = n
		}
		ms := h.server.MemoryStats()
		anySessions, anyStreams := anytlsout.ActiveStats()
		bd["route_mmap_sets"] = ms.RouteMmapSets
		bd["route_heap_sets"] = ms.RouteHeapSets
		bd["live_generations"] = ms.LiveGenerations
		bd["relay_pool_bytes"] = ms.RelayPoolBytes
		bd["anytls_recv_pool_bytes"] = anytlsout.RecvPoolBytes()
		if v.TCP > 0 {
			bd["active_tcp"] = uint64(v.TCP)
		} else {
			bd["active_tcp"] = 0
		}
		if v.UDP > 0 {
			bd["active_udp"] = uint64(v.UDP)
		} else {
			bd["active_udp"] = 0
		}
		bd["anytls_sessions"] = anySessions
		bd["anytls_streams"] = anyStreams
		bd["dns_host_entries"] = ms.DNSHostEntries
		bd["tracked_hosts"] = ms.TrackedHosts
		bd["icon_cache_entries"] = procIconCacheLen()
		bd["icon_miss_entries"] = domainIconMissLen()
		if n := observedIPHostsCount.Load(); n > 0 {
			bd["observed_ip_entries"] = uint64(n)
		} else {
			bd["observed_ip_entries"] = 0
		}
		if h.tun != nil {
			if natN, udpN, udpQ, ok := h.tun.DataPlaneMemoryStats(); ok {
				bd["tun_tcp_nat_entries"] = natN
				bd["tun_udp_sources"] = udpN
				bd["tun_udp_queued_bytes"] = udpQ
			}
		}
		memoryBreakdown = bd
		upRate, downRate = v.UpRate, v.DownRate
		active = v.TCP + v.UDP
		tcp, udp = v.TCP, v.UDP
		providers = v.Providers
		for i := range providers {
			if providers[i].LastErr != "" {
				providers[i].LastErr = "Provider update failed; previous nodes retained"
			}
		}
		details := h.server.ConnectionDetails()
		if list, ok := details.([]kernel.ConnInfo); ok {
			for i := range list {
				rememberObservedProcess(list[i].ProcessName, list[i].ProcessPath)
				if list[i].DestHost != "" {
					rememberObservedIPHost(list[i].DestIP, list[i].DestHost)
				} else if list[i].Host != "" {
					rememberObservedIPHost(list[i].DestIP, list[i].Host)
				}
			}
		}
		items = details
		cfg := h.server.CurrentConfig()
		types := map[string]string{"direct": "direct", "reject": "reject"}
		// The node list reports the last target measurement. Group rows may
		// share a delay only for the same URL and expected response. Neither
		// table is an authority for an automatic group's health.
		type probeKey struct {
			name  string
			scope kernel.ProbeScope
		}
		latest := map[string]kernel.ProbeResult{}
		scoped := map[probeKey]kernel.ProbeResult{}
		record := func(p kernel.ProbeResult) {
			if p.At.IsZero() || p.ErrorStage == "queue" || p.ErrorStage == "dependency" || p.ErrorCode == "PROBE_CANCELED" || (p.ProbeMS == nil && p.ErrorCode == "") {
				return // no target observation
			}
			if p.At.After(latest[p.Name].At) {
				latest[p.Name] = p
			}
			key := probeKey{p.Name, p.Scope}
			if p.At.After(scoped[key].At) {
				scoped[key] = p
			}
		}
		for _, results := range measurements {
			for _, p := range results {
				record(p)
			}
		}
		scopes := map[string]kernel.ProbeScope{}
		for _, g := range cfg.Groups {
			types[g.Name] = g.Type
			scope := kernel.ProbeScope{URL: h.doc.client.ProbeURL}
			if g.Probe != nil {
				scope.URL, scope.Expected = g.Probe.URL, g.Probe.ExpectedStatus
			}
			scopes[g.Name] = scope
		}
		groupSnapshots := h.server.GroupSnapshots()
		for _, snap := range groupSnapshots {
			for _, m := range snap.Members {
				if !m.Probed || m.ProbeAt.IsZero() {
					continue
				}
				p := kernel.ProbeResult{Name: m.Name, At: m.ProbeAt, Scope: scopes[snap.Name]}
				if m.ProbeFailed {
					p.ErrorCode = "PROBE_FAILED"
				} else {
					x := float64(m.ProbeLatency) / float64(time.Millisecond)
					p.ProbeMS = &x
				}
				record(p)
			}
		}

		for _, o := range cfg.Outbounds {
			types[o.Name] = o.Type
			p := latest[o.Name]
			var at any
			if !p.At.IsZero() {
				at = p.At
			}
			nodes = append(nodes, map[string]any{"name": o.Name, "type": o.Type, "probe_ms": p.ProbeMS, "probe_at": at, "probe_error": p.ErrorCode})
		}
		for _, g := range groupSnapshots {
			members := []any{}
			for _, m := range g.Members {
				weight := m.Priority
				if weight == 0 {
					weight = 1
				}
				p, measured := scoped[probeKey{m.Name, scopes[g.Name]}]
				var available any
				if m.Probed {
					available = m.ProbeOK
				} else if g.Type == "select" && measured {
					// Select has no background health engine of its own.
					available = p.ErrorCode == "" && p.ProbeMS != nil
				}
				member := map[string]any{"name": m.Name, "protocol": types[m.Name], "probe_ms": p.ProbeMS, "probe_error": p.ErrorCode, "weight": weight, "available": available, "selected": m.Name == g.Current}
				if measured {
					member["probe_at"] = p.At
				}
				if g.Type == "smart" {
					if m.DecisionKnown {
						member["decision_score_ms"] = float64(m.Score) / float64(time.Millisecond)
					} else {
						member["decision_score_ms"] = nil
					}
					member["score_parts"] = m.ScoreParts
					member["effective_samples"] = m.EffectiveSamples
					member["sample_count"] = m.SampleCount
					member["tcp_dials_10m"] = m.TCPDials10m
					member["success_rate"] = m.SuccessRate
					member["health_state"] = m.HealthState
					if m.HealthState == "open" || m.HealthState == "recovering" {
						member["available"] = false
					}
					if !m.CooldownUntil.IsZero() {
						member["cooldown_until"] = m.CooldownUntil
					}
					if m.DialLatency > 0 {
						member["dial_ms"] = float64(m.DialLatency) / float64(time.Millisecond)
					}
				}
				if m.Name == g.Candidate {
					member["confirm_progress"] = g.ConfirmProgress
					member["confirm_required"] = g.ConfirmRequired
				}
				members = append(members, member)
			}
			gv := map[string]any{"name": g.Name, "type": g.Type, "current": g.Current, "members": members}
			gv["selection_reason"] = g.Reason
			gv["candidate"] = g.Candidate
			gv["confirm_progress"] = g.ConfirmProgress
			gv["confirm_required"] = g.ConfirmRequired
			gv["remaining_dwell_ms"] = g.RemainingDwell.Milliseconds()
			if g.Type == "smart" {
				gv["selection_mode"] = g.SelectionMode
				gv["algorithm_version"] = 2
				gv["default_member"] = g.Current
				gv["most_used_member"] = g.MostUsedMember
				gv["learned_sites"] = g.LearnedSites
			}
			if g.Fixed != "" {
				gv["fixed"] = g.Fixed
			}
			groups = append(groups, gv)
		}
	}
	now := time.Now().In(trafficZone)
	view := h.history.snapshot()
	runtimeDomains := []kernel.DomainTrafficView{}
	var runtimeDirectUp, runtimeDirectDown uint64
	var rateSample any
	if h.server != nil {
		up, down, du, dd := h.server.TrafficBreakdown()
		runtimeDirectUp, runtimeDirectDown = du, dd
		if up != view.lastUp || down != view.lastDown {
			view.addDetailed(now, up, down, du, dd, nil)
		}
		runtimeDomains = h.server.DomainTraffic()
		if h.speed.latest.At > 0 {
			rateSample = h.speed.latest
		}
	}
	date := now.Format(time.DateOnly)
	var today daily
	for _, d := range view.Daily {
		if d.Date == date {
			today = d
			break
		}
	}
	todayHourly := []hourly{}
	if view.HourlyDate == date {
		todayHourly = view.Hourly
	}
	traffic := map[string]any{
		"up_rate": upRate, "down_rate": downRate, "rate_sample": rateSample,
		"total_up": view.TotalUp, "total_down": view.TotalDown,
		"today_up": today.Up, "today_down": today.Down,
		"today_direct_up": today.DirectUp, "today_direct_down": today.DirectDown,
		"today_proxy_up": today.ProxyUp, "today_proxy_down": today.ProxyDown,
		"direct_up": runtimeDirectUp, "direct_down": runtimeDirectDown,
		"hourly": todayHourly, "domains": runtimeDomains, "daily": view.Daily,
		"groups": trafficGroups, "rules": trafficRules, "rule_targets": policyHits, "rules_since": rulesSince,
	}
	return map[string]any{"memory_recent": h.recentMemory.snapshot(), "probe_round": progress, "probe_group_rounds": groupProgress, "probe_round_result": h.allProbeOutcome, "probe_group_results": maps.Clone(h.groupProbeOutcomes), "runtime": map[string]any{"state": h.state, "core_version": kernel.Version, "uptime_ms": uptime, "pid": pid, "memory_bytes": memory, "memory_breakdown": memoryBreakdown}, "mode": h.doc.client.Mode, "groups": groups, "nodes": nodes, "traffic": traffic, "connections": map[string]any{"active": active, "items": items, "total": total, "tcp": tcp, "udp": udp}, "providers": providers, "local": localStatusMap(h.doc.client.AllowLAN, h.doc.client.HTTPPort, h.doc.client.SOCKSPort, h.doc.client.MixedPort, h.server != nil && h.localReady)}
}

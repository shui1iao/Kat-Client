package clientcore

import (
	"bufio"
	"github.com/shui1iao/Kat/internal/kernel"
	anytlsout "github.com/shui1iao/Kat/internal/outbound/anytls"
	"io"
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
				"local": localStatusMap(snap.allowLAN, snap.httpPort, snap.socksPort, snap.mixedPort, false),
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.statusLocked()
}
func (h *Host) statusLocked() any {
	h.sampleLocked(time.Now())
	currentRound := h.allRound
	if currentRound != nil && (currentRound.server != h.server || currentRound.epoch != h.manualCtx || currentRound.epoch.Err() != nil || h.server.GenerationID() != currentRound.generation) {
		currentRound = nil
	}
	progress, liveProbes := currentRound.projection()
	if liveProbes == nil {
		liveProbes = map[string]kernel.ProbeResult{}
	}
	groupProgress := map[string]any{}
	for name, round := range h.groupRounds {
		if round.server != h.server || round.epoch != h.manualCtx || round.epoch.Err() != nil || h.server.GenerationID() != round.generation {
			continue
		}
		p, probes := round.projection()
		groupProgress[name] = p
		for n, r := range probes {
			if !r.At.Before(liveProbes[n].At) {
				liveProbes[n] = r
			}
		}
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
		// Preserve real automatic failures (not merely available=false), and
		// never let an older manual record overwrite newer health evidence.
		latest := map[string]kernel.ProbeResult{}
		for name, p := range h.probes {
			latest[name] = p
		}
		for name, p := range liveProbes {
			if p.At.After(latest[name].At) {
				latest[name] = p
			}
		}
		groupSnapshots := h.server.GroupSnapshots()
		for _, snap := range groupSnapshots {
			for _, m := range snap.Members {
				if !m.Probed || m.ProbeAt.IsZero() || !m.ProbeAt.After(latest[m.Name].At) {
					continue
				}
				p := kernel.ProbeResult{Name: m.Name, At: m.ProbeAt}
				if m.ProbeOK {
					x := float64(m.ProbeLatency) / float64(time.Millisecond)
					p.ProbeMS = &x
				} else {
					p.ErrorCode = "PROBE_FAILED"
				}
				latest[m.Name] = p
			}
		}

		for _, o := range cfg.Outbounds {
			types[o.Name] = o.Type
			var ms *float64
			var at any
			p, ok := latest[o.Name]
			if live, yes := liveProbes[o.Name]; yes && !live.At.Before(p.At) {
				p, ok = live, true
			}
			if ok {
				ms = p.ProbeMS
				if !p.At.IsZero() {
					at = p.At
				}
			}
			nodes = append(nodes, map[string]any{"name": o.Name, "type": o.Type, "probe_ms": ms, "probe_at": at, "probe_error": p.ErrorCode})
		}
		for _, g := range cfg.Groups {
			types[g.Name] = g.Type
		}
		for _, g := range groupSnapshots {
			members := []any{}
			for _, m := range g.Members {
				var ms *float64
				if m.Probed && m.ProbeOK {
					x := float64(m.ProbeLatency) / float64(time.Millisecond)
					ms = &x
				}
				weight := m.Priority
				if weight == 0 {
					weight = 1
				}
				var available any
				if m.Probed {
					available = m.ProbeOK
				}
				member := map[string]any{"name": m.Name, "protocol": types[m.Name], "probe_ms": ms, "weight": weight, "available": available, "selected": m.Name == g.Current}
				if !m.ProbeAt.IsZero() {
					member["probe_at"] = m.ProbeAt
				}
				p, ok := latest[m.Name]
				if live, yes := liveProbes[m.Name]; yes && !live.At.Before(p.At) {
					p, ok = live, true
				}
				if ok && !p.At.IsZero() {
					member["probe_ms"] = p.ProbeMS
					member["probe_at"] = p.At
					member["probe_error"] = p.ErrorCode
					member["available"] = p.ErrorCode == ""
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
	todayUp, todayDown := uint64(0), uint64(0)
	todayDirectUp, todayDirectDown := uint64(0), uint64(0)
	todayProxyUp, todayProxyDown := uint64(0), uint64(0)
	date := time.Now().Format("2006-01-02")
	for _, d := range h.history.Daily {
		if d.Date == date {
			todayUp += d.Up
			todayDown += d.Down
			todayDirectUp += d.DirectUp
			todayDirectDown += d.DirectDown
			todayProxyUp += d.ProxyUp
			todayProxyDown += d.ProxyDown
		}
	}
	todayHourly := []hourly{}
	if h.history.HourlyDate == date && len(h.history.Hourly) > 0 {
		todayHourly = append(todayHourly, h.history.Hourly...)
	}
	runtimeDomains := []kernel.DomainTrafficView{}
	runtimeDirectUp, runtimeDirectDown := uint64(0), uint64(0)
	if h.server != nil {
		runtimeDomains = h.server.DomainTraffic()
		_, _, runtimeDirectUp, runtimeDirectDown = h.server.TrafficBreakdown()
	}
	return map[string]any{"probe_round": progress, "probe_group_rounds": groupProgress, "probe_round_result": h.allProbeOutcome, "probe_group_results": h.groupProbeOutcomes, "runtime": map[string]any{"state": h.state, "core_version": kernel.Version, "uptime_ms": uptime, "pid": pid, "memory_bytes": memory, "memory_breakdown": memoryBreakdown}, "mode": h.doc.client.Mode, "groups": groups, "nodes": nodes, "traffic": map[string]any{"up_rate": upRate, "down_rate": downRate, "total_up": h.history.TotalUp, "total_down": h.history.TotalDown, "today_up": todayUp, "today_down": todayDown, "today_direct_up": todayDirectUp, "today_direct_down": todayDirectDown, "today_proxy_up": todayProxyUp, "today_proxy_down": todayProxyDown, "direct_up": runtimeDirectUp, "direct_down": runtimeDirectDown, "hourly": todayHourly, "domains": runtimeDomains, "daily": h.history.Daily, "groups": trafficGroups, "rules": trafficRules, "rule_targets": policyHits, "rules_since": rulesSince}, "connections": map[string]any{"active": active, "items": items, "total": total, "tcp": tcp, "udp": udp}, "providers": providers, "local": localStatusMap(h.doc.client.AllowLAN, h.doc.client.HTTPPort, h.doc.client.SOCKSPort, h.doc.client.MixedPort, h.server != nil && h.localReady)}
}

package clientcore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/shui1iao/Kat/internal/outbound/group"
	"slices"
	"sort"
	"strings"
	"time"
)

// Remote ownership is immutable. Only overlay and selection state describe local edits.
var subscriptionGroupPatchFields = map[string]bool{"type": true, "members": true, "members_add": true, "members_remove": true, "members_order": true, "filter": true, "exclude_filter": true, "include_all": true, "include_group": true, "include_all_proxies": true, "icon": true, "probe": true, "tolerance": true, "damping": true, "smart": true, "strategy": true, "sticky_ttl": true, "lazy": true, "max_failed_times": true, "use": true, "exclude_type": true, "include_all_providers": true}

type subscriptionOverlay struct {
	Groups  map[string]map[string]json.RawMessage `json:"groups,omitempty"`
	Rules   []subscriptionRulePatch               `json:"rules,omitempty"`
	Final   *string                               `json:"final,omitempty"`
	Invalid []string                              `json:"invalid,omitempty"`
}
type subscriptionRulePatch struct {
	Original json.RawMessage `json:"original,omitempty"`
	Value    json.RawMessage `json:"value,omitempty"`
	Deleted  bool            `json:"deleted,omitempty"`
	Disabled bool            `json:"disabled,omitempty"`
	Position int             `json:"position"`
}

func subActive(s fullSubscription) bool { return s.Active == nil || *s.Active }
func boolRef(b bool) *bool              { return &b }
func rawObject(b json.RawMessage) map[string]json.RawMessage {
	m := map[string]json.RawMessage{}
	_ = json.Unmarshal(b, &m)
	return m
}
func sameRawArray(a, b []json.RawMessage) bool { return sameJSON(rawJSON(a), rawJSON(b)) }
func groupState(b json.RawMessage) map[string]json.RawMessage {
	m := rawObject(b)
	out := map[string]json.RawMessage{}
	for _, k := range []string{"selected", "fixed", "priority"} {
		if v := m[k]; v != nil {
			out[k] = v
		}
	}
	return out
}
func groupDiff(remote, current json.RawMessage) map[string]json.RawMessage {
	a, b := rawObject(remote), rawObject(current)
	diff := map[string]json.RawMessage{}
	for _, key := range []string{"selected", "fixed", "priority", "name"} {
		delete(a, key)
		delete(b, key)
	}
	for k, v := range a {
		if k == "probe" && b[k] != nil && string(b[k]) != "null" {
			nested := map[string]json.RawMessage{}
			x, y := rawObject(v), rawObject(b[k])
			for field, old := range x {
				if !sameJSON(old, y[field]) {
					if y[field] == nil {
						nested[field] = rawJSON(nil)
					} else {
						nested[field] = y[field]
					}
				}
			}
			for field, value := range y {
				if x[field] == nil {
					nested[field] = value
				}
			}
			if len(nested) > 0 {
				diff[k] = rawJSON(nested)
			}
			continue
		}
		if k == "members" && b[k] != nil {
			var old, next []string
			_ = json.Unmarshal(v, &old)
			_ = json.Unmarshal(b[k], &next)
			has := func(a []string, n string) bool {
				for _, v := range a {
					if v == n {
						return true
					}
				}
				return false
			}
			added, removed := []string{}, []string{}
			for _, n := range next {
				if !has(old, n) {
					added = append(added, n)
				}
			}
			for _, n := range old {
				if !has(next, n) {
					removed = append(removed, n)
				}
			}
			if len(added) > 0 {
				diff["members_add"] = rawJSON(added)
			}
			if len(removed) > 0 {
				diff["members_remove"] = rawJSON(removed)
			}
			if !sameJSON(v, b[k]) {
				diff["members_order"] = b[k]
			}
			continue
		}
		if !sameJSON(v, b[k]) {
			if b[k] == nil {
				diff[k] = rawJSON(nil)
			} else {
				diff[k] = b[k]
			}
		}
	}
	for k, v := range b {
		if a[k] == nil {
			if k == "members" {
				diff["members_add"] = v
				continue
			}
			diff[k] = v
		}
	}
	return diff
}

// Missing keys inherit remote defaults. Empty values persist explicit clears.
func preserveGroupClears(state, current, prior map[string]json.RawMessage) {
	if state["fixed"] == nil && current["fixed"] == nil && prior["fixed"] != nil {
		state["fixed"] = rawJSON("")
	}
	if state["priority"] == nil && current["priority"] == nil && prior["priority"] != nil {
		state["priority"] = json.RawMessage(`{}`)
	}
}

func providerMembers(g group.Options) bool {
	return g.IncludeAll || g.IncludeAllProviders || len(g.Use) > 0
}

func captureSubscriptionSettings(s *fullSubscription, kernel map[string]json.RawMessage) {
	if s.Overlay.Groups == nil {
		s.Overlay.Groups = map[string]map[string]json.RawMessage{}
	}
	if s.State == nil {
		s.State = map[string]map[string]json.RawMessage{}
	}
	groups := map[string]json.RawMessage{}
	for _, g := range rawArray(kernel, "groups") {
		groups[rawName(g)] = g
	}
	for _, r := range s.Snapshot.Groups {
		name := rawName(r)
		if current := groups[name]; current != nil {
			state := groupState(current)
			preserveGroupClears(state, state, groupState(r))
			preserveGroupClears(state, state, s.State[name])
			s.State[name] = state
			patch := groupDiff(r, current)
			priorInvalid := false
			for _, entry := range s.Overlay.Invalid {
				priorInvalid = priorInvalid || entry == "group:"+name
			}
			if priorInvalid {
				continue
			}
			if len(patch) == 0 {
				delete(s.Overlay.Groups, name)
			} else {
				s.Overlay.Groups[name] = patch
			}
		} else if s.Model < 2 {
			s.Migration = append(s.Migration, "group_missing_restored")
		}
	}
	// Without MATCH the live Final is manual, not an edit to this profile.
	// A dormant override can only resume when the source owns Final again.
	if s.Snapshot.Final == "" {
		return
	}
	routing := rawObject(kernel["routing"])
	final := subscriptionManualFinal(routing)
	// A temporarily unavailable override projects as the remote Final. Seeing
	// that fallback during an unrelated save is not a request to restore it.
	if i := slices.Index(s.Overlay.Invalid, "final"); i >= 0 {
		if final == s.Snapshot.Final {
			return
		}
		// A new choice supersedes the invalid one even on profiles without
		// rule patches, where no subsequent rule projection is required.
		s.Overlay.Invalid = slices.Delete(s.Overlay.Invalid, i, i+1)
	}
	if final != s.Snapshot.Final {
		s.Overlay.Final = &final
	} else {
		s.Overlay.Final = nil
	}
}

func captureSubscriptionLocal(s *fullSubscription, kernel map[string]json.RawMessage, manualRules []json.RawMessage) {
	captureSubscriptionSettings(s, kernel)
	captureSubscriptionRules(s, kernel, rawArray(rawObject(kernel["routing"]), "rules"), manualRules)
}

// Return the currently visible owned rows, before resolving any newly available
// references. The draft may already contain other intentional rule edits.
func captureSubscriptionRules(s *fullSubscription, kernel map[string]json.RawMessage, current, manualRules []json.RawMessage) []json.RawMessage {
	var positions []int
	manualQuota := make(map[string]int, len(manualRules))
	for _, manual := range manualRules {
		if k, ok := canonicalJSONKey(manual); ok {
			manualQuota[k]++
		}
	}
	// Single-pass removal of unchanged manual rules while recording active rule positions.
	filteredCurrent := make([]json.RawMessage, 0, len(current))
	for i, r := range current {
		if k, ok := canonicalJSONKey(r); ok && manualQuota[k] > 0 {
			manualQuota[k]--
			continue
		}
		positions = append(positions, i)
		filteredCurrent = append(filteredCurrent, r)
	}
	ruleCount := len(current)
	current = filteredCurrent
	// Manual edits elsewhere must not turn an existing patch (including a
	// disabled local addition) back into a diff inferred from visible rows.
	prior := s.Snapshot
	prior.slotRules = prior.Rules
	if s.Model == 2 && len(s.Overlay.Rules) > 0 {
		prior = effectiveSubscription(s, kernel)
		if sameSnapshotRules(prior.Rules, current) {
			s.RulePositions = prior.withHiddenPositions(positions, s.RulePositions, ruleCount)
			return current
		}
	}
	patches, removed := captureRulePatches(s, prior, current)
	s.Overlay.Rules = patches
	if len(removed) > 0 {
		s.RulePositions = omitRuleSlots(s.RulePositions, removed)
	}
	if len(patches) > 0 {
		snap := effectiveSubscription(s, kernel)
		if len(snap.Rules) == len(positions) {
			positions = snap.withHiddenPositions(positions, s.RulePositions, ruleCount)
		}
	} else {
		positions = keepTrailingSlots(positions, s.RulePositions)
	}
	s.RulePositions = positions
	return current
}

// Match the accepted visible projection, not the remote snapshot: a local
// addition or previous replacement already has an identity. Only unmatched
// rows still at the same visible ordinal can be paired as field edits.
func captureRulePatches(s *fullSubscription, prior fullSnapshot, current []json.RawMessage) ([]subscriptionRulePatch, map[int]bool) {
	visible := make([]int, 0, len(prior.Rules))
	for slot := range prior.slotRules {
		if !prior.hiddenSlots[slot] {
			visible = append(visible, slot)
		}
	}
	// Reserve unchanged occurrences first, just as subscriptionRuleOrigins
	// does. Editing the first of two equal rows must not move the second.
	kept := make([]bool, len(prior.slotRules))
	byKey := make(map[string][]int)
	from := make([]int, len(current)) // edited row -> previous full slot, -1 for an insertion
	for j, r := range current {
		if j < len(visible) && sameJSON(prior.Rules[j], r) {
			from[j], kept[visible[j]] = visible[j], true
			continue
		}
		from[j] = -1
		if k, ok := canonicalJSONKey(r); ok {
			byKey[k] = append(byKey[k], j)
		}
	}
	for j, slot := range visible {
		if kept[slot] {
			continue
		}
		r := prior.Rules[j]
		if k, ok := canonicalJSONKey(r); ok && len(byKey[k]) > 0 {
			j := byKey[k][0]
			byKey[k] = byKey[k][1:]
			from[j], kept[slot] = slot, true
		}
	}
	for j, slot := range visible {
		if !kept[slot] && j < len(current) && from[j] < 0 {
			from[j], kept[slot] = slot, true
		}
	}

	// Refill surviving slots in editor order. Hidden and newly deleted remote
	// rows still count towards the remote ordinal; local rows sort before the
	// next remote at the same key and do not move it.
	invalid := make(map[string]bool, len(s.Overlay.Invalid))
	for _, entry := range s.Overlay.Invalid {
		invalid[entry] = true
	}
	removed := map[int]bool{}
	patches := make([]subscriptionRulePatch, 0, len(s.Overlay.Rules))
	position := 0
	put := func(p subscriptionRulePatch, local bool) {
		// MATCH-only profiles distinguish end additions from top by a nonzero key.
		if len(s.Snapshot.Rules) > 0 {
			p.Position = position
		}
		if !local {
			position++
			if !p.Deleted && !p.Disabled && sameJSON(p.Original, s.Snapshot.Rules[p.Position]) && sameJSON(p.Original, p.Value) {
				return
			}
		}
		patches = append(patches, p)
	}
	j := 0
	insertions := func() {
		for j < len(current) && from[j] < 0 {
			put(subscriptionRulePatch{Value: current[j]}, true)
			j++
		}
	}
	for slot, original := range prior.slotRules {
		_, local := prior.localSlots[slot]
		if prior.hiddenSlots[slot] {
			put(s.Overlay.Rules[prior.slotPatches[slot]], local)
			continue
		}
		if !kept[slot] {
			if local {
				removed[slot] = true // no remote rule can return to a removed addition's slot
			} else {
				put(subscriptionRulePatch{Original: original, Deleted: true}, false)
			}
			continue
		}
		insertions()
		source := from[j]
		p := subscriptionRulePatch{Original: prior.slotRules[source], Value: current[j]}
		if i, ok := prior.slotPatches[source]; ok {
			old := s.Overlay.Rules[i]
			if len(s.Snapshot.Rules) == 0 {
				// With no remote rows, top/end belong to the destination
				// slot. Keeping the source key would undo a drag on refresh.
				p.Position = s.Overlay.Rules[prior.slotPatches[slot]].Position
			}
			if len(invalid) > 0 && invalid[fmt.Sprintf("rule:%d", i)] && sameJSON(p.Value, p.Original) {
				p = old // the visible original is only a fallback
			}
		}
		_, local = prior.localSlots[source]
		put(p, local)
		j++
	}
	insertions()
	return patches, removed
}

func validOverlayRefs(raw json.RawMessage, names, sets map[string]bool) bool {
	m := rawObject(raw)
	for _, k := range []string{"members", "members_add"} {
		var a []string
		_ = json.Unmarshal(m[k], &a)
		for _, n := range a {
			if !names[n] {
				return false
			}
		}
	}
	for _, k := range []string{"action", "outbound", "via", "selected", "fixed"} {
		var n string
		_ = json.Unmarshal(m[k], &n)
		if n != "" && !names[n] {
			return false
		}
	}
	var use []string
	_ = json.Unmarshal(m["use"], &use)
	for _, name := range use {
		if !sets["provider:"+name] {
			return false
		}
	}
	for _, key := range []string{"and", "or"} {
		for _, child := range rawArray(m, key) {
			if !validOverlayRefs(child, names, sets) {
				return false
			}
		}
	}
	if child := m["not"]; len(child) > 0 && string(child) != "null" {
		if !validOverlayRefs(child, names, sets) {
			return false
		}
	}
	var set string
	_ = json.Unmarshal(m["rule_set"], &set)
	return set == "" || sets[set]
}

// Bind patches to distinct occurrences of the immutable remote rules. Reserve
// exact positions first so a moved rule cannot steal a later duplicate's slot.
// Never match against local values inserted by another patch.
func subscriptionRuleOrigins(s *fullSubscription) []int {
	rules := s.Snapshot.Rules
	origins := make([]int, len(s.Overlay.Rules))
	used := make([]bool, len(rules))
	needFallback := false
	for i, p := range s.Overlay.Rules {
		origins[i] = -1
		if len(p.Original) == 0 {
			continue
		}
		if n := p.Position; n >= 0 && n < len(rules) && !used[n] && sameJSON(p.Original, rules[n]) {
			origins[i], used[n] = n, true
		} else {
			needFallback = true
		}
	}
	if !needFallback {
		return origins
	}
	remaining := map[string][]int{}
	for n, rule := range rules {
		if used[n] {
			continue
		}
		if k, ok := canonicalJSONKey(rule); ok {
			remaining[k] = append(remaining[k], n)
		}
	}
	for i, p := range s.Overlay.Rules {
		if origins[i] >= 0 || len(p.Original) == 0 {
			continue
		}
		if k, ok := canonicalJSONKey(p.Original); ok && len(remaining[k]) > 0 {
			origins[i], remaining[k] = remaining[k][0], remaining[k][1:]
		}
	}
	return origins
}

func remoteRulePatch(s *fullSubscription, n int) *subscriptionRulePatch {
	for i, origin := range subscriptionRuleOrigins(s) {
		if origin == n {
			return &s.Overlay.Rules[i]
		}
	}
	r := s.Snapshot.Rules[n]
	s.Overlay.Rules = append(s.Overlay.Rules, subscriptionRulePatch{Original: r, Value: r, Position: n})
	return &s.Overlay.Rules[len(s.Overlay.Rules)-1]
}

// Old model-2 writers could keep a live override after MATCH disappeared.
// Only the explicitly written, still-active value belongs to the old projection.
// An invalid marker means the override was already dormant, even if a later
// manual choice happens to have exactly the same name.
func legacyFinalProjected(s *fullSubscription, kernel map[string]json.RawMessage) bool {
	return s.Model == 2 && subActive(*s) && s.Snapshot.Final == "" && s.PriorFinal != "" &&
		s.Overlay.Final != nil && *s.Overlay.Final != "" && !slices.Contains(s.Overlay.Invalid, "final") &&
		sameJSON(rawObject(kernel["routing"])["final"], rawJSON(*s.Overlay.Final))
}

func acceptedSubscription(s *fullSubscription, kernel map[string]json.RawMessage) fullSnapshot {
	legacy := legacyFinalProjected(s, kernel)
	snap := effectiveSubscription(s, kernel)
	if legacy {
		snap.Final = *s.Overlay.Final // detach must restore PriorFinal before reprojecting
	}
	return snap
}

func effectiveSubscription(s *fullSubscription, kernel map[string]json.RawMessage) fullSnapshot {
	snap := s.Snapshot
	snap.Positions = s.RulePositions
	snap.slotRules = s.Snapshot.Rules
	snap.Groups = append([]json.RawMessage{}, snap.Groups...)
	snap.Rules = append([]json.RawMessage{}, snap.Rules...)
	names, sets := map[string]bool{"direct": true, "reject": true}, map[string]bool{}
	for _, a := range [][]json.RawMessage{rawArray(kernel, "outbounds"), rawArray(kernel, "groups"), snap.Outbounds, snap.Groups} {
		for _, v := range a {
			names[rawName(v)] = true
		}
	}
	for _, a := range [][]json.RawMessage{rawArray(kernel, "rule_sets"), snap.RuleSets} {
		for _, v := range a {
			sets[rawName(v)] = true
		}
	}
	providers := rawArray(kernel, "providers")
	for _, provider := range providers {
		sets["provider:"+rawName(provider)] = true
	}
	s.Overlay.Invalid = nil
	applied := map[string]bool{}
	for i, g := range snap.Groups {
		name := rawName(g)
		m := rawObject(g)
		if patch := s.Overlay.Groups[name]; len(patch) > 0 {
			for k, v := range patch {
				if k == "members_add" || k == "members_remove" || k == "members_order" {
					continue
				}
				if string(v) == "null" {
					delete(m, k)
				} else if k == "probe" && m[k] != nil {
					merged := rawObject(m[k])
					for field, value := range rawObject(v) {
						if string(value) == "null" {
							delete(merged, field)
						} else {
							merged[field] = value
						}
					}
					m[k] = rawJSON(merged)
				} else {
					m[k] = v
				}
			}
			var members, add, remove, order []string
			_ = json.Unmarshal(m["members"], &members)
			_ = json.Unmarshal(patch["members_add"], &add)
			_ = json.Unmarshal(patch["members_remove"], &remove)
			_ = json.Unmarshal(patch["members_order"], &order)
			has := func(a []string, n string) bool {
				for _, v := range a {
					if v == n {
						return true
					}
				}
				return false
			}
			kept := []string{}
			for _, n := range members {
				if !has(remove, n) {
					kept = append(kept, n)
				}
			}
			for _, n := range add {
				if !has(kept, n) {
					kept = append(kept, n)
				}
			}
			ordered := []string{}
			for _, n := range order {
				if has(kept, n) && !has(ordered, n) {
					ordered = append(ordered, n)
				}
			}
			for _, n := range kept {
				if !has(ordered, n) {
					ordered = append(ordered, n)
				}
			}
			if len(add) > 0 || len(remove) > 0 || len(order) > 0 {
				m["members"] = rawJSON(ordered)
			}

			var candidate group.Options
			err := json.Unmarshal(rawJSON(m), &candidate)
			valid := err == nil
			if valid {
				_, err = group.MemberFilter(candidate)
				valid = err == nil
			}
			if valid && validOverlayRefs(rawJSON(m), names, sets) {
				g = rawJSON(m)
			} else {
				s.Overlay.Invalid = append(s.Overlay.Invalid, "group:"+name)
			}
		}
		applied[name] = true
		m = rawObject(g)
		for k, v := range s.State[name] {
			if k == "fixed" && string(v) == `""` || k == "priority" && string(v) == "{}" {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		var options group.Options
		_ = json.Unmarshal(rawJSON(m), &options)
		// A locally fixed provider member need not be in the written graph.
		// Keep the preference; the kernel checks the actual expanded members.
		providerFixed := len(providers) > 0 && providerMembers(options) && !names[options.Fixed] && s.State[name]["fixed"] != nil
		if !validOverlayRefs(rawJSON(m), names, sets) {
			delete(m, "selected")
			if !providerFixed {
				delete(m, "fixed")
			}
		}
		// Static weights follow the effective member set. Dynamic names may be
		// temporarily absent and must retain their local per-name preference.
		if !options.Dynamic() {
			var weights map[string]float64
			_ = json.Unmarshal(m["priority"], &weights)
			for n := range weights {
				ok := false
				for _, member := range options.Members {
					ok = ok || n == member
				}
				if !ok {
					delete(weights, n)
				}
			}
			if len(weights) > 0 {
				m["priority"] = rawJSON(weights)
			} else {
				delete(m, "priority")
			}
		}
		memberValid := func(n string) bool {
			if n == "" {
				return true
			}
			for _, v := range options.Members {
				if v == n {
					return true
				}
			}
			if options.Dynamic() {
				matches, e := group.MemberFilter(options)
				if e == nil && matches != nil {
					for _, a := range [][]json.RawMessage{snap.Outbounds, rawArray(kernel, "outbounds")} {
						for _, v := range a {
							node := rawObject(v)
							var name, typ, label string
							_ = json.Unmarshal(node["name"], &name)
							_ = json.Unmarshal(node["type"], &typ)
							_ = json.Unmarshal(node["filter_name"], &label)
							if label == "" {
								label = name
							}
							if n == name && matches(label, typ) {
								return true
							}
						}
					}
				}
			}
			return false
		}
		for _, key := range []string{"selected", "fixed"} {
			var n string
			_ = json.Unmarshal(m[key], &n)
			if !(key == "fixed" && providerFixed) && !memberValid(n) {
				delete(m, key)
			}
		}
		if options.Type != group.TypeSmart && options.Type != group.TypeURLTest {
			delete(m, "priority")
		}
		snap.Groups[i] = rawJSON(m)
	}
	for name := range s.Overlay.Groups {
		if !applied[name] {
			s.Overlay.Invalid = append(s.Overlay.Invalid, "group:"+name)
		}
	}
	if len(s.Overlay.Rules) > 0 {
		type placed struct {
			rule                   json.RawMessage
			position, order, patch int
			removed, hidden        bool
		}
		placedRules := make([]placed, 0, len(snap.Rules)+len(s.Overlay.Rules))
		for i, r := range snap.Rules {
			placedRules = append(placedRules, placed{rule: r, position: i, order: i, patch: -1})
		}
		origins := subscriptionRuleOrigins(s)
		for i, p := range s.Overlay.Rules {
			idx := origins[i]
			if len(p.Original) > 0 && idx < 0 || !p.Deleted && !p.Disabled && !validOverlayRefs(p.Value, names, sets) {
				s.Overlay.Invalid = append(s.Overlay.Invalid, fmt.Sprintf("rule:%d", i))
				if idx >= 0 {
					placedRules[idx].patch = i
					continue // bad replacement: keep the original remote row
				}
				// An absent original stays invalid, not visible. Keep its slot
				// while the patch exists: the exact rule may return on refresh.
				p.Disabled = true
			}
			if idx >= 0 {
				placedRules[idx].removed = true
			}
			// A hidden remote replacement still owns its slot. Dropping it here
			// would let a later local addition consume that slot on restore.
			placedRules = append(placedRules, placed{
				rule: p.Value, position: p.Position, order: i - len(s.Overlay.Rules), patch: i,
				hidden: p.Disabled || p.Deleted,
			})
		}
		active := make([]placed, 0, len(placedRules))
		for _, pr := range placedRules {
			if !pr.removed {
				active = append(active, pr)
			}
		}
		sort.SliceStable(active, func(i, j int) bool {
			if active[i].position == active[j].position {
				// Accepted patches sharing a position are in overlay order.
				return active[i].order < active[j].order
			}
			return active[i].position < active[j].position
		})
		// Index the maps in the full order. Only the visible projection
		// omits hidden slots. A patch owns its slot only without a live origin.
		snap.slotPatches = make(map[int]int, len(s.Overlay.Rules))
		snap.localSlots = make(map[int]int)
		snap.hiddenSlots = make(map[int]bool)
		snap.Rules = make([]json.RawMessage, 0, len(active))
		snap.slotRules = make([]json.RawMessage, len(active))
		for i, pr := range active {
			snap.slotRules[i] = pr.rule
			if j := pr.patch; j >= 0 {
				snap.slotPatches[i] = j
				snap.slotRules[i] = s.Overlay.Rules[j].Original
				if origins[j] < 0 {
					snap.localSlots[i] = j
				}
			}
			if pr.hidden {
				snap.hiddenSlots[i] = true
				continue
			}
			snap.Rules = append(snap.Rules, pr.rule)
		}
		if len(snap.hiddenSlots) > 0 {
			snap.Positions = omitRuleSlots(s.RulePositions, snap.hiddenSlots)
		}
	}
	if s.Overlay.Final != nil {
		if s.Snapshot.Final != "" && names[*s.Overlay.Final] {
			snap.Final = *s.Overlay.Final
		} else {
			s.Overlay.Invalid = append(s.Overlay.Invalid, "final")
		}
	}
	return snap
}

// A missing original has no valid ordinal in the current snapshot. It is
// always omitted from rendering, but retains its previous manual boundary.
func (s fullSnapshot) missingRule(i int) bool {
	_, onlyPatch := s.localSlots[i]
	return onlyPatch && len(s.slotRules[i]) != 0
}

// Keep additions between their known remote neighbors. Inserting at the
// front can otherwise push a surviving remote past an old end addition
// (and past its manual boundary). Do not assign an order to unfamiliar
// rules: the existing sort key wins whenever it still fits.
func rebaseAdditions(prior fullSnapshot, sub *fullSubscription) {
	hasAddition := false
	for i := range prior.localSlots {
		if len(prior.slotRules[i]) == 0 {
			hasAddition = true
			break
		}
	}
	if !hasAddition {
		return
	}
	indices := map[string][]int{}
	for i, r := range sub.Snapshot.Rules {
		if k, ok := canonicalJSONKey(r); ok {
			indices[k] = append(indices[k], i)
		}
	}
	lower, last := 0, -1
	for i, r := range prior.slotRules {
		if len(r) > 0 {
			last = i
		}
	}
	atEnd := map[int]bool{} // added behind every rule of the source
	for i, j := range prior.localSlots {
		if len(prior.slotRules[i]) == 0 && i > last && sub.Overlay.Rules[j].Position > 0 {
			atEnd[j] = true
		}
	}
	var pending []int
	for i, r := range prior.slotRules {
		if len(r) == 0 {
			pending = append(pending, prior.localSlots[i])
			continue
		}
		key, ok := canonicalJSONKey(r)
		matches := indices[key]
		if !ok || len(matches) == 0 {
			continue
		}
		upper := matches[0]
		indices[key] = matches[1:]
		if upper >= lower {
			for _, j := range pending {
				p := &sub.Overlay.Rules[j]
				p.Position = min(upper, max(lower, p.Position))
			}
		}
		pending = pending[:0]
		lower = max(lower, upper+1)
	}
	end := len(sub.Snapshot.Rules)
	for _, j := range pending {
		p := &sub.Overlay.Rules[j]
		p.Position = max(lower, p.Position)
		if atEnd[j] { // rules new in the source belong before it, not behind
			// Each behind the previous one: patches sharing a position would
			// fall back to the order in which they were recorded.
			end = max(end, p.Position)
			p.Position = end
			end++
		}
	}
}

// Rebase in the full order, before hiding anything. Absolute position minus
// slot index is the number of preceding manual rows. That number survives a
// remote insertion/deletion even though the absolute position does not.
func refreshedRulePositions(old, next fullSnapshot, saved []int) []int {
	if len(saved) == 0 {
		return nil // implicit contiguous block
	}
	gap := func(i int) int {
		i = min(i, len(saved)-1) // existing append-after-last-slot policy
		return saved[i] - i
	}
	// A local addition has the same overlay index across a refresh. For
	// remote rules, consume exact occurrences, never the local edited value.
	key := func(s fullSnapshot, i int) string {
		if j, ok := s.localSlots[i]; ok && len(s.slotRules[i]) == 0 {
			return fmt.Sprintf("local:%d", j)
		}
		k, _ := canonicalJSONKey(s.slotRules[i])
		return k
	}
	byKey := make(map[string][]int, len(old.slotRules))
	for i := range old.slotRules {
		if k := key(old, i); k != "" {
			byKey[k] = append(byKey[k], i)
		}
	}
	// As before, shrinking a subscription does not forget trailing ordinal
	// slots. They are not live rows, but a later refresh may fill them again.
	// Slots of the source's rows stay in ordinal order. Local additions carry
	// their own place along and must not leave a second copy among them.
	added := func(s fullSnapshot, i int) bool {
		_, ok := s.localSlots[i]
		return ok && i < len(s.slotRules) && len(s.slotRules[i]) == 0
	}
	var remote []int
	for i, at := range saved {
		if !added(old, i) {
			remote = append(remote, at-i)
		}
	}
	ordinals, count := make([]int, len(next.slotRules)), 0
	for i := range ordinals {
		if added(next, i) || len(remote) == 0 {
			ordinals[i] = gap(i)
		} else {
			ordinals[i] = remote[min(count, len(remote)-1)]
			count++
		}
	}
	if count < len(remote) {
		ordinals = append(ordinals, remote[count:]...)
	}
	positions := slices.Clone(ordinals)
	// Only continuously present occurrences establish hard bounds. A
	// returning patch has a saved boundary but its old ordinal was invalid.
	// Never let that stale ordinal trigger the remote-reorder fallback.
	anchors := make([]bool, len(positions))
	returning := make([]bool, len(positions))
	lower := 0
	for i := range next.slotRules {
		k := key(next, i)
		available := byKey[k]
		if len(available) == 0 {
			continue
		}
		before := available[0]
		byKey[k] = available[1:]
		positions[i] = gap(before)
		if next.missingRule(i) {
			continue
		}
		if old.missingRule(before) {
			returning[i] = true
			continue
		}
		if positions[i] < lower {
			// Remote order itself crossed a manual boundary. As before,
			// fall back to ordinal slots, not a guessed new priority.
			clear(anchors)
			clear(returning)
			for j := range positions {
				positions[j] = ordinals[j]
			}
			break
		}
		anchors[i] = true
		lower = positions[i]
	}
	// Restore known returning rows between the surviving neighbors first,
	// then fit unfamiliar ordinal slots between all the known boundaries.
	for pass := 0; pass < 2; pass++ {
		lower = 0
		start := 0
		// Slots beyond the current rules are history. They keep their own gap
		// and meet their neighbors when a rule returns.
		for i := 0; i <= len(next.slotRules); i++ {
			if i < len(next.slotRules) && !anchors[i] {
				continue
			}
			for j := start; j < i; j++ {
				if next.missingRule(j) || pass == 0 && !returning[j] {
					continue
				}
				lower = max(lower, positions[j])
				if i < len(next.slotRules) {
					lower = min(lower, positions[i])
				}
				positions[j] = lower
				anchors[j] = true
			}
			if i < len(next.slotRules) {
				lower = positions[i]
			}
			start = i + 1
		}
	}
	for i := range positions {
		positions[i] += i
	}
	return positions
}

// Removing a row shifts only the absolute slots that followed that row.
func omitRuleSlots(positions []int, remove map[int]bool) []int {
	kept := make([]int, 0, len(positions))
	for i, pos := range positions {
		if !remove[i] {
			kept = append(kept, pos-(i-len(kept)))
		}
	}
	return kept
}

// Slots of rules that the source removed are not visible, but the rules may
// return. Each keeps the number of manual rows that preceded it: the rows
// visible now, such as a local addition, may be gone by then.
func keepTrailingSlots(positions, saved []int) []int {
	if len(positions) >= len(saved) {
		return positions
	}
	return append(slices.Clone(positions), saved[len(positions):]...)
}

// Merge the visible positions observed in the editor with the previous gaps
// for hidden rules. Never move a visible row to preserve a hidden one.
func (snap fullSnapshot) withHiddenPositions(visible, saved []int, ruleCount int) []int {
	if len(snap.hiddenSlots) == 0 {
		return keepTrailingSlots(visible, saved)
	}
	positions := make([]int, len(visible)+len(snap.hiddenSlots))
	j, lower := 0, 0
	for i := range positions {
		if !snap.hiddenSlots[i] {
			lower = visible[j] - j
			j++
		} else if snap.missingRule(i) && i < len(saved) {
			// The slot is invalid, so neither clamp its historical boundary
			// to unrelated neighbors nor impose it on a following live row.
			positions[i] = saved[i]
			continue
		} else {
			if i < len(saved) {
				lower = max(lower, saved[i]-i)
			} else if _, local := snap.localSlots[i]; i == 0 && !local {
				// Contiguous legacy block without explicit positions.
				lower = ruleCount
			}
			if j < len(visible) {
				lower = min(lower, visible[j]-j)
			}
		}
		positions[i] = i + lower
	}
	return keepTrailingSlots(positions, saved)
}

func (s *fullSubscription) removeLocalSlots(kernel map[string]json.RawMessage, index int) {
	snap := effectiveSubscription(s, kernel)
	remove := map[int]bool{}
	for slot, overlay := range snap.localSlots {
		if index < 0 || index == overlay {
			remove[slot] = true
		}
	}
	s.RulePositions = omitRuleSlots(s.RulePositions, remove)
	if index < 0 || len(remove) != 0 || slices.Contains(s.Overlay.Invalid, fmt.Sprintf("rule:%d", index)) {
		return // no replacement is being promoted to a bare remote
	}
	// A bare remote sorts last at its remote ordinal. Re-encode the
	// patches it would otherwise pass, keeping the same complete order
	// (including disabled and temporarily absent rows). The saved manual
	// boundaries can then stay attached to exactly the same slots.
	patches := s.Overlay.Rules
	pos := patches[index].Position
	origin := subscriptionRuleOrigins(s)[index]
	if origin < 0 {
		return
	}
	if pos != origin {
		// A genuinely reordered source cannot preserve both orders on
		// restore. Leave the existing explicit-move semantics untouched.
		n := 0
		for i, r := range snap.slotRules {
			if _, local := snap.localSlots[i]; local {
				continue
			}
			if n >= len(s.Snapshot.Rules) || !sameJSON(r, s.Snapshot.Rules[n]) {
				return
			}
			n++
		}
	}
	// Before the bare row the last available key is origin. After it
	// the first available key is origin+1. Only one side can cross.
	before := pos > origin
	boundary := origin
	if !before {
		boundary++
	}
	var indices []int
	var group []subscriptionRulePatch
	for i, p := range patches {
		precedes := p.Position < pos || p.Position == pos && i < index
		if i != index && precedes == before && p.Position >= min(pos, boundary) && p.Position <= max(pos, boundary) {
			indices = append(indices, i)
			group = append(group, p)
		}
	}
	sort.SliceStable(group, func(i, j int) bool { return group[i].Position < group[j].Position })
	for i, j := range indices {
		group[i].Position = boundary
		patches[j] = group[i]
	}
}

func detachSubscription(kernel map[string]json.RawMessage, snap fullSnapshot, prior string) (int, error) {
	for _, p := range []struct {
		k string
		v []json.RawMessage
	}{{"outbounds", snap.Outbounds}, {"groups", snap.Groups}, {"rule_sets", snap.RuleSets}} {
		a, e := removeOwned(rawArray(kernel, p.k), p.v, p.k == "groups")
		if e != nil {
			return 0, &subscriptionOwnershipError{Section: p.k, Ordinal: 1}
		}
		kernel[p.k] = rawJSON(a)
	}
	routing := rawObject(kernel["routing"])
	rules := rawArray(routing, "rules")
	pos := len(rules)
	if len(snap.Rules) > 0 {
		positions, err := ownedRulePositions(rules, snap.Rules)
		if err != nil {
			return 0, &subscriptionOwnershipError{Section: "rules", Ordinal: 1}
		}
		// Manual rows before the last owned row, not the first: a local rule
		// pinned to the top must not pull a whole new block above them.
		pos = positions[len(positions)-1] - (len(positions) - 1)
		remove := map[int]bool{}
		for _, i := range positions {
			remove[i] = true
		}
		kept := []json.RawMessage{}
		for i, r := range rules {
			if !remove[i] {
				kept = append(kept, r)
			}
		}
		rules = kept
	}
	routing["rules"] = rawJSON(rules)
	if snap.Final != "" {
		if prior == "" {
			prior = "direct"
		}
		routing["final"] = rawJSON(prior)
	}
	kernel["routing"] = rawJSON(routing)
	// Shared GeoIP/ASN databases belong to the workspace, not one subscription.
	return pos, nil
}
func attachSubscription(kernel map[string]json.RawMessage, snap fullSnapshot, position int) {
	for _, p := range []struct {
		k string
		v []json.RawMessage
	}{{"outbounds", snap.Outbounds}, {"groups", snap.Groups}, {"rule_sets", snap.RuleSets}} {
		kernel[p.k] = rawJSON(append(rawArray(kernel, p.k), p.v...))
	}
	routing := rawObject(kernel["routing"])
	attachSubscriptionRules(routing, snap, position)
	if snap.Final != "" {
		routing["final"] = rawJSON(snap.Final)
	}
	kernel["routing"] = rawJSON(routing)
	for k, b := range map[string]json.RawMessage{"geoip": snap.GeoIP, "asn": snap.ASN} {
		if len(b) > 0 && len(kernel[k]) == 0 {
			kernel[k] = b
		}
	}
}

func attachSubscriptionRules(routing map[string]json.RawMessage, snap fullSnapshot, position int) {
	rules := rawArray(routing, "rules")
	position = max(0, min(position, len(rules)))
	contiguous := true
	for i := range min(len(snap.Positions), len(snap.Rules)) {
		contiguous = contiguous && snap.Positions[i] == snap.Positions[0]+i
	}
	if len(snap.Positions) > 0 && contiguous {
		position = max(0, min(snap.Positions[0], len(rules)))
	}
	if len(snap.Positions) > 0 && !contiguous {
		for i, r := range snap.Rules {
			at := position + i
			if i < len(snap.Positions) {
				at = snap.Positions[i]
			} else {
				at = snap.Positions[len(snap.Positions)-1] + i - len(snap.Positions) + 1
			}
			at = max(0, min(at, len(rules)))
			rules = append(rules, nil)
			copy(rules[at+1:], rules[at:])
			rules[at] = r
		}
	} else {
		rules = append(append(append([]json.RawMessage{}, rules[:position]...), snap.Rules...), rules[position:]...)
	}
	routing["rules"] = rawJSON(rules)
}

func unownedRules(rules, projected []json.RawMessage) ([]json.RawMessage, error) {
	if len(projected) == 0 {
		return rules, nil
	}
	positions, err := ownedRulePositions(rules, projected)
	if err != nil {
		return nil, err
	}
	owned := make([]bool, len(rules))
	for _, i := range positions {
		owned[i] = true
	}
	manual := make([]json.RawMessage, 0, len(rules)-len(positions))
	for i, r := range rules {
		if !owned[i] {
			manual = append(manual, r)
		}
	}
	return manual, nil
}

func manualSubscriptionRules(kernel map[string]json.RawMessage, snap fullSnapshot) []json.RawMessage {
	rules := rawArray(rawObject(kernel["routing"]), "rules")
	if manual, err := unownedRules(rules, snap.Rules); err == nil {
		return manual
	}
	// Legacy edited blocks have no stable ids. Equal match conditions prove a
	// field edit; otherwise preserve an unmatched rule as manual and report that
	// its old origin cannot be established, rather than guessing from its target.
	remoteConds := make(map[string]bool, len(snap.Rules))
	for _, remote := range snap.Rules {
		if k, ok := ruleConditionKey(remote); ok {
			remoteConds[k] = true
		}
	}
	out := []json.RawMessage{}
	for _, r := range rules {
		k, ok := ruleConditionKey(r)
		if !ok || !remoteConds[k] {
			out = append(out, r)
		}
	}
	return out
}
func prepareSubscriptionModel(root map[string]json.RawMessage, subs []fullSubscription) ([]fullSubscription, error) {
	kernel := rawObject(root["kernel"])
	legacy := false
	for i := range subs {
		s := &subs[i]
		if s.Model >= 2 {
			continue
		}
		legacy = true
		manual := manualSubscriptionRules(kernel, s.Snapshot)
		if len(s.Snapshot.Rules) > 0 && findRuleBlock(rawArray(rawObject(kernel["routing"]), "rules"), s.Snapshot.Rules) < 0 && len(manual) > 0 {
			s.Migration = append(s.Migration, "rule_origin_unknown_preserved_manual")
		}
		for key, remote := range map[string]json.RawMessage{"geoip": s.Snapshot.GeoIP, "asn": s.Snapshot.ASN} {
			if len(remote) > 0 && !sameJSON(kernel[key], remote) {
				kernel[key] = remote
				s.Migration = append(s.Migration, key+"_difference_discarded")
			}
		}

		captureSubscriptionLocal(s, kernel, manual)
		// Node/provider/database mutations have no supported local overlay.
		// Restore the authoritative declaration and record closed migration codes.
		for _, part := range []struct {
			k      string
			remote []json.RawMessage
		}{{"outbounds", s.Snapshot.Outbounds}, {"rule_sets", s.Snapshot.RuleSets}} {
			values := rawArray(kernel, part.k)
			for _, remote := range part.remote {
				found := false
				for j, value := range values {
					if rawName(value) == rawName(remote) {
						found = true
						if !sameJSON(value, remote) {
							values[j] = remote
							s.Migration = append(s.Migration, part.k+"_difference_discarded")
						}
						break
					}
				}
				if !found {
					values = append(values, remote)
					s.Migration = append(s.Migration, part.k+"_missing_restored")
				}
			}
			kernel[part.k] = rawJSON(values)
		}
		s.Active = boolRef(i == 0)
		s.DownloadMode = "auto"
		s.Model = 2
	}
	if legacy {
		// All former profiles were mixed into one graph. Detach their effective
		// declarations once, then restore only the first profile.
		for i := range subs {
			s := &subs[i]
			snap := effectiveSubscription(s, kernel)
			// Missing legacy groups are restored from remote rather than blocking migration.
			for _, g := range snap.Groups {
				found := false
				for _, v := range rawArray(kernel, "groups") {
					found = found || rawName(g) == rawName(v)
				}
				if !found {
					kernel["groups"] = rawJSON(append(rawArray(kernel, "groups"), g))
				}
			}
			if _, e := detachSubscription(kernel, snap, s.PriorFinal); e != nil {
				return nil, e
			}
		}
		for i := range subs {
			if subActive(subs[i]) {
				attachSubscription(kernel, effectiveSubscription(&subs[i], kernel), len(rawArray(rawObject(kernel["routing"]), "rules")))
			}
		}
		root["kernel"] = rawJSON(kernel)
		root["subscriptions"] = rawJSON(subs)
	}
	return subs, nil
}

// Older clients allowed editing owned entries without changing the subscription
// snapshot. An unrelated save may keep that exact value or restore the remote
// value, never introduce new drift. Refresh/detach still use strict removeOwned.
func validateOwnedEdits(previous, next, owned []json.RawMessage) error {
	if len(owned) == 0 {
		return nil
	}
	values := make(map[string]json.RawMessage, len(next))
	for _, item := range next {
		name := rawName(item)
		if _, exists := values[name]; exists {
			return fmt.Errorf("duplicate value name")
		}
		values[name] = item
	}
	var prior map[string]json.RawMessage
	for _, remote := range owned {
		name := rawName(remote)
		value, exists := values[name]
		if !exists {
			return fmt.Errorf("owned value missing")
		}
		if sameJSON(value, remote) {
			continue
		}
		if prior == nil {
			prior = make(map[string]json.RawMessage, len(previous))
			for _, item := range previous {
				prior[rawName(item)] = item
			}
		}
		if !sameJSON(value, prior[name]) {
			return fmt.Errorf("owned value changed")
		}
	}
	return nil
}

// A draft adding a missing group, node or rule set still displays the old
// fallback rows. Capture against the accepted graph before resolving the edited
// overlay on the new graph. An unrelated selection must not rewrite routing.
func recordActiveEdits(s, old *fullSubscription, previous, kernel map[string]json.RawMessage) error {
	legacy := legacyFinalProjected(old, previous) && legacyFinalProjected(s, kernel)
	captureSubscriptionSettings(s, kernel)
	invalid := s.Overlay.Invalid // effectiveSubscription recomputes the entire list
	recheck := s.Model == 2 && slices.ContainsFunc(invalid, func(key string) bool {
		return strings.HasPrefix(key, "group:") || strings.HasPrefix(key, "rule:") || key == "final" && s.Snapshot.Final != ""
	}) && (!bytes.Equal(previous["groups"], kernel["groups"]) || !bytes.Equal(previous["outbounds"], kernel["outbounds"]) ||
		!bytes.Equal(previous["rule_sets"], kernel["rule_sets"]) || !bytes.Equal(previous["providers"], kernel["providers"]))
	if !recheck && s.Model == 2 && bytes.Equal(previous["routing"], kernel["routing"]) {
		return nil
	}
	snap := effectiveSubscription(old, previous)
	manual, unambiguous, err := manualRulesForEdit(previous, kernel, snap)
	if err != nil {
		if s.Model == 2 {
			return err
		}
		manual, unambiguous = manualSubscriptionRules(previous, snap), true
	}
	// Extra manual copies alone are allowed but never become local additions.
	visible := snap.Rules
	if unambiguous {
		graph := kernel
		if recheck {
			graph = previous
		}
		visible = captureSubscriptionRules(s, graph, rawArray(rawObject(kernel["routing"]), "rules"), manual)
	}
	if recheck {
		next := effectiveSubscription(s, kernel)
		if err := resolveSubscriptionGroups(kernel, snap, next, invalid); err != nil {
			return err
		}
		if err := resolveSubscriptionRouting(kernel, visible, next); err != nil {
			return err
		}
	}
	// An ordinary save does not detach a legacy override. Keep the evidence
	// until detach, unless the user chose a different manual Final.
	if s.Model == 2 && s.Snapshot.Final == "" && s.Overlay.Final != nil {
		i := slices.Index(s.Overlay.Invalid, "final")
		if legacy && i >= 0 {
			s.Overlay.Invalid = slices.Delete(s.Overlay.Invalid, i, i+1)
		} else if !legacy && i < 0 {
			s.Overlay.Invalid = append(s.Overlay.Invalid, "final")
		}
	}
	return nil
}

// Only an unchanged fallback may be replaced by a recovered group. Group
// patches and routing share the same invalid list, so commit both projections
// together. Keep the draft's order and all manual or unrelated groups intact.
func resolveSubscriptionGroups(kernel map[string]json.RawMessage, prior, next fullSnapshot, invalid []string) error {
	pending := map[string]bool{}
	for _, key := range invalid {
		if name, ok := strings.CutPrefix(key, "group:"); ok {
			pending[name] = true
		}
	}
	if len(pending) == 0 {
		return nil
	}
	groups := rawArray(kernel, "groups")
	index := make(map[string]int, len(groups))
	for i, g := range groups {
		index[rawName(g)] = i
	}
	changed := false
	for i, g := range next.Groups {
		name := rawName(g)
		if !pending[name] {
			continue
		}
		j, ok := index[name]
		if !ok || i >= len(prior.Groups) || rawName(prior.Groups[i]) != name {
			return fmt.Errorf("missing subscription group fallback")
		}
		if sameJSON(groups[j], g) {
			continue
		}
		// Preferences are captured separately. A concurrent selection is
		// safe only if the recovered member set still carries it verbatim.
		if len(groupDiff(prior.Groups[i], groups[j])) != 0 || !sameJSON(rawJSON(groupState(groups[j])), rawJSON(groupState(g))) {
			return fmt.Errorf("conflicting subscription group edit")
		}
		groups[j], changed = g, true
	}
	if changed {
		kernel["groups"] = rawJSON(groups)
	}
	return nil
}

func resolveSubscriptionRouting(kernel map[string]json.RawMessage, visible []json.RawMessage, next fullSnapshot) error {
	routing := rawObject(kernel["routing"])
	rulesChanged := !sameSnapshotRules(visible, next.Rules)
	finalChanged := next.Final != "" && next.Final != subscriptionManualFinal(routing)
	if !rulesChanged && !finalChanged {
		return nil
	}
	if rulesChanged {
		kept, err := unownedRules(rawArray(routing, "rules"), visible)
		if err != nil {
			return err
		}
		routing["rules"] = rawJSON(kept)
		attachSubscriptionRules(routing, next, len(kept))
		// A recovered row identical to a manual row would make future
		// detaches ambiguous. Refuse this draft rather than guessing.
		if _, err := ownedRulePositions(rawArray(routing, "rules"), next.Rules); err != nil {
			return err
		}
	}
	if finalChanged {
		routing["final"] = rawJSON(next.Final)
	}
	kernel["routing"] = rawJSON(routing)
	return nil
}

func recordSubscriptionEdits(before, after document) (string, error) {
	a, e := sourceJSON(before)
	if e != nil {
		return "", e
	}
	b, e := sourceJSON(after)
	if e != nil {
		return "", e
	}
	old, e := subscriptionsOf(a)
	if e != nil {
		return "", e
	}
	subs, e := subscriptionsOf(b)
	if e != nil {
		return "", e
	}
	if len(subs) == 0 && len(old) == 0 && string(b["subscriptions"]) != "null" {
		return after.text, nil
	}
	kernel := rawObject(b["kernel"])
	previous := rawObject(a["kernel"])
	shiftHiddenRules(previous, kernel, old, subs)
	for i := range subs {
		s := &subs[i]
		if !subActive(*s) {
			continue
		}
		for _, o := range old {
			if o.ID != s.ID {
				continue
			}
			// Model 2 supports local rule/group patches, not changes to owned
			// nodes or rule sets. Compare against the accepted snapshot, even
			// when a stale draft also carries different overlay metadata.
			if o.Model == 2 && s.Model == 2 && subActive(o) {
				for _, section := range []struct {
					name  string
					owned []json.RawMessage
				}{{"outbounds", o.Snapshot.Outbounds}, {"rule_sets", o.Snapshot.RuleSets}} {
					if err := validateOwnedEdits(rawArray(previous, section.name), rawArray(kernel, section.name), section.owned); err != nil {
						return "", err
					}
				}
			}
			if !sameJSON(rawJSON(o.Overlay), rawJSON(s.Overlay)) {
				continue
			}
			curGroupNames := make(map[string]bool)
			for _, current := range rawArray(kernel, "groups") {
				curGroupNames[rawName(current)] = true
			}
			for _, g := range o.Snapshot.Groups {
				if !curGroupNames[rawName(g)] {
					return "", fmt.Errorf("subscription group identity cannot be removed")
				}
			}
			routing, groups := kernel["routing"], kernel["groups"]
			if err := recordActiveEdits(s, &o, previous, kernel); err != nil {
				return "", err
			}
			if !bytes.Equal(routing, kernel["routing"]) || !bytes.Equal(groups, kernel["groups"]) {
				b["kernel"] = rawJSON(kernel)
			}
		}
	}
	b["subscriptions"] = rawJSON(subs)
	subs, e = prepareSubscriptionModel(b, subs)
	if e != nil {
		return "", e
	}
	b["subscriptions"] = rawJSON(subs)
	return renderSubscriptionSource(after, b)
}
func (h *Host) selectSubscription(raw json.RawMessage) (any, *Error) {
	var p struct {
		ID                string          `json:"id"`
		RestoreGroup      string          `json:"restore_group,omitempty"`
		RestoreRules      bool            `json:"restore_rules,omitempty"`
		RemoveInvalid     string          `json:"remove_invalid,omitempty"`
		EditOnly          bool            `json:"edit_only,omitempty"`
		DeleteID          string          `json:"delete_id,omitempty"`
		RestoreRule       *int            `json:"restore_rule,omitempty"`
		ToggleRule        *int            `json:"toggle_rule,omitempty"`
		DisableRemoteRule *int            `json:"disable_remote_rule,omitempty"`
		EditRule          *int            `json:"edit_rule,omitempty"`
		EditLocalRule     *int            `json:"edit_local_rule,omitempty"`
		AddRule           json.RawMessage `json:"add_rule,omitempty"`
		RulePosition      string          `json:"rule_position,omitempty"`
		RuleValue         json.RawMessage `json:"rule_value,omitempty"`
		DisableEdited     bool            `json:"disable_edited,omitempty"`
		Name              *string         `json:"name,omitempty"`
		URL               *string         `json:"url,omitempty"`
		Interval          *int            `json:"interval,omitempty"`
		AutoUpdate        *bool           `json:"auto_update,omitempty"`
		FollowInterval    *bool           `json:"follow_interval,omitempty"`
		DownloadMode      *string         `json:"download_mode,omitempty"`
	}
	if e := decodeParams(raw, &p); e != nil {
		return nil, e
	}
	h.mu.Lock()
	base := h.doc
	h.mu.Unlock()
	root, e := sourceJSON(base)
	if e != nil {
		return nil, fail("subscription_conflict", "source", "Cannot read source")
	}
	subs, e := subscriptionsOf(root)
	if e != nil {
		return nil, fail("subscription_conflict", "subscriptions", "Invalid ownership")
	}
	subs, e = prepareSubscriptionModel(root, subs)
	if e != nil {
		return nil, fail("subscription_conflict", "subscriptions", "Cannot migrate ownership")
	}
	kernel := rawObject(root["kernel"])
	position := len(rawArray(rawObject(kernel["routing"]), "rules"))
	target := p.ID
	if p.EditOnly || p.DeleteID != "" {
		target = "" // No active profile is a valid state, not an implicit selection.
		for _, s := range subs {
			if subActive(s) {
				target = s.ID
			}
		}
		if target == p.DeleteID {
			target = ""
		}
	}
	if len(p.AddRule) > 0 {
		var rule map[string]json.RawMessage
		if !p.EditOnly || p.ID != target || json.Unmarshal(p.AddRule, &rule) != nil || len(rule) == 0 || (p.RulePosition != "top" && p.RulePosition != "end") {
			return nil, fail("invalid_params", "add_rule", "Expected active subscription rule, edit_only and top/end position")
		}
	} else if p.RulePosition != "" {
		return nil, fail("invalid_params", "rule_position", "Position requires add_rule")
	}
	// Resolve at most one rule operation per IPC call. Combining an indexed
	// action with an insertion or deletion could retarget the same index.
	ruleOps := 0
	for _, requested := range []bool{p.RestoreRules, p.RestoreRule != nil, p.ToggleRule != nil, p.EditLocalRule != nil, p.EditRule != nil, p.DisableRemoteRule != nil, len(p.AddRule) > 0, strings.HasPrefix(p.RemoveInvalid, "rule:")} {
		if requested {
			ruleOps++
		}
	}
	if ruleOps > 1 {
		return nil, fail("invalid_params", "rules", "Expected one subscription rule operation")
	}
	if p.RemoveInvalid != "" && !slices.ContainsFunc(subs, func(s fullSubscription) bool {
		return s.ID == p.ID && slices.Contains(s.Overlay.Invalid, p.RemoveInvalid)
	}) {
		// Cleanup addresses the accepted list, not any patch that happens
		// to occupy the same index after an intervening save.
		return nil, fail("invalid_params", "remove_invalid", "Unknown invalid subscription edit")
	}
	var activation *fullSubscription
	found := target == ""
	for i := range subs {
		s := &subs[i]
		if s.ID == target && !subActive(*s) {
			original := *s
			activation = &original
			if err := h.prepareSubscriptionActivation(s, base.config); err != nil {
				return nil, err
			}
		} else if s.ID == p.ID || subActive(*s) {
			if !h.hydrateSubscription(s) && s.ID == p.ID && (ruleOps > 0 || p.RemoveInvalid != "") {
				// A missing inactive snapshot cannot establish rule ownership
				// or safely renumber the surviving invalid entries.
				return nil, fail("subscription_conflict", "subscriptions.snapshot", "订阅快照缺失或无效，请先更新订阅；原配置已保留")
			}
		}
	}
	for i := range subs {
		s := &subs[i]
		if subActive(*s) {
			snap := acceptedSubscription(s, kernel)
			// The IPC indices refer to the accepted overlay, not to a diff
			// reconstructed from the visible rules. Keep that array intact and
			// detach the old projection before rendering the requested change.
			captureSubscriptionSettings(s, kernel)
			// Capture the absolute slot before the first hide, even for a
			// subscription imported without explicit rule positions.
			hiding := p.DisableEdited || p.DisableRemoteRule != nil || p.ToggleRule != nil
			leaving := s.ID != target // its place must not depend on the next profile
			if s.ID == p.ID && (len(p.AddRule) > 0 || hiding) || len(snap.hiddenSlots) > 0 || leaving && len(snap.Rules) > 0 {
				rules := rawArray(rawObject(kernel["routing"]), "rules")
				positions, err := ownedRulePositions(rules, snap.Rules)
				if err != nil {
					return nil, subscriptionOwnershipFailure(&subscriptionOwnershipError{Section: "rules", Ordinal: 1})
				}
				positions = snap.withHiddenPositions(positions, s.RulePositions, len(rules))
				switch p.RulePosition {
				case "top":
					for j := range positions {
						positions[j]++
					}
					positions = append([]int{0}, positions...)
				case "end":
					// Slots of rules that the source removed stay behind it, so
					// that undoing the addition finds them unchanged.
					n := len(snap.slotRules)
					positions = slices.Insert(positions, n, len(rules)+len(snap.hiddenSlots))
					for j := n + 1; j < len(positions); j++ {
						positions[j]++
					}
				}
				s.RulePositions = positions
			}
			var err error
			position, err = detachSubscription(kernel, snap, s.PriorFinal)
			if err != nil {
				return nil, subscriptionOwnershipFailure(err)
			}
		}
		s.Active = boolRef(false)
	}
	// Only after detaching the old projection is routing.final the manual
	// baseline. An inactive profile's saved value may be another profile's MATCH.
	manualFinal := subscriptionManualFinal(rawObject(kernel["routing"]))
	for i := range subs {
		s := &subs[i]
		if s.ID == target {
			s.PriorFinal = manualFinal
			found = true
			s.Active = boolRef(true)
		}
		if s.ID == p.ID {
			if len(p.AddRule) > 0 {
				patch := subscriptionRulePatch{Value: p.AddRule}
				if p.RulePosition == "top" {
					s.Overlay.Rules = append([]subscriptionRulePatch{patch}, s.Overlay.Rules...)
				} else {
					// Reserve zero for top additions, even on MATCH-only profiles.
					patch.Position = max(1, len(s.Snapshot.Rules))
					for _, row := range s.Overlay.Rules {
						patch.Position = max(patch.Position, row.Position+1)
					}
					s.Overlay.Rules = append(s.Overlay.Rules, patch)
				}
			}
			if p.Name != nil {
				n := strings.TrimSpace(*p.Name)
				if n == "" || len([]byte(n)) > 128 || strings.ContainsAny(n, "\r\n\x00") {
					return nil, fail("invalid_params", "name", "订阅名称须在 128 字节以内且不能换行")
				}
				s.Name = n
			}
			if p.URL != nil {
				u := strings.TrimSpace(*p.URL)
				if u != "" && !validImportURL(u) {
					return nil, fail("invalid_params", "url", "请输入不含账号密码或片段的公开 HTTPS 订阅链接")
				}
				s.URL = u
			}
			if p.Interval != nil {
				if *p.Interval < 60 || *p.Interval > 2592000 {
					return nil, fail("invalid_params", "interval", "刷新间隔须为60至2592000秒")
				}
				s.Interval = *p.Interval
			}
			if p.AutoUpdate != nil {
				v := *p.AutoUpdate
				s.AutoUpdate = &v
			}
			if p.FollowInterval != nil {
				s.FollowInterval = *p.FollowInterval
				if s.FollowInterval && s.ServerInterval > 0 {
					s.Interval = s.ServerInterval
				}
			}
			if p.DownloadMode != nil {
				if *p.DownloadMode != "auto" && *p.DownloadMode != "direct" && *p.DownloadMode != "proxy" {
					return nil, fail("invalid_params", "download_mode", "Invalid download mode")
				}
				s.DownloadMode = *p.DownloadMode
			}
			if p.RestoreGroup != "" {
				delete(s.Overlay.Groups, p.RestoreGroup)
			}
			if p.RestoreRules {
				s.removeLocalSlots(kernel, -1)
				s.Overlay.Rules = nil
				s.Overlay.Final = nil
			}
			if p.EditRule != nil || p.EditLocalRule != nil {
				if len(p.RuleValue) == 0 || rawObject(p.RuleValue) == nil {
					return nil, fail("invalid_params", "rule_value", "Expected rule object")
				}
				if p.EditLocalRule != nil {
					n := *p.EditLocalRule
					if n < 0 || n >= len(s.Overlay.Rules) {
						return nil, fail("invalid_params", "edit_local_rule", "Unknown local rule")
					}
					s.Overlay.Rules[n].Value = p.RuleValue
					s.Overlay.Rules[n].Deleted = false
					s.Overlay.Rules[n].Disabled = p.DisableEdited
				} else {
					n := *p.EditRule
					if n < 0 || n >= len(s.Snapshot.Rules) {
						return nil, fail("invalid_params", "edit_rule", "Unknown remote rule")
					}
					patch := remoteRulePatch(s, n)
					patch.Value, patch.Deleted, patch.Disabled = p.RuleValue, false, p.DisableEdited
				}
			}
			if p.RestoreRule != nil {
				n := *p.RestoreRule
				if n < 0 || n >= len(s.Overlay.Rules) {
					return nil, fail("invalid_params", "restore_rule", "Unknown local rule")
				}
				s.removeLocalSlots(kernel, n)
				s.Overlay.Rules = append(s.Overlay.Rules[:n], s.Overlay.Rules[n+1:]...)
			}
			if p.ToggleRule != nil {
				n := *p.ToggleRule
				if n < 0 || n >= len(s.Overlay.Rules) {
					return nil, fail("invalid_params", "toggle_rule", "Unknown local rule")
				}
				s.Overlay.Rules[n].Disabled = !s.Overlay.Rules[n].Disabled
			}
			if p.DisableRemoteRule != nil {
				n := *p.DisableRemoteRule
				if n < 0 || n >= len(s.Snapshot.Rules) {
					return nil, fail("invalid_params", "disable_remote_rule", "Unknown remote rule")
				}
				remoteRulePatch(s, n).Disabled = true
			}
			if p.RemoveInvalid != "" {
				if len(p.RemoveInvalid) > 6 && p.RemoveInvalid[:6] == "group:" {
					delete(s.Overlay.Groups, p.RemoveInvalid[6:])
				} else if p.RemoveInvalid == "final" {
					s.Overlay.Final = nil
				} else {
					var n int
					if _, err := fmt.Sscanf(p.RemoveInvalid, "rule:%d", &n); err == nil && n >= 0 && n < len(s.Overlay.Rules) {
						s.removeLocalSlots(kernel, n)
						s.Overlay.Rules = append(s.Overlay.Rules[:n], s.Overlay.Rules[n+1:]...)
					}
				}
			}
		}
		if subActive(*s) || !snapshotIsEmpty(s.Snapshot) {
			snap := effectiveSubscription(s, kernel)
			if subActive(*s) {
				attachSubscription(kernel, snap, position)
			}
		}
	}
	if p.DeleteID != "" {
		kept := []fullSubscription{}
		for _, s := range subs {
			if s.ID != p.DeleteID {
				kept = append(kept, s)
			}
		}
		subs = kept
	}
	if !found {
		return nil, fail("invalid_params", "id", "Unknown subscription")
	}
	// Reconcile routing.final and stale DNS detour references when switching or
	// deleting subscriptions so a detached subscription's removed group does not fail validation.
	validTargets := map[string]bool{"direct": true, "reject": true}
	for _, o := range rawArray(kernel, "outbounds") {
		if n := rawName(o); n != "" {
			validTargets[n] = true
		}
	}
	groups := rawArray(kernel, "groups")
	firstGroup := ""
	for _, g := range groups {
		if n := rawName(g); n != "" {
			validTargets[n] = true
			if firstGroup == "" {
				firstGroup = n
			}
		}
	}
	if routingObj := rawObject(kernel["routing"]); len(routingObj) > 0 {
		var fin string
		_ = json.Unmarshal(routingObj["final"], &fin)
		if fin != "" && !validTargets[fin] {
			if firstGroup != "" {
				routingObj["final"] = rawJSON(firstGroup)
			} else {
				routingObj["final"] = rawJSON("direct")
			}
			kernel["routing"] = rawJSON(routingObj)
		}
	}
	if dnsObj := rawObject(kernel["dns"]); len(dnsObj) > 0 {
		dnsChanged := false
		for _, arrKey := range []string{"servers", "rules"} {
			items := rawArray(dnsObj, arrKey)
			if len(items) == 0 {
				continue
			}
			itemChanged := false
			for idx, rawItem := range items {
				m := rawObject(rawItem)
				if len(m) == 0 {
					continue
				}
				var detour string
				if json.Unmarshal(m["detour"], &detour) == nil && detour != "" && !validTargets[detour] {
					delete(m, "detour")
					items[idx] = rawJSON(m)
					itemChanged = true
				}
			}
			if itemChanged {
				dnsObj[arrKey] = rawJSON(items)
				dnsChanged = true
			}
		}
		if dnsChanged {
			kernel["dns"] = rawJSON(dnsObj)
		}
	}
	// Reconcile global mode target when switching or deleting subscriptions so an
	// old subscription's removed group does not break activation.
	if clientObj := rawObject(root["client"]); len(clientObj) > 0 {
		var mode, globalGroup string
		_ = json.Unmarshal(clientObj["mode"], &mode)
		_ = json.Unmarshal(clientObj["global_group"], &globalGroup)
		if mode == "global" {
			groups := rawArray(kernel, "groups")
			groupExists := false
			for _, g := range groups {
				if rawName(g) == globalGroup {
					groupExists = true
					break
				}
			}
			if !groupExists {
				if len(groups) > 0 {
					clientObj["global_group"] = rawJSON(rawName(groups[0]))
				} else {
					clientObj["mode"] = rawJSON("rule")
					delete(clientObj, "global_group")
				}
				root["client"] = rawJSON(clientObj)
			}
		}
	}
	h.ensureKernelSharedDBs(kernel, subs)
	h.externalizeInactiveSnapshots(base, subs)
	dehydrateInactiveSubscriptions(subs)
	root["kernel"] = rawJSON(kernel)
	root["subscriptions"] = rawJSON(subs)
	text, e := renderSubscriptionSource(base, root)
	if e != nil {
		return nil, fail("subscription_failed", "source", "Cannot preserve format")
	}
	if _, err := parseDocument(text, h.workspace, base.format); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.doc.text != base.text || h.doc.format != base.format {
		return nil, fail("document_changed", "source", "Configuration changed during subscription switch")
	}
	token := subscriptionID()
	if h.fullCandidates == nil {
		h.fullCandidates = map[string]*subscriptionPending{}
	}
	pending := &subscriptionPending{Token: token, Base: base.text, Text: text, ID: p.ID, Format: base.format, Created: time.Now(), activation: activation}
	if prior := h.fullCandidates["select"]; prior != nil {
		h.expireFullPendingLocked(prior)
	}
	h.fullCandidates["select"] = pending
	h.fullPending = pending
	return subscriptionPreview{Kind: "full", Token: token, Text: text, Format: base.format, ID: p.ID, Counts: map[string]int{}, Changes: []string{}, Issues: []string{}}, nil
}

// The normal "new rule" editor creates a manual rule. Only edits of remote
// rules (or explicit overlay additions) are subscription-local. UI operations
// save one change at a time, so added/deleted/replaced manual rules are exact.
func manualRulesForEdit(previous, next map[string]json.RawMessage, snap fullSnapshot) ([]json.RawMessage, bool, error) {
	after := rawArray(rawObject(next["routing"]), "rules")
	quota := make(map[string]int, len(snap.Rules))
	order := make([]string, len(snap.Rules))
	for i, r := range snap.Rules {
		k, ok := canonicalJSONKey(r)
		if !ok {
			return nil, false, fmt.Errorf("missing rule ownership")
		}
		quota[k]++
		order[i] = k
	}
	unambiguous, moved := true, false
	var before []json.RawMessage
	rest := make([]json.RawMessage, 0, max(0, len(after)-len(snap.Rules)))
	for i, r := range after {
		k, ok := canonicalJSONKey(r)
		if n, mine := quota[k]; ok && mine {
			if n > 0 {
				j := i - len(rest)
				moved = moved || order[j] != k
				if !moved && j < len(snap.Positions) && snap.Positions[j] != i {
					// Absolute slots can predate an extra manual insertion.
					// An unchanged row at its actual index has not moved.
					if before == nil {
						before = rawArray(rawObject(previous["routing"]), "rules")
					}
					moved = i >= len(before) || !sameJSON(before[i], r)
				}
				quota[k]--
				continue
			}
			unambiguous = false
		}
		rest = append(rest, r)
	}
	if len(rest)+len(snap.Rules) == len(after) {
		// A complete quota need not be the original projection: dropping
		// the first A in A,B,C,A can make the manual copy look like a move.
		// Accept a move only from a uniquely owned list. Removing the extra
		// copy without disturbing the projection needs no such inference.
		if unambiguous && moved {
			if before == nil {
				before = rawArray(rawObject(previous["routing"]), "rules")
			}
			if _, err := ownedRulePositions(before, snap.Rules); err != nil {
				return nil, false, err
			}
		}
		return rest, unambiguous, nil
	}
	if before == nil {
		before = rawArray(rawObject(previous["routing"]), "rules")
	}
	manual, err := unownedRules(before, snap.Rules)
	if err != nil {
		// A projected row disappeared but the accepted list was already
		// ambiguous. Legacy condition matching would absorb manual copies.
		return nil, false, err
	}
	if len(after) == len(before) && len(manual) > 0 {
		afterSet := make(map[string]bool, len(after))
		for _, v := range after {
			if k, ok := canonicalJSONKey(v); ok {
				afterSet[k] = true
			}
		}
		manualPos := make(map[string][]int, len(manual))
		for j, m := range manual {
			if k, ok := canonicalJSONKey(m); ok {
				manualPos[k] = append(manualPos[k], j)
			}
		}
		for i, r := range before {
			k, ok := canonicalJSONKey(r)
			if !ok || afterSet[k] {
				continue
			}
			if list := manualPos[k]; len(list) > 0 {
				j := list[0]
				manualPos[k] = list[1:]
				manual[j] = after[i]
				if nk, nok := canonicalJSONKey(after[i]); nok {
					manualPos[nk] = append(manualPos[nk], j)
				}
			}
		}
	}
	if len(after) > len(before) {
		beforeSet := make(map[string]bool, len(before))
		for _, v := range before {
			if k, ok := canonicalJSONKey(v); ok {
				beforeSet[k] = true
			}
		}
		added := []json.RawMessage{}
		for _, r := range after {
			k, ok := canonicalJSONKey(r)
			if !ok || !beforeSet[k] {
				added = append(added, r)
			}
		}
		if len(added) == len(after)-len(before) {
			manual = append(manual, added...)
		}
	}
	return manual, true, nil
}

// Hidden rules and inactive profiles keep their place as a number of manual
// rows before them. Nothing in the document shows that place, so an edit of
// the manual rows has to move it, or a restored rule changes its priority.
func shiftHiddenRules(previous, next map[string]json.RawMessage, old, subs []fullSubscription) {
	if bytes.Equal(previous["routing"], next["routing"]) {
		return
	}
	var active, now *fullSubscription
	for i := range old {
		if subActive(old[i]) {
			active = &old[i]
		}
	}
	for i := range subs {
		if subActive(subs[i]) {
			now = &subs[i]
		}
	}
	// Refreshing, switching or patching a subscription moves its own rows and
	// settles their places itself. Only a plain rule edit is handled here.
	if (active == nil) != (now == nil) || active != nil && (active.ID != now.ID ||
		!sameSnapshotRules(active.Snapshot.Rules, now.Snapshot.Rules) || !sameJSON(rawJSON(active.Overlay), rawJSON(now.Overlay))) {
		return
	}
	before := rawArray(rawObject(previous["routing"]), "rules")
	after := rawArray(rawObject(next["routing"]), "rules")
	if active != nil {
		own := *active // applying the patches records which ones are invalid
		snap := effectiveSubscription(&own, previous)
		owned, err := ownedRulePositions(before, snap.Rules)
		if err != nil {
			return // ownership is reported by the edit itself
		}
		edited, unambiguous, err := manualRulesForEdit(previous, next, snap)
		if err != nil || !unambiguous {
			return
		}
		quota := map[string]int{}
		for _, r := range edited {
			if k, ok := canonicalJSONKey(r); ok {
				quota[k]++
			}
		}
		isOwned := make([]bool, len(before))
		for _, i := range owned {
			isOwned[i] = true
		}
		manual := make([]json.RawMessage, 0, len(before))
		for i, r := range before {
			if !isOwned[i] {
				manual = append(manual, r)
			}
		}
		kept := make([]json.RawMessage, 0, len(after))
		for _, r := range after {
			if k, ok := canonicalJSONKey(r); ok && quota[k] > 0 {
				quota[k]--
				kept = append(kept, r)
			}
		}
		before, after = manual, kept
	}
	shift := manualRowShift(before, after)
	if shift == nil {
		return
	}
	for i := range subs {
		s := &subs[i]
		for _, o := range old {
			// A draft with its own positions already accounts for its edit.
			if o.ID != s.ID || !slices.Equal(o.RulePositions, s.RulePositions) {
				continue
			}
			positions := make([]int, len(s.RulePositions))
			for j, at := range s.RulePositions {
				positions[j] = j + shift(at-j)
			}
			if len(positions) > 0 {
				s.RulePositions = positions
			}
		}
	}
}

// manualRowShift maps "n manual rows before" from one list to its edit; nil
// means nothing moved. Rows are followed by content, then by condition (only
// the action changed). Rows rewritten in place keep their order inside the
// stretch between two rows that survived.
func manualRowShift(before, after []json.RawMessage) func(int) int {
	at := make([]int, len(before))
	for i := range at {
		at[i] = -1
	}
	taken := make([]bool, len(after))
	for pass, key := range []func(json.RawMessage) (string, bool){func(r json.RawMessage) (string, bool) { return canonicalJSONKey(r) }, ruleConditionKey} {
		where := map[string][]int{}
		for i, r := range after {
			if k, ok := key(r); ok && !taken[i] {
				where[k] = append(where[k], i)
			}
		}
		for i, r := range before {
			if at[i] >= 0 {
				continue
			}
			if k, ok := key(r); ok && len(where[k]) > 0 {
				at[i], where[k] = where[k][0], where[k][1:]
				taken[at[i]] = true
			}
		}
		if pass == 0 {
			matchRewritten(at, taken, unrelatedRows(before, after, at, taken))
			if !sameConditions(before, after, at, taken) {
				matchRewritten(at, taken, sameActions(before, after, rewrittenRows(before, after, at, taken)))
				pinUnmovedConditions(before, after, at, taken)
				matchRewritten(at, taken, rewrittenRows(before, after, at, taken))
			}
		}
	}
	from := make([]int, len(after)) // the old row now at this place, or -1
	for i := range from {
		from[i] = -1
	}
	for i, to := range at {
		if to >= 0 {
			from[to] = i
		}
	}
	changed := len(before) != len(after)
	for i := range at {
		changed = changed || at[i] != i
	}
	if !changed {
		return nil
	}
	moved := slices.Clone(at)
	keepUnmovedRows(at)
	// table[n] is the new number of manual rows before a place that had n. Only
	// rows that kept their order bound it. Within these bounds it stays behind
	// every row that preceded it.
	table := make([]int, len(before)+1)
	for i, low := 0, 0; i <= len(before); {
		end := i
		for end < len(before) && at[end] < 0 {
			end++
		}
		high := len(after)
		if end < len(before) {
			high = at[end]
		}
		// A place stays behind as many rows as preceded it here: rows that moved
		// within the list count against rows that moved in, rewritten ones
		// against new ones. Further new rows were added and count for nothing.
		table[i] = low
		for n, in, fresh := i, low, low; n < end; n++ {
			next := &fresh
			if moved[n] >= 0 {
				next = &in
			}
			for *next < high && (from[*next] >= 0) != (moved[n] >= 0) {
				*next++
			}
			table[n+1] = table[n]
			if *next < high {
				*next++
				table[n+1] = max(table[n], *next)
			}
		}
		for to := low; to < high; to++ {
			if n := max(i, from[to]+1); from[to] >= 0 && n <= end {
				table[n] = max(table[n], to+1)
			}
		}
		for n := i + 1; n <= end; n++ {
			table[n] = max(table[n], table[n-1])
		}
		i, low = end+1, high+1
	}
	separateRows(table, moved, len(after))
	return func(n int) int { return table[max(0, min(n, len(before)))] }
}

// unrelatedRows accepts rows whose conditions exist on neither other side: such
// a pair can only be one row rewritten in place.
func unrelatedRows(before, after []json.RawMessage, at []int, taken []bool) func(i, end, low, high int) bool {
	was, now := openConditions(before, after, at, taken)
	return func(i, end, low, high int) bool {
		for k := range end - i {
			a, _ := ruleConditionKey(before[i+k])
			b, _ := ruleConditionKey(after[low+k])
			if len(now[a]) > 0 || len(was[b]) > 0 {
				return false
			}
		}
		return true
	}
}

// rewrittenRows accepts rows whose conditions reappear, if at all, among the
// same rows. One found elsewhere was moved there instead.
func rewrittenRows(before, after []json.RawMessage, at []int, taken []bool) func(i, end, low, high int) bool {
	was, now := openConditions(before, after, at, taken)
	outside := func(places []int, low, high int) bool {
		return len(places) > 0 && (places[0] < low || places[len(places)-1] >= high) // ascending
	}
	return func(i, end, low, high int) bool {
		for k := range end - i {
			a, _ := ruleConditionKey(before[i+k])
			b, _ := ruleConditionKey(after[low+k])
			if outside(now[a], low, high) || outside(was[b], i, end) {
				return false
			}
		}
		return true
	}
}

// sameActions narrows a gap to rows that still do the same one by one: their
// conditions were edited in place, even if one now reads like its neighbour's.
func sameActions(before, after []json.RawMessage, only func(i, end, low, high int) bool) func(i, end, low, high int) bool {
	action := func(r json.RawMessage) string {
		x := rawObject(r)
		return string(x["action"]) + "|" + string(x["outbound"]) + "|" + string(x["no_resolve"])
	}
	return func(i, end, low, high int) bool {
		for k := range end - i {
			if action(before[i+k]) != action(after[low+k]) {
				return false
			}
		}
		return only(i, end, low, high)
	}
}

// pinUnmovedConditions matches rows whose condition, used once, kept its place,
// or that shifted together with the next one. A single shifted condition may be
// a coincidence of two edits in place.
func pinUnmovedConditions(before, after []json.RawMessage, at []int, taken []bool) {
	was, now := openConditions(before, after, at, taken)
	to := make([]int, len(before)+1)
	for i := range to {
		to[i] = -1
	}
	for k, places := range was {
		if places2 := now[k]; len(places) == 1 && len(places2) == 1 {
			to[places[0]] = places2[0]
		}
	}
	for i := 0; i < len(before); {
		end := i + 1
		for to[i] >= 0 && to[end] == to[i]+end-i {
			end++
		}
		if to[i] >= 0 && (to[i] == i || end-i > 1) {
			for k := i; k < end; k++ {
				at[k], taken[to[k]] = to[k], true
			}
		}
		i = end
	}
}

// openConditions lists where the conditions of the unmatched rows are.
func openConditions(before, after []json.RawMessage, at []int, taken []bool) (was, now map[string][]int) {
	was, now = map[string][]int{}, map[string][]int{}
	for i, r := range before {
		if k, ok := ruleConditionKey(r); ok && at[i] < 0 {
			was[k] = append(was[k], i)
		}
	}
	for i, r := range after {
		if k, ok := ruleConditionKey(r); ok && !taken[i] {
			now[k] = append(now[k], i)
		}
	}
	return was, now
}

// sameConditions reports that the rows not matched yet only changed in what
// they do, apart from rows that were only added or only removed. Then their
// conditions, each used once, identify them better than their order.
func sameConditions(before, after []json.RawMessage, at []int, taken []bool) bool {
	keys := func(rows []json.RawMessage, matched func(int) bool) map[string]bool {
		out := map[string]bool{}
		for i, r := range rows {
			if matched(i) {
				continue
			}
			k, ok := ruleConditionKey(r)
			if !ok || out[k] {
				return nil
			}
			out[k] = true
		}
		return out
	}
	was := keys(before, func(i int) bool { return at[i] >= 0 })
	now := keys(after, func(i int) bool { return taken[i] })
	if was == nil || now == nil {
		return false
	}
	if len(was) > len(now) {
		was, now = now, was
	}
	for k := range was {
		if !now[k] {
			return false
		}
	}
	return true
}

// separateRows fixes the places that no row crossed, whatever happened on
// either side: all rows before are still before it, all rows after still after.
// Other places stay between them.
func separateRows(table, at []int, rows int) {
	// last[n]: where the rows after place n begin at the earliest.
	last := make([]int, len(table))
	last[len(at)] = rows
	for n := len(at) - 1; n >= 0; n-- {
		last[n] = last[n+1]
		if at[n] >= 0 {
			last[n] = min(last[n], at[n])
		}
	}
	fixed := make([]bool, len(table))
	first := 0
	for n := range table {
		if n > 0 {
			first = max(first, at[n-1]+1)
		}
		if first <= last[n] {
			table[n], fixed[n] = max(first, min(table[n], last[n])), true
		}
	}
	for n := 1; n < len(table); n++ {
		if !fixed[n] {
			table[n] = max(table[n], table[n-1])
		}
	}
	for n := len(table) - 2; n >= 0; n-- {
		if !fixed[n] {
			table[n] = min(table[n], table[n+1])
		}
	}
}

// keepUnmovedRows drops the match of rows that were moved past others, leaving
// the longest run still in its old order. A hidden rule stays between the
// neighbours that did not move, as it would had it been visible. On a tie the
// later places win: a hidden rule then stays behind the manual rows before it.
func keepUnmovedRows(at []int) {
	heads := []int{} // heads[k] starts the best run of k+1 rows found so far
	next := make([]int, len(at))
	for i := len(at) - 1; i >= 0; i-- {
		if at[i] < 0 {
			continue
		}
		k := sort.Search(len(heads), func(k int) bool { return at[heads[k]] <= at[i] })
		next[i] = -1
		if k > 0 {
			next[i] = heads[k-1]
		}
		if k == len(heads) {
			heads = append(heads, i)
		} else {
			heads[k] = i
		}
	}
	keep := -1
	if len(heads) > 0 {
		keep = heads[len(heads)-1]
	}
	for i := range at {
		if i == keep {
			keep = next[i]
		} else {
			at[i] = -1
		}
	}
}

// matchRewritten pairs rows edited in place: as many rows between the same two
// surviving neighbours as before. Order is the best evidence there; matching by
// condition first could pair a row with the edit of another one.
func matchRewritten(at []int, taken []bool, only func(i, end, low, high int) bool) {
	for i, low := 0, 0; i < len(at); {
		if at[i] >= 0 {
			low = at[i] + 1
			i++
			continue
		}
		end := i
		for end < len(at) && at[end] < 0 {
			end++
		}
		high := len(taken)
		if end < len(at) {
			high = at[end]
		}
		if high-low == end-i && !slices.Contains(taken[low:high], true) && only(i, end, low, high) {
			for ; i < end; i++ {
				at[i], taken[low] = low, true
				low++
			}
		}
		i = end
	}
}

func ownedRulePositions(all, owned []json.RawMessage) ([]int, error) {
	allPos := make(map[string][]int, len(all))
	for i, v := range all {
		if k, ok := canonicalJSONKey(v); ok {
			allPos[k] = append(allPos[k], i)
		}
	}
	ownedKeys := make([]string, len(owned))
	ownedCount := make(map[string]int, len(owned))
	for i, r := range owned {
		k, ok := canonicalJSONKey(r)
		if !ok {
			return nil, fmt.Errorf("missing rule ownership")
		}
		ownedKeys[i] = k
		ownedCount[k]++
	}
	for k, oc := range ownedCount {
		if len(allPos[k]) != oc {
			return nil, fmt.Errorf("ambiguous or missing rule ownership")
		}
	}
	cursor := make(map[string]int, len(ownedCount))
	positions := make([]int, 0, len(owned))
	for _, k := range ownedKeys {
		list := allPos[k]
		c := cursor[k]
		if c >= len(list) {
			return nil, fmt.Errorf("missing rule ownership")
		}
		cursor[k] = c + 1
		positions = append(positions, list[c])
	}
	return positions, nil
}

type subscriptionOwnershipError struct {
	Section string
	Ordinal int
}

func (e *subscriptionOwnershipError) Error() string { return "subscription ownership conflict" }
func subscriptionOwnershipFailure(e error) *Error {
	section, ordinal := "graph", 0
	if s, ok := e.(*subscriptionOwnershipError); ok {
		section, ordinal = s.Section, s.Ordinal
	}
	err := fail("subscription_conflict", section, "订阅对象归属冲突，原配置已保留")
	err.Detail = &ResourceDetail{Resource: "subscription", Ordinal: ordinal, Source: "local", Stage: "validate", Category: "invalid_format", Route: "direct"}
	return err
}

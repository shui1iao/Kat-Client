package kernel

import (
	"context"
	"fmt"

	"github.com/shui1iao/Kat/internal/outbound/group"
)

// Expansion may substitute the first available member or leave a group
// empty. Keep source preferences separately from those runtime decisions and
// from Select's persisted overrides. Never edit published Groups or raw bytes.
type sourcePreference struct {
	selected, fixed, firstExplicit string
}

func (p sourcePreference) selectDefault() string {
	if p.selected != "" {
		return p.selected
	}
	return p.firstExplicit
}

func (c *Config) selectDefault(gc GroupConfig) string {
	if p, ok := c.sourcePreferences[gc.Name]; ok {
		return p.selectDefault()
	}
	return configuredDefault(gc)
}

// Only a provider refresh reuses the previous source. Explicit applies and
// reloads must instead take preferences from their own candidate.
func (c *Config) restoreSourcePreferences(prev *Config) {
	for i := range c.Groups {
		g := &c.Groups[i]
		if p, ok := prev.sourcePreferences[g.Name]; ok {
			g.Selected, g.Fixed = p.selected, p.fixed
		}
	}
}

// ClientApplySelections changes preferences on the existing generation. All
// targets are admitted before any change; listeners, DNS, probes and flows are
// not replaced. The caller owns the source-file transaction and flow policy.
func (s *Server) ClientApplySelections(ctx context.Context, changes []GroupConfig) error {
	k := s.core
	k.reloadMu.Lock()
	defer k.reloadMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	current := s.current()
	type edit struct {
		g                            group.Group
		name, member, kind, selected string
	}
	edits := []edit{}
	for _, gc := range changes {
		var target group.Group
		for _, g := range current.rt.groups {
			if g.Name() == gc.Name {
				target = g
				break
			}
		}
		if target == nil || target.Type() != gc.Type {
			return fmt.Errorf("group unavailable")
		}
		members := target.Members()
		member := gc.Fixed
		if gc.Type == group.TypeSelect {
			member = gc.Selected
			if member == "" && len(members) > 0 {
				member = members[0]
			}
		}
		if member != "" && !contains(members, member) {
			return fmt.Errorf("member unavailable")
		}
		if gc.Type == group.TypeSelect {
			if _, ok := target.(group.Selector); !ok {
				return fmt.Errorf("not select")
			}
		} else {
			if _, ok := target.(interface{ SetFixed(string) error }); !ok {
				return fmt.Errorf("not automatic")
			}
		}
		edits = append(edits, edit{target, gc.Name, member, gc.Type, gc.Selected})
	}
	// There can be no cancellation/error after admission: finish the accepted
	// mutation, rather than expose a partially switched batch as canceled.
	for _, e := range edits {
		pref, source := current.cfg.sourcePreferences[e.name]
		if e.kind == group.TypeSelect {
			pref.selected = e.selected
			if e.member != "" {
				_ = e.g.(group.Selector).Select(e.member)
			}
			k.selMu.Lock()
			if e.selected == "" {
				// Clearing selected must not pin today's first provider node.
				delete(k.selections, e.name)
			} else {
				k.selections[e.name] = selRecord{Selected: e.member, Config: e.member}
			}
			k.selMu.Unlock()
		} else {
			pref.fixed = e.member
			_ = e.g.(interface{ SetFixed(string) error }).SetFixed(e.member)
		}
		if source {
			current.cfg.sourcePreferences[e.name] = pref
		}
	}
	return nil
}

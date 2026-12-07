package route

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Bound retained strings and encoded IPC payload well below the 16 MiB frame.
// Ordinary 13k classical sets fit in full. Limits apply to source rows, not the
// matching indexes; a truncated view never changes the active rules.
const resourceReadMaxEntries = 20000
const resourceReadMaxJSONBytes = 4 << 20

var ErrResourceNotLoaded = errors.New("resource has no loaded data")

// ResourceContent is a read-only snapshot, with no path or remote URL.
// Total counts non-comment source rows, including skipped malformed entries,
// not compiled matchers (JSON: top-level rule objects). Binary
// sets use the loaded index entry count because source rows cannot be recovered.
type ResourceContent struct {
	Name      string     `json:"name"`
	Format    string     `json:"format"`
	Behavior  string     `json:"behavior"`
	Total     int        `json:"total"`
	Items     []string   `json:"items"`
	UpdatedAt *time.Time `json:"updated_at"`
	Binary    bool       `json:"binary"`
	Truncated bool       `json:"truncated"`
}

type ruleSetContent struct {
	items     []string
	total     int
	truncated bool
}

func snapshotRuleSet(format string, b []byte) *ruleSetContent {
	c := &ruleSetContent{items: []string{}}
	used := 2 // JSON array brackets
	add := func(line string) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			return
		}
		c.total++
		if c.truncated {
			return
		}
		remaining := resourceReadMaxJSONBytes - used
		if len(c.items) > 0 {
			remaining-- // comma
		}
		// Even an unescaped string needs two quotes. Avoid marshaling a
		// whole source-sized row when it cannot possibly fit.
		if len(c.items) >= resourceReadMaxEntries || len(line)+2 > remaining {
			c.truncated = true
			return
		}
		encoded, _ := json.Marshal(line)
		if len(encoded) > remaining {
			c.truncated = true
			return
		}
		used = resourceReadMaxJSONBytes - remaining + len(encoded)
		// Do not pin the full source buffer/YAML arena when the view is truncated.
		c.items = append(c.items, strings.Clone(line))
	}
	switch format {
	case FormatMRS, FormatSRS:
		return c
	case FormatYAML:
		lines, err := yamlPayload(b)
		if err == nil {
			for _, line := range lines {
				add(line)
			}
		}
	case FormatSingBoxJSON:
		var doc struct {
			Rules []json.RawMessage `json:"rules"`
		}
		if json.Unmarshal(b, &doc) == nil {
			for i, raw := range doc.Rules {
				if c.truncated {
					c.total += len(doc.Rules) - i
					break
				}
				var row bytes.Buffer
				if json.Compact(&row, raw) == nil {
					add(row.String())
				}
			}
		}
	default:
		b, _ = checkText(b)
		for len(b) > 0 {
			line, rest, found := bytes.Cut(b, []byte{'\n'})
			add(string(line))
			if !found {
				break
			}
			b = rest
		}
	}
	return c
}

// ReadResource never opens a file or downloads: snapshots are attached to the
// immutable active parsed data at load time, so later disk edits/failed refreshes
// cannot masquerade as the content currently used by the engine.
func (e *Engine) ReadResource(name string) (ResourceContent, error) {
	for _, s := range e.sources {
		if s.kind != "rule_set" || s.name != name {
			continue
		}
		s.metaMu.Lock()
		d, ok := s.value.(*setData)
		at := s.metadata.UpdatedAt
		s.metaMu.Unlock()
		if !ok || d == nil || d.content == nil {
			return ResourceContent{}, ErrResourceNotLoaded
		}
		c := d.content
		out := ResourceContent{Name: name, Format: s.format, Behavior: s.behavior, Total: c.total, Items: make([]string, len(c.items)), Truncated: c.truncated, Binary: s.format == FormatMRS || s.format == FormatSRS}
		copy(out.Items, c.items)
		if out.Binary {
			out.Total = d.entries
		}
		if at != nil {
			t := *at
			out.UpdatedAt = &t
		}
		return out, nil
	}
	return ResourceContent{}, ErrResourceUnsupported
}

// Validation-only cache entries may predate a presentation snapshot. Do not
// publish such an entry as readable: hydrate from the verified mmap source or
// normal load path before it becomes active. Matching parsers stay unchanged.
func hasResourceContent(s *source, v any) bool {
	if s.kind != "rule_set" || s.format == "" {
		return true
	}
	d, ok := v.(*setData)
	return ok && d != nil && d.content != nil
}

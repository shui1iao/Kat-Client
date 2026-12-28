package clientcore

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Random edits, refreshes and switches. Nothing here moves a remote rule past a
// manual one, so whatever order the two had when last seen together must hold
// when they are seen together again.
//
// A subscription that drops several rules and brings back some of them, while
// manual rules sit between them, is not covered: only places are recorded, not
// which rule had them. KAT_ORDER_MODE=any shows how often that goes wrong.
func TestRuleOrderAcrossRandomChanges(t *testing.T) {
	seeds, modes := 40, []string{"outside", "norefresh"}
	if n, err := strconv.Atoi(os.Getenv("KAT_ORDER_SEEDS")); err == nil {
		seeds = n
	}
	if m := os.Getenv("KAT_ORDER_MODE"); m != "" {
		modes = []string{m}
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			bad := 0
			for seed := range seeds {
				if msg := orderRun(t, int64(seed), os.Getenv("KAT_ORDER_LOCALS") != "0", mode); msg != "" {
					bad++
					t.Errorf("ORDER seed=%d %s", seed, msg)
				}
			}
			t.Logf("%d sequences, %d violations", seeds, bad)
		})
	}
}

func orderRun(t *testing.T, seed int64, locals bool, mode string) (violation string) {
	r := rand.New(rand.NewSource(seed))
	h, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	rv17subSeedManual(t, h)
	name := func(row json.RawMessage) string {
		x := rawObject(row)
		for _, k := range []string{"domain", "domain_suffix"} {
			var s string
			if json.Unmarshal(x[k], &s) == nil && s != "" {
				return s
			}
		}
		return string(row)
	}
	remote := func(n string) bool { return strings.HasPrefix(n, "r") && strings.HasSuffix(n, ".invalid") }
	isLocal := func(n string) bool { return strings.HasPrefix(n, "l") && strings.HasSuffix(n, ".invalid") }
	text := func(set []int) string {
		rows := []string{}
		for _, i := range set {
			rows = append(rows, fmt.Sprintf("'DOMAIN,r%d.invalid,DIRECT'", i))
		}
		return "rules: [" + strings.Join(append(rows, "'MATCH,DIRECT'"), ",") + "]"
	}
	preview := func(s, id string) (subscriptionPreview, bool) {
		v, e := h.previewSubscription(t.Context(), rawJSON(map[string]string{"text": s, "id": id}))
		p, ok := v.(subscriptionPreview)
		return p, e == nil && ok && p.Text != "" && len(p.Issues) == 0
	}
	apply := func(p subscriptionPreview) bool { _, e := h.Apply(p.Text); return e == nil }
	set := []int{0, 1, 2, 3}
	p, ok := preview(text(set), "")
	if !ok || !apply(p) {
		t.Fatal("PRECOND import")
	}
	id := p.ID
	rel := map[string]bool{} // "manual|remote": manual first
	log := []string{}
	see := func(step string, forget bool) bool {
		names := []string{}
		for _, row := range rv17subRows(h.doc) {
			names = append(names, name(row))
		}
		log = append(log, step+"="+strings.Join(names, ","))
		if forget {
			clear(rel)
		}
		for i, m := range names {
			if remote(m) || strings.HasPrefix(m, "o") {
				continue
			}
			for j, x := range names {
				// Local additions keep their order among themselves. Rules new in
				// the source may come between them.
				if x == m || isLocal(m) != isLocal(x) || !isLocal(x) && !remote(x) {
					continue
				}
				if was, ok := rel[m+"|"+x]; ok && was != (i < j) {
					violation = m + "|" + x + " " + strings.Join(log, " ; ")
					return false
				}
				rel[m+"|"+x] = i < j
			}
		}
		return true
	}
	edit := func(rows []json.RawMessage) bool {
		d := rv17subDraft(t, h, rows, "")
		text, err := recordSubscriptionEdits(h.doc, d)
		if err != nil {
			return false
		}
		_, e := h.Apply(text)
		return e == nil
	}
	sel := func(id string, op map[string]any) bool {
		op["id"] = id
		if len(op) > 1 {
			op["edit_only"] = true
		}
		v, e := h.selectSubscription(rawJSON(op))
		p, ok := v.(subscriptionPreview)
		return e == nil && ok && p.Text != "" && apply(p)
	}
	// Start with the manual rule somewhere inside the block.
	rows := rv17subRows(h.doc)
	var manual json.RawMessage
	block := []json.RawMessage{}
	for _, row := range rows {
		if remote(name(row)) {
			block = append(block, row)
		} else {
			manual = row
		}
	}
	// "outside" keeps manual rows above or below the whole block.
	place := func(rows []json.RawMessage) int {
		if mode != "outside" {
			return r.Intn(len(rows) + 1)
		}
		first, last := len(rows), 0
		for i, row := range rows {
			if remote(name(row)) || isLocal(name(row)) {
				first, last = min(first, i), i+1
			}
		}
		if first == len(rows) { // nothing visible to be outside of
			return -1
		}
		if r.Intn(2) == 0 {
			return r.Intn(first + 1)
		}
		return last + r.Intn(len(rows)-last+1)
	}
	if !edit(slices.Insert(block, place(block), manual)) || !see("start", true) {
		return
	}
	serial := 0
	for step := 0; step < 9; step++ {
		serial++
		rows := rv17subRows(h.doc)
		switch op := r.Intn(9); op {
		case 0, 1, 2: // refresh to another subset in the same order
			if mode == "norefresh" {
				continue
			}
			next := []int{}
			for i := range 5 {
				if r.Intn(3) > 0 {
					next = append(next, i)
				}
			}
			p, ok := preview(text(next), id)
			if ok && apply(p) && !see("refresh", false) {
				return
			}
		case 3: // insert a manual row
			row := rv17subRule(fmt.Sprintf("m%d.test", serial), "direct")
			at := place(rows)
			if at >= 0 && edit(slices.Insert(slices.Clone(rows), at, row)) && !see("insert", false) {
				return
			}
		case 4: // delete or change a manual row, or a local addition
			at := []int{}
			for i, row := range rows {
				if n := name(row); !remote(n) && (locals || !isLocal(n)) {
					at = append(at, i)
				}
			}
			if len(at) == 0 {
				continue
			}
			i := at[r.Intn(len(at))]
			next := slices.Clone(rows)
			if r.Intn(2) == 0 {
				next = slices.Delete(next, i, i+1)
			} else {
				action := "reject"
				if strings.Contains(string(next[i]), "reject") {
					action = "direct"
				}
				x := rawObject(next[i])
				x["action"] = rawJSON(action)
				next[i] = rawJSON(x)
			}
			if edit(next) && !see("change "+name(rows[i]), false) {
				return
			}
		case 5: // disable or enable a remote rule
			o := rv17subOwner(t, h.doc, id)
			if r.Intn(2) == 0 && len(o.Snapshot.Rules) > 0 {
				sel(id, map[string]any{"disable_remote_rule": r.Intn(len(o.Snapshot.Rules))})
			} else if len(o.Overlay.Rules) > 0 {
				sel(id, map[string]any{"toggle_rule": r.Intn(len(o.Overlay.Rules))})
			}
			if !see("toggle", false) {
				return
			}
		case 6: // local addition
			if !locals {
				continue
			}
			if sel(id, map[string]any{"add_rule": rv17subRule(fmt.Sprintf("l%d.invalid", serial), "direct"), "rule_position": []string{"top", "end"}[r.Intn(2)]}) && !see("add", false) {
				return
			}
		case 7: // take a patch back
			if o := rv17subOwner(t, h.doc, id); locals && len(o.Overlay.Rules) > 0 {
				if sel(id, map[string]any{"restore_rule": r.Intn(len(o.Overlay.Rules))}) && !see("restore", false) {
					return
				}
			}
		case 8: // another profile and back
			p, ok := preview("rules: ['DOMAIN,o.invalid,DIRECT']", "")
			if ok && apply(p) && sel(p.ID, map[string]any{}) && sel(id, map[string]any{}) && !see("switch", false) {
				return
			}
		}
	}
	return
}

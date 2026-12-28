package clientcore

import (
	"encoding/json"
	"testing"
)

func TestManualRowShift(t *testing.T) {
	row := func(domain, action string) json.RawMessage {
		return rawJSON(map[string]string{"domain": domain, "action": action})
	}
	list := func(names ...string) (out []json.RawMessage) {
		for _, n := range names {
			action := "reject"
			if n[len(n)-1] == '+' { // same condition, other action
				n, action = n[:len(n)-1], "direct"
			}
			out = append(out, row(n, action))
		}
		return
	}
	for _, tc := range []struct {
		name          string
		before, after []json.RawMessage
		want          []int // for 0..len(before) rows before the place
	}{
		{"insert first", list("m"), list("n", "m"), []int{0, 2}},
		{"append", list("m"), list("m", "n"), []int{0, 1}},
		{"action changed", list("m"), list("n", "m+"), []int{0, 2}},
		{"both rewritten", list("u", "d"), list("u2", "d2"), []int{0, 1, 2}},
		{"rewritten and appended", list("m"), list("m2", "n"), []int{0, 1}},
		{"rewritten into another row's condition", list("u", "d"), list("d+", "e"), []int{0, 1, 2}},
		{"ends swapped", list("a", "u", "m", "z"), list("z", "u", "m", "a"), []int{0, 1, 2, 4, 4}},
		{"neighbours swapped", list("a", "b"), list("b", "a"), []int{0, 2, 2}},
		{"first moved to the end", list("a", "b", "c"), list("b", "c", "a"), []int{0, 0, 1, 3}},
		{"both sides swapped", list("a", "b", "c", "d"), list("b", "a", "d", "c"), []int{0, 2, 2, 4, 4}},
		{"both sides swapped and changed", list("a", "b", "c", "d"), list("b+", "a", "d+", "c"), []int{0, 2, 2, 4, 4}},
		{"both sides swapped, changed and appended", list("a", "b", "c", "d"), list("b+", "a", "d+", "c", "e"), []int{0, 2, 2, 4, 4}},
		{"both sides swapped and changed, another rewritten", list("a", "b", "c", "d", "x", "f"), list("b+", "a", "d+", "c", "x", "g"), []int{0, 2, 2, 4, 4, 5, 6}},
		{"ends swapped with a new row", list("a", "u", "m", "z"), list("z", "n", "u", "m", "a"), []int{0, 1, 3, 5, 5}},
		{"swapped, changed, one replaced by another", list("a", "b", "c", "d", "f"), list("b+", "a", "d+", "c", "g"), []int{0, 2, 2, 4, 4}},
		{"changed in place, others replaced", list("a", "b", "c", "d"), list("n", "a", "c+", "d+", "g"), []int{0, 2, 2, 3, 4}},
		{"moved in and rewritten", list("p", "a", "b", "u", "v", "w", "z", "y"), list("z", "q", "y", "u", "v", "w", "a", "b"), []int{0, 0, 2, 3, 4, 5, 8, 8, 8}},
		{"shifted together, others replaced", list("a", "b", "c", "d"), list("n1", "n2", "a", "c+", "d+", "g"), []int{0, 3, 3, 4, 5}},
		{"conditions replaced throughout", list("v", "vv+", "vvvv"), list("vv", "vvvv+", "vvvvvvvv"), []int{0, 1, 2, 3}},
		{"delete before", list("a", "b"), list("b"), []int{0, 0, 1}},
		{"delete all", list("a", "b"), nil, []int{0, 0, 0}},
		{"middle rewritten", list("a", "b", "c"), list("a", "x", "c"), []int{0, 1, 2, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shift := manualRowShift(tc.before, tc.after)
			for n, want := range tc.want {
				got := n
				if shift != nil {
					got = shift(n)
				}
				if got != want {
					t.Errorf("%d rows before: got %d want %d", n, got, want)
				}
			}
		})
	}
	if manualRowShift(list("a", "b"), list("a", "b")) != nil {
		t.Error("unchanged rows must not move anything")
	}
}

// Every reordering, deletion and insertion of up to five rows: places never
// change their order, and one that no row crossed keeps the same rows around.
func TestManualRowShiftKeepsUncrossedPlaces(t *testing.T) {
	var before []json.RawMessage
	for i := range 5 {
		before = append(before, rawJSON(map[string]any{"domain": string(rune('a' + i)), "action": "reject"}))
	}
	extra := rawJSON(map[string]any{"domain": "new", "action": "direct"})
	cases := 0
	changed := make([]json.RawMessage, len(before))
	for i := range before {
		changed[i] = rawJSON(map[string]any{"domain": string(rune('a' + i)), "action": "direct"})
	}
	var walk func(order []int, used int)
	walk = func(order []int, used int) {
		for variant := 0; variant < (len(order)+2)<<len(before); variant++ {
			gap, mask := variant>>len(before)-1, variant&(1<<len(before)-1)
			if mask&^used != 0 || mask != 0 && gap >= 0 && len(order) < len(before) {
				continue // a removed row, or removed and added at once
			}
			after, at := []json.RawMessage{}, []int{-1, -1, -1, -1, -1}
			for k, i := range order {
				if k == gap {
					after = append(after, extra)
				}
				at[i] = len(after)
				if mask&(1<<i) != 0 {
					after = append(after, changed[i])
				} else {
					after = append(after, before[i])
				}
			}
			if gap == len(order) {
				after = append(after, extra)
			}
			cases++
			shift := manualRowShift(before, after)
			last := 0
			for n := 0; n <= len(before); n++ {
				got := n
				if shift != nil {
					got = shift(n)
				}
				if got < last || got > len(after) {
					t.Fatalf("order %v mask %b gap %d place %d: %d after %d", order, mask, gap, n, got, last)
				}
				last = got
				lo, hi := 0, len(after)
				for i, to := range at {
					if to >= 0 && i < n {
						lo = max(lo, to+1)
					} else if to >= 0 {
						hi = min(hi, to)
					}
				}
				if lo <= hi && (got < lo || got > hi) {
					t.Fatalf("order %v mask %b gap %d place %d: got %d, no row crossed %d..%d", order, mask, gap, n, got, lo, hi)
				}
			}
		}
		for i := range before {
			if used&(1<<i) == 0 {
				walk(append(append([]int{}, order...), i), used|1<<i)
			}
		}
	}
	walk(nil, 0)
	t.Log(cases, "edits")
}

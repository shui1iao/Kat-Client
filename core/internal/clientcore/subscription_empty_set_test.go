package clientcore

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/shui1iao/Kat/internal/clientegress"
)

// An empty download never replaces rules, also when two sets share an address,
// the answer is large, or the accepted copy disappeared meanwhile.
func TestEmptyRuleSetNeverReplacesRules(t *testing.T) {
	const provider = "  %: {type: http, behavior: domain, url: 'https://example.org/rules.yaml', interval: 3600}\n"
	config := func(names ...string) string {
		s := "rule-providers:\n"
		for _, n := range names {
			s += strings.Replace(provider, "%", n, 1)
		}
		s += "rules:\n"
		for _, n := range names {
			s += "  - RULE-SET," + n + ",pick\n"
		}
		return strings.Replace(fullFixture, "rules:\n", s, 1)
	}
	// setup accepts the sets with the given contents and expires their copies.
	setup := func(t *testing.T, contents []string, names ...string) (*Host, string, *func() []byte) {
		h, n := fullHost(t), 0
		answer := func() []byte { n++; return []byte(contents[n-1]) }
		h.fullFetch = func(context.Context, string, *clientegress.Policy, int64) ([]byte, error) { return answer(), nil }
		p := fullPreview(t, h, config(names...), "")
		if _, e := h.Apply(p.Text); e != nil {
			t.Fatal(e)
		}
		root, _ := sourceJSON(h.doc)
		subs, _ := subscriptionsOf(root)
		for key, v := range subs[0].Resources {
			v.Updated -= 7200
			subs[0].Resources[key] = v
		}
		root["subscriptions"] = rawJSON(subs)
		if _, e := h.Apply(string(rawJSON(root))); e != nil {
			t.Fatal(e)
		}
		return h, subs[0].ID, &answer
	}
	refresh := func(h *Host, id, text string) *Error {
		_, e := h.previewSubscription(context.Background(), rawJSON(map[string]any{"text": text, "id": id}))
		return e
	}
	const a, b, none = "payload: [a.invalid]\n", "payload: [b.invalid]\n", "payload: []\n"
	large := strings.Repeat("# padding padding padding\n", 4000) + none
	t.Run("own copy is kept", func(t *testing.T) {
		h, id, answer := setup(t, []string{a}, "r")
		*answer = func() []byte { return []byte(none) }
		if e := refresh(h, id, config("r")); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("copy of a removed set", func(t *testing.T) {
		h, id, answer := setup(t, []string{a, b}, "r", "s")
		*answer = func() []byte { return []byte(none) }
		if refresh(h, id, config("r")) == nil {
			t.Fatal("took the copy recorded for the other set")
		}
	})
	t.Run("other set was empty", func(t *testing.T) {
		h, id, answer := setup(t, []string{a, none}, "r", "s")
		*answer = func() []byte { return []byte(none) }
		if refresh(h, id, config("r", "s")) == nil {
			t.Fatal("judged by the copy of the other set")
		}
	})
	t.Run("large answer", func(t *testing.T) {
		h, id, answer := setup(t, []string{a}, "r")
		*answer = func() []byte { return []byte(large) }
		if refresh(h, id, config("r")) == nil {
			t.Fatal("accepted a large empty set")
		}
	})
	t.Run("copy lost during the download", func(t *testing.T) {
		h, id, answer := setup(t, []string{a}, "r")
		root, _ := sourceJSON(h.doc)
		subs, _ := subscriptionsOf(root)
		*answer = func() []byte {
			for _, v := range subs[0].Resources {
				if err := os.Remove(v.Path); err != nil {
					t.Error(err)
				}
			}
			return []byte(large)
		}
		if refresh(h, id, config("r")) == nil {
			t.Fatal("accepted an empty set without proof")
		}
	})
	t.Run("new set at a shared address", func(t *testing.T) {
		h, id, answer := setup(t, []string{a}, "r")
		n := 0
		*answer = func() []byte { n++; return []byte([]string{a, none}[n-1]) }
		if e := refresh(h, id, config("r", "s")); e != nil {
			t.Fatal("nothing is lost by a new empty set", e)
		}
	})
	t.Run("empty sets sharing an address stay valid", func(t *testing.T) {
		h, id, answer := setup(t, []string{none, none, none}, "r", "s", "u")
		*answer = func() []byte { return []byte(none) }
		if e := refresh(h, id, config("r", "s", "u")); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("always empty", func(t *testing.T) {
		h, id, answer := setup(t, []string{none}, "r")
		*answer = func() []byte { return []byte(none) }
		if e := refresh(h, id, config("r")); e != nil {
			t.Fatal(e)
		}
	})
}

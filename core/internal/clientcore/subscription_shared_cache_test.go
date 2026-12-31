package clientcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/shui1iao/Kat/internal/clientegress"
)

const sharedSetURL = "https://example.org/rules.yaml"

func sharedSetConfig(names ...string) string {
	s := "rule-providers:\n"
	for _, name := range names {
		s += fmt.Sprintf("  '%s': {type: http, behavior: domain, url: '%s', interval: 3600}\n", name, sharedSetURL)
	}
	s += "rules:\n"
	for i, name := range names {
		dest := "DIRECT"
		if i == 0 {
			dest = "pick"
		}
		s += fmt.Sprintf("  - RULE-SET,%s,%s\n", name, dest)
	}
	return strings.Replace(fullFixture, "rules:\n", s, 1)
}

func sharedSetHost(t *testing.T, names ...string) (*Host, string, *int) {
	t.Helper()
	h := fullHost(t)
	if _, e := h.Apply(fixture(t, map[string]any{})); e != nil {
		t.Fatal(e)
	}
	calls := 0
	h.fullFetch = func(_ context.Context, url string, _ *clientegress.Policy, _ int64) ([]byte, error) {
		if url != sharedSetURL {
			t.Fatal("wrong request URL")
		}
		calls++
		if calls > len(names) {
			return nil, errors.New("offline")
		}
		return []byte(fmt.Sprintf("payload: [v%d.invalid]\n", calls)), nil
	}
	p := fullPreview(t, h, sharedSetConfig(names...), "")
	bAccept(t, h, p)
	return h, p.ID, &calls
}

func checkSharedSets(t *testing.T, h *Host, want map[string]int) {
	t.Helper()
	if len(h.doc.config.RuleSets) != len(want) {
		t.Fatal("wrong set count")
	}
	for _, s := range h.doc.config.RuleSets {
		b, e := os.ReadFile(s.Path)
		if e != nil {
			t.Fatal(e)
		}
		if string(b) != fmt.Sprintf("payload: [v%d.invalid]\n", want[s.Name]) {
			t.Errorf("%s read %q", s.Name, b)
		}
	}
}

func TestSharedSetCacheTTLAndOffline(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired=%t", expired), func(t *testing.T) {
			h, id, calls := sharedSetHost(t, "r", "s")
			if expired {
				bEdit(t, h, func(root map[string]json.RawMessage) {
					subs, _ := subscriptionsOf(root)
					for k, v := range subs[0].Resources {
						v.Updated -= 7200
						subs[0].Resources[k] = v
					}
					root["subscriptions"] = rawJSON(subs)
				})
			}
			bAccept(t, h, fullPreview(t, h, sharedSetConfig("r", "s"), id))
			checkSharedSets(t, h, map[string]int{"r": 1, "s": 2})
			if !expired && *calls != 2 || expired && *calls != 4 {
				t.Fatalf("wrong request count %d", *calls)
			}
			bAccept(t, h, fullPreview(t, h, sharedSetConfig("s", "r"), id))
			checkSharedSets(t, h, map[string]int{"r": 1, "s": 2})
			if !expired && *calls != 2 || expired && *calls != 6 {
				t.Fatalf("wrong retry count %d", *calls)
			}
		})
	}
}

func TestSharedSetCacheRejectsOtherDeclaration(t *testing.T) {
	for mode, text := range map[string]string{
		"rename":                    sharedSetConfig("r", "new"),
		"normalized-name-collision": sharedSetConfig("r", "s="),
		"format":                    strings.ReplaceAll(sharedSetConfig("r", "s_"), "behavior: domain", "format: text, behavior: domain"),
		"behavior":                  strings.ReplaceAll(sharedSetConfig("r", "s_"), "behavior: domain", "behavior: classical"),
		"different-url":             strings.Replace(sharedSetConfig("r", "s_"), sharedSetURL, sharedSetURL+".new", 1),
	} {
		t.Run(mode, func(t *testing.T) {
			h, id, _ := sharedSetHost(t, "r", "s_")
			calls := 0
			h.fullFetch = func(context.Context, string, *clientegress.Policy, int64) ([]byte, error) {
				calls++
				return nil, errors.New("offline")
			}
			before := h.doc.text
			if _, e := h.previewSubscription(context.Background(), rawJSON(map[string]any{"text": text, "id": id})); e == nil || calls == 0 || h.doc.text != before {
				t.Fatal("other declaration reused")
			}
		})
	}
}

func TestSharedSetCacheManualSingleResource(t *testing.T) {
	for _, format := range []DocumentFormat{FormatJSON, FormatYAML} {
		t.Run(string(format), func(t *testing.T) {
			h, id, _ := sharedSetHost(t, "r", "s")
			if format == FormatYAML {
				root, err := sourceJSON(h.doc)
				if err != nil {
					t.Fatal(err)
				}
				if _, e := h.Apply(legacyGateText(t, root, format), format); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := h.Start(); e != nil {
				t.Fatal(e)
			}
			calls := 0
			h.fullFetch = func(_ context.Context, url string, _ *clientegress.Policy, _ int64) ([]byte, error) {
				if url != sharedSetURL {
					t.Fatal("metadata key used as URL")
				}
				calls++
				return []byte(fmt.Sprintf("payload: [v%d.invalid]\n", calls+2)), nil
			}
			for _, name := range []string{"r", "s"} {
				result, e := h.refreshResource(context.Background(), rawJSON(map[string]string{"kind": "rule_set", "name": name}))
				if e != nil {
					t.Fatal(e)
				}
				if result.(map[string]any)["action"] != "downloaded" {
					t.Fatal("local reload instead of download")
				}
				if name == "r" {
					checkSharedSets(t, h, map[string]int{"r": 3, "s": 2})
				}
			}
			checkSharedSets(t, h, map[string]int{"r": 3, "s": 4})
			sub := bSubs(t, h)[0]
			if e := h.prepareSubscriptionActivation(&sub, h.doc.config); e != nil {
				t.Fatal(e)
			}
			bAccept(t, h, fullPreview(t, h, sharedSetConfig("r", "s"), id))
			if calls != 2 {
				t.Fatal("manually refreshed files not reused")
			}
			checkSharedSets(t, h, map[string]int{"r": 3, "s": 4})
		})
	}
}

// The previous writer retained only the final URL entry. An alias is
// recoverable iff both its declaration and its own version are proven.
func TestSharedSetCacheLegacyAndMissingProof(t *testing.T) {
	for _, mode := range []string{"legacy", "legacy-source-missing", "legacy-source-changed", "legacy-set-missing", "set-missing", "digest-changed", "legacy-url-changed", "version-missing"} {
		t.Run(mode, func(t *testing.T) {
			h, id, calls := sharedSetHost(t, "r", "s")
			if strings.HasPrefix(mode, "legacy") {
				bEdit(t, h, func(root map[string]json.RawMessage) {
					subs, _ := subscriptionsOf(root)
					subs[0].Resources = map[string]subscriptionLocal{sharedSetURL: subs[0].Resources[sharedSetURL]}
					root["subscriptions"] = rawJSON(subs)
				})
			}
			sub := bSubs(t, h)[0]
			config := sharedSetConfig("r", "s")
			switch mode {
			case "legacy":
				h.mu.Lock()
				_, failure := h.manualResourceLocked(h.doc, "rule_set", "r")
				h.mu.Unlock()
				if failure == nil || failure.Code != "unsupported" {
					t.Fatal("legacy set had no separately writable metadata")
				}
				bAccept(t, h, fullPreview(t, h, config, id))
				if *calls != 3 {
					t.Fatal("legacy alias used another timestamp")
				}
				checkSharedSets(t, h, map[string]int{"r": 1, "s": 2})
				sub = bSubs(t, h)[0]
				if len(sub.Resources) != 2 {
					t.Fatal("missing per-set metadata")
				}
				if e := h.prepareSubscriptionActivation(&sub, h.doc.config); e != nil {
					t.Fatal(e)
				}
				return
			case "legacy-source-missing":
				if err := os.Remove(sub.SourceFile.Path); err != nil {
					t.Fatal(err)
				}
			case "legacy-source-changed":
				if err := os.WriteFile(sub.SourceFile.Path, []byte(config+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "legacy-set-missing", "set-missing":
				if err := os.Remove(h.doc.config.RuleSets[0].Path); err != nil {
					t.Fatal(err)
				}
			case "digest-changed", "version-missing":
				// A correct per-file SHA does not supersede the version digest.
				bEdit(t, h, func(root map[string]json.RawMessage) {
					subs, _ := subscriptionsOf(root)
					if mode == "version-missing" {
						subs[0].SourceFile = nil
					} else {
						subs[0].SourceFile.SHA256 = strings.Repeat("0", 64)
					}
					root["subscriptions"] = rawJSON(subs)
				})
				sub = bSubs(t, h)[0]
				if e := h.prepareSubscriptionActivation(&sub, h.doc.config); e == nil {
					t.Fatal("activation dropped the version proof")
				}
			case "legacy-url-changed":
				config = strings.Replace(config, sharedSetURL, sharedSetURL+".new", 1)
				h.fullFetch = func(context.Context, string, *clientegress.Policy, int64) ([]byte, error) {
					*calls++
					return nil, errors.New("offline")
				}
			}
			before := h.doc.text
			if _, e := h.previewSubscription(context.Background(), rawJSON(map[string]any{"text": config, "id": id})); e == nil || *calls != 3 || h.doc.text != before {
				t.Fatal("unproven copy accepted or invalid preview changed source")
			}
		})
	}
}

func TestSharedSetCacheIndependentExpiry(t *testing.T) {
	h, id, _ := sharedSetHost(t, "r", "s")
	bEdit(t, h, func(root map[string]json.RawMessage) {
		subs, _ := subscriptionsOf(root)
		for key, entry := range subs[0].Resources {
			if entry.Path == h.doc.config.RuleSets[0].Path {
				entry.Updated -= 7200
				subs[0].Resources[key] = entry
			}
		}
		root["subscriptions"] = rawJSON(subs)
	})
	calls := 0
	h.fullFetch = func(context.Context, string, *clientegress.Policy, int64) ([]byte, error) {
		calls++
		return []byte("payload: [v3.invalid]\n"), nil
	}
	bAccept(t, h, fullPreview(t, h, sharedSetConfig("r", "s"), id))
	if calls != 1 {
		t.Fatalf("wanted one due file; got %d downloads", calls)
	}
	checkSharedSets(t, h, map[string]int{"r": 3, "s": 2})
}

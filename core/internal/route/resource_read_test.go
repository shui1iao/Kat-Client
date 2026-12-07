package route

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReadResourceLoadedFormatsAndSnapshot(t *testing.T) {
	t.Setenv("KAT_ROUTE_INDEX_CACHE_DIR", t.TempDir())
	cases := []struct {
		name, format, behavior, body, fixture string
		want                                  []string
		binary                                bool
	}{
		{name: "yaml", format: FormatYAML, behavior: "classical", body: "# comment\npayload:\n  - 'DOMAIN-SUFFIX,claude.ai' # note\n  - DOMAIN,api.example\n", want: []string{"DOMAIN-SUFFIX,claude.ai", "DOMAIN,api.example"}},
		{name: "text", format: FormatClassical, body: "# comment\n; comment\n// comment\n\n DOMAIN-SUFFIX,claude.ai \nDOMAIN,api.example\n", want: []string{"DOMAIN-SUFFIX,claude.ai", "DOMAIN,api.example"}},
		{name: "json", format: FormatSingBoxJSON, body: `{"version":1,"rules":[{"domain":["claude.ai","other.example"]},{"domain_suffix":"example.com"}]}`, want: []string{`{"domain":["claude.ai","other.example"]}`, `{"domain_suffix":"example.com"}`}},
		{name: "mrs", format: FormatMRS, behavior: "domain", fixture: "mrs-domain.mrs", want: []string{}, binary: true},
		{name: "srs", format: FormatSRS, fixture: "sb-v1.srs", want: []string{}, binary: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "rules")
			body := []byte(tc.body)
			if tc.fixture != "" {
				var err error
				body, err = os.ReadFile(fixture(t, tc.fixture))
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			opts := Options{RuleSets: []RuleSetOptions{{Name: "r", Format: tc.format, Behavior: tc.behavior, Path: path}}}
			e, err := NewEngine(opts, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			// Force a cold mmap-index load, not just the process parsed-data cache.
			parsedCache.Lock()
			delete(parsedCache.m, path)
			parsedCache.Unlock()
			e2, err := NewEngine(opts, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer e2.Close()
			for _, engine := range []*Engine{e, e2} {
				got, err := engine.ReadResource("r")
				if err != nil {
					t.Fatal(err)
				}
				if got.Name != "r" || got.Format != tc.format || got.Behavior != tc.behavior || got.Binary != tc.binary || got.Total == 0 || got.Truncated || got.UpdatedAt == nil || !reflect.DeepEqual(got.Items, tc.want) {
					t.Fatalf("bad read: %+v", got)
				}
				if tc.format == FormatSingBoxJSON {
					// Two top-level objects, but three destinations in the match index.
					view := engine.Resources()[0]
					if view.Entries == nil || *view.Entries != 3 || got.Total != 2 {
						t.Fatal(view, got)
					}
				}
				if !tc.binary && got.Total != len(tc.want) {
					t.Fatal(got.Total)
				}
				b, _ := json.Marshal(got)
				if strings.Contains(string(b), `"items":null`) {
					t.Fatal(string(b))
				}
				if len(got.Items) > 0 {
					got.Items[0] = "caller mutation"
				}
				*got.UpdatedAt = got.UpdatedAt.AddDate(1, 0, 0)
				again, _ := engine.ReadResource("r")
				if !reflect.DeepEqual(again.Items, tc.want) || again.UpdatedAt.Equal(*got.UpdatedAt) {
					t.Fatal("caller mutated active snapshot")
				}
			}
			// A replaced/deleted cache must never be mistaken for the active bytes.
			if err := os.WriteFile(path, []byte("invalid replacement"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := e.RefreshResourceWith(context.Background(), "rule_set", "r", func(string, int64) ([]byte, error) { return nil, os.ErrNotExist }, nil); !errors.Is(err, ErrResourceRefresh) {
				t.Fatal(err)
			}
			got, err := e.ReadResource("r")
			if err != nil || !reflect.DeepEqual(got.Items, tc.want) {
				t.Fatalf("lost loaded version: %+v %v", got, err)
			}
			if _, err := e.ReadResource("missing"); !errors.Is(err, ErrResourceUnsupported) {
				t.Fatal(err)
			}
		})
	}
}

func TestReadResourceUnloadedAndLimits(t *testing.T) {
	t.Setenv("KAT_ROUTE_INDEX_CACHE_DIR", t.TempDir())
	e, err := NewEngine(Options{RuleSets: []RuleSetOptions{{Name: "missing", Format: FormatDomain, Path: filepath.Join(t.TempDir(), "missing")}}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.ReadResource("missing"); !errors.Is(err, ErrResourceNotLoaded) {
		t.Fatal(err)
	}
	for _, n := range []int{13000, resourceReadMaxEntries + 1} {
		var body strings.Builder
		body.WriteString("payload:\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&body, "  - DOMAIN-SUFFIX,domain%d.example\n", i)
		}
		path := filepath.Join(t.TempDir(), "large.yaml")
		if err := os.WriteFile(path, []byte(body.String()), 0600); err != nil {
			t.Fatal(err)
		}
		e, err := NewEngine(Options{RuleSets: []RuleSetOptions{{Name: "large", Format: FormatYAML, Behavior: "classical", Path: path}}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.ReadResource("large")
		e.Close()
		if err != nil || got.Total != n || len(got.Items) != min(n, resourceReadMaxEntries) || got.Truncated != (n > resourceReadMaxEntries) {
			t.Fatalf("n=%d got=%d total=%d truncated=%v err=%v", n, len(got.Items), got.Total, got.Truncated, err)
		}
	}
	body := strings.Repeat("DOMAIN-REGEX,"+strings.Repeat("<", 2048)+"\n", 2100)
	snapshot := snapshotRuleSet(FormatClassical, []byte(body))
	b, _ := json.Marshal(snapshot.items)
	if !snapshot.truncated || snapshot.total != 2100 || len(b) > resourceReadMaxJSONBytes || len(snapshot.items) == 0 {
		t.Fatal("encoded-byte cap not enforced", len(b), snapshot.total)
	}
}

func TestReadResourceAfterSubscriptionValidationCache(t *testing.T) {
	t.Setenv("KAT_ROUTE_INDEX_CACHE_DIR", t.TempDir())
	for _, useFileCache := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "AI.yaml")
		body := []byte("payload: ['DOMAIN-SUFFIX,claude.ai', 'DOMAIN,api.example']\n")
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		o := RuleSetOptions{Name: "AI", Format: FormatYAML, Behavior: "classical", Path: path}
		if _, err := ValidateSubscriptionSetWithDependencies(o, body, SubscriptionSetDependencies{}); err != nil {
			t.Fatal(err)
		}
		if useFileCache {
			parsedCache.Lock()
			delete(parsedCache.m, path)
			parsedCache.Unlock()
			fi, _ := os.Stat(path)
			if _, hit, err := ValidateSubscriptionSetFile(o, fi, SubscriptionSetDependencies{}); !hit || err != nil {
				t.Fatal(hit, err)
			}
		}
		e, err := NewEngine(Options{RuleSets: []RuleSetOptions{o}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.ReadResource("AI")
		e.Close()
		if err != nil || len(got.Items) != 2 || got.Items[0] != "DOMAIN-SUFFIX,claude.ai" {
			t.Fatalf("cache=%v got=%+v err=%v", useFileCache, got, err)
		}
	}
}

func TestSnapshotExactByteBoundary(t *testing.T) {
	// With brackets and one pair of quotes the first array fits exactly.
	line := strings.Repeat("x", resourceReadMaxJSONBytes-4)
	for _, tc := range []struct {
		body            string
		total, retained int
		cut             bool
	}{
		{line, 1, 1, false}, {line + "\ny", 2, 1, true}, {line + "x", 1, 0, true},
	} {
		got := snapshotRuleSet(FormatClassical, []byte(tc.body))
		if got.total != tc.total || len(got.items) != tc.retained || got.truncated != tc.cut {
			t.Errorf("total=%d retained=%d truncated=%v", got.total, len(got.items), got.truncated)
		}
	}
}

func TestReadResourceDuringRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "local.txt")
	if err := os.WriteFile(path, []byte("old.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(Options{RuleSets: []RuleSetOptions{{Name: "r", Format: FormatDomain, Path: path}}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	initial, err := e.ReadResource("r")
	if err != nil || initial.UpdatedAt == nil {
		t.Fatal(initial, err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- e.RefreshResourceWith(context.Background(), "rule_set", "r", func(string, int64) ([]byte, error) {
			close(entered)
			<-release
			return []byte("fresh.example\nbad domain\n"), nil
		}, nil)
	}()
	<-entered
	during, err := e.ReadResource("r")
	close(release)
	if err != nil || !reflect.DeepEqual(initial, during) {
		t.Fatal(during, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	after, err := e.ReadResource("r")
	view := e.Resources()[0]
	if err != nil || after.Total != 2 || !reflect.DeepEqual(after.Items, []string{"fresh.example", "bad domain"}) || view.State != "ok" || view.Entries == nil || *view.Entries != 1 || !after.UpdatedAt.Equal(*view.UpdatedAt) {
		t.Fatal(after, view, err)
	}
	if err := e.RefreshResourceWith(context.Background(), "rule_set", "r", func(string, int64) ([]byte, error) { return []byte("bad domain\n"), nil }, nil); !errors.Is(err, ErrResourceRefresh) {
		t.Fatal(err)
	}
	retained, err := e.ReadResource("r")
	if err != nil || !reflect.DeepEqual(retained, after) || e.Resources()[0].State != "error" {
		t.Fatal(retained, err)
	}
}

func TestReadResourceRejectsUnrelatedIndexSource(t *testing.T) {
	// A parsed index and a source view must always describe the same bytes.
	// Exercise the identity check directly, without racing or editing files.
	path := filepath.Join(t.TempDir(), "set.txt")
	t.Setenv("KAT_ROUTE_INDEX_CACHE_DIR", t.TempDir())
	body := []byte("example.test\n")
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &source{kind: "rule_set", path: path, stamp: "test", format: FormatDomain, maxBytes: len(body)}
	d, err := parseRuleSet(FormatDomain, body, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !saveMmapIndex(s, fi, computeSourceFastHashFromBytes(body), d, [32]byte{}) {
		t.Fatal("expected index fixture")
	}
	if _, _, ok := tryLoadMmapIndex(s, fi); ok {
		t.Fatal("published a view from a different source version")
	}
}

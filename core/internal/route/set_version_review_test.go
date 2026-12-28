package route

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

type rv17routePrecondition struct {
	error
}

func rv17routePre(format string, args ...any) error {
	return rv17routePrecondition{fmt.Errorf(format, args...)}
}

// 所有测试的外层超时。工作 goroutine 只返回结果，测试状态由调用方报告。
func rv17routeRun(t *testing.T, f func(context.Context) error) {
	t.Helper()
	t.Setenv("KAT_ROUTE_INDEX_CACHE_DIR", filepath.Join(t.TempDir(), "index"))

	const timeout = 20 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- f(ctx)
	}()

	select {
	case err := <-done:
		if err == nil {
			return
		}
		if p, ok := err.(rv17routePrecondition); ok {
			t.Fatal("PRECOND " + p.Error())
		}
		t.Fatalf("%v", err)
	case <-ctx.Done():
		t.Fatalf("test did not finish within %v, context=%v", timeout, ctx.Err())
	}
}

func rv17routeFile(t *testing.T, name string, body []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, body, 0600); err != nil {
		t.Fatal("PRECOND cannot create fixture: " + err.Error())
	}
	return p
}

func rv17routeOptions(path, format, behavior string) Options {
	return Options{
		RuleSets: []RuleSetOptions{{
			Name: "S", Path: path, Format: format, Behavior: behavior,
		}},
		Rules: []Rule{{RuleSet: "S", Action: "reject"}},
		Final: "direct",
	}
}

func rv17routeWith(t *testing.T, o Options, org *origin,
	f func(context.Context, *Engine, *eventLog) error) {
	t.Helper()
	rv17routeRun(t, func(ctx context.Context) error {
		ev := &eventLog{}
		var e *Engine
		var err error
		if org == nil {
			e, err = NewEngine(o, nil, ev.sink)
		} else {
			e, err = NewEngine(o, (&dialRecorder{}).dial, ev.sink)
		}
		if err != nil {
			return rv17routePre("NewEngine: %v", err)
		}
		defer e.Close()

		if org != nil {
			pool := x509.NewCertPool()
			pool.AddCert(org.srv.Certificate())
			e.rootCAs = pool
			e.fetchTimeout = 5 * time.Second

			if len(e.sources) != 1 || e.sources[0].url == "" {
				return rv17routePre("expected one HTTPS source")
			}
			// 独立确认 TLS、HTTP 状态及正文，避免传输失败掩盖解析问题。
			got, class := e.download(ctx, e.sources[0])
			org.mu.Lock()
			want := bytes.Clone(org.body)
			org.mu.Unlock()
			if class != "" || !bytes.Equal(got, want) {
				return rv17routePre("HTTPS probe class=%q got=%d want=%d",
					class, len(got), len(want))
			}
		}
		return f(ctx, e, ev)
	})
}

func rv17routeDNS(ips ...netip.Addr) Resolver {
	return func(context.Context, string) ([]netip.Addr, error) {
		return slices.Clone(ips), nil
	}
}

func rv17routeHost(ctx context.Context, e *Engine, host string) (Decision, error) {
	return e.Decide(ctx, Metadata{
		Host: host, Network: "tcp", Port: 443,
	}, rv17routeDNS(ip("192.0.2.1")))
}

func rv17routePair(ctx context.Context, e *Engine, hit, miss string) error {
	a, ae := rv17routeHost(ctx, e, hit)
	b, be := rv17routeHost(ctx, e, miss)
	if ae != nil || be != nil || a.Kind != Reject || a.Rule != 1 ||
		b.Kind != Direct || b.Rule != 0 {
		return fmt.Errorf("%s=%+v err=%v, %s=%+v err=%v",
			hit, a, ae, miss, b, be)
	}
	return nil
}

func rv17routeReload(ctx context.Context, e *Engine, kind, name string, body []byte) error {
	return e.RefreshResourceWith(ctx, kind, name,
		func(_ string, limit int64) ([]byte, error) {
			if int64(len(body)) > limit {
				return nil, errTooLarge
			}
			return bytes.Clone(body), nil
		}, nil)
}

func rv17routeRejectAt(ctx context.Context, e *Engine, m Metadata,
	dst netip.Addr, rule int) error {
	d, err := e.Decide(ctx, m, rv17routeDNS(dst))
	if err != nil || d.Kind != Reject || d.Rule != rule {
		return fmt.Errorf("expected rejection by rule %d, got %+v err=%v",
			rule, d, err)
	}
	return nil
}

type rv17routeDecisionResult struct {
	d   Decision
	err error
}

// 先验证旧版本，再在真实 Decide 的 Resolver 内暂停。
// replace 负责发布新版本并验证所有中间状态。
func rv17routeDuringDNS(ctx context.Context, e *Engine, m Metadata,
	dst netip.Addr, oldRule, newRule int, replace func() error) error {
	if err := rv17routeRejectAt(ctx, e, m, dst, oldRule); err != nil {
		return rv17routePre("old version: %v", err)
	}

	queryCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	entered := make(chan string, 1)
	release := make(chan struct{})
	done := make(chan rv17routeDecisionResult, 1)
	var calls atomic.Int32

	go func() {
		d, err := e.Decide(queryCtx, m,
			func(c context.Context, host string) ([]netip.Addr, error) {
				if calls.Add(1) == 1 {
					entered <- host
				}
				select {
				case <-release:
					return []netip.Addr{dst}, nil
				case <-c.Done():
					return nil, c.Err()
				}
			})
		done <- rv17routeDecisionResult{d, err}
	}()

	select {
	case host := <-entered:
		if host != m.Host {
			return rv17routePre("resolver host=%q expected=%q", host, m.Host)
		}
	case r := <-done:
		return rv17routePre("DNS was not reached, decision=%+v err=%v", r.d, r.err)
	case <-time.After(3 * time.Second):
		return rv17routePre("resolver barrier was not reached")
	}

	if err := replace(); err != nil {
		return rv17routePre("replacement: %v", err)
	}
	if err := rv17routeRejectAt(ctx, e, m, dst, newRule); err != nil {
		return rv17routePre("new version: %v", err)
	}

	close(release)
	select {
	case r := <-done:
		if r.err != nil || r.d.Kind != Reject || r.d.Rule != oldRule {
			return fmt.Errorf("all complete versions reject %v, in-flight decision=%+v err=%v DNS=%d",
				dst, r.d, r.err, calls.Load())
		}
		return nil
	case <-time.After(3 * time.Second):
		return fmt.Errorf("Decide still blocked after DNS release, DNS=%d", calls.Load())
	}
}

func TestCrossSetSnapshot(t *testing.T) {
	const x = "192.0.2.1/32\n"
	const y = "192.0.2.2/32\n"
	a := rv17routeFile(t, "A.txt", []byte(y))
	b := rv17routeFile(t, "B.txt", []byte(x))
	o := Options{
		RuleSets: []RuleSetOptions{
			{Name: "A", Format: FormatIPCIDR, Path: a},
			{Name: "B", Format: FormatIPCIDR, Path: b},
		},
		Rules: []Rule{
			{RuleSet: "A", Action: "reject"},
			{RuleSet: "B", Action: "reject"},
		},
		Final: "direct",
	}

	rv17routeWith(t, o, nil, func(ctx context.Context, e *Engine, ev *eventLog) error {
		if ev.count("rule_set_loaded", "entries", "1", "skipped", "0") != 2 {
			return rv17routePre("initial sets: %v", ev.all())
		}
		m := Metadata{Host: "x.test", Network: "tcp", Port: 443}
		dst := ip("192.0.2.1")
		if err := rv17routeRejectAt(ctx, e, m, ip("192.0.2.2"), 1); err != nil {
			return rv17routePre("old A: %v", err)
		}

		return rv17routeDuringDNS(ctx, e, m, dst, 2, 1, func() error {
			if err := rv17routeReload(ctx, e, "rule_set", "A", []byte(x)); err != nil {
				return err
			}
			if err := rv17routeRejectAt(ctx, e, m, dst, 1); err != nil {
				return fmt.Errorf("A new, B old: %w", err)
			}
			if err := rv17routeReload(ctx, e, "rule_set", "B", []byte(y)); err != nil {
				return err
			}
			return rv17routeRejectAt(ctx, e, m, ip("192.0.2.2"), 2)
		})
	})
}

func TestEmptyRefresh(t *testing.T) {
	cases := []struct {
		name, format, behavior, old, replacement string
	}{
		{"empty", FormatDomain, "", "a.test\n", ""},
		{"comments", FormatDomain, "", "a.test\n", "# comment\n; comment\n// comment\n"},
		{"yaml", FormatYAML, "domain", "payload: [a.test]\n", "payload: []\n"},
		{"json", FormatSingBoxJSON, "",
			`{"version":1,"rules":[{"domain":"a.test"}]}`,
			`{"version":1}`},
	}

	for _, tc := range cases {
		for _, mode := range []string{"https", "local"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				p := rv17routeFile(t, "rules", []byte(tc.old))
				o := rv17routeOptions(p, tc.format, tc.behavior)
				var org *origin
				if mode == "https" {
					// newOrigin 直接接受空正文。origin.set("", "") 会保留原正文。
					org = newOrigin(t, tc.replacement)
					o.RuleSets[0].URL = org.srv.URL + "/rules"
				}

				rv17routeWith(t, o, org, func(ctx context.Context, e *Engine, ev *eventLog) error {
					if err := rv17routePair(ctx, e, "a.test", "b.test"); err != nil {
						return rv17routePre("old policy: %v", err)
					}
					before, err := e.ReadResource("S")
					if err != nil || before.Total != 1 || len(before.Items) != 1 {
						return rv17routePre("old snapshot=%+v err=%v", before, err)
					}
					oldFile, err := os.ReadFile(p)
					if err != nil || string(oldFile) != tc.old {
						return rv17routePre("old file=%q err=%v", oldFile, err)
					}

					// 无路径校验，避免校验缓存影响正在测试的引擎。
					so := RuleSetOptions{Name: "S", Format: tc.format, Behavior: tc.behavior}
					n, validationErr := ValidateSubscriptionSet(so, []byte(tc.replacement), false)

					var refreshErr error
					if mode == "https" {
						hits := org.hits.Load()
						refreshErr = e.RefreshResource(ctx, "rule_set", "S")
						if org.hits.Load() <= hits {
							return rv17routePre("refresh did not reach HTTPS origin")
						}
						if refreshErr != nil {
							for _, class := range []string{
								classDial, classTLS, classTimeout, classNetwork, classStatus, classWrite,
							} {
								if ev.count("rule_set_update_failed", "class", class) > 0 {
									return rv17routePre("unrelated HTTPS failure: %v", ev.all())
								}
							}
						}
					} else {
						refreshErr = rv17routeReload(ctx, e, "rule_set", "S", []byte(tc.replacement))
					}

					after, readErr := e.ReadResource("S")
					file, fileErr := os.ReadFile(p)
					policyErr := rv17routePair(ctx, e, "a.test", "b.test")
					if refreshErr == nil || fileErr != nil || !bytes.Equal(file, oldFile) ||
						readErr != nil || after.Total != before.Total ||
						!slices.Equal(after.Items, before.Items) || policyErr != nil {
						return fmt.Errorf("%s %s refreshErr=%v file=%q fileErr=%v snapshot=%+v readErr=%v policy=%v subscriptionEntries=%d subscriptionErr=%v",
							tc.name, mode, refreshErr, file, fileErr, after, readErr,
							policyErr, n, validationErr)
					}
					return nil
				})
			})
		}
	}
}

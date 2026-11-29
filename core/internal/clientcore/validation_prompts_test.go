package clientcore

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestLocalDocumentValidateDoesNotSpoofSubscriptionDetail(t *testing.T) {
	h, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	validate := func(doc map[string]any) *Error {
		t.Helper()
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		params, _ := json.Marshal(map[string]string{"text": string(b)})
		_, ce := h.Request(context.Background(), "document.validate", params)
		return ce
	}

	baseClient := func() map[string]any {
		return map[string]any{
			"mode":         "rule",
			"global_group": "",
			"probe_url":    "https://www.gstatic.com/generate_204",
			"http_port":    7890,
			"socks_port":   7891,
			"ipv6":         false,
		}
	}

	// 1. domain_suffix + no_resolve must NOT attach resource_stage detail and must give clear Chinese reason.
	ce := validate(map[string]any{
		"schema_version": 1,
		"client":         baseClient(),
		"kernel": map[string]any{
			"routing": map[string]any{
				"rules": []any{
					map[string]any{"domain_suffix": "example.com", "no_resolve": true, "action": "direct"},
				},
			},
		},
	})
	if ce == nil || ce.Code != "invalid_kernel" || ce.Detail != nil || ce.Path != "kernel.routing.rules" {
		t.Fatalf("domain_suffix + no_resolve got %+v", ce)
	}
	if ce.Message != "仅 IP 网段、IP 后缀、IP ASN、GeoIP 或规则集规则支持不解析域名（no-resolve）" {
		t.Fatalf("unexpected message: %q", ce.Message)
	}

	// 2. Invalid ip_cidr (non-legacy via outbound) must NOT attach detail and must never echo raw input.
	ce = validate(map[string]any{
		"schema_version": 1,
		"client":         baseClient(),
		"kernel": map[string]any{
			"outbounds": []any{
				map[string]any{"name": "p1", "type": "socks5", "server": "127.0.0.1", "port": 1080},
			},
			"routing": map[string]any{
				"rules": []any{
					map[string]any{"ip_cidr": "https://user:pass@secret.invalid/?token=SECRET_CIDR", "outbound": "p1"},
				},
			},
		},
	})
	if ce == nil || ce.Code != "invalid_kernel" || ce.Detail != nil || ce.Path != "kernel.routing.rules" {
		t.Fatalf("invalid ip_cidr got %+v", ce)
	}
	if !strings.Contains(ce.Message, "IP 网段格式无效") || strings.Contains(ce.Message, "SECRET_CIDR") || strings.Contains(ce.Message, "secret.invalid") {
		t.Fatalf("unexpected/unsafe ip_cidr message: %q", ce.Message)
	}

	// 3. Undefined rule_set must NOT echo secret name or attach resource_stage.
	ce = validate(map[string]any{
		"schema_version": 1,
		"client":         baseClient(),
		"kernel": map[string]any{
			"routing": map[string]any{
				"rules": []any{
					map[string]any{"rule_set": "https://user:pass@secret.invalid/?token=SECRET_RS", "action": "direct"},
				},
			},
		},
	})
	if ce == nil || ce.Code != "invalid_kernel" || ce.Detail != nil || ce.Path != "kernel.routing.rules" {
		t.Fatalf("undefined rule_set got %+v", ce)
	}
	if ce.Message != "规则引用了未定义的规则集" || strings.Contains(ce.Message, "SECRET_RS") {
		t.Fatalf("unexpected rule_set message: %q", ce.Message)
	}

	// 4. Dependency cycle between groups.
	ce = validate(map[string]any{
		"schema_version": 1,
		"client":         baseClient(),
		"kernel": map[string]any{
			"groups": []any{
				map[string]any{"name": "g1", "type": "select", "members": []string{"g2"}},
				map[string]any{"name": "g2", "type": "select", "members": []string{"g1"}},
			},
		},
	})
	if ce == nil || ce.Code != "invalid_kernel" || ce.Detail != nil || ce.Path != "kernel.groups" {
		t.Fatalf("dependency cycle got %+v", ce)
	}
	if ce.Message != "节点或策略组之间存在循环引用" {
		t.Fatalf("unexpected cycle message: %q", ce.Message)
	}

	// 5. Invalid tun_exclude_cidrs must never echo user string or attach detail.
	cl := baseClient()
	cl["tun_exclude_cidrs"] = []string{"https://user:pass@secret.invalid/?token=SECRET_TUN"}
	ce = validate(map[string]any{
		"schema_version": 1,
		"client":         cl,
		"kernel":         map[string]any{},
	})
	if ce == nil || ce.Code != "invalid_document" || ce.Detail != nil || ce.Path != "client.tun_exclude_cidrs" {
		t.Fatalf("invalid tun_exclude_cidrs got %+v", ce)
	}
	if strings.Contains(ce.Message, "SECRET_TUN") || strings.Contains(ce.Message, "secret.invalid") || !strings.Contains(ce.Message, "TUN 排除网段格式无效") {
		t.Fatalf("unexpected/unsafe tun_exclude_cidrs message: %q", ce.Message)
	}

	// 6. Reserved TUN range overlap.
	cl = baseClient()
	cl["tun_exclude_cidrs"] = []string{"198.18.0.0/24"}
	ce = validate(map[string]any{
		"schema_version": 1,
		"client":         cl,
		"kernel":         map[string]any{},
	})
	if ce == nil || ce.Code != "invalid_document" || ce.Detail != nil || !strings.Contains(ce.Message, "保留虚拟网段") {
		t.Fatalf("reserved tun_exclude_cidrs got %+v", ce)
	}

	// 7. Mixed port conflict & client.mode.
	cl = baseClient()
	cl["mixed_port"] = 7890
	ce = validate(map[string]any{"schema_version": 1, "client": cl, "kernel": map[string]any{}})
	if ce == nil || ce.Code != "invalid_document" || ce.Detail != nil || ce.Path != "client.mixed_port" || !strings.Contains(ce.Message, "混合端口") {
		t.Fatalf("mixed_port conflict got %+v", ce)
	}
}

func TestSubscriptionCandidateValidateRetainsResourceDetailAndLocalApplyCanceledDoesNot(t *testing.T) {
	h, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	badCandidateText := `{"schema_version":1,"client":{"mode":"rule","global_group":"","probe_url":"https://www.gstatic.com/generate_204","http_port":7890,"socks_port":7891,"ipv6":false},"kernel":{"routing":{"rules":[{"domain_suffix":"example.com","no_resolve":true,"action":"direct"}]}}}`
	h.mu.Lock()
	h.fullCandidates = map[string]*subscriptionPending{
		"sub1": {ID: "0123456789abcdef0123456789abcdef", Text: badCandidateText, Refresh: true},
	}
	h.mu.Unlock()

	params, _ := json.Marshal(map[string]string{"text": badCandidateText})
	_, ce := h.Request(context.Background(), "document.validate", params)
	if ce == nil || ce.Code != "invalid_kernel" {
		t.Fatalf("expected invalid_kernel for bad candidate, got %+v", ce)
	}
	if ce.Detail == nil || ce.Detail.Resource != "resource_stage" || ce.Detail.Stage != "validate" || ce.Detail.Category != "invalid_format" {
		t.Fatalf("subscription candidate validate must retain resource_stage detail, got %+v", ce.Detail)
	}

	// Local document.apply with canceled context must NOT attach resource_stage detail.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	localParams, _ := json.Marshal(map[string]string{"text": initialDocument})
	_, ae := h.Request(ctx, "document.apply", localParams)
	if ae == nil || ae.Code != "request_canceled" || ae.Detail != nil {
		t.Fatalf("local canceled document.apply must not attach resource_stage detail, got %+v", ae)
	}
}

func TestClassifyKernelConfigErrorNeverEchoesRawDetails(t *testing.T) {
	secret := "https://user:PASS_SECRET@private.invalid/path?token=TOKEN_SECRET"
	cases := []struct {
		err      error
		wantPath string
		wantSub  string
	}{
		{errors.New("route: rule 0: no_resolve is only allowed with ip_cidr"), "kernel.routing.rules", "不解析域名"},
		{errors.New("route: rule 0: invalid domain_suffix " + secret), "kernel.routing.rules", "域名后缀格式无效"},
		{errors.New("route: rule 0: invalid domain " + secret), "kernel.routing.rules", "域名格式无效"},
		{errors.New("route: rule 0: invalid domain_regex: error parsing regexp: " + secret), "kernel.routing.rules", "正则表达式语法无效"},
		{errors.New("route: rule 0: geoip country rule requires a geoip block"), "kernel.routing.rules", "GeoIP 数据库"},
		{errors.New("route: rule 0: geosite rule requires a geosite block"), "kernel.routing.rules", "GeoSite 数据库"},
		{errors.New("route: rule 0: ASN rule requires an asn block"), "kernel.routing.rules", "ASN 数据库"},
		{errors.New("outbound/group dependency cycle"), "kernel.groups", "循环引用"},
		{errors.New("proxy chain deeper than 4 hops"), "kernel.outbounds", "4 跳"},
		{errors.New("policy group nested deeper than 8 levels"), "kernel.groups", "最多 8 层"},
		{errors.New("unknown arbitrary error with " + secret), "kernel", "内核配置校验未通过"},
	}
	for _, tc := range cases {
		p, msg := classifyKernelConfigError(tc.err)
		if p != tc.wantPath || !strings.Contains(msg, tc.wantSub) {
			t.Fatalf("err=%q -> (%q, %q), want path=%q sub=%q", tc.err, p, msg, tc.wantPath, tc.wantSub)
		}
		if strings.Contains(msg, "PASS_SECRET") || strings.Contains(msg, "TOKEN_SECRET") || strings.Contains(msg, "private.invalid") {
			t.Fatalf("secret leaked in classified message: %q", msg)
		}
	}
}

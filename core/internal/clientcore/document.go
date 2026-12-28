// Package clientcore embeds the real Kat kernel for the normal-user desktop.
package clientcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shui1iao/Kat/internal/kernel"
	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/tunplatform"
	"github.com/shui1iao/Kat/internal/userio"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const MaxFrame = 16 << 20
const maxDocument = 8 << 20
const initialDocument = `{"schema_version":1,"client":{"mode":"rule","global_group":"","probe_url":"https://www.gstatic.com/generate_204","http_port":7890,"socks_port":7891,"ipv6":false,"sniff":{"enabled":true,"override_destination":true}},"kernel":{}}` + "\n"

type Error struct {
	Transport *TransportDiagnostic    `json:"transport,omitempty"`
	Code      string                  `json:"code"`
	Reason    string                  `json:"reason,omitempty"`
	Message   string                  `json:"message"`
	Path      string                  `json:"path,omitempty"`
	Detail    *ResourceDetail         `json:"detail,omitempty"`
	Tun       *tunplatform.Diagnostic `json:"tun,omitempty"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }
func fail(code, path, message string) *Error {
	return &Error{Code: code, Message: message, Path: path, Reason: subscriptionReason(code, nil)}
}

// classifyKernelConfigError maps known kernel/route validation errors to fixed,
// display-safe Chinese messages without ever echoing raw error text, user values,
// URLs, credentials, or filesystem paths.
func classifyKernelConfigError(err error) (string, string) {
	if err == nil {
		return "kernel", "内核配置校验未通过，请检查字段格式与对象引用"
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(msg, "no_resolve is only allowed with"):
		return "kernel.routing.rules", "仅 IP 网段、IP 后缀、IP ASN、GeoIP 或规则集规则支持不解析域名（no-resolve）"
	case strings.Contains(msg, "invalid ip_cidr"), strings.Contains(msg, "invalid src_ip_cidr"):
		return "kernel.routing.rules", "IP 网段格式无效，请使用标准 CIDR（如 192.168.0.0/16）"
	case strings.Contains(msg, "ip_suffix must be ADDRESS/BITS"):
		return "kernel.routing.rules", "IP 后缀格式无效，须为 ADDRESS/BITS（如 0.0.0.1/8）"
	case strings.Contains(msg, "geoip must be"), strings.Contains(msg, "src_geoip must be"):
		return "kernel.routing.rules", "GeoIP 须为两位国家代码（如 CN）或 private"
	case strings.Contains(msg, "geoip country rule requires a geoip block"), strings.Contains(msg, "src_geoip country rule requires a geoip block"):
		return "kernel.routing.rules", "使用国家 GeoIP 规则前请先配置 GeoIP 数据库"
	case strings.Contains(msg, "geosite rule requires a geosite block"):
		return "kernel.routing.rules", "使用 GeoSite 规则前请先配置 GeoSite 数据库"
	case strings.Contains(msg, "invalid geosite"):
		return "kernel.routing.rules", "GeoSite 分类格式无效（如 google 或 google@cn）"
	case strings.Contains(msg, "ASN must be a number"):
		return "kernel.routing.rules", "ASN 须为数字（可选 AS 前缀，如 13335 或 AS13335）"
	case strings.Contains(msg, "ASN rule requires an asn block"):
		return "kernel.routing.rules", "使用 ASN 规则前请先配置 ASN 数据库"
	case strings.Contains(msg, "dst_port must be"), strings.Contains(msg, "src_port must be"), strings.Contains(msg, "in_port must be"):
		return "kernel.routing.rules", "端口规则须为 1–65535 的端口号、范围（如 8000-9000）或逗号分隔列表"
	case strings.Contains(msg, "process_name must be a basename"):
		return "kernel.routing.rules", "进程名只需填写文件名（如 chrome.exe），不能包含路径"
	case strings.Contains(msg, "invalid domain_wildcard"):
		return "kernel.routing.rules", "通配符域名格式无效（如 *.example.com）"
	case strings.Contains(msg, "invalid domain_suffix"):
		return "kernel.routing.rules", "域名后缀格式无效（如 example.com，不含协议或路径）"
	case strings.Contains(msg, "invalid domain_keyword"):
		return "kernel.routing.rules", "域名关键词无效"
	case strings.Contains(msg, "invalid domain_regex"), strings.Contains(msg, "domain_regex too long"), strings.Contains(lower, "regexp"):
		return "kernel.routing.rules", "正则表达式语法无效"
	case strings.Contains(msg, "invalid domain"):
		return "kernel.routing.rules", "域名格式无效（如 www.example.com，不含协议或路径）"
	case strings.Contains(msg, "network must be tcp or udp"):
		return "kernel.routing.rules", "网络类型须为 tcp 或 udp"
	case strings.Contains(msg, "protocol must be tls, http or quic"):
		return "kernel.routing.rules", "应用协议须为 tls、http 或 quic"
	case strings.Contains(msg, "in_type must be"):
		return "kernel.routing.rules", "入站类型须为 shadowsocks、anytls、trojan 或 socks5"
	case strings.Contains(msg, "invalid in_name"), strings.Contains(msg, "is not the name of an inbound"):
		return "kernel.routing.rules", "入站名称无效或未在入站配置中定义"
	case strings.Contains(msg, "undefined rule_set"):
		return "kernel.routing.rules", "规则引用了未定义的规则集"
	case strings.Contains(msg, "exactly one of action or outbound is required"), strings.Contains(msg, "action must be direct or reject"):
		return "kernel.routing.rules", "规则须指定唯一的目标策略（direct、reject 或已有节点/策略组）"
	case strings.Contains(msg, "exactly one match field is required"):
		return "kernel.routing.rules", "每条规则须且仅须包含一个匹配条件"
	case strings.Contains(msg, "and needs at least two conditions"), strings.Contains(msg, "or needs at least two conditions"):
		return "kernel.routing.rules", "逻辑组合规则（and/or）至少需要两个子条件"
	case strings.Contains(msg, "logical rules nested deeper"), strings.Contains(msg, "too many conditions in one rule"):
		return "kernel.routing.rules", "逻辑规则嵌套层数或条件数量超过上限"
	case strings.Contains(msg, "routing refers to an unknown outbound or group"):
		return "kernel.routing", "路由规则或最终路由引用了不存在的节点或策略组"
	case strings.Contains(msg, "outbound/group dependency cycle"):
		return "kernel.groups", "节点或策略组之间存在循环引用"
	case strings.Contains(msg, "proxy chain deeper than 4 hops"):
		return "kernel.outbounds", "代理链前置出站转发层级不能超过 4 跳"
	case strings.Contains(msg, "policy group nested deeper than"):
		return "kernel.groups", "策略组嵌套层级超过上限（最多 8 层）"
	case strings.Contains(msg, "unknown member"):
		return "kernel.groups", "策略组引用了不存在的成员节点或策略组"
	case strings.Contains(msg, "unknown source group"):
		return "kernel.groups", "策略组引用的来源策略组不存在"
	case strings.Contains(msg, "unknown provider"):
		return "kernel.groups", "策略组引用了不存在的资源提供方"
	case strings.Contains(msg, "via refers to an unknown outbound"):
		return "kernel.outbounds", "节点的前置出站（via）引用了不存在的出站"
	case strings.Contains(msg, "subsequent members must be protocol outbounds"), strings.Contains(msg, "subsequent members cannot have via"):
		return "kernel.groups", "链式转发（relay）后续成员须为独立协议节点且不能再设前置出站"
	case strings.Contains(msg, "invalid, reserved or duplicate name"):
		return "kernel", "节点或策略组名称无效、与保留名冲突或存在重复"
	case strings.Contains(msg, "unsupported type"):
		return "kernel", "配置包含不受支持的节点或策略组类型"
	case strings.Contains(msg, "invalid DNS or routing configuration"), strings.Contains(lower, "dns"):
		return "kernel.dns", "DNS 配置或上游地址无效，请检查上游格式与分流策略"
	case strings.Contains(msg, "invalid duration"), strings.Contains(msg, "duration must be a string"), strings.Contains(msg, "timeouts must be"):
		return "kernel", "超时或时间间隔格式无效（如 5s、1m）"
	case strings.Contains(msg, "too many rules"):
		return "kernel.routing.rules", "路由规则数量超过上限（最多 16384 条）"
	case strings.Contains(msg, "too many rule sets"):
		return "kernel.rule_sets", "规则集数量超过上限（最多 128 个）"
	case strings.Contains(msg, "too many outbounds or groups"):
		return "kernel.outbounds", "节点或策略组数量超过上限（最多 1024 节点 / 128 策略组）"
	case strings.Contains(msg, "must have at least one member"), strings.Contains(msg, "members cannot be empty"):
		return "kernel.groups", "策略组至少需要包含一个有效成员"
	case strings.Contains(msg, "invalid configuration JSON or unknown field"):
		return "kernel", "内核配置包含无法识别的字段或类型不匹配"
	default:
		return "kernel", "内核配置校验未通过，请检查字段格式与对象引用"
	}
}

func classifyTUNExcludeCIDRError(err error) string {
	if err == nil {
		return "TUN 排除网段格式无效，请使用标准 CIDR（如 10.0.0.0/8）"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "too many TUN exclude CIDRs"):
		return "TUN 排除网段最多支持 32 条"
	case strings.Contains(msg, "empty CIDR entry"):
		return "TUN 排除网段不能为空"
	case strings.Contains(msg, "default route CIDR"):
		return "不能排除默认路由网段（0.0.0.0/0 或 ::/0）"
	case strings.Contains(msg, "overlaps reserved Kat TUN/FakeIP range"):
		return "TUN 排除网段不能与 Kat 保留虚拟网段重叠"
	case strings.Contains(msg, "Wintun routes"), strings.Contains(msg, "leave no IPv4"), strings.Contains(msg, "leave no IPv6"):
		return "TUN 排除网段拆分后的路由数量超过上限或导致无可用路由"
	default:
		return "TUN 排除网段格式无效，请使用标准 CIDR（如 10.0.0.0/8）"
	}
}

func classifySkipDomainError(err error) string {
	if err == nil {
		return "跳过嗅探域名格式无效"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "at most 128"):
		return "跳过嗅探域名最多支持 128 条"
	case strings.Contains(msg, "valid UTF-8"):
		return "跳过嗅探域名须为有效的 UTF-8 文本"
	case strings.Contains(msg, "control characters"):
		return "跳过嗅探域名不能包含控制字符"
	case strings.Contains(msg, "1..253 bytes"):
		return "每条跳过嗅探域名长度须在 1–253 字节之间"
	case strings.Contains(msg, "empty labels"):
		return "跳过嗅探域名后缀不能包含空标签"
	default:
		return "跳过嗅探域名格式无效"
	}
}

type ClientSniff struct {
	Enabled             bool     `json:"enabled"`
	OverrideDestination bool     `json:"override_destination"`
	TCPPorts            string   `json:"tcp_ports,omitempty"`
	UDPPorts            string   `json:"udp_ports,omitempty"`
	Timeout             string   `json:"timeout,omitempty"`
	SkipDomain          []string `json:"skip_domain,omitempty"`
}

func (s ClientSniff) MarshalJSON() ([]byte, error) {
	m := map[string]any{
		"enabled":              s.Enabled,
		"override_destination": s.OverrideDestination,
	}
	if s.TCPPorts != "" {
		m["tcp_ports"] = s.TCPPorts
	}
	if s.UDPPorts != "" {
		m["udp_ports"] = s.UDPPorts
	}
	if s.Timeout != "" {
		m["timeout"] = s.Timeout
	}
	if s.SkipDomain != nil {
		m["skip_domain"] = s.SkipDomain
	}
	return json.Marshal(m)
}

func validateSniff(cb []byte) *Error {
	var c map[string]json.RawMessage
	_ = json.Unmarshal(cb, &c)
	raw, ok := c["sniff"]
	if !ok {
		return nil
	}
	var fields map[string]json.RawMessage
	if len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &fields) != nil {
		return fail("invalid_document", "client.sniff", "流量嗅探配置须为 JSON 对象")
	}
	for name := range fields {
		switch name {
		case "enabled", "override_destination", "tcp_ports", "udp_ports", "timeout", "skip_domain":
		default:
			return fail("invalid_document", "client.sniff."+name, "流量嗅探配置包含不支持的字段")
		}
	}
	for _, name := range []string{"enabled", "override_destination"} {
		v := bytes.TrimSpace(fields[name])
		if !bytes.Equal(v, []byte("true")) && !bytes.Equal(v, []byte("false")) {
			return fail("invalid_document", "client.sniff."+name, "流量嗅探开关须为布尔值")
		}
	}
	for _, name := range []string{"tcp_ports", "udp_ports", "timeout"} {
		raw, present := fields[name]
		if !present {
			continue
		}
		var value string
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &value) != nil {
			return fail("invalid_document", "client.sniff."+name, "流量嗅探参数须为字符串")
		}
		if name != "timeout" {
			if !kernel.ValidateSniffPortSpec(value) {
				return fail("invalid_document", "client.sniff."+name, "嗅探端口须为端口、范围（如 80-443）、逗号列表或 none")
			}
		} else {
			var timeout kernel.Duration
			if timeout.UnmarshalJSON(raw) != nil || !kernel.ValidateSniffTimeout(timeout) {
				return fail("invalid_document", "client.sniff.timeout", "嗅探超时须在 1ms–2s 之间（0 表示使用默认值）")
			}
		}
	}
	if rawSkip, present := fields["skip_domain"]; present {
		trimmed := bytes.TrimSpace(rawSkip)
		if len(trimmed) == 0 || trimmed[0] != '[' {
			return fail("invalid_document", "client.sniff.skip_domain", "跳过嗅探域名须为字符串数组")
		}
		var items []json.RawMessage
		if json.Unmarshal(trimmed, &items) != nil {
			return fail("invalid_document", "client.sniff.skip_domain", "跳过嗅探域名须为字符串数组")
		}
		values := make([]string, len(items))
		for i, item := range items {
			it := bytes.TrimSpace(item)
			if len(it) == 0 || it[0] != '"' || json.Unmarshal(it, &values[i]) != nil {
				return fail("invalid_document", "client.sniff.skip_domain", "跳过嗅探域名须为字符串数组")
			}
		}
		if err := kernel.ValidateSkipDomains(values); err != nil {
			return fail("invalid_document", "client.sniff.skip_domain", classifySkipDomainError(err))
		}
	}
	return nil
}

type Client struct {
	TunDNS            *kernel.ClientDNSOptions `json:"tun_dns,omitempty"`
	IPv6              bool                     `json:"ipv6"`
	CloseOnSwitch     *bool                    `json:"close_on_switch,omitempty"`
	Sniff             *ClientSniff             `json:"sniff,omitempty"`
	Mode              string                   `json:"mode"`
	GlobalGroup       string                   `json:"global_group"`
	ProbeURL          string                   `json:"probe_url"`
	HTTPPort          int                      `json:"http_port"`
	SOCKSPort         int                      `json:"socks_port"`
	AllowLAN          bool                     `json:"allow_lan,omitempty"`
	MixedPort         int                      `json:"mixed_port,omitempty"`
	TUNExcludeCIDRs   []string                 `json:"tun_exclude_cidrs,omitempty"`
	ProbeTimeout      kernel.Duration          `json:"probe_timeout,omitempty"`
	ProbeRoundTimeout kernel.Duration          `json:"probe_round_timeout,omitempty"`
	UnifiedDelay      *bool                    `json:"unified_delay,omitempty"`
	ProbeConcurrency  int                      `json:"probe_concurrency,omitempty"`
}
type document struct {
	subscriptionIntervals map[string]int // accepted IDs and validated update intervals only
	advancedDNS           bool
	tunExcludeCIDRs       []netip.Prefix
	ruleRouting           *kernel.RoutingOptions // accepted rule-mode projection; never the editor draft
	text                  string
	format                DocumentFormat
	projection            []byte
	projectedText         string
	counts                documentCounts
	client                Client
	config                kernel.Config
}

func encodedJSONStringLen(s string) int {
	if len(s)*6+2 <= MaxFrame-2048-4096 {
		return len(s) + 2
	}
	encoded, _ := json.Marshal(s)
	return len(encoded)
}

func fastUniqueJSON(b []byte) (handled bool, err error) {
	return fastUniqueKeys(b, false)
}

func fastUniqueKeys(b []byte, fold bool) (handled bool, err error) {
	if !utf8.Valid(b) {
		return true, errors.New("UTF-8 required")
	}
	n := len(b)
	i := 0
	skipWS := func() {
		for i < n {
			c := b[i]
			if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
				i++
			} else {
				break
			}
		}
	}
	skipStringValue := func() bool {
		i++
		for i < n {
			c := b[i]
			if c == '"' {
				i++
				return true
			}
			if c < 0x20 {
				return false
			}
			if c == '\\' {
				i++
				if i >= n {
					return false
				}
				switch b[i] {
				case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
					i++
				case 'u':
					if i+4 >= n {
						return false
					}
					var cp uint16
					for k := 1; k <= 4; k++ {
						hc := b[i+k]
						cp <<= 4
						switch {
						case hc >= '0' && hc <= '9':
							cp |= uint16(hc - '0')
						case hc >= 'a' && hc <= 'f':
							cp |= uint16(hc - 'a' + 10)
						case hc >= 'A' && hc <= 'F':
							cp |= uint16(hc - 'A' + 10)
						default:
							return false
						}
					}
					if cp >= 0xD800 && cp <= 0xDFFF {
						return false
					}
					i += 5
				default:
					return false
				}
				continue
			}
			i++
		}
		return false
	}
	skipNumber := func() bool {
		if i < n && b[i] == '-' {
			i++
		}
		if i >= n {
			return false
		}
		if b[i] == '0' {
			i++
			if i < n && b[i] >= '0' && b[i] <= '9' {
				return false
			}
		} else if b[i] >= '1' && b[i] <= '9' {
			i++
			for i < n && b[i] >= '0' && b[i] <= '9' {
				i++
			}
		} else {
			return false
		}
		if i < n && b[i] == '.' {
			i++
			if i >= n || b[i] < '0' || b[i] > '9' {
				return false
			}
			for i < n && b[i] >= '0' && b[i] <= '9' {
				i++
			}
		}
		if i < n && (b[i] == 'e' || b[i] == 'E') {
			i++
			if i < n && (b[i] == '+' || b[i] == '-') {
				i++
			}
			if i >= n || b[i] < '0' || b[i] > '9' {
				return false
			}
			for i < n && b[i] >= '0' && b[i] <= '9' {
				i++
			}
		}
		return true
	}

	keyPool := make([][2]int, 0, 64)
	var scanVal func(depth int) (bool, error)
	scanVal = func(depth int) (bool, error) {
		if depth > 64 {
			return true, errors.New("nesting")
		}
		skipWS()
		if i >= n {
			return false, nil
		}
		switch b[i] {
		case '{':
			i++
			skipWS()
			if i < n && b[i] == '}' {
				i++
				return true, nil
			}
			frameBase := len(keyPool)
			defer func() { keyPool = keyPool[:frameBase] }()
			var seen map[string]struct{}
			for {
				skipWS()
				if i >= n || b[i] != '"' {
					return false, nil
				}
				i++
				ks := i
				for i < n {
					c := b[i]
					if c == '"' {
						break
					}
					// Lowercase ASCII keys need no folding. Route aliases and
					// escaped keys through the decoded-token path below.
					if c == '\\' || c < 0x20 || (fold && (c >= utf8.RuneSelf || c >= 'A' && c <= 'Z')) {
						return false, nil
					}
					i++
				}
				if i >= n {
					return false, nil
				}
				ke := i
				i++
				kBytes := b[ks:ke]
				if seen != nil {
					if _, dup := seen[string(kBytes)]; dup {
						return true, errors.New("duplicate key")
					}
					seen[string(kBytes)] = struct{}{}
				} else {
					curKeys := keyPool[frameBase:]
					for _, sp := range curKeys {
						if bytes.Equal(b[sp[0]:sp[1]], kBytes) {
							return true, errors.New("duplicate key")
						}
					}
					if len(curKeys) >= 16 {
						seen = make(map[string]struct{}, 32)
						for _, sp := range curKeys {
							seen[string(b[sp[0]:sp[1]])] = struct{}{}
						}
						seen[string(kBytes)] = struct{}{}
					} else {
						keyPool = append(keyPool, [2]int{ks, ke})
					}
				}
				skipWS()
				if i >= n || b[i] != ':' {
					return false, nil
				}
				i++
				if ok, e := scanVal(depth + 1); !ok || e != nil {
					return ok, e
				}
				skipWS()
				if i >= n {
					return false, nil
				}
				if b[i] == '}' {
					i++
					return true, nil
				}
				if b[i] != ',' {
					return false, nil
				}
				i++
			}
		case '[':
			i++
			skipWS()
			if i < n && b[i] == ']' {
				i++
				return true, nil
			}
			for {
				if ok, e := scanVal(depth + 1); !ok || e != nil {
					return ok, e
				}
				skipWS()
				if i >= n {
					return false, nil
				}
				if b[i] == ']' {
					i++
					return true, nil
				}
				if b[i] != ',' {
					return false, nil
				}
				i++
			}
		case '"':
			if !skipStringValue() {
				return false, nil
			}
			return true, nil
		case 't':
			if i+4 <= n && string(b[i:i+4]) == "true" {
				i += 4
				return true, nil
			}
			return false, nil
		case 'f':
			if i+5 <= n && string(b[i:i+5]) == "false" {
				i += 5
				return true, nil
			}
			return false, nil
		case 'n':
			if i+4 <= n && string(b[i:i+4]) == "null" {
				i += 4
				return true, nil
			}
			return false, nil
		default:
			if b[i] == '-' || (b[i] >= '0' && b[i] <= '9') {
				if !skipNumber() {
					return false, nil
				}
				return true, nil
			}
			return false, nil
		}
	}
	ok, err := scanVal(0)
	if err != nil {
		return true, err
	}
	if !ok {
		return false, nil
	}
	skipWS()
	if i != n {
		return true, errors.New("trailing JSON")
	}
	return true, nil
}

// Reject duplicate keys before UI and kernel decoders can disagree.
func uniqueJSON(b []byte) error {
	return uniqueJSONKeys(b, false)
}

func uniqueJSONKeys(b []byte, fold bool) error {
	if handled, err := fastUniqueKeys(b, fold); handled {
		return err
	}
	if !utf8.Valid(b) {
		return errors.New("UTF-8 required")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 64 {
			return errors.New("nesting")
		}
		tok, e := d.Token()
		if e != nil {
			return e
		}
		x, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch x {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := k.(string)
				if fold {
					// Same equivalence classes as encoding/json struct fields.
					s = strings.Map(func(r rune) rune {
						for next := unicode.SimpleFold(r); next > r; next = unicode.SimpleFold(r) {
							r = next
						}
						return unicode.SimpleFold(r)
					}, s)
				}
				if !ok || seen[s] {
					return errors.New("duplicate key")
				}
				seen[s] = true
				if e = value(depth + 1); e != nil {
					return e
				}
			}
		case '[':
			for d.More() {
				if e = value(depth + 1); e != nil {
					return e
				}
			}
		default:
			return errors.New("delimiter")
		}
		_, e = d.Token()
		return e
	}
	if e := value(0); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

// The omitted format retains the original Go JSON parser API. Host callers
// resolve their optional format against the currently accepted document.
func parseDocument(text, workspace string, formats ...DocumentFormat) (document, *Error) {
	format := FormatJSON
	if len(formats) != 0 {
		format = formats[0]
	}
	out := document{text: text, format: format}
	if !format.valid() {
		return out, fail("invalid_params", "params.format", "Expected json, yaml or yml")
	}
	encodedLen := encodedJSONStringLen(text)
	if encodedLen+len(workspace) > MaxFrame-2048 {
		return out, fail("document_too_large", "text", "Encoded document cannot fit a protocol response")
	}

	if len(text) > maxDocument {
		return out, fail("document_too_large", "text", "Document exceeds 8 MiB")
	}
	projection := []byte(text)
	if format != FormatJSON {
		var err error
		projection, err = yamlJSON(projection)
		if err != nil {
			return out, fail("invalid_document", "text", "Invalid, unsupported or ambiguous UTF-8 YAML")
		}
	} else if uniqueJSON(projection) != nil {
		return out, fail("invalid_document", "text", "Invalid or ambiguous UTF-8 JSON")
	}
	prevText := text
	var legacyErr error
	text, projection, legacyErr = normalizeLegacySmartSource(text, format, projection)
	if legacyErr != nil {
		if errors.Is(legacyErr, errLegacySmartSubscription) {
			return out, fail("legacy_smart_subscription_unsupported", "subscriptions", "含 Smart 的旧版订阅（Model<2）所有权升级可能回灌旧凭据，暂不支持；未创建备份，未修改配置或运行态")
		}
		return out, fail("invalid_document", "kernel.groups", "Invalid Smart or group declaration")
	}
	out.text = text
	out.projection = projection
	out.projectedText = text
	if text != prevText {
		encodedLen = encodedJSONStringLen(text)
	}
	if len(text) > maxDocument || encodedLen+len(workspace) > MaxFrame-2048 {
		return out, fail("document_too_large", "text", "Converted document exceeds source or protocol response limits")
	}
	var root struct {
		Schema        int             `json:"schema_version"`
		Client        json.RawMessage `json:"client"`
		Kernel        json.RawMessage `json:"kernel"`
		Subscriptions json.RawMessage `json:"subscriptions,omitempty"`
	}
	d := json.NewDecoder(bytes.NewReader(projection))
	d.DisallowUnknownFields()
	if d.Decode(&root) != nil || root.Schema != 1 {
		return out, fail("invalid_document", "schema_version", "Expected client schema_version 1")
	}
	owners, ownerErr := subscriptionsOf(map[string]json.RawMessage{"subscriptions": root.Subscriptions})
	if ownerErr != nil {
		return out, fail("invalid_document", "subscriptions", "Invalid full subscription ownership")
	}
	if len(owners) > 0 {
		out.subscriptionIntervals = make(map[string]int, len(owners))
		for _, owner := range owners {
			out.subscriptionIntervals[owner.ID] = owner.Interval
		}
	}
	cb := bytes.TrimSpace(root.Client)
	var clientFields map[string]json.RawMessage
	if len(cb) == 0 || cb[0] != '{' || json.Unmarshal(cb, &clientFields) != nil {
		return out, fail("invalid_document", "client", "Expected client object")
	}
	if runtime.GOOS == "windows" {
		var kernelFields map[string]json.RawMessage
		_ = json.Unmarshal(root.Kernel, &kernelFields)
		out.advancedDNS = advancedDNSFields(clientFields, kernelFields)
		if out.advancedDNS {
			safeClient := map[string]json.RawMessage{}
			for k, v := range clientFields {
				if k != "tun_dns" {
					safeClient[k] = v
				}
			}
			cb, _ = json.Marshal(safeClient)
		}
	}
	if json.Unmarshal(cb, &out.client) != nil {
		return out, fail("invalid_document", "client", "Expected client object")
	}
	if v, ok := clientFields["ipv6"]; ok && string(v) != "true" && string(v) != "false" {
		return out, fail("invalid_document", "client.ipv6", "IPv6 开关须为布尔值")
	}
	if v, ok := clientFields["close_on_switch"]; ok && string(v) != "true" && string(v) != "false" {
		return out, fail("invalid_document", "client.close_on_switch", "切换节点断开旧连接开关须为布尔值")
	}
	if v, ok := clientFields["allow_lan"]; ok {
		t := bytes.TrimSpace(v)
		if !bytes.Equal(t, []byte("true")) && !bytes.Equal(t, []byte("false")) {
			return out, fail("invalid_document", "client.allow_lan", "局域网共享开关须为布尔值")
		}
	}
	if v, ok := clientFields["mixed_port"]; ok {
		t := bytes.TrimSpace(v)
		var mp int
		if bytes.Equal(t, []byte("null")) || json.Unmarshal(t, &mp) != nil || bytes.ContainsAny(t, ".eE") {
			return out, fail("invalid_document", "client.mixed_port", "混合端口须为 0（禁用）或 1–65535 的整数")
		}
	}
	if rawExcl, ok := clientFields["tun_exclude_cidrs"]; ok {
		t := bytes.TrimSpace(rawExcl)
		if len(t) == 0 || t[0] != '[' {
			return out, fail("invalid_document", "client.tun_exclude_cidrs", "TUN 排除网段须为字符串数组")
		}
		var items []json.RawMessage
		if json.Unmarshal(t, &items) != nil {
			return out, fail("invalid_document", "client.tun_exclude_cidrs", "TUN 排除网段须为字符串数组")
		}
		values := make([]string, len(items))
		for i, item := range items {
			it := bytes.TrimSpace(item)
			if len(it) == 0 || it[0] != '"' || json.Unmarshal(it, &values[i]) != nil {
				return out, fail("invalid_document", "client.tun_exclude_cidrs", "TUN 排除网段须为字符串数组")
			}
		}
		prefixes, norm, err := tunplatform.NormalizeExcludeCIDRs(values)
		if err != nil {
			return out, fail("invalid_document", "client.tun_exclude_cidrs", classifyTUNExcludeCIDRError(err))
		}
		out.client.TUNExcludeCIDRs = norm
		out.tunExcludeCIDRs = prefixes
	}
	if e := validateTunDNS(cb); e != nil {
		return out, e
	}
	if e := validateSniff(cb); e != nil {
		return out, e
	}
	if e := validateProbeSettings(cb, &out.client); e != nil {
		return out, e
	}
	cl := out.client
	if cl.Mode != "rule" && cl.Mode != "global" && cl.Mode != "direct" {
		return out, fail("invalid_document", "client.mode", "代理模式须为 rule、global 或 direct")
	}
	if cl.HTTPPort < 1 || cl.HTTPPort > 65535 || cl.SOCKSPort < 1 || cl.SOCKSPort > 65535 || cl.HTTPPort == cl.SOCKSPort {
		return out, fail("invalid_document", "client", "HTTP 与 SOCKS 端口须为 1–65535 之间且互不相同")
	}
	if cl.MixedPort < 0 || cl.MixedPort > 65535 {
		return out, fail("invalid_document", "client.mixed_port", "混合端口须为 0（禁用）或 1–65535 的整数")
	}
	if cl.MixedPort > 0 && (cl.MixedPort == cl.HTTPPort || cl.MixedPort == cl.SOCKSPort) {
		return out, fail("invalid_document", "client.mixed_port", "混合端口不能与 HTTP 或 SOCKS 端口相同")
	}
	u, e := url.Parse(cl.ProbeURL)
	if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return out, fail("invalid_document", "client.probe_url", "测速地址须为完整的 HTTP 或 HTTPS 链接")
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(root.Kernel, &raw) != nil || raw == nil {
		return out, fail("invalid_document", "kernel", "Expected real Kat kernel object")
	}
	if runtime.GOOS == "windows" {
		out.advancedDNS = advancedDNSFields(clientFields, raw)
		// Retired inputs are kept in out.text only. They never execute, even when
		// latent/empty; the accepted enable/apply boundary requires explicit choice.
		if out.advancedDNS {
			sanitizeDNSProjection(raw)
			out.client.TunDNS = nil
		}
	}
	if format != FormatJSON && !out.advancedDNS {
		if e := preserveYAMLDNSPolicy(text, raw); e != nil {
			return out, fail("invalid_document", "kernel.dns.nameserver-policy", "DNS 分流策略格式无效")
		}
	}
	if b, ok := raw["inbounds"]; ok {
		var ins []json.RawMessage
		if json.Unmarshal(b, &ins) != nil || string(bytes.TrimSpace(b)) == "null" || len(ins) != 0 {
			return out, fail("unsupported_inbound", "kernel.inbounds", "客户端会自动管理本地入站，请省略 inbounds 或设为空数组 []")
		}
	}
	inbound := kernel.Inbound{Protocol: "socks5", Listen: listenAddress(cl.AllowLAN, cl.SOCKSPort), Name: "kat-client"}
	if cl.Sniff == nil {
		inbound.Sniff = &kernel.SniffOptions{Enabled: true, OverrideDestination: true}
	} else if cl.Sniff.Enabled {
		var timeout kernel.Duration
		if cl.Sniff.Timeout != "" {
			_ = timeout.UnmarshalJSON([]byte(strconv.Quote(cl.Sniff.Timeout)))
		} // validated by validateSniff
		inbound.Sniff = &kernel.SniffOptions{Enabled: true, OverrideDestination: cl.Sniff.OverrideDestination, TCPPorts: cl.Sniff.TCPPorts, UDPPorts: cl.Sniff.UDPPorts, Timeout: timeout, SkipDomain: cl.Sniff.SkipDomain}
	}
	raw["inbounds"], _ = json.Marshal([]kernel.Inbound{inbound})
	b, _ := json.Marshal(raw)
	c, e := kernel.DecodeConfig(b)
	if e != nil {
		path, msg := classifyKernelConfigError(e)
		return out, fail("invalid_kernel", path, msg)
	}
	out.counts = documentCounts{Nodes: len(c.Outbounds), Groups: len(c.Groups), Providers: len(owners)}
	if c.Routing != nil {
		out.counts.Rules = len(c.Routing.Rules)
	}
	// Strictly validate originals before the host-only projections. Never write
	// normalized Config, provider expansion, logs or modes back to user bytes.
	level := "info"
	if c.Log != nil && c.Log.Level != "" {
		level = c.Log.Level
	}
	c.Log = &kernel.LogOptions{Level: level}
	off := false
	if c.Stats == nil {
		c.Stats = &kernel.StatsOptions{}
	}
	c.Stats.File = filepath.Join(workspace, "runtime.stats.json")
	c.Stats.Persist = &off
	for _, p := range c.Providers {
		if p.Type == "file" {
			if st, e := userio.Stat(p.Path); e == nil && !st.Mode().IsRegular() {
				return out, fail("invalid_kernel", "kernel.providers", "File provider must reference a regular file")
			}
		}
	}
	for i := range c.Providers {
		// Legacy source has no pinned dependency probe URL. Supply the accepted
		// client default only in this runtime projection; never rewrite user bytes.
		if c.Providers[i].DependencyProbeURL == "" {
			c.Providers[i].DependencyProbeURL = cl.ProbeURL
		}
		if c.Providers[i].Type == "http" {
			c.Providers[i].Path = filepath.Join(workspace, "providers", c.Providers[i].Name+".cache")
		}
	}
	out.ruleRouting = c.Routing
	switch cl.Mode {
	case "global":
		found := false
		for _, g := range c.Groups {
			if g.Name == cl.GlobalGroup {
				found = true
			}
		}
		if !found {
			return out, fail("invalid_document", "client.global_group", "全局模式必须指定一个已存在的策略组")
		}
		c.Routing = &kernel.RoutingOptions{Final: cl.GlobalGroup}
	case "direct":
		c.Routing = &kernel.RoutingOptions{Final: "direct"}
	}
	if cl.Mode != "rule" || len(c.Providers) > 0 {
		b, e = json.Marshal(c)
		if e != nil {
			return out, fail("invalid_kernel", "kernel", "Cannot encode runtime")
		}
		c, e = kernel.DecodeConfig(b)
		if e != nil {
			return out, fail("invalid_kernel", "kernel", "Invalid runtime projection")
		}
	}
	detour := ""
	if out.ruleRouting != nil {
		detour = out.ruleRouting.Final
	}
	if cl.Mode == "global" {
		detour = cl.GlobalGroup
	}
	// Capture the original DNS settings before projecting the desktop's system
	// default. Hosts/rules/cache alone do not select a root upstream, and the
	// original cache value stays available to explicit per-domain upstreams.
	tunDNS := cl.TunDNS
	if out.advancedDNS {
		tunDNS = nil
	}
	c.SetClientDNSConfig(c.DNS, tunDNS, cl.Mode, detour)
	c.SetClientIPv6(cl.IPv6)
	c.SetClientUnifiedDelay(cl.UnifiedDelay == nil || *cl.UnifiedDelay)
	ownedGroups := map[string]bool{}
	customProbeURLGroups := map[string]string{}
	for _, s := range owners {
		if !subActive(s) {
			continue
		}
		for _, g := range s.Snapshot.Groups {
			name := rawName(g)
			ownedGroups[name] = true
			if patch, ok := s.Overlay.Groups[name]; ok {
				if pm := rawObject(patch["probe"]); pm["url"] != nil {
					var overridden string
					if json.Unmarshal(pm["url"], &overridden) == nil && overridden != "" {
						customProbeURLGroups[name] = overridden
					}
				}
			}
		}
	}
	for i := range c.Groups {
		g := &c.Groups[i]
		if ownedGroups[g.Name] && g.Probe != nil {
			probe := *g.Probe
			if probe.Interval == 0 {
				probe.Interval = outbound.Duration(300 * time.Second)
				if g.Type == "url-test" {
					probe.Interval = outbound.Duration(time.Minute)
				}
			}
			userProbe := customProbeURLGroups[g.Name] != "" && customProbeURLGroups[g.Name] == probe.URL
			probe.PublicDirectOnly = !userProbe
			if !userProbe && probe.URL == "https://www.gstatic.com/generate_204" && cl.ProbeURL != "" {
				probe.URL = cl.ProbeURL
				probe.PublicDirectOnly = false // this URL came from client settings
			}
			g.Probe = &probe
		}
	}
	// New source references can inherit built-ins or nested dynamic groups.
	// Check their effective local projection before accepting even a stopped
	// document; a reject leaf in an automatic group must never land on disk.
	for _, g := range c.Groups {
		if g.IncludeGroup != "" {
			if _, _, e := kernel.CheckProviders(c); e != nil {
				return out, fail("invalid_kernel", "kernel.groups", "Invalid source-group expansion or member configuration")
			}
			break
		}
	}
	out.config = c
	if root.Subscriptions != nil {
		if e := validateSubscriptionResources(c, owners...); e != nil {
			return out, e
		}
	}
	return out, nil
}
func privateRegular(path string) error {
	st, e := userio.Lstat(path)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() {
		return errors.New("not a private regular file")
	}
	if e := rejectReparse(path); e != nil {
		return e
	}
	return secureFile(path)
}
func readPrivate(path string, limit int64) ([]byte, error) {
	if e := privateRegular(path); e != nil {
		return nil, e
	}
	f, e := userio.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, errors.New("file read limit")
	}
	return b, nil
}
func atomicWrite(path string, b []byte, unchanged ...func() bool) error {
	return atomicWriteContext(context.Background(), path, b, unchanged...)
}
func atomicWriteContext(ctx context.Context, path string, b []byte, unchanged ...func() bool) error {
	if st, e := userio.Lstat(path); e == nil && (!st.Mode().IsRegular() || rejectReparse(path) != nil) {
		return errors.New("nonregular destination")
	} else if e != nil && !os.IsNotExist(e) {
		return e
	}
	f, e := userio.CreateTemp(filepath.Dir(path), ".kat-write-*")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer userio.Remove(tmp)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	// Recheck immediately before publication, including every Windows
	// retry. A failed rename has not committed; successful rename has.
	return replaceAtomicFile(ctx, tmp, path, unchanged)
}

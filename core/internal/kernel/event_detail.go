package kernel

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/procattr"
)

// Exactly one variant is allowed, bound to the parent event. No addresses,
// labels, error messages, process names or paths cross this boundary.
type EventDetail struct {
	Stream      *StreamEvidence      `json:"stream,omitempty"`
	Attribution *AttributionEvidence `json:"attribution,omitempty"`
	Switch      *SwitchEvidence      `json:"switch,omitempty"`
}

type StreamEvidence struct {
	Inbound   string  `json:"inbound"`
	Outbound  string  `json:"outbound"`
	Direction string  `json:"direction"`
	Operation string  `json:"io_operation"`
	Category  string  `json:"category"`
	Native    *uint32 `json:"native,omitempty"`
	Drain     bool    `json:"drain,omitempty"`
	SSIssue   string  `json:"-"` // legacy hosts reject additions inside details; sent by page sequence
	SSOrigin  string  `json:"-"`
}

func validSSIssue(out, direction, op, issue string) bool {
	return out == "shadowsocks" && direction == "download" && op == "read" && detailMember("first_send first_send_short_write obfs_header obfs_invalid obfs_limit obfs_incomplete obfs_transport response_read response_network response_truncated response_short_buffer response_no_progress", issue)
}

func validSSOrigin(issue, origin string) bool {
	return (origin == "current" || origin == "underlay") &&
		detailMember("obfs_invalid obfs_limit obfs_incomplete obfs_transport", issue)
}

type AttributionEvidence struct {
	Network string `json:"network"`
	Stage   string `json:"stage"`
	Method  string `json:"method"`
}

type SwitchEvidence struct {
	GroupID  uint64  `json:"group_id"`
	FromID   uint64  `json:"from_id,omitempty"`
	ToID     uint64  `json:"to_id"`
	Policy   string  `json:"policy"`
	Trigger  string  `json:"trigger"`
	BeforeMS *uint32 `json:"before_ms,omitempty"`
	AfterMS  *uint32 `json:"after_ms,omitempty"`
}

func detailMember(values, v string) bool { return slices.Contains(strings.Fields(values), v) }

func (d *EventDetail) ValidFor(event, code string) bool {
	if d == nil {
		return true
	}
	s, a, g := d.Stream, d.Attribution, d.Switch
	switch {
	case event == "failure" && code == "stream_io" && s != nil && a == nil && g == nil:
		return (s.SSIssue == "" || validSSIssue(s.Outbound, s.Direction, s.Operation, s.SSIssue)) &&
			(s.SSOrigin == "" || validSSOrigin(s.SSIssue, s.SSOrigin)) &&
			detailMember("http socks5 shadowsocks anytls trojan tun unknown", s.Inbound) &&
			detailMember("direct socks5 shadowsocks anytls trojan http unknown", s.Outbound) &&
			detailMember("upload download response unknown", s.Direction) &&
			detailMember("read write close unknown", s.Operation) && s.Category != "ok" && detailMember(outbound.DiagnosticCategories, s.Category)
	case event == "process_rule_skipped" && code == "" && a != nil && s == nil && g == nil:
		return detailMember("tcp udp unknown", a.Network) && detailMember(procattr.DiagnosticStages, a.Stage) && detailMember(procattr.DiagnosticMethods, a.Method)
	case event == "group_switch" && code == "" && g != nil && s == nil && a == nil:
		return g.GroupID > 0 && g.GroupID <= maxSwitchID && g.ToID > 0 && g.ToID <= maxSwitchID && g.FromID <= maxSwitchID &&
			(g.FromID != 0 || g.BeforeMS == nil) && detailMember("select url-test fallback smart load-balance", g.Policy) &&
			detailMember("manual initial probe passive failover reselect fixed unknown", g.Trigger)
	}
	return false
}

// A process-local random key prevents matching a public dictionary of common
// node names or tracking an identifier across restarts. Hash the whole name
// before eventToken truncates it. Zero denotes no previous selection.
var switchKey = sync.OnceValue(func() []byte { b := make([]byte, 32); rand.Read(b); return b })

const maxSwitchID = 1<<48 - 1

func anonymousSwitchID(namespace, name string) string {
	if name == "" {
		return "0"
	}
	mac := hmac.New(sha256.New, switchKey())
	mac.Write([]byte(namespace + "\x00" + name))
	return strconv.FormatUint(binary.BigEndian.Uint64(mac.Sum(nil))%maxSwitchID+1, 10)
}
func privateSwitchFields(fields []string) []string {
	out := make([]string, 0, len(fields))
	for i := 0; i+1 < len(fields); i += 2 {
		k, v := fields[i], fields[i+1]
		switch k {
		case "group":
			out = append(out, "group_id", anonymousSwitchID("group", v))
		case "from", "to":
			out = append(out, k+"_id", anonymousSwitchID("member", v))
		case "policy", "trigger", "before_ms", "after_ms":
			out = append(out, k, v)
		}
	}
	return out
}

// Legacy events without detail stay readable. Only explicitly allowed facts
// are projected; do not keep this scratch map in the ring.
func addEventDetail(e *ClientLogEvent, fields string) {
	m := make(map[string]string)
	for _, pair := range strings.Fields(fields) {
		k, v, ok := strings.Cut(pair, "=")
		if _, dup := m[k]; !ok || dup {
			return
		}
		m[k] = v
	}
	valid := true
	number := func(key string, bits int) uint64 {
		n, err := strconv.ParseUint(m[key], 10, bits)
		if err != nil {
			valid = false
		}
		return n
	}
	optional := func(key string) *uint32 {
		if _, ok := m[key]; !ok {
			return nil
		}
		n := uint32(number(key, 32))
		return &n
	}
	var d EventDetail
	switch e.Event {
	case "failure":
		if e.Code != "stream_io" {
			return
		}
		d.Stream = &StreamEvidence{Inbound: m["in_kind"], Outbound: m["out_kind"], Direction: m["direction"], Operation: m["io_op"], Category: m["category"], Native: optional("native"), Drain: m["drain"] == "true", SSIssue: m["ss_issue"], SSOrigin: m["ss_origin"]}
	case "group_switch":
		d.Switch = &SwitchEvidence{GroupID: number("group_id", 48), FromID: number("from_id", 48), ToID: number("to_id", 48), Policy: m["policy"], Trigger: m["trigger"], BeforeMS: optional("before_ms"), AfterMS: optional("after_ms")}
	default:
		return
	}
	if n, err := strconv.ParseUint(m["suppressed"], 10, 53); err == nil {
		e.Suppressed = n
	}
	if valid && d.ValidFor(e.Event, e.Code) {
		e.Detail = &d
	}
}

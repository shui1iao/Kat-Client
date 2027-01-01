package clientcore

import (
	"encoding/json"
	"fmt"
	"github.com/shui1iao/Kat/internal/kernel"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ConnectionEntry struct {
	Seq uint64 `json:"seq"`
	kernel.ConnectionEvent
}
type ConnectionLogsReply struct {
	Instance uint64            `json:"instance"`
	Entries  []ConnectionEntry `json:"entries"`
	NextSeq  uint64            `json:"next_seq"`
	Dropped  uint64            `json:"dropped"`
}
type connectionRing struct {
	mu           sync.Mutex
	entries      [logCapacity]ConnectionEntry
	seq, dropped uint64
	size         int
}

func (r *connectionRing) record(e kernel.ConnectionEvent) {
	rememberObservedProcess(e.ProcessName, e.ProcessPath)
	if e.DestHost != "" {
		rememberObservedIPHost(e.DestIP, e.DestHost)
	} else if e.Host != "" {
		rememberObservedIPHost(e.DestIP, e.Host)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seq == maxLogSeq {
		return
	}
	r.seq++
	e.DestIPs = append([]string{}, e.DestIPs...)
	e.Chain = append([]string{}, e.Chain...)
	e.DNSMs = cloneInt64Ptr(e.DNSMs)
	e.DialMs = cloneInt64Ptr(e.DialMs)
	e.HandshakeMs = cloneInt64Ptr(e.HandshakeMs)
	r.entries[(r.seq-1)%logCapacity] = ConnectionEntry{r.seq, e}
	if r.size < logCapacity {
		r.size++
	} else {
		r.dropped++
	}
}
func (r *connectionRing) read(after uint64, limit int) ConnectionLogsReply {
	r.mu.Lock()
	defer r.mu.Unlock()
	if after > r.seq {
		after = 0
	}
	out := ConnectionLogsReply{Instance: logInstance, Entries: []ConnectionEntry{}, NextSeq: after, Dropped: r.dropped}
	if after >= r.seq {
		return out
	}
	first := r.seq - uint64(r.size) + 1
	if after >= first {
		first = after + 1
	}
	for seq := first; seq <= r.seq && len(out.Entries) < limit; seq++ {
		e := r.entries[(seq-1)%logCapacity]
		e.DestIPs = append([]string{}, e.DestIPs...)
		e.Chain = append([]string{}, e.Chain...)
		e.DNSMs = cloneInt64Ptr(e.DNSMs)
		e.DialMs = cloneInt64Ptr(e.DialMs)
		e.HandshakeMs = cloneInt64Ptr(e.HandshakeMs)
		out.Entries = append(out.Entries, e)
		out.NextSeq = seq
	}
	return out
}
func (h *Host) getConnectionLogs(raw json.RawMessage) (any, *Error) {
	var p struct {
		Instance uint64          `json:"instance,omitempty"`
		After    json.RawMessage `json:"after"`
		Limit    json.RawMessage `json:"limit"`
	}
	if e := decodeParams(raw, &p); e != nil {
		return nil, e
	}
	var after uint64
	limit := 200
	if p.After != nil && (string(p.After) == "null" || json.Unmarshal(p.After, &after) != nil || after > maxLogSeq) {
		return nil, fail("invalid_params", "params.after", "Expected nonnegative safe integer")
	}
	if e := boundedLimit(p.Limit, &limit, "params.limit"); e != nil {
		return nil, e
	}
	if p.Instance != 0 && p.Instance != logInstance {
		after = 0
	}
	return h.connectionLogs.read(after, limit), nil
}
func boundedLimit(raw json.RawMessage, limit *int, path string) *Error {
	if raw != nil && (string(raw) == "null" || json.Unmarshal(raw, limit) != nil || *limit < 1 || *limit > 500) {
		return fail("invalid_params", path, "Expected integer in 1..500")
	}
	return nil
}
func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func lanSubnetTarget(target string) string {
	if strings.Contains(target, "/16:") {
		return target
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || port == "" {
		return ""
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() {
		return ""
	}
	b := ip.As4()
	a0, a1 := b[0], b[1]
	if a0 == 10 || (a0 == 172 && a1 >= 16 && a1 <= 31) || (a0 == 192 && a1 == 168) || (a0 == 100 && a1 >= 64 && a1 <= 127) || (a0 == 169 && a1 == 254) {
		return fmt.Sprintf("%d.%d.0.0/16:%s", a0, a1, port)
	}
	return ""
}

// Keep separate fields: rules, paths and node names may themselves contain '|'.
type connectionKey struct {
	network, host, target, rule, chain, process string
}

type connectionSlot struct {
	row     int
	unnamed bool
}

type connectionIndex map[connectionKey]connectionSlot

// The empty process key always points to the first row for a base key. An
// unnamed first row is promoted once; subsequent unnamed rows still match
// that row, never a later process. Missing targets are not groupable.
func (idx connectionIndex) locate(c kernel.ConnInfo, next int) int {
	key := connectionKey{network: c.Network, host: c.DestHost, target: c.Target, rule: c.Rule}
	if key.host == "" {
		key.host = c.Host
	}
	if key.host == "" {
		if key.target == "" {
			return next
		}
		if sub := lanSubnetTarget(key.target); sub != "" {
			key.target = sub
		}
	}
	var encoded []byte
	for _, part := range c.Chain {
		encoded = strconv.AppendInt(encoded, int64(len(part)), 10)
		encoded = append(encoded, ':')
		encoded = append(encoded, part...)
	}
	key.chain = string(encoded)
	first, exists := idx[key]
	if !exists {
		first = connectionSlot{row: next, unnamed: c.ProcessName == ""}
		idx[key] = first
	} else if c.ProcessName != "" && first.unnamed {
		first.unnamed = false
		idx[key] = first
		key.process = c.ProcessName
		idx[key] = first
		return first.row
	}
	if c.ProcessName == "" {
		return first.row
	}
	key.process = c.ProcessName
	if slot, ok := idx[key]; ok {
		return slot.row
	}
	idx[key] = connectionSlot{row: next}
	return next
}

func normalizeConnSlices(c *kernel.ConnInfo) {
	if c.Chain == nil {
		c.Chain = []string{}
	}
	if c.DestIPs == nil {
		c.DestIPs = []string{}
	}
}

func addConnection(dst *kernel.ConnInfo, c kernel.ConnInfo) {
	if dst.Target != c.Target {
		if sub := lanSubnetTarget(c.Target); sub != "" {
			dst.Target = sub
		}
	}
	dst.Up += c.Up
	dst.Down += c.Down
	if dst.ProcessName == "" && c.ProcessName != "" {
		dst.ProcessName = c.ProcessName
		dst.ProcessPath = c.ProcessPath
		dst.ProcessStatus = c.ProcessStatus
	}
}

type activeConnection struct {
	kernel.ConnInfo
	MemberIDs []uint64 `json:"member_ids"`
}

func mergeActiveConns(in []kernel.ConnInfo) []activeConnection {
	out := make([]activeConnection, 0, len(in))
	idx := make(connectionIndex, len(in))
	for _, c := range in {
		i := idx.locate(c, len(out))
		if i == len(out) {
			normalizeConnSlices(&c)
			out = append(out, activeConnection{ConnInfo: c, MemberIDs: []uint64{c.ID}})
			continue
		}
		dst := &out[i]
		addConnection(&dst.ConnInfo, c)
		dst.MemberIDs = append(dst.MemberIDs, c.ID)
		if c.DurationMS > dst.DurationMS {
			dst.DurationMS = c.DurationMS
			dst.Start = c.Start
		}
	}
	return out
}
func mergeClosedConns(in []kernel.ClosedConn) []kernel.ClosedConn {
	out := make([]kernel.ClosedConn, 0, len(in))
	idx := make(connectionIndex, len(in))
	for _, c := range in {
		i := idx.locate(c.ConnInfo, len(out))
		if i == len(out) {
			normalizeConnSlices(&c.ConnInfo)
			out = append(out, c)
			continue
		}
		dst := &out[i]
		addConnection(&dst.ConnInfo, c.ConnInfo)
		// A grouped row shows one wall-clock interval, not the sum of
		// overlapping lifetimes. Use the same clock as the displayed times.
		if c.Start.UTC().Before(dst.Start.UTC()) {
			dst.Start = c.Start
		}
		if c.End.UTC().After(dst.End.UTC()) {
			dst.End = c.End
		}
		dst.DurationMS = max(0, dst.End.UTC().Sub(dst.Start.UTC()).Milliseconds())
	}
	return out
}

func observeConnection(c kernel.ConnInfo) {
	rememberObservedProcess(c.ProcessName, c.ProcessPath)
	if c.DestHost != "" {
		rememberObservedIPHost(c.DestIP, c.DestHost)
	} else if c.Host != "" {
		rememberObservedIPHost(c.DestIP, c.Host)
	}
}

func (h *Host) listConnections(raw json.RawMessage) (any, *Error) {
	var p struct {
		Limit json.RawMessage `json:"closed_limit"`
	}
	if e := decodeParams(raw, &p); e != nil {
		return nil, e
	}
	limit := 200
	if e := boundedLimit(p.Limit, &limit, "params.closed_limit"); e != nil {
		return nil, e
	}
	h.mu.Lock()
	instance := h.connectionInstance
	var active []kernel.ConnInfo
	var closed []kernel.ClosedConn
	var total any
	if h.server != nil {
		active, closed = h.server.ClientConnections(limit)
		total = h.server.TotalConnections()
	}
	sampledAt := time.Now().UnixMilli()
	h.mu.Unlock()
	// ClientConnections detached both lists. Neither aggregation nor the
	// observation caches need to block lifecycle or traffic sampling.
	for _, c := range active {
		observeConnection(c)
	}
	for _, c := range closed {
		observeConnection(c.ConnInfo)
	}
	return map[string]any{"connection_instance": instance, "sampled_at": sampledAt, "active": mergeActiveConns(active), "closed": mergeClosedConns(closed), "total": total}, nil
}

func (h *Host) closeConnections(raw json.RawMessage) (any, *Error) {
	var p struct {
		IDs      []uint64 `json:"ids"`
		Instance string   `json:"connection_instance"`
	}
	if e := decodeParams(raw, &p); e != nil {
		return nil, e
	}
	if p.IDs == nil || len(p.IDs) > MaxFrame/2 {
		return nil, fail("invalid_params", "params.ids", "Connection id list exceeds frame budget")
	}
	for _, id := range p.IDs {
		if id == 0 || id > maxLogSeq {
			return nil, fail("invalid_params", "params.ids", "Expected positive safe ids")
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	if h.server != nil {
		if p.Instance == "" {
			return nil, fail("invalid_params", "params.connection_instance", "Expected captured connection instance")
		}
		if p.Instance == h.connectionInstance {
			n = h.server.ClientCloseConnections(p.IDs)
		}
	}
	return map[string]int{"closed": n}, nil
}

package route

import (
	"context"
	"crypto/x509"
	"errors"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

// Metadata describes one connection or datagram destination.
type Metadata struct {
	Network string     // tcp | udp
	Host    string     // lower-case domain name, or "" when IP is set
	IP      netip.Addr // valid when the destination is an IP literal
	Port    uint16
	Source  netip.Addr // client address

	// Optional connection attributes (0.7.0): client source port, the
	// inbound that accepted the connection and the sniffing result.
	SrcPort   uint16
	InPort    uint16
	InName    string
	InType    string
	Protocol  string // sniffed: tls | http | quic
	SniffHost string // sniffed domain; used for domain rules when IP is set
	// Internal trusted attribution; never accepted from proxy request headers.
	// Windows desktop only: unresolved process metadata skips an undecidable top-level rule.
	SkipUnavailableProcess bool
	ProcessSkipped         func(ProcessUnavailableError)
	ProcessName            string
	ProcessStatus          string                              // known | unknown | ambiguous | unsupported | denied | changed | closed
	ProcessCause           func() (cause string, win32 uint32) // same lookup result only; no proxy input
	ProcessLookup          func() (name, status string)        // lazy internal provider; never decoded from proxy data
}

// Kind is the routing outcome class.
type Kind uint8

const (
	Direct Kind = iota
	Reject
	Proxy
)

func (k Kind) String() string {
	switch k {
	case Direct:
		return "direct"
	case Reject:
		return "reject"
	case Proxy:
		return "proxy"
	}
	return "unknown"
}

// Decision is the result of Decide.
type Decision struct {
	Kind       Kind
	Outbound   string       // Kind==Proxy: outbound or group name; the original Host is handed to it
	Candidates []netip.Addr // Kind==Direct: allowed IPs in resolver order; an IP target is itself
	// DirectLeafCandidates is set only for TCP groups/proxies chosen after
	// DNS. Only a direct member may consume these; proxies keep the host.
	DirectLeafCandidates []netip.Addr
	// Rule identifies the deciding rule for statistics: the 1-based index into
	// Options.Rules, 0 for final, -1 for a built-in refusal (zone/empty target).
	Rule int
}

// Resolver resolves a domain name for IP rules and direct dialing.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// DialFunc is the DialContext used for downloads through a via outbound.
type DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

const maxCandidates = 16

// Entry limits (variables only so tests can exercise them cheaply).
var (
	setEntryLimit   = maxSetEntries
	totalEntryLimit = maxTotalEntries
)

type verdict struct {
	kind Kind
	out  string
	rule int // 1-based rule index, 0 = final
}

type compiledRule struct {
	c *cond
	v verdict
}

type ruleSet struct {
	src  *source
	data atomic.Pointer[setData]
	view *setView // shared by all sets of one engine
}

// setView publishes all rule sets of an engine as one version. A decision
// that waits for DNS must not combine an old set with a newer one: no complete
// version of the rules may agree with such a mix.
type setView struct {
	mu   sync.Mutex
	last atomic.Pointer[map[*ruleSet]*setData]
}

func (rs *ruleSet) publish(d *setData) {
	if rs.view == nil {
		rs.data.Store(d)
		return
	}
	rs.view.mu.Lock()
	defer rs.view.mu.Unlock()
	rs.data.Store(d)
	old := rs.view.last.Load()
	if old == nil {
		return // still under construction
	}
	next := maps.Clone(*old)
	next[rs] = d
	rs.view.last.Store(&next)
}

type geoSource struct {
	src *source
	db  atomic.Pointer[geoDB]
}

// MemoryStats summarizes how many loaded routing sources (rule sets, GeoIP,
// ASN, geosite) are backed by zero-heap KIDX0003 read-only mmap vs Go heap.
type MemoryStats struct {
	MmapSets uint64
	HeapSets uint64
}

// MemoryStats returns the current mmap vs Go-heap counts for loaded resources.
func (e *Engine) MemoryStats() MemoryStats {
	var st MemoryStats
	if e == nil {
		return st
	}
	for _, rs := range e.sets {
		if d := rs.data.Load(); d != nil && d.entries > 0 {
			if d.mmapBacked {
				st.MmapSets++
			} else {
				st.HeapSets++
			}
		}
	}
	if e.geo != nil {
		if db := e.geo.db.Load(); db != nil {
			if db.mmapBacked {
				st.MmapSets++
			} else {
				st.HeapSets++
			}
		}
	}
	if e.asn != nil {
		if db := e.asn.db.Load(); db != nil {
			if db.mmapBacked {
				st.MmapSets++
			} else {
				st.HeapSets++
			}
		}
	}
	if e.site != nil {
		if db := e.site.db.Load(); db != nil {
			if db.mmapBacked {
				st.MmapSets++
			} else {
				st.HeapSets++
			}
		}
	}
	return st
}

// Engine evaluates rules. Decide is safe for concurrent use, including while
// rule sets and the GeoIP database are being replaced in the background.
type Engine struct {
	rules   []compiledRule
	final   verdict
	sets    []*ruleSet
	geo     *geoSource  // nil when no geoip block
	asn     *asnSource  // nil when no asn block
	site    *siteSource // nil when no geosite block
	sources []*source
	dial    func(via string) (DialFunc, error)
	events  outbound.EventSink

	mu               sync.Mutex    // serializes data replacement (total entry accounting, file writes)
	resourceRevision atomic.Uint64 // zero at construction; odd during a live data swap

	life    sync.Mutex
	started bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	// Unexported test hooks.
	rootCAs      *x509.CertPool // nil = system roots
	backoffBase  time.Duration
	fetchTimeout time.Duration
	now          func() time.Time
}

func toVerdict(action, out string) verdict {
	switch {
	case action == "direct" || out == "direct":
		return verdict{kind: Direct}
	case action == "reject" || out == "reject":
		return verdict{kind: Reject}
	}
	return verdict{kind: Proxy, out: out}
}

// NewEngine validates o (on a copy), loads existing local rule-set, GeoIP,
// geosite and ASN files and never blocks on downloads. A missing or invalid
// local file starts that source empty and emits a *_update_failed event. dial
// maps a via name to the DialContext used for downloads; it is required when
// any url is set.
func NewEngine(o Options, dial func(via string) (func(ctx context.Context, network, addr string) (net.Conn, error), error), events outbound.EventSink) (*Engine, error) {
	return NewResourceEngine(o, dial, events, nil, "", "")
}

// NewResourceEngine differs only for a resource maintenance transaction: all
// non-target sources inherit their current parsed values without reading disk.
func NewResourceEngine(o Options, dial func(via string) (func(ctx context.Context, network, addr string) (net.Conn, error), error), events outbound.EventSink, previous *Engine, kind, name string) (*Engine, error) {
	o.Rules = append([]Rule(nil), o.Rules...)
	for i := range o.Rules {
		o.Rules[i] = cloneRule(o.Rules[i])
	}
	o.RuleSets = append([]RuleSetOptions(nil), o.RuleSets...)
	for _, p := range []**GeoIPOptions{&o.GeoIP, &o.Geosite, &o.ASN} {
		if *p != nil {
			g := **p
			*p = &g
		}
	}
	if e := o.Validate(); e != nil {
		return nil, e
	}
	e := &Engine{
		dial:         dial,
		events:       events,
		final:        toVerdict("", o.Final),
		backoffBase:  time.Minute,
		fetchTimeout: 60 * time.Second,
		now:          time.Now,
	}
	env := parseEnv{geoip: o.GeoIP != nil, asn: o.ASN != nil, geosite: o.Geosite != nil}
	byName := map[string]*ruleSet{}
	view := &setView{}
	for _, so := range o.RuleSets {
		if so.URL != "" && dial == nil {
			return nil, errf("rule set %q: url requires a dial function", so.Name)
		}
		rs := &ruleSet{view: view}
		format, behavior := so.Format, so.Behavior
		rs.src = &source{
			kind: "rule_set", name: so.Name, path: so.Path, url: so.URL, via: so.Via,
			format: format, behavior: behavior,
			maxBytes: so.MaxBytes, interval: so.Interval.Value(),
			stamp: "rule_set|" + format + "|" + behavior + "|" + env.String(),
			parse: func(b []byte) (any, error) {
				d, err := parseRuleSetAs(format, behavior, b, setEntryLimit, env)
				if err == nil {
					d.content = snapshotRuleSet(format, b)
				}
				return d, err
			},
			refresh: func(v any) error {
				// A source that suddenly answers with nothing is broken far more
				// often than intended, and its reject rules would silently end.
				if v.(*setData).entries > 0 {
					return nil
				}
				if d := rs.data.Load(); rs.src.prior > 0 || d != nil && d.entries > 0 {
					return errEmptySet
				}
				return nil
			},
			check: func(v any) error {
				n := v.(*setData).entries
				for _, other := range e.sets {
					if other != rs {
						if d := other.data.Load(); d != nil {
							n += d.entries
						}
					}
				}
				if n > totalEntryLimit {
					return errLimit
				}
				return nil
			},
			swap: func(v any) {
				d := v.(*setData)
				rs.publish(d)
				e.events.Emit("rule_set_loaded", "name", so.Name, "entries", itoa(d.entries), "skipped", itoa(d.skipped))
			},
		}
		rs.data.Store(&setData{mono: true})
		e.sets = append(e.sets, rs)
		e.sources = append(e.sources, rs.src)
		byName[so.Name] = rs
	}
	if g := o.GeoIP; g != nil {
		if g.URL != "" && dial == nil {
			return nil, errf("geoip: url requires a dial function")
		}
		gs := &geoSource{}
		gs.src = &source{
			kind: "geoip", path: g.Path, url: g.URL, via: g.Via, maxBytes: g.MaxBytes, interval: g.Interval.Value(),
			stamp: "geoip",
			parse: func(b []byte) (any, error) { return parseGeoIP(b) },
			check: func(any) error { return nil },
			swap: func(v any) {
				gs.db.Store(v.(*geoDB))
				e.events.Emit("geoip_loaded")
			},
		}
		e.geo = gs
		e.sources = append(e.sources, gs.src)
	}
	if g := o.ASN; g != nil {
		if g.URL != "" && dial == nil {
			return nil, errf("asn: url requires a dial function")
		}
		as := &asnSource{}
		as.src = &source{
			kind: "asn", path: g.Path, url: g.URL, via: g.Via, maxBytes: g.MaxBytes, interval: g.Interval.Value(),
			stamp: "asn",
			parse: func(b []byte) (any, error) { return parseASNDB(b) },
			check: func(any) error { return nil },
			swap: func(v any) {
				as.db.Store(v.(*asnDB))
				e.events.Emit("asn_loaded")
			},
		}
		e.asn = as
		e.sources = append(e.sources, as.src)
	}
	if g := o.Geosite; g != nil {
		if g.URL != "" && dial == nil {
			return nil, errf("geosite: url requires a dial function")
		}
		refs := geositeRefs(o.Rules)
		sort.Strings(refs)
		pruneGeosite := len(o.RuleSets) == 0
		gsStamp := "geosite|" + strings.Join(refs, ",")
		if pruneGeosite {
			gsStamp = "geosite-pruned|" + strings.Join(refs, ",")
		}
		ss := &siteSource{}
		ss.src = &source{
			kind: "geosite", path: g.Path, url: g.URL, via: g.Via, maxBytes: g.MaxBytes, interval: g.Interval.Value(),
			stamp: gsStamp,
			parse: func(b []byte) (any, error) {
				if pruneGeosite {
					return parseGeositeDBForRefs(b, refs)
				}
				db, err := parseGeositeDB(b)
				if err != nil {
					return nil, err
				}
				for _, r := range refs {
					_ = db.matcher(r)
				}
				return db, nil
			},
			check: func(any) error { return nil },
			swap: func(v any) {
				db := v.(*siteDB)
				// Compile the categories the rules use now, outside Decide.
				missing := 0
				for _, r := range refs {
					if m := db.matcher(r); m == nil || m.missing {
						missing++
						e.events.Emit("geosite_category_missing", "category", r)
					}
				}
				ss.db.Store(db)
				e.events.Emit("geosite_loaded", "categories", itoa(db.categories), "missing", itoa(missing))
			},
		}
		e.site = ss
		e.sources = append(e.sources, ss.src)
	}
	for i := range o.Rules {
		r := &o.Rules[i]
		c := compiledRule{c: compileRule(r, byName), v: toVerdict(r.Action, r.Outbound)}
		c.v.rule = i + 1
		e.rules = append(e.rules, c)
	}
	if previous != nil && kind == "rule_set" {
		for _, rs := range e.sets {
			if rs.src.name == name {
				rs.src.prior = previous.setEntries(name)
			}
		}
	}
	e.loadSources(previous, kind, name)
	// Nobody decides with this engine yet: publish the loaded sets once.
	loaded := make(map[*ruleSet]*setData, len(e.sets))
	for _, rs := range e.sets {
		loaded[rs] = rs.data.Load()
	}
	view.last.Store(&loaded)
	if previous != nil {
		// Verify inheritance succeeded for all non-target sources; NewResourceEngine
		// fails closed when any non-target source could not inherit.
		for _, s := range e.sources {
			n := s.name
			if n == "" {
				n = s.kind
			}
			if s.kind != kind || n != name {
				s.metaMu.Lock()
				bad := s.inheritErr
				s.metaMu.Unlock()
				if bad != nil {
					return nil, bad
				}
			}
		}
		// The refreshed target obeys the same rule as an in-place refresh.
		if kind == "rule_set" {
			if previous.setEntries(name) > 0 && e.setEntries(name) == 0 {
				return nil, errEmptySet
			}
		}
	}
	return e, nil
}

func (e *Engine) setEntries(name string) int {
	for _, rs := range e.sets {
		if rs.src != nil && rs.src.name == name {
			if d := rs.data.Load(); d != nil {
				return d.entries
			}
		}
	}
	return 0
}

// ---- Decide ----

func (e *Engine) country(x *ipInfo) string {
	if !x.geoDone {
		x.geoDone = true
		if e.geo != nil {
			if db := e.geo.db.Load(); db != nil {
				x.geo = db.country(x.ip)
			}
		}
	}
	return x.geo
}

func (e *Engine) geoMatch(code string, x *ipInfo) bool {
	if code == geoPrivate {
		return isPrivate(x.ip)
	}
	return e.country(x) == code
}

// geoUsable reports whether a geoip condition can possibly match now.
func (e *Engine) geoUsable(code string) bool {
	return code == geoPrivate || e.geo != nil && e.geo.db.Load() != nil
}

type query struct {
	host                       string
	port                       uint16
	network                    string
	src                        netip.Addr
	srcPort                    uint16
	readSrcPort                bool
	inPort                     uint16
	inName                     string
	inType                     string
	protocol                   string
	srcMemo                    *ipInfo
	processName, processStatus string
	processErr                 error
	processLookup              func() (string, string)
	processCause               func() (string, uint32)
	cause                      string
	win32                      uint32
	processElapsed             uint64
	processLoaded              bool
	skipUnavailableProcess     bool
	processSkipped             func(ProcessUnavailableError)
	skippedFirst64             uint64
	skipped                    map[int]bool
	sets                       *map[*ruleSet]*setData
}

// A refresh can happen during DNS or process lookup. The first set used fixes
// the version of all of them for this decision; never hold a lock across I/O.
func (q *query) set(rs *ruleSet) *setData {
	if q.sets == nil && rs.view != nil {
		q.sets = rs.view.last.Load()
	}
	if q.sets != nil {
		if d, ok := (*q.sets)[rs]; ok {
			return d
		}
	}
	return rs.data.Load()
}

func (q *query) srcInfo() *ipInfo {
	if q.srcMemo == nil {
		q.srcMemo = &ipInfo{ip: q.src}
	}
	return q.srcMemo
}

// eval is ordered first match from rule index start; x == nil means no IP is
// available (IP conditions do not match).
func (e *Engine) eval(q *query, start int, x *ipInfo) verdict {
	for i := start; i < len(e.rules); i++ {
		r := &e.rules[i]
		v := e.processTri(r.c, q, x, false)
		if v == triUnknown && q.loadProcess() {
			v = e.processTri(r.c, q, x, false)
		}
		switch v {
		case triTrue:
			return r.v
		case triUnknown:
			if q.skipProcess(i + 1) {
				continue
			}
			q.processErr = &ProcessUnavailableError{Rule: i + 1, Status: safeProcessStatus(q.processStatus), Cause: q.cause, Win32: q.win32}
			return verdict{kind: Reject, rule: i + 1}
		}
	}
	return e.final
}

// preDNS evaluates a domain target until the first rule that needs an IP.
// It returns the verdict and -1, or the index of that rule. A rule that needs
// an IP is still decided by its domain part when that cannot be undone by the
// IP (monotone), as for a rule set holding both domains and CIDRs.
func (e *Engine) preDNS(q *query) (verdict, int) {
	for i := range e.rules {
		v := e.tri(e.rules[i].c, q)
		if v == triUnknown && !e.needsIP(e.rules[i].c, q) && q.loadProcess() {
			v = e.tri(e.rules[i].c, q)
		}
		switch v {
		case triTrue:
			return e.rules[i].v, -1
		case triUnknown:
			if !e.needsIP(e.rules[i].c, q) {
				if q.skipProcess(i + 1) {
					continue
				}
				q.processErr = &ProcessUnavailableError{Rule: i + 1, Status: safeProcessStatus(q.processStatus), Cause: q.cause, Win32: q.win32}
			}
			return verdict{}, i
		}
	}
	return e.final, -1
}

func (e *Engine) lookup(ctx context.Context, resolve Resolver, host string) ([]netip.Addr, error) {
	if resolve == nil {
		return nil, errNoResolve
	}
	ips, err := resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) > maxCandidates {
		ips = ips[:maxCandidates]
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if !ip.IsValid() || ip.Zone() != "" {
			continue
		}
		out = append(out, ip.Unmap())
	}
	if len(out) == 0 {
		return nil, ErrNoAddress
	}
	return out, nil
}

func dedupe(ips []netip.Addr) []netip.Addr {
	out := ips[:0:0]
	for _, ip := range ips {
		dup := false
		for _, o := range out {
			if o == ip {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, ip)
		}
	}
	return out
}

func toDecision(v verdict) Decision {
	if v.kind == Proxy {
		return Decision{Kind: Proxy, Outbound: v.out, Rule: v.rule}
	}
	return Decision{Kind: v.kind, Rule: v.rule}
}

// Decide routes one destination. See the README routing section for the full
// semantics; in short: ordered first match, domain rules before the first IP
// rule decide without DNS, otherwise one resolution and per-candidate first
// match where the first non-reject candidate decides. For an IP destination a
// sniffed domain (SniffHost) is used by the domain conditions.
func (e *Engine) Decide(ctx context.Context, m Metadata, resolve Resolver) (Decision, error) {
	return e.decideDNS(ctx, m, resolve, resolve, false, &query{})
}

// DecideClientDNS preserves ordered/per-candidate evaluation, but separates an
// already-decided Direct target lookup from rule-IP DNS, with fail-closed IP DNS.
func (e *Engine) DecideClientDNS(ctx context.Context, m Metadata, resolve, directResolve Resolver, strict bool) (Decision, error) {
	return e.decideDNS(ctx, m, resolve, directResolve, strict, &query{})
}

func (e *Engine) staticSetDomainTri(d *setData, q *query) int8 {
	defer runtime.KeepAlive(d)
	if d == nil {
		return triFalse
	}
	if d.dom.match(q.host) {
		return triTrue
	}
	unknown := d.hasIP() || len(d.ports) > 0
	for _, c := range d.extra {
		v := e.staticDomainTri(c, q)
		if v == triTrue {
			return triTrue
		}
		unknown = unknown || v == triUnknown
	}
	if unknown {
		return triUnknown
	}
	return triFalse
}

func (e *Engine) staticDomainTri(c *cond, q *query) int8 {
	if c == nil {
		return triFalse
	}
	switch c.kind {
	case kDomain, kSuffix, kKeyword, kRegex, kWildcard, kGeosite:
		if e.match(c, q, nil) {
			return triTrue
		}
		return triFalse
	case kRuleSet:
		return e.staticSetDomainTri(q.set(c.set), q)
	case kInline:
		return e.staticSetDomainTri(c.inline, q)
	case kAnd, kOr:
		result, decisive := triTrue, triFalse
		if c.kind == kOr {
			result, decisive = triFalse, triTrue
		}
		unknown := false
		for _, sub := range c.subs {
			v := e.staticDomainTri(sub, q)
			if v == decisive {
				return decisive
			}
			unknown = unknown || v == triUnknown
		}
		if unknown {
			return triUnknown
		}
		return result
	case kNot:
		v := e.staticDomainTri(c.subs[0], q)
		if v == triUnknown {
			return triUnknown
		}
		return 1 - v
	default:
		return triUnknown
	}
}

// MatchStaticDomain checks whether host explicitly matches a static domain
// routing rule without any preceding unknown non-proxy rule that could change
// a proxy decision to direct or reject (excluding Final and IP/port/process-only rules).
func (e *Engine) MatchStaticDomain(host string) (Decision, bool) {
	if e == nil {
		return Decision{}, false
	}
	h, ok := normDomain(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !ok || h == "" {
		return Decision{}, false
	}
	q := query{host: h}
	hasUnknownNonProxy := false
	for i := range e.rules {
		switch e.staticDomainTri(e.rules[i].c, &q) {
		case triTrue:
			d := toDecision(e.rules[i].v)
			if d.Kind == Proxy && hasUnknownNonProxy {
				return Decision{}, false
			}
			return d, true
		case triUnknown:
			d := toDecision(e.rules[i].v)
			if d.Kind != Proxy || d.Outbound == "" || d.Outbound == "direct" || d.Outbound == "reject" {
				hasUnknownNonProxy = true
			}
		}
	}
	return Decision{}, false
}

// ConstantDecision identifies a final-only policy, including global mode.
func (e *Engine) ConstantDecision() (Decision, bool) {
	return toDecision(e.final), len(e.rules) == 0
}

// ReplayPolicy runs the normal ordered evaluation, but never calls a live
// provider. The process must remain lazy: preloading it can short-circuit an
// AND before rule DNS and change later no_resolve matches. A Direct *dial*
// lookup is immaterial once the policy is known. A rule lookup is not.
// If no source port comparison was reached, the same answer holds across
// ephemeral ports (including for nested conditions and external rule sets).
func (e *Engine) ReplayPolicy(m Metadata, process string) (d Decision, known, readSrcPort bool) {
	m.ProcessName, m.ProcessStatus = "", ""
	m.ProcessLookup, m.ProcessCause, m.ProcessSkipped = nil, nil, nil
	m.SkipUnavailableProcess = false
	if process != "" {
		m.ProcessLookup = func() (string, string) { return process, "known" }
	}
	var q query
	d, err := e.decideDNS(context.Background(), m, nil, nil, true, &q)
	return d, err == nil || err == errNoResolve && d.Kind == Direct, q.readSrcPort
}

func (e *Engine) decideDNS(ctx context.Context, m Metadata, resolve, directResolve Resolver, strict bool, q *query) (Decision, error) {
	*q = query{port: m.Port, network: m.Network, srcPort: m.SrcPort, inPort: m.InPort, inName: m.InName, inType: m.InType, protocol: m.Protocol, processName: m.ProcessName, processStatus: m.ProcessStatus, processLookup: m.ProcessLookup, processCause: m.ProcessCause, skipUnavailableProcess: m.SkipUnavailableProcess, processSkipped: m.ProcessSkipped}
	if m.Source.IsValid() {
		q.src = m.Source.WithZone("").Unmap()
	}
	if m.IP.IsValid() {
		if m.IP.Zone() != "" {
			return Decision{Kind: Reject, Rule: -1}, nil
		}
		if m.SniffHost != "" {
			if h, ok := normDomain(m.SniffHost); ok {
				q.host = h
			}
		}
		ip := m.IP.Unmap()
		v := e.eval(q, 0, &ipInfo{ip: ip})
		if q.processErr != nil {
			return toDecision(v), q.processErr
		}
		d := toDecision(v)
		if v.kind == Direct {
			d.Candidates = []netip.Addr{ip}
		}
		return d, nil
	}
	q.host = strings.ToLower(strings.TrimSuffix(m.Host, "."))
	if q.host == "" {
		return Decision{Kind: Reject, Rule: -1}, errors.New("route: empty destination")
	}
	v, stop := e.preDNS(q)
	if q.processErr != nil {
		return Decision{Kind: Reject, Rule: stop + 1}, q.processErr
	}
	if stop < 0 {
		if v.kind != Direct {
			return toDecision(v), nil
		}
		ips, err := e.lookup(ctx, directResolve, q.host)
		if err != nil {
			return Decision{Kind: Direct, Rule: v.rule}, err
		}
		return Decision{Kind: Direct, Candidates: dedupe(ips), Rule: v.rule}, nil
	}
	ips, err := e.lookup(ctx, resolve, q.host)
	if err != nil {
		if strict {
			return Decision{Kind: Reject, Rule: stop + 1}, err
		}
		// IP conditions cannot match; a non-direct outcome still applies.
		v = e.eval(q, stop, nil)
		if q.processErr != nil {
			return toDecision(v), q.processErr
		}
		if v.kind == Direct {
			return Decision{Kind: Direct, Rule: v.rule}, err
		}
		return toDecision(v), nil
	}
	var first *verdict
	var direct []netip.Addr
	rejectRule := -1
	for _, ip := range ips {
		c := e.eval(q, stop, &ipInfo{ip: ip})
		if q.processErr != nil {
			return toDecision(c), q.processErr
		}
		if c.kind == Reject {
			if rejectRule < 0 {
				rejectRule = c.rule
			}
			continue
		}
		if first == nil {
			first = &c
		}
		// Keep only addresses routed to this same destination policy. A
		// group that ultimately selects direct must not retry rejected IPs.
		if c.kind == first.kind && (c.kind == Direct || m.Network == "tcp" && c.out == first.out) {
			direct = append(direct, ip)
		}
	}
	switch {
	case first == nil:
		return Decision{Kind: Reject, Rule: rejectRule}, nil
	case first.kind == Direct:
		return Decision{Kind: Direct, Candidates: dedupe(direct), Rule: first.rule}, nil
	}
	d := toDecision(*first)
	d.DirectLeafCandidates = dedupe(direct)
	return d, nil
}

// ---- lifecycle ----

// Start launches background refresh for sources with a url. It is a no-op
// when called again or after Close. Refresh stops when ctx ends or on Close.
func (e *Engine) Start(ctx context.Context) {
	e.life.Lock()
	defer e.life.Unlock()
	if e.started || e.closed {
		return
	}
	e.started = true
	ctx, e.cancel = context.WithCancel(ctx)
	for _, s := range e.sources {
		if s.url == "" {
			continue
		}
		delay := time.Duration(0)
		if !s.mtime.IsZero() {
			if age := e.now().Sub(s.mtime); age >= 0 && age < s.interval {
				delay = s.interval - age
			}
		}
		e.wg.Add(1)
		go e.run(ctx, s, delay)
	}
}

// Close stops background refresh and waits for it. In-memory data stays
// usable; Decide keeps working after Close.
func (e *Engine) Close() error {
	e.life.Lock()
	e.closed = true
	if e.cancel != nil {
		e.cancel()
	}
	e.life.Unlock()
	e.wg.Wait()
	return nil
}

func itoa(n int) string { return strconv.Itoa(n) }

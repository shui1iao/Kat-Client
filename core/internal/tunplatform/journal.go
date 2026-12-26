// Package tunplatform owns the privileged core's Windows TUN lifecycle.
// Journal wire is shared with windows/core_tun_recovery.rs. No user paths occur here.
package tunplatform

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"sync"
	"time"
)

const JournalSchema = 2
const Engine = "core_tun_v1"
const MTU = 60000

// Launch is supplied by the authenticated service launch, never GUI settings.
type Launch struct {
	Schema        uint32 `json:"schema"`
	Engine        string `json:"engine"`
	Epoch         string `json:"epoch"`
	CorePID       uint32 `json:"core_pid"`
	CoreCreated   uint64 `json:"core_created"`
	OwnerSID      string `json:"owner_sid"`
	Session       uint32 `json:"session"`
	PackageSHA256 string `json:"package_sha256"`
	CoreSHA256    string `json:"core_sha256"`
}
type Adapter struct {
	Alias       string `json:"alias"`
	GUID        string `json:"guid"`
	LUID        uint64 `json:"luid"`
	Compartment uint32 `json:"compartment"`
}

// Row values are stable, writable IP Helper projections. Age/DAD progress is
// deliberately not compared as ownership; source DAD is checked separately.
type RouteValue struct {
	Destination       string `json:"destination"`
	Prefix            uint8  `json:"prefix"`
	NextHop           string `json:"next_hop"`
	Scope             uint32 `json:"scope"`
	Metric            uint32 `json:"metric"`
	Protocol          uint32 `json:"protocol"`
	SitePrefix        uint8  `json:"site_prefix"`
	ValidLifetime     uint32 `json:"valid_lifetime"`
	PreferredLifetime uint32 `json:"preferred_lifetime"`
	Loopback          bool   `json:"loopback"`
	Autoconfigure     bool   `json:"autoconfigure"`
	Publish           bool   `json:"publish"`
	Immortal          bool   `json:"immortal"`
	Origin            uint32 `json:"origin"`
}
type AddressValue struct {
	Address      string `json:"address"`
	Prefix       uint8  `json:"prefix"`
	PrefixOrigin uint32 `json:"prefix_origin"`
	SuffixOrigin uint32 `json:"suffix_origin"`
	SkipAsSource bool   `json:"skip_as_source"`
}
type InterfaceValue struct {
	Family          uint16 `json:"family"`
	MTU             uint32 `json:"mtu"`
	Metric          uint32 `json:"metric"`
	AutomaticMetric bool   `json:"automatic_metric"`
	DADTransmits    uint32 `json:"dad_transmits"`
}
type DNSValue struct {
	Servers string `json:"servers"`
}

// Exactly one of Route/Address/Interface/DNS is present; Rust also rejects
// unknown fields and validates fixed owned values before accepting a WAL.
type Value struct {
	Route     *RouteValue     `json:"route,omitempty"`
	Address   *AddressValue   `json:"address,omitempty"`
	Interface *InterfaceValue `json:"interface,omitempty"`
	DNS       *DNSValue       `json:"dns,omitempty"`
}
type Change struct {
	ID        string `json:"id"`
	Before    *Value `json:"before"`
	Installed Value  `json:"installed"`
	Desired   bool   `json:"desired"`
	State     string `json:"state"`
}
type Observation struct {
	ID          string `json:"id"`
	Current     *Value `json:"current"`
	OwnerAbsent bool   `json:"owner_absent"`
}
type Journal struct {
	Schema      uint32   `json:"schema"`
	Engine      string   `json:"engine"`
	Launch      Launch   `json:"launch"`
	Adapter     Adapter  `json:"adapter"`
	Seq         uint64   `json:"seq"`
	Phase       string   `json:"phase"`
	Changes     []Change `json:"changes"`
	LastRequest string   `json:"last_request"`
	LastDigest  string   `json:"last_digest"`
}
type JournalRequest struct {
	Schema      uint32        `json:"schema"`
	Engine      string        `json:"engine"`
	Epoch       string        `json:"epoch"`
	Op          string        `json:"op"`
	ExpectedSeq uint64        `json:"expected_seq"`
	RequestID   string        `json:"request_id"`
	Adapter     *Adapter      `json:"adapter,omitempty"`
	Desired     []Change      `json:"desired,omitempty"`
	Observed    []Observation `json:"observed,omitempty"`
}
type JournalState struct {
	Schema          uint32   `json:"schema"`
	Engine          string   `json:"engine"`
	Epoch           string   `json:"epoch"`
	Seq             uint64   `json:"seq"`
	Phase           string   `json:"phase"`
	LastRequest     string   `json:"last_request"`
	Journal         *Journal `json:"journal"`
	CleanupComplete bool     `json:"cleanup_complete"`
}

// Exchange runs only on the dedicated, authenticated high-core service channel.
// CONTROL supplies transport and identity verification, not a second schema.
type Exchange func(context.Context, JournalRequest) (JournalState, error)
type Broker interface {
	Begin(context.Context) (JournalState, error)
	WriteAhead(context.Context, uint64, Adapter, []Change) (JournalState, error)
	Commit(context.Context, uint64, []Observation) (JournalState, error)
	Finish(context.Context, uint64) (JournalState, error)
	Read(context.Context) (JournalState, error)
}

var errJournalUncertain = errors.New("JOURNAL_UNCERTAIN")

type JournalClient struct {
	Launch   Launch
	Exchange Exchange
	mu       sync.Mutex
	last     *Journal
	pending  *JournalRequest
}

func validState(s JournalState, launch Launch) bool {
	j := s.Journal
	return j != nil && s.Schema == JournalSchema && s.Engine == Engine && s.Epoch == launch.Epoch &&
		j.Schema == s.Schema && j.Engine == s.Engine && j.Launch == launch && j.Seq == s.Seq &&
		j.Phase == s.Phase && j.LastRequest == s.LastRequest && s.CleanupComplete == (s.Phase == "complete")
}

// A read is not an ACK unless both envelopes identify this exact mutation.
// Commit/finish carry no adapter on the wire; bind them to the prior receipt.
func (c *JournalClient) acceptReceipt(r JournalRequest, s JournalState) bool {
	if !validState(s, c.Launch) || s.LastRequest != r.RequestID || s.Seq != r.ExpectedSeq+1 || s.Seq == 0 ||
		s.Phase != "active" && s.Phase != "complete" || s.CleanupComplete != (r.Op == "finish") {
		return false
	}
	j := *s.Journal
	var expected []Change
	switch r.Op {
	case "begin":
		if j.Adapter.LUID != 0 || j.Adapter.GUID == "" || j.Adapter.Compartment != 1 || len(j.Changes) != 0 {
			return false
		}
	case "write_ahead":
		if r.Adapter == nil || j.Adapter != *r.Adapter {
			return false
		}
		expected = r.Desired
	default:
		if c.last == nil || c.last.Seq != r.ExpectedSeq || j.Adapter != c.last.Adapter {
			return false
		}
		expected = c.last.Changes
	}
	// Rust preserves the exact row set and order, changing only the state
	// projection. A truncated receipt must not discard outstanding ownership.
	if !slices.EqualFunc(expected, j.Changes, func(want, got Change) bool {
		switch r.Op {
		case "write_ahead":
			want.State = "pending"
		case "commit":
			want.State = "restored"
			if want.Desired {
				want.State = "applied"
			}
		}
		return reflect.DeepEqual(want, got)
	}) {
		return false
	}
	j.Changes = slices.Clone(j.Changes)
	c.last, c.pending = &j, nil
	return true
}

// Never replay a mutation or guess a newer sequence. Only the exact previous
// receipt proves no advance; a foreign or unreadable state keeps the fence.
func (c *JournalClient) recoverPending(ctx context.Context) (JournalState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil {
		return JournalState{}, nil
	}
	return c.readReceipt(ctx)
}

func (c *JournalClient) readReceipt(ctx context.Context) (JournalState, error) {
	r := *c.pending
	r.Op, r.Adapter, r.Desired, r.Observed = "read", nil, nil, nil
	s, err := c.Exchange(ctx, r)
	if err != nil {
		// A rejected first Begin has no previous journal to compare. Only
		// the authenticated service's explicit absence can clear it.
		var f *Failure
		if c.pending.Op == "begin" && errors.As(err, &f) && f.Detail.Code == "JOURNAL_ABSENT" {
			c.pending = nil
			return JournalState{}, nil
		}
		return JournalState{}, err
	}
	if c.acceptReceipt(*c.pending, s) {
		return s, nil
	}
	if validState(s, c.Launch) && c.last != nil && s.LastRequest != "" && (s.Seq == r.ExpectedSeq || c.pending.Op == "begin" && s.CleanupComplete) && reflect.DeepEqual(s.Journal, c.last) {
		c.pending = nil
		return JournalState{}, nil
	}
	return JournalState{}, errors.New("JOURNAL_ACK")
}

func (c *JournalClient) call(ctx context.Context, op string, seq uint64, a *Adapter, desired []Change, observed []Observation) (JournalState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Exchange == nil || c.Launch.Schema != JournalSchema || c.Launch.Engine != Engine || len(c.Launch.Epoch) != 32 {
		return JournalState{}, errors.New("JOURNAL_IDENTITY")
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return JournalState{}, e
	}
	r := JournalRequest{Schema: JournalSchema, Engine: Engine, Epoch: c.Launch.Epoch, Op: op, ExpectedSeq: seq, RequestID: hex.EncodeToString(nonce[:]), Adapter: a, Desired: desired, Observed: observed}
	readOnly := op == "read" || op == "status"
	if !readOnly && c.pending != nil {
		return JournalState{}, errors.New("RECOVERY_PENDING")
	}
	s, e := c.Exchange(ctx, r)
	if readOnly {
		if e == nil && !validState(s, c.Launch) {
			e = errors.New("JOURNAL_IDENTITY")
		}
		return s, e
	}
	if e == nil {
		if c.acceptReceipt(r, s) {
			return s, nil
		}
		e = errors.New("JOURNAL_ACK")
	}
	// Begin can precede this launch's first receipt. When it was definitely
	// rejected before saving, a read may only see an earlier launch's log.
	// Transport writes, missing ACKs and journal_save remain uncertain.
	var failure *Failure
	if op == "begin" && errors.As(e, &failure) {
		switch failure.Detail.Stage {
		case "service_identity", "service_connect", "service_encode",
			"journal_owner", "journal_validate", "journal_replay", "journal_busy",
			"journal_legacy", "journal_alias", "journal_guid":
			return JournalState{}, e
		}
	}
	c.pending = &r
	readCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if s, re := c.readReceipt(readCtx); re == nil {
		if s.Journal != nil {
			return s, nil
		}
		return JournalState{}, e
	}
	return JournalState{}, fmt.Errorf("%w: %w", errJournalUncertain, e)
}
func (c *JournalClient) Begin(ctx context.Context) (JournalState, error) {
	return c.call(ctx, "begin", 0, nil, nil, nil)
}
func (c *JournalClient) WriteAhead(ctx context.Context, s uint64, a Adapter, d []Change) (JournalState, error) {
	return c.call(ctx, "write_ahead", s, &a, d, nil)
}
func (c *JournalClient) Commit(ctx context.Context, s uint64, o []Observation) (JournalState, error) {
	return c.call(ctx, "commit", s, nil, nil, o)
}
func (c *JournalClient) Finish(ctx context.Context, s uint64) (JournalState, error) {
	return c.call(ctx, "finish", s, nil, nil, nil)
}
func (c *JournalClient) Read(ctx context.Context) (JournalState, error) {
	return c.call(ctx, "read", 0, nil, nil, nil)
}

func (c *JournalClient) Status(ctx context.Context) (JournalState, error) {
	return c.call(ctx, "status", 0, nil, nil, nil)
}

// CONTROL transport should use this strict bounded decoder, not untyped JSON.
func DecodeJournalState(wire []byte) (JournalState, error) {
	var s JournalState
	if len(wire) > 262144 {
		return s, errors.New("JOURNAL_LIMIT")
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if e := d.Decode(&s); e != nil {
		return s, e
	}
	var tail any
	if d.Decode(&tail) != io.EOF {
		return s, errors.New("JOURNAL_TRAILING_DATA")
	}
	if s.Schema != JournalSchema || s.Engine != Engine {
		return s, errors.New("JOURNAL_SCHEMA")
	}
	return s, nil
}

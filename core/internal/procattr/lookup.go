// Package procattr accepts only trusted local/original socket tuples and the
// accepted HTTP socket registry. No proxy header is an identity source.
package procattr

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type Query struct {
	tunUDP                                                         bool            // set only inside Windows LookupTuple, never from a proxy request
	ActiveUDP                                                      UDPContinuity   `json:"-"` // comparison only, never process evidence
	Refresh                                                        *UDPRefreshGate `json:"-"`
	refresh                                                        *udpRefresh
	lookupDuration                                                 time.Duration
	Network                                                        string
	Source, Destination, ControlSource, ControlDestination, Target netip.AddrPort
}
type Identity struct {
	Cause        string       `json:"-"`
	Win32        uint32       `json:"-"`
	stage        failureStage `json:"-"`
	httpOrigin   bool         `json:"-"`
	udpProof     udpProofKind `json:"-"`
	udpTransient bool         `json:"-"` // no candidate observed; a full retry may be safe
	SessionEpoch uint64       `json:"-"`
	SourceAddr   string       `json:"-"`
	InboundKind  string       `json:"-"`
	Name         string       `json:"name"`
	Path         string       `json:"path,omitempty"`
	Status       string       `json:"status"`
	PID          uint32       `json:"pid,omitempty"`
	Stamp        uint64       `json:"stamp,omitempty"`
}
type Row struct {
	Source, Destination netip.AddrPort
	PID                 uint32
}

func unique(rows []Row, q Query) (uint32, string) {
	var pid uint32
	count := 0
	wildcard := false
	for _, r := range rows {
		match := r.Source == q.Source
		if q.Network == "udp" {
			match = r.Source.Port() == q.Source.Port() && r.Source.Addr().Is4() == q.Source.Addr().Is4() && (r.Source.Addr() == q.Source.Addr() || r.Source.Addr().IsUnspecified())
		} else {
			match = match && r.Destination == q.Destination
		}
		if match {
			count++
			pid = r.PID
			wildcard = r.Source.Addr().IsUnspecified()
		}
	}
	if count > 1 {
		return 0, "ambiguous"
	}
	if count == 0 || pid == 0 {
		return 0, "closed"
	}
	// A UDP owner table has NO remote endpoint or socket-generation proof.
	// Do not prefer an exact bind over another wildcard/reuse candidate. Even
	// a singleton wildcard cannot prove which interface's packet it owns.
	if q.Network == "udp" && wildcard {
		return 0, "unknown"
	}
	return pid, "known"
}

// Origin belongs to one accepted bridge connection and is never shared through
// headers. Its TCP owner is loaded lazily once while that socket is alive.
type Origin struct {
	inbound      string
	publicTarget bool
	query        Query
	once         sync.Once
	identity     Identity
}

func NewOrigin(source, destination net.Addr) *Origin {
	return &Origin{inbound: "system_proxy", query: Query{Network: "tcp", Source: Addr(source), Destination: Addr(destination)}}
}

// RegisterMixedSOCKS preserves the original socket without granting resource scope.
func RegisterMixedSOCKS(upstream, client net.Conn) net.Conn {
	o := NewOrigin(client.RemoteAddr(), client.LocalAddr())
	o.inbound = "socks"
	return RegisterHTTP(upstream, o)
}

// RegisterPublicTarget binds an internal resource request to the exact live
// SOCKS transport. No application-controlled SOCKS or HTTP field grants scope.
func RegisterPublicTarget(c net.Conn) net.Conn {
	o := NewOrigin(c.LocalAddr(), c.RemoteAddr())
	o.publicTarget = true
	return RegisterHTTP(c, o)
}
func PublicTargetSocket(c net.Conn) bool {
	k := key{Addr(c.RemoteAddr()), Addr(c.LocalAddr())}
	if !k.source.IsValid() || !k.destination.IsValid() {
		return false
	}
	httpFlows.Lock()
	defer httpFlows.Unlock()
	o := httpFlows.m[k]
	return o != nil && o.publicTarget
}
func (o *Origin) lookup(ctx context.Context) Identity {
	o.once.Do(func() { o.identity = lookupLocal(ctx, o.query) })
	id := o.identity
	if id.Status != "known" {
		id.httpOrigin = true
	}
	return id
}
func (o *Origin) Lookup(ctx context.Context) Identity {
	if o == nil {
		id := unavailableIdentity("unknown").at(stageHTTPOrigin)
		id.httpOrigin = true
		return id
	}
	return o.lookup(ctx)
}

type key struct{ source, destination netip.AddrPort }

var httpFlows struct {
	sync.Mutex
	m            map[key]*Origin
	observations map[key]*HTTPObservation
}

func RegisterHTTP(c net.Conn, o *Origin, observations ...*HTTPObservation) net.Conn {
	if o == nil {
		return c
	}
	k := key{Addr(c.LocalAddr()), Addr(c.RemoteAddr())}
	httpFlows.Lock()
	if httpFlows.m == nil {
		httpFlows.m = map[key]*Origin{}
	}
	httpFlows.m[k] = o
	var observation *HTTPObservation
	if len(observations) > 0 {
		observation = observations[0]
	}
	if observation != nil {
		if httpFlows.observations == nil {
			httpFlows.observations = map[key]*HTTPObservation{}
		}
		httpFlows.observations[k] = observation
	}
	httpFlows.Unlock()
	return &httpConn{Conn: c, k: k, o: o, observation: observation}
}

type httpConn struct {
	net.Conn
	k           key
	o           *Origin
	observation *HTTPObservation
	once        sync.Once
	err         error
}

func (c *httpConn) Close() error {
	c.once.Do(func() {
		httpFlows.Lock()
		if httpFlows.m[c.k] == c.o {
			delete(httpFlows.m, c.k)
			if httpFlows.observations[c.k] == c.observation {
				delete(httpFlows.observations, c.k)
			}
		}
		httpFlows.Unlock()
		c.err = c.Conn.Close()
	})
	return c.err
}
func (c *httpConn) CloseWrite() error {
	if v, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return nil
}
func (c *httpConn) CloseRead() error {
	if v, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return v.CloseRead()
	}
	return nil
}
func httpIdentity(ctx context.Context, q Query) (Identity, bool) {
	httpFlows.Lock()
	o := httpFlows.m[key{q.ControlSource, q.ControlDestination}]
	httpFlows.Unlock()
	if o == nil {
		return Identity{}, false
	}
	return o.lookup(ctx), true
}
func Addr(a net.Addr) netip.AddrPort {
	if a == nil {
		return netip.AddrPort{}
	}
	v, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(v.Addr().Unmap(), v.Port())
}

// unavailableIdentity never carries partial/stale process evidence.
func unavailableIdentity(status string) Identity {
	return Identity{Status: status, Cause: SafeCause("process:" + status)}
}

func withoutProcessEvidence(id Identity) Identity {
	if id.Status == "known" {
		return id
	}
	out := unavailableIdentity(id.Status)
	if id.Cause != "" {
		out.Cause = SafeCause(id.Cause)
	}
	out.Win32 = id.Win32
	out.stage, out.httpOrigin = id.stage, id.httpOrigin
	out.udpTransient = id.udpTransient
	return out
}

func processCreatedBefore(created, before uint64) bool {
	return created != 0 && created <= before
}

// Both times belong to the same retained handle, which must still be alive.
func processProofCurrent(created, current uint64, alive bool) bool {
	return created != 0 && created == current && alive
}

// resolveCurrent is shared by the native adapter and injected-system tests.
// The proof holds a process handle until the second owner snapshot completes.
func resolveCurrent(q Query, rows func(Query) ([]Row, string), prove func(uint32) (Identity, func() bool, func())) Identity {
	first, status := rows(q)
	if q.tunUDP && status == "ambiguous" {
		return ownerFailure(status)
	}
	if status != "known" {
		return unavailableIdentity(status).at(stageOwnerTable)
	}
	binding, status := tunCandidate(first, q)
	pid := binding.pid
	if status != "known" {
		id := ownerFailure(status)
		// Only an empty first snapshot is a possible sampling gap. A PID-zero
		// row also reports closed, but is not an absence of evidence.
		id.udpTransient = q.tunUDP && status == "closed" && len(first) == 0
		return id
	}
	if q.refresh != nil && (pid != q.ActiveUDP.pid || binding.proofKind() != q.ActiveUDP.proof) {
		q.refresh.stop()
		return unavailableIdentity("changed").at(stageRecheck)
	}
	id, valid, close := prove(pid)
	if close != nil {
		defer close()
	}
	if q.refresh != nil {
		defer q.refresh.stop() // before handle teardown, including failed proofs
	}
	if id.Status != "known" {
		return withoutProcessEvidence(id)
	}
	if id.PID != pid || id.Stamp == 0 || q.refresh != nil && id.Stamp != q.ActiveUDP.stamp {
		return unavailableIdentity("changed").at(stageRecheck)
	}
	second, status := rows(q)
	if status != "known" {
		return unavailableIdentity(status).at(stageRecheckTable)
	}
	confirmed, state := tunCandidate(second, q)
	if state == "ambiguous" || state == "unknown" {
		return unavailableIdentity(state).at(stageRecheck)
	}
	if state != "known" || confirmed != binding || valid == nil || !valid() {
		return unavailableIdentity("changed").at(stageRecheck)
	}
	id.udpProof = binding.proofKind()
	return id
}

func (v udpEvidence) proofKind() udpProofKind {
	if !v.extended() {
		return 0
	}
	if v.exact == 0 && v.wildcard == 1 {
		return proofWildcard
	}
	return proofSamePID
}

type servicePeer struct {
	scmPID, pipePID uint32
	before, after   uint64
	systemSID       string
	session         uint32
	image, expected string
	running, alive  bool
}

func trustedService(p servicePeer) bool {
	return p.scmPID != 0 && p.scmPID == p.pipePID && p.before != 0 && p.before == p.after && p.systemSID == "S-1-5-18" && p.session == 0 && strings.EqualFold(p.image, p.expected) && p.running && p.alive
}

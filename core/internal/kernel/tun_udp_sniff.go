package kernel

import (
	"container/list"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/shui1iao/Kat/internal/sniff"
)

// Match TUNIngress.begin: the desktop borrows only the kat-client policy,
// never the proxy listener's identity or a positional inbound index.
func (s *Server) tunUDPOptions() *SniffOptions {
	for i := range s.cfg.Inbounds {
		if in := &s.cfg.Inbounds[i]; in.Name == "kat-client" {
			return s.udpOptions(in.Sniff)
		}
	}
	return nil
}

type tunSniffGenerationKey struct{}
type tunSniffVisitKey struct{}

type tunSniffPolicy struct {
	generation uint64
	opt        *SniffOptions
}

// Compare the effective UDP policy, not pointer identity or TCP settings.
func sameTUNSniff(old, next *SniffOptions) bool {
	return old == next || old != nil && next != nil &&
		old.Timeout == next.Timeout && old.OverrideDestination == next.OverrideDestination &&
		slices.Equal(old.udp, next.udp) && slices.Equal(old.skip, next.skip)
}

// An existing visit owns its original decision. If it cannot be retained,
// routing must see the current projection, not the visit's identity token.
func (st *udpSniffState) context(ctx context.Context) context.Context {
	if st.current != st.res {
		ctx = context.WithValue(ctx, tunSniffVisitKey{}, st.res)
	}
	return withSniff(ctx, st.current)
}

func (a *udpAssociation) tunVisitSniff(ctx context.Context) *sniffResult {
	if key, ok := ctx.Value(tunSniffVisitKey{}).(*sniffResult); ok {
		return key
	}
	return sniffOf(ctx)
}

// A peer address identifies an ordinary UDP visit only until we see evidence
// of multiplexing. Retire that grant before reassembly, admission or rejection.
// Never close the shared socket or remove a CID-specific visit. The marker is
// sender-local and bounded like visit history; losing a cold marker cannot
// resurrect a grant since both indexes were unlinked on the first observation.
func (u *tunUDPState) markMixed(peer Address) {
	if e := u.mixed[peer]; e != nil {
		u.mixedOrder.MoveToFront(e)
		return
	}
	if u.mixed == nil {
		u.mixed = make(map[Address]*list.Element)
	}
	u.mixed[peer] = tunHistoryInsert(&u.mixedOrder, u.mixed, peer)
	plain := tunUDPTarget{target: peer}
	u.mu.Lock()
	if visit := u.visits[plain]; visit.v != nil {
		u.unlinkVisitLocked(plain, visit)
	}
	u.mu.Unlock()
}

// This governs both reading and minting cross-generation grants. Unidentified
// datagrams to a mixed peer still use the normal current router and NAT pool.
func (u *tunUDPState) retainableVisit(target tunUDPTarget, b []byte) bool {
	peer := target.target
	if e := u.mixed[peer]; e != nil {
		u.mixedOrder.MoveToFront(e)
	} else if target.sniff != nil || sniff.IsLongHeader(b) || u.a.replySniffer != nil && len(u.a.replySniffer.targets[peer]) != 0 {
		u.markMixed(peer)
	} else {
		return true
	}
	return target.sniff != nil && target.sniff.proto == sniff.ProtoQUIC
}

// Called by the only sender after the previous owner's readers have joined.
// Only a complete Initial decoded entirely from this datagram can survive.
// Cached classifications and fragments cannot be handed to the new owner.
func (u *tunUDPState) resetPeerOwner(target tunUDPTarget) bool {
	u.mixed = nil
	u.mixedOrder.Init()
	sn := u.a.replySniffer
	if sn == nil || sn.count == 0 {
		return true
	}
	var dropped int64
	for st := range sn.states() {
		dropped += int64(len(st.held))
	}
	u.a.server.counters.Dropped.Add(dropped)
	sn.close()
	sn.targets, sn.count, sn.tunContext = nil, 0, nil
	if fresh := sn.freshInitial; fresh != nil && fresh.res == target.sniff {
		sn.targets = map[Address][]*udpSniffState{target.target: {fresh}}
		sn.count = 1
		return true
	}
	return target.sniff == nil
}

// Only the sender binds visits. Publish before WriteTo: an immediate reply
// can arrive before recordVisit. Keep the identity separate from the current
// sniff projection (which may be nil after removing a port).
func (u *udpSniffer) bindTUNVisit(peer Address, identity *sniffResult, flowID uint64) {
	if identity == nil || identity.proto != sniff.ProtoQUIC {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, st := range u.targets[peer] {
		if st.res == identity {
			if st.tunFlow != flowID {
				st.tunFlow = flowID
				st.ambiguousReply = st.scidReused
			}
			return
		}
	}
}

// A new Initial can arrive on a port that is no longer sniffed. It has
// no sniff state of its own, but must veto weak matches to an older CID.
// Do not allocate another table or disturb established, exact CID matches.
func (u *udpSniffer) noteUntrackedInitial(p packet, flowID uint64) {
	if len(u.targets[p.target]) == 0 || !sniff.IsInitial(p.payload) {
		return
	}
	id, ok := quicIDs(p.payload)
	if !ok {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, st := range u.targets[p.target] {
		if st.key.version == id.version && st.key.scid == id.scid && st.key.dcid != id.dcid {
			st.scidReused = true
			if st.tunFlow == flowID {
				st.ambiguousReply = true
			}
		}
	}
}

// Publication can race the owner proof. Don't combine a fresh route with
// incompatible sniffing, but unrelated reloads need not lose a datagram.
func (a *udpAssociation) tunSniffCurrent(ctx context.Context, s *Server) bool {
	policy, tagged := ctx.Value(tunSniffGenerationKey{}).(tunSniffPolicy)
	if !tagged || policy.generation == s.id {
		return true
	}
	next := s.tunUDPOptions()
	port := originalTarget(ctx, Address{}).Port
	return sameTUNSniff(policy.opt, next) || port != 0 &&
		(policy.opt == nil || !policy.opt.udp.Contains(port)) && (next == nil || !next.udp.Contains(port))
}

// Keep literal (even non-DNS) names for skip_domain re-evaluation, but
// never pin a ClientHello-sized string per CID. Beyond the DNS name limit
// only a suffix can match (skip patterns are at most 253 bytes).
func tunSniffName(raw string) string {
	if len(raw) <= 256 {
		return raw
	}
	raw = strings.TrimSpace(raw)
	if len(raw) > 1024 {
		lower := strings.ToLower(raw)
		if len(lower) > 512 {
			return "!" + lower[len(lower)-512:]
		}
	}
	return strings.Clone(raw)
}

// Sender only. Poll both when dequeuing and when a hold expires: there may
// be no more incoming packets after a publication. Cache a scalar generation
// and immutable options, not a server/lease for each CID or reload.
func (u *udpSniffer) refreshTUN(a *udpAssociation, now time.Time, idle time.Duration) context.Context {
	if a.tunSend == nil {
		return a.ctx
	}
	s := a.server.current()
	if u.tunContext != nil && u.tunGeneration == s.id {
		return u.tunContext
	}
	old := u.opt
	u.opt = s.tunUDPOptions()
	u.tunGeneration = s.id
	ctx := a.ctx
	if im := inboundMetaOf(ctx); im != nil && im.sniff != u.opt {
		m := *im
		m.sniff = u.opt
		ctx = context.WithValue(ctx, inMetaKey{}, &m)
	}
	u.tunContext = context.WithValue(ctx, tunSniffGenerationKey{}, tunSniffPolicy{s.id, u.opt})
	if u.count == 0 || sameTUNSniff(old, u.opt) {
		return u.tunContext
	}
	u.mu.Lock()
	dropped := u.gc(now, idle)
	u.mu.Unlock()
	if dropped != 0 {
		a.server.counters.Dropped.Add(dropped)
	}
	// Only this sender modifies the table or projections. Readers learn CIDs
	// under mu from the immutable res, independent of the current port list.
	for peer, bucket := range u.targets {
		for _, st := range bucket {
			switch {
			case st.res == nil:
				// Still eligible: retain fragments and the original start time.
				st.expires = st.expires.Add(u.opt.Timeout.value() - old.Timeout.value())
			case !u.wants(peer.Port):
				st.current = nil
			case st.res.proto == sniff.ProtoQUIC:
				st.current = u.opt.applyResult(sniff.ProtoQUIC, st.rawHost)
				if *st.current == *st.res {
					st.current = st.res
				}
			default:
				st.current = st.res
			}
		}
	}
	u.arm(now)
	return u.tunContext
}

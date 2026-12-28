package procattr

import (
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/windows"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var iphlp = windows.NewLazySystemDLL("iphlpapi.dll")
var tcpTable = iphlp.NewProc("GetExtendedTcpTable")
var udpTable = iphlp.NewProc("GetExtendedUdpTable")

var tableBufPool = sync.Pool{New: func() any { b := make([]byte, 65536); return &b }}
var imageBufPool = sync.Pool{New: func() any { b := make([]uint16, 32768); return &b }}

const (
	udpTupleCacheTTL = 150 * time.Millisecond
	udpAmbiguousTTL  = 2 * tupleBudget
)

// Immutable values keep the locked map lookup small. Common owner misses
// have no per-process evidence and need no per-source Identity allocation.
var (
	udpWildcardMiss  = ownerFailure("unknown")
	udpAmbiguousMiss = ownerFailure("ambiguous")
)

type udpTupleEntry struct {
	id        *Identity
	expires   int64
	deadline  time.Time // monotonic cap as well as wall expiry (suspend/resume)
	refreshAt int64
	refresh   *udpRefresh
}

var udpTupleCache struct {
	sync.RWMutex
	m map[netip.AddrPort]udpTupleEntry
}

func cachedUDPTuple(q Query) (Identity, bool) {
	q.Refresh = nil
	id, ok, _ := cachedOrRefresh(context.Background(), q)
	return id, ok
}

// UDPReplyDeadline returns the original proof deadline, not a fresh TTL
// measured from a cache hit. Neither reply traffic nor admission extends it.
func UDPReplyDeadline(source netip.AddrPort, owner Identity) time.Time {
	// Never borrow another lookup's cached negative for a failed query,
	// even if both identities are reported as unknown/0/0.
	if owner.Status != "known" {
		if result, _ := udpTupleResult(owner); result == nil {
			return time.Time{}
		}
	}
	udpTupleCache.RLock()
	e := udpTupleCache.m[source]
	udpTupleCache.RUnlock()
	if e.id == nil || !e.live(time.Now()) || e.id.Status != owner.Status || e.id.UDPContinuity() != owner.UDPContinuity() || e.refresh != nil && e.refresh.gate.active.Load() != e.refresh {
		return time.Time{}
	}
	return e.deadline
}

// Only overlap reply admission with a scan brought forward from a future
// cache miss. The original cache entry, not the scan, grants this permission.
func (g *UDPRefreshGate) PermitReply() bool {
	r := g.active.Load()
	// A device probe may be holding the runtime writer. Contention is
	// not a grant; the caller can wait and retry outside that writer.
	if r == nil || !udpTupleCache.TryRLock() {
		return false
	}
	defer udpTupleCache.RUnlock()
	e := udpTupleCache.m[r.source]
	now := time.Now()
	return e.refresh == r && now.Before(r.until) && e.live(now) && r.ctx.Err() == nil && g.active.Load() == r
}

func (e udpTupleEntry) live(now time.Time) bool {
	return now.Before(e.deadline) && now.UnixNano() < e.expires
}

func cachedOrRefresh(ctx context.Context, q Query) (Identity, bool, *udpRefresh) {
	if q.Network != "udp" || !q.Source.IsValid() || q.Source.Port() == 0 || q.Source.Addr().IsUnspecified() {
		return Identity{}, false, nil
	}
	udpTupleCache.RLock()
	e, ok := udpTupleCache.m[q.Source]
	now := time.Now()
	udpTupleCache.RUnlock()
	if !ok || !e.live(now) || e.refresh != nil && e.refresh.gate.active.Load() != e.refresh {
		return Identity{}, false, nil
	}
	if q.Refresh == nil || now.UnixNano() < e.refreshAt || e.refresh != nil || !q.canRetryUDP() || e.id.UDPContinuity() != q.ActiveUDP || len(tupleSlots) != 0 {
		return *e.id, true, nil
	}
	// Permit one early lookup only when the entire pool was idle. The
	// cache lock serializes early admissions; a mandatory lookup doesn't
	// take this lock to reserve its slot. Never queue a speculative call.
	udpTupleCache.Lock()
	defer udpTupleCache.Unlock()
	current, ok := udpTupleCache.m[q.Source]
	if !ok {
		return Identity{}, false, nil // evicted before reservation; ordinary miss
	}
	if current != e {
		return unavailableIdentity("changed").at(stageRecheck), true, nil
	}
	opened := time.Now()
	remaining := min(e.deadline.Sub(opened), time.Duration(e.expires-opened.UnixNano()))
	if remaining <= 0 {
		return Identity{}, false, nil
	}
	if len(tupleSlots) != 0 {
		return *e.id, true, nil
	}
	select {
	case refreshSlot <- struct{}{}:
		if len(tupleSlots) != 0 { // mandatory work raced the reservation
			<-refreshSlot
			return *e.id, true, nil
		}
	default:
		return *e.id, true, nil
	}
	r := &udpRefresh{gate: q.Refresh, ctx: ctx, source: q.Source, until: opened.Add(min(remaining, tupleBudget))}
	e.refresh = r
	udpTupleCache.m[q.Source] = e
	q.Refresh.active.Store(r)
	return Identity{}, false, r
}

func udpTupleResult(id Identity) (*Identity, time.Duration) {
	switch {
	case id.udpTransient || id.Status == "denied" && (id.Win32 == uint32(windows.ERROR_BUSY) || id.Win32 == uint32(windows.ERROR_RETRY)):
		// A transient Win32 failure is not a durable access denial. This
		// does not make a secondary table or process error retryable.
		return nil, 0
	case id.Status == "known" && id.udpProof != 0:
		// Do not extend the previous ambiguity window for a shared bind.
		proof := id
		return &proof, udpAmbiguousTTL
	case id.Status == "known":
		proof := id
		return &proof, udpTupleCacheTTL
	case id.Status == "unknown" && id.stage == stageOwnerMatch:
		return &udpWildcardMiss, udpTupleCacheTTL
	case id.Status == "ambiguous" && id.stage == stageOwnerAmbiguous:
		// Cache only a first-pass conflict, never loss of a prior proof.
		return &udpAmbiguousMiss, udpAmbiguousTTL
	case id.Status == "denied" && id.stage != stageRecheckTable:
		failure := withoutProcessEvidence(id)
		return &failure, udpTupleCacheTTL
	}
	// Busy, timeout, cancellation and failed rechecks say nothing about
	// the next packet. Do not turn a transient miss into a sticky one.
	return nil, 0
}

func storeUDPTuple(q Query, id Identity) {
	publishUDPTuple(context.Background(), q, id)
}

func publishUDPTuple(ctx context.Context, q Query, id Identity) Identity {
	if q.Network != "udp" || !q.Source.IsValid() || q.Source.Port() == 0 || q.Source.Addr().IsUnspecified() {
		return id
	}
	result, ttl := udpTupleResult(id)
	now := time.Now()
	udpTupleCache.Lock()
	defer udpTupleCache.Unlock()
	if q.refresh != nil && udpTupleCache.m[q.Source].refresh != q.refresh {
		// A same-source replacement wins even if the old syscall succeeded.
		return unavailableIdentity("changed").at(stageRecheck)
	}
	if ctx.Err() != nil {
		if q.refresh != nil {
			delete(udpTupleCache.m, q.Source)
		}
		return CanceledIdentity()
	}
	if result == nil {
		delete(udpTupleCache.m, q.Source)
		return id
	}
	if udpTupleCache.m == nil {
		udpTupleCache.m = make(map[netip.AddrPort]udpTupleEntry, 64)
	} else if len(udpTupleCache.m) >= 1024 {
		// A retry at an existing source needs no room or full locked sweep.
		if _, replacing := udpTupleCache.m[q.Source]; !replacing {
			for k, v := range udpTupleCache.m {
				if v.refresh == nil && !v.live(now) {
					delete(udpTupleCache.m, k)
				}
			}
			// Amortize the locked expiry sweep over at least 64 new
			// sources. Never evict an in-flight generation, even after
			// expiry; its original TTL still bounds reply permission.
			if len(udpTupleCache.m) > 1024-64 {
				for k, v := range udpTupleCache.m {
					if v.refresh == nil {
						delete(udpTupleCache.m, k)
						if len(udpTupleCache.m) <= 1024-64 {
							break
						}
					}
				}
				if len(udpTupleCache.m) >= 1024 {
					return id // never exceed the cap, even if all entries are pinned
				}
			}
		}
	}
	// Use the measured cost of the last full scan, not a fixed fraction
	// of every TTL. A fast scan does not justify frequent extra queries.
	// Never advance two consecutive generations. In particular a 40ms
	// wildcard proof with an 8ms lookup must still be a hit at t=32ms
	// after publication. Cap the advance of short proofs to 1/8 TTL.
	lead := min(tupleBudget, ttl/8, q.lookupDuration+time.Millisecond)
	if q.refresh != nil {
		lead = 0
	}
	udpTupleCache.m[q.Source] = udpTupleEntry{id: result, expires: now.UnixNano() + int64(ttl), deadline: now.Add(ttl), refreshAt: now.UnixNano() + int64(ttl-lead)}
	return id
}

// OWNER_PID ABI: TCP4 row=24, TCP6 row=56; UDP4 row=12, UDP6
// row=28; each table starts with a DWORD count. Ports are network order.
func ownerRows(ctx context.Context, q Query) ([]Row, string, uint32) {
	if ctx.Err() != nil {
		return nil, "unknown", 0
	}
	if !q.Source.IsValid() || q.Source.Port() == 0 || q.Source.Addr().IsUnspecified() || q.Source.Addr().Zone() != "" {
		return nil, "unsupported", 0
	}
	fam := uintptr(2)
	if q.Source.Addr().Is6() {
		fam = 23
	}
	proc := tcpTable
	class := uintptr(5)
	size := 24
	if fam == 23 {
		size = 56
	}
	isTCP := q.Network == "tcp"
	if q.Network == "udp" {
		proc = udpTable
		class = 1
		size = 12
		if fam == 23 {
			size = 28
		}
	} else if !isTCP {
		return nil, "unsupported", 0
	}
	if isTCP && (!q.Destination.IsValid() || q.Destination.Port() == 0 || q.Destination.Addr().IsUnspecified() || q.Destination.Addr().Zone() != "" || q.Source.Addr().Is4() != q.Destination.Addr().Is4()) {
		return nil, "unsupported", 0
	}
	wantSP := q.Source.Port()
	wantDP := q.Destination.Port()

	bp := tableBufPool.Get().(*[]byte)
	defer tableBufPool.Put(bp)
	buf := *bp

	n := uint32(len(buf))
	call := func() uintptr {
		var start time.Time
		if q.tunUDP {
			start = time.Now()
		}
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, fam, class, 0)
		if q.tunUDP {
			udpStats.table.observe(time.Since(start))
		}
		return r
	}
	r := call()
	for tries := 0; tries < 3; tries++ {
		if ctx.Err() != nil {
			return nil, "unknown", 0
		}
		if r == 122 {
			if n < 4 {
				return nil, "changed", 0
			}
			if n > 16<<20 {
				return nil, "unsupported", 0
			}
			alloc := n + uint32(32*size)
			if alloc < n || alloc > 16<<20 {
				alloc = 16 << 20
			}
			buf = make([]byte, alloc)
			if alloc <= 512<<10 {
				*bp = buf
			}
			n = alloc
			r = call()
			continue
		}
		if r != 0 {
			return nil, "denied", uint32(r)
		}
		if n < 4 || int(n) > len(buf) {
			return nil, "changed", 0
		}
		b := buf[:n]
		count := int(binary.LittleEndian.Uint32(b))
		if count > (len(b)-4)/size {
			return nil, "changed", 0
		}
		var rows []Row
		for i := 0; i < count; i++ {
			if i&255 == 0 && ctx.Err() != nil {
				return nil, "unknown", 0
			}
			v := b[4+i*size : 4+(i+1)*size]
			var src, dst netip.Addr
			var sp, dp uint16
			var pid uint32
			if fam == 2 {
				if isTCP {
					if binary.LittleEndian.Uint32(v) != 5 {
						continue
					}
					sp = binary.BigEndian.Uint16(v[8:10])
					if sp != wantSP {
						continue
					}
					dp = binary.BigEndian.Uint16(v[16:18])
					if dp != wantDP {
						continue
					}
					src = netip.AddrFrom4([4]byte(v[4:8]))
					dst = netip.AddrFrom4([4]byte(v[12:16]))
					pid = binary.LittleEndian.Uint32(v[20:24])
				} else {
					sp = binary.BigEndian.Uint16(v[4:6])
					if sp != wantSP {
						continue
					}
					src = netip.AddrFrom4([4]byte(v[0:4]))
					pid = binary.LittleEndian.Uint32(v[8:12])
				}
			} else {
				sp = binary.BigEndian.Uint16(v[20:22])
				if sp != wantSP {
					continue
				}
				if binary.LittleEndian.Uint32(v[16:20]) != 0 {
					continue
				}
				src = netip.AddrFrom16([16]byte(v[:16]))
				if isTCP {
					if binary.LittleEndian.Uint32(v[48:52]) != 5 || binary.LittleEndian.Uint32(v[40:44]) != 0 {
						continue
					}
					dp = binary.BigEndian.Uint16(v[44:46])
					if dp != wantDP {
						continue
					}
					dst = netip.AddrFrom16([16]byte(v[24:40]))
					pid = binary.LittleEndian.Uint32(v[52:56])
				} else {
					pid = binary.LittleEndian.Uint32(v[24:28])
				}
			}
			row := Row{Source: netip.AddrPortFrom(src.Unmap(), sp), PID: pid}
			if dst.IsValid() {
				row.Destination = netip.AddrPortFrom(dst.Unmap(), dp)
			}
			rows = append(rows, row)
		}
		return rows, "known", 0
	}
	return nil, "changed", 0
}
func stamp(h windows.Handle) (uint64, error) {
	var c, e, k, u windows.Filetime
	err := windows.GetProcessTimes(h, &c, &e, &k, &u)
	return uint64(c.HighDateTime)<<32 | uint64(c.LowDateTime), err
}
func processRunning(h windows.Handle) bool {
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil || e.LowDateTime != 0 || e.HighDateTime != 0 {
		return false
	}
	var code uint32
	return windows.GetExitCodeProcess(h, &code) == nil && code == 259
}
func nativeUnavailable(status string, code uint32) Identity {
	id := unavailableIdentity(status)
	if status == "denied" {
		id.Cause = "local_denied"
	}
	id.Win32 = code
	return id
}

func nativeDenied(err error) Identity {
	var code syscall.Errno
	_ = errors.As(err, &code)
	return nativeUnavailable("denied", uint32(code))
}

func lookupLocal(ctx context.Context, q Query) Identity {
	if ctx.Err() != nil {
		return CanceledIdentity()
	}
	// Reject a process created between the first snapshot and OpenProcess:
	// a recycled PID must not make a different process look like that owner.
	var started windows.Filetime
	windows.GetSystemTimeAsFileTime(&started)
	before := uint64(started.HighDateTime)<<32 | uint64(started.LowDateTime)
	var tableCode uint32
	var transientTable bool
	id := resolveCurrent(q, func(q Query) ([]Row, string) {
		rows, status, code := ownerRows(ctx, q)
		// Only the primary table can fail before observing any candidate.
		// Do not retry access denial, a failed dual-stack check or recheck.
		transientTable = q.tunUDP && status == "denied" && (code == uint32(windows.ERROR_BUSY) || code == uint32(windows.ERROR_RETRY))
		if q.refresh != nil {
			binding, state := tunCandidate(rows, q)
			if status != "known" || state != "known" || binding.pid != q.ActiveUDP.pid || binding.proofKind() != q.ActiveUDP.proof {
				q.refresh.stop() // fence before any secondary table syscall
			}
		}
		// Check both snapshots for competing dual-stack sockets before
		// widening attribution beyond the old singleton-exact proof.
		if q.tunUDP && status == "known" && q.Source.Addr() == katTUN4 {
			if binding, state := tunCandidate(rows, q); state == "known" && binding.extended() {
				v6 := q
				v6.Source = netip.AddrPortFrom(netip.AddrFrom16(q.Source.Addr().As16()), q.Source.Port())
				peers, st, native := ownerRows(ctx, v6)
				if st != "known" {
					q.refresh.stop()
					tableCode = native
					return nil, st
				}
				if competingDualStack(peers, q, binding.pid) {
					q.refresh.stop()
					return nil, "ambiguous"
				}
			}
		}
		tableCode = code
		return rows, status
	}, func(pid uint32) (Identity, func() bool, func()) {
		if ctx.Err() != nil {
			return CanceledIdentity(), nil, nil
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			return nativeDenied(err).at(stageOpenProcess), nil, nil
		}
		close := func() { windows.CloseHandle(h) }
		created, err := stamp(h)
		if err != nil {
			return nativeDenied(err).at(stageProcessTime), nil, close
		}
		if !processCreatedBefore(created, before) || q.refresh != nil && created != q.ActiveUDP.stamp {
			q.refresh.stop()
			return unavailableIdentity("changed").at(stageProcessTime), nil, close
		}
		if !processRunning(h) {
			return unavailableIdentity("changed").at(stageProcessAlive), nil, close
		}
		ibp := imageBufPool.Get().(*[]uint16)
		b := *ibp
		n := uint32(len(b))
		err = windows.QueryFullProcessImageName(h, 0, &b[0], &n)
		if err != nil {
			imageBufPool.Put(ibp)
			return nativeDenied(err).at(stageReadImage), nil, close
		}
		if n == 0 || n > uint32(len(b)) {
			imageBufPool.Put(ibp)
			return unavailableIdentity("unknown").at(stageReadImage), nil, close
		}
		path := windows.UTF16ToString(b[:n])
		imageBufPool.Put(ibp)
		name := filepath.Base(path)
		if !filepath.IsAbs(path) || name == "" || name == "." || strings.ContainsAny(name, `/\`) {
			return unavailableIdentity("unknown").at(stageReadImage), nil, close
		}
		var session uint32
		if err := windows.ProcessIdToSessionId(pid, &session); err != nil {
			return nativeDenied(err).at(stageProcessSession), nil, close
		}
		valid := func() bool {
			now, err := stamp(h)
			return err == nil && processProofCurrent(created, now, processRunning(h)) && ctx.Err() == nil
		}
		return Identity{Name: name, Path: path, Status: "known", PID: pid, Stamp: created}, valid, close
	})
	if ctx.Err() != nil {
		return CanceledIdentity()
	}
	if id.Status != "known" && tableCode != 0 {
		id = nativeUnavailable(id.Status, tableCode).at(id.stage)
		id.udpTransient = transientTable && id.stage == stageOwnerTable
	}
	return id
}

func Lookup(ctx context.Context, q Query) Identity {
	control := Query{Network: "tcp", Source: q.ControlSource, Destination: q.ControlDestination}
	if !control.Source.IsValid() {
		control.Source, control.Destination = q.Source, q.Destination
	}
	rows, status, code := ownerRows(ctx, control)
	if status != "known" {
		if status == "unknown" { // ownerRows only returns unknown on cancellation.
			return nativeUnavailable(status, code).at(stageCanceled)
		}
		return nativeUnavailable(status, code).at(stageOwnerTable)
	}
	pid, status := unique(rows, control)
	if status != "known" {
		return ownerFailure(status)
	}
	if pid == uint32(os.Getpid()) {
		if id, ok := httpIdentity(ctx, q); ok && q.Network == "tcp" {
			return id
		}
		if q.Network == "tcp" {
			return unavailableIdentity("unknown").at(stageHTTPOrigin)
		}
		return ownerFailure("unknown")
	}
	ctl := lookupLocal(ctx, control)
	if q.Network == "tcp" && control.Source == q.Source && control.Destination == q.Destination {
		return ctl
	}
	return lookupLocal(ctx, Query{Network: q.Network, Source: q.Source, Destination: q.Destination})
}

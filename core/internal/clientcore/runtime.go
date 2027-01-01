package clientcore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"github.com/shui1iao/Kat/internal/clientegress"
	"github.com/shui1iao/Kat/internal/elevated"
	"github.com/shui1iao/Kat/internal/kernel"
	"github.com/shui1iao/Kat/internal/stats"
	"github.com/shui1iao/Kat/internal/tunplatform"
	"github.com/shui1iao/Kat/internal/userio"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

type tunManager interface {
	Prepare(context.Context) (tunplatform.Prepared, error)
	Commit(context.Context, uint64) (tunplatform.Status, error)
	Disable(context.Context) (tunplatform.Status, error)
	Status() tunplatform.Status
	Close() error
	SetExcludeCIDRs(context.Context, []netip.Prefix) error
	DataPlaneMemoryStats() (uint64, uint64, uint64, bool)
}

type Host struct {
	tunSession *elevated.Session
	tun        tunManager
	ipMu       sync.Mutex
	ipDisabled bool
	ipLife     context.Context
	ipCancel   context.CancelFunc

	diagTransport func(*http.Transport) http.RoundTripper // I/O-only offline HTTP fixture seam, never IPC/config

	originRun   sync.Mutex // automatic location must not block a user-initiated check
	diagRun     sync.Mutex
	diagCacheMu sync.Mutex
	diagCache   map[string]*diagnosticReply

	iconMu        sync.Mutex
	iconPending   map[string]chan struct{}
	iconWG        sync.WaitGroup
	iconCtx       context.Context
	iconCancel    context.CancelFunc
	iconClosed    bool
	iconFetch     func(context.Context, string) ([]byte, error)
	iconTransport func(*http.Transport) http.RoundTripper

	allRound                 *probeRound
	groupRounds              map[string]*probeRound
	allProbeOutcome          *probeOutcome
	groupProbeOutcomes       map[string]probeOutcome
	manualNodes              map[string]context.Context
	activeManualProbes       int
	bootstrapLife            context.Context
	bootstrapCancel          context.CancelFunc
	bootstrapRequests        map[context.Context]context.CancelFunc
	stageWrite               func(string, []byte) error // Same I/O-only test seam as fullFetch; never exposed through configuration.
	fullPending              *subscriptionPending
	fullCandidates           map[string]*subscriptionPending
	expiredFullTexts         map[[32]byte]bool
	resourceUsing            map[string]int
	sharedDBMu               sync.Mutex // Serialize migration writes with refresh commit/rollback; acquire after mu.
	fullFetch                func(context.Context, string, *clientegress.Policy, int64) ([]byte, error)
	logs                     logRing
	trend                    memoryTrend // protected by mu
	connectionLogs           connectionRing
	dnsLogs                  dnsRing
	kernelLogs               kernelLogRing
	manualCtx                context.Context
	manualCancel             context.CancelFunc
	manualWG                 sync.WaitGroup
	manualPolicy             *kernel.ManualProbePolicy
	retiredBridges           []*httpBridge
	mixed                    *mixedBridge
	retiredMixed             []*mixedBridge
	egressSwitch             clientegress.Switch
	egress                   *clientegress.Policy
	egressOptions            clientegress.Options
	egressGeneration         uint64
	egressPhysicalGeneration uint64
	egressFrozen             bool
	mu                       sync.Mutex
	workspace, path          string
	sourceInfo               os.FileInfo
	release                  func()
	doc                      document
	server                   *kernel.Server
	connectionInstance       string // Flow IDs are local to one server lifetime.
	bridge                   *httpBridge
	probeCtx                 context.Context
	probeCancel              context.CancelFunc
	probeWG                  sync.WaitGroup
	state                    string
	probeGeneration          uint64
	probes                   map[string]kernel.ProbeResult
	groupProbes              map[probeKey]*kernel.ProbeResult
	history                  history
	speed                    speedHistory
	recentMemory             recentMemory
	speedTicker              *time.Ticker
	cancel                   context.CancelFunc
	done                     chan struct{}
	localReady               bool
	updatePrepared           bool // Final Close must recheck the accepted source after a strict prepare.
	starting                 atomic.Bool
	closing                  atomic.Bool
	fastSnap                 atomic.Pointer[fastHostSnapshot]
}

type fastHostSnapshot struct {
	text      string
	path      string
	format    DocumentFormat
	mode      string
	httpPort  int
	socksPort int
	allowLAN  bool
	mixedPort int
	totalUp   uint64
	totalDown uint64
}

func (h *Host) publishFastSnapshotLocked() {
	h.fastSnap.Store(&fastHostSnapshot{
		text:      h.doc.text,
		path:      h.path,
		format:    h.doc.format,
		mode:      h.doc.client.Mode,
		httpPort:  h.doc.client.HTTPPort,
		socksPort: h.doc.client.SOCKSPort,
		allowLAN:  h.doc.client.AllowLAN,
		mixedPort: h.doc.client.MixedPort,
		totalUp:   h.history.TotalUp,
		totalDown: h.history.TotalDown,
	})
}

func (h *Host) retireBridgeLocked(old *httpBridge) {
	if old == nil {
		return
	}
	prevLen := len(h.retiredBridges)
	alive := h.retiredBridges[:0]
	for _, rb := range h.retiredBridges {
		if !rb.isClosed() {
			alive = append(alive, rb)
		}
	}
	for i := len(alive); i < prevLen; i++ {
		h.retiredBridges[i] = nil
	}
	h.retiredBridges = append(alive, old)
}

func (h *Host) retireMixedLocked(old *mixedBridge) {
	if old == nil {
		return
	}
	prevLen := len(h.retiredMixed)
	alive := h.retiredMixed[:0]
	for _, rm := range h.retiredMixed {
		if !rm.isClosed() {
			alive = append(alive, rm)
		}
	}
	for i := len(alive); i < prevLen; i++ {
		h.retiredMixed[i] = nil
	}
	h.retiredMixed = append(alive, old)
}

func prefixesEqual(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func Open(workspace string) (*Host, error) { return openWorkspace(workspace, nil) }
func openWorkspace(workspace string, expected *elevated.Checkpoint) (*Host, error) {
	if e := userio.Check(); e != nil {
		return nil, e
	}
	if !filepath.IsAbs(workspace) {
		return nil, errors.New("workspace must be absolute")
	}
	if st, e := userio.Lstat(workspace); e == nil && (!st.IsDir() || st.Mode()&os.ModeSymlink != 0) {
		return nil, errors.New("workspace must be a private directory")
	}
	if e := userio.MkdirAll(workspace, 0700); e != nil {
		return nil, errors.New("cannot create workspace")
	}
	if e := secureWorkspace(workspace); e != nil {
		return nil, errors.New("cannot secure workspace")
	}
	pd := filepath.Join(workspace, "providers")
	if st, e := userio.Lstat(pd); e == nil && (!st.IsDir() || st.Mode()&os.ModeSymlink != 0) {
		return nil, errors.New("invalid provider directory")
	}
	if e := userio.MkdirAll(pd, 0700); e != nil {
		return nil, e
	}
	if e := secureWorkspace(pd); e != nil {
		return nil, e
	}
	release, e := stats.Lock(filepath.Join(workspace, "client-workspace"))
	if e != nil {
		return nil, errors.New("workspace in use or unavailable")
	}
	found, e := documentCandidates(workspace)
	if expected != nil && (e != nil || len(found) != 1) {
		release()
		return nil, fail("handover_source", "", "Saved source set changed")
	}
	if e != nil {
		release()
		return nil, errors.New("cannot inspect client document candidates")
	}
	if len(found) > 1 {
		release()
		return nil, candidateConflict(found)
	}
	format := FormatJSON
	if len(found) == 1 {
		format = found[0]
	}
	h := &Host{workspace: workspace, path: filepath.Join(workspace, format.filename()), release: release, state: "stopped", probes: map[string]kernel.ProbeResult{}, done: make(chan struct{})}
	h.iconCtx, h.iconCancel = context.WithCancel(context.Background())
	h.iconPending = map[string]chan struct{}{}
	if len(found) == 0 {
		if e = exclusiveDocumentWrite(h.path, []byte(initialDocument)); e != nil {
			release()
			return nil, errors.New("cannot initialize client document")
		}
	}
	found, e = documentCandidates(workspace)
	if e != nil || len(found) == 0 {
		release()
		return nil, errors.New("cannot inspect client document candidates")
	}
	if len(found) > 1 {
		release()
		return nil, candidateConflict(found)
	}
	b, e := readPrivate(h.path, maxDocument)
	if expected != nil {
		// Check exactly the bytes we will decode. The workspace lock excludes
		// other Hosts but cannot keep external editors from replacing a file.
		hist, err := readPrivate(filepath.Join(workspace, "traffic-history.json"), 64<<10)
		if e != nil || (err != nil && !os.IsNotExist(err)) || checkpointFor(b, hist) != *expected {
			release()
			return nil, fail("handover_checkpoint", "", "Committed source or history changed")
		}
		_ = h.loadHistoryBytes(hist, err)
	} else if e != nil {
		release()
		return nil, errors.New("cannot read client document")
	}
	histDone := make(chan struct{})
	go func() {
		h.loadSpeedHistory()
		h.loadMemoryTrend(time.Now())
		// Statistics are optional. loadHistory retains any error as a write
		// barrier; do not block a usable workspace on a damaged statistics file.
		if expected == nil {
			_ = h.loadHistory()
		}
		close(histDone)
	}()
	var de *Error
	h.doc, de = parseDocument(string(b), workspace, format)
	<-histDone
	if de != nil {
		release()
		return nil, de
	}
	h.setIPPolicy(!h.doc.client.IPv6)
	h.sourceInfo, e = userio.Lstat(h.path)
	if e != nil || !matchesSource(h.path, string(b), h.sourceInfo) {
		release()
		return nil, fail("document_changed", "text", "Saved document changed externally; reopen before applying")
	}
	if e := h.migrateIPv6(); e != nil {
		release()
		return nil, e
	}
	needsUpgrade := false
	if len(h.doc.projection) == 0 || bytes.Contains(h.doc.projection, []byte(`"subscriptions"`)) {
		root, _ := sourceJSON(h.doc)
		owners, _ := subscriptionsOf(root)
		for _, s := range owners {
			needsUpgrade = needsUpgrade || s.Model < 2
		}
	}
	if needsUpgrade {
		// Frozen v1 backup is not part of the rotating transaction backups. Candidate
		// 13 rejects v2 fields; rollback must restore this exact private source.
		backup := filepath.Join(workspace, "subscription-v1-before-upgrade."+string(format))
		if _, err := userio.Lstat(backup); os.IsNotExist(err) {
			if err := exclusiveDocumentWrite(backup, []byte(h.doc.text)); err != nil {
				release()
				return nil, errors.New("cannot back up subscription migration")
			}
		}
		text, err := recordSubscriptionEdits(h.doc, h.doc)
		if err != nil {
			release()
			return nil, errors.New("cannot migrate subscription ownership")
		}
		if _, err := h.Apply(text, format); err != nil {
			release()
			return nil, err
		}
	}
	h.publishFastSnapshotLocked()
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.speedTicker = time.NewTicker(speedInterval)
	h.speedTicker.Stop()
	go h.sampleLoop(ctx)
	return h, nil
}
func (h *Host) Document() any {
	if h.mu.TryLock() {
		defer h.mu.Unlock()
		return map[string]any{"text": h.doc.text, "path": h.path, "running": h.server != nil, "format": h.doc.format}
	}
	if h.starting.Load() {
		if snap := h.fastSnap.Load(); snap != nil {
			return map[string]any{"text": snap.text, "path": snap.path, "running": false, "format": snap.format}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return map[string]any{"text": h.doc.text, "path": h.path, "running": h.server != nil, "format": h.doc.format}
}
func (h *Host) requestedFormatLocked(formats []DocumentFormat) DocumentFormat {
	if len(formats) != 0 {
		return formats[0]
	}
	return h.doc.format
}
func (h *Host) Validate(text string, formats ...DocumentFormat) *Error {
	_, e := h.validateDocument(text, formats...)
	return e
}
func (h *Host) validateDocument(text string, formats ...DocumentFormat) (any, *Error) {
	h.mu.Lock()
	format := h.requestedFormatLocked(formats)
	delta := legacyDelta(h.doc, document{text: text, format: format})
	h.mu.Unlock()
	if delta != nil {
		return nil, delta
	}
	d, e := parseDocument(text, h.workspace, format)
	if e != nil {
		return nil, e
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := legacyDelta(h.doc, d); e != nil {
		return nil, e
	}
	// The desktop validates both the currently accepted document and its
	// replacement before touching network state. A canceled preview must not
	// invalidate the accepted baseline, even if the two were byte-identical.
	if text != h.doc.text || format != h.doc.format {
		if _, err := h.subscriptionCandidateLocked(text, format); err != nil {
			return nil, err
		}
	}
	return d.validation(), nil
}
func (h *Host) Apply(text string, formats ...DocumentFormat) (any, *Error) {
	return h.applyContext(context.Background(), text, formats...)
}
func (h *Host) applyContext(ctx context.Context, text string, formats ...DocumentFormat) (result any, failure *Error) {
	if ctx.Err() != nil {
		return nil, requestCanceled()
	}
	var acceptedSwitch *kernel.ClientRouteSwitch
	var appliedGeneration uint64
	h.mu.Lock()
	defer func() {
		h.mu.Unlock()
		// Finish synchronously, but never hold up other host requests for
		// rule replay. CloseChanged fences a superseding publication itself.
		if acceptedSwitch != nil {
			acceptedSwitch.CloseChanged(appliedGeneration)
		}
	}()
	if ctx.Err() != nil {
		return nil, requestCanceled()
	}
	pending, candidateErr := h.subscriptionCandidateLocked(text, h.requestedFormatLocked(formats))
	if candidateErr != nil {
		return nil, candidateErr
	}
	pendingID := ""
	isDownload := false
	if pending != nil {
		if pending.activation != nil {
			original := *pending.activation
			if e := h.prepareSubscriptionActivation(&original, h.doc.config); e != nil {
				return nil, e
			}
		}
		pendingID = pending.ID
		isDownload = pending.Refresh
	}
	var applyFailure *Error
	defer func() {
		if failure != nil && pendingID != "" && isDownload {
			h.recordSubscriptionStatusLocked(pendingID, failure)
		}
	}()
	if e := legacyDelta(h.doc, document{text: text, format: h.requestedFormatLocked(formats)}); e != nil {
		return nil, e
	}
	d, e := parseDocument(text, h.workspace, h.requestedFormatLocked(formats))
	if e != nil {
		return nil, e
	}
	if e := d.dnsEnableError(); e != nil {
		return nil, e
	}
	if e := legacyDelta(h.doc, d); e != nil {
		return nil, e
	}
	selection := pending == nil && selectionOnly(h.doc, d)
	if pending == nil {
		normalized, err := recordSubscriptionEdits(h.doc, d)
		if err != nil {
			return nil, fail("subscription_conflict", "subscriptions", "Cannot record local subscription changes")
		}
		if normalized != d.text {
			d, e = parseDocument(normalized, h.workspace, d.format)
			if e != nil {
				return nil, e
			}
		}
	}

	refresh := pending != nil
	priorProbes := map[string]kernel.ProbeResult{}
	if refresh {
		if h.server != nil {
			h.syncProbeGenerationLocked(h.server.GenerationID())
		}
		for name, p := range h.probes {
			priorProbes[name] = p
		}
		if h.server != nil {
			for _, g := range h.server.GroupSnapshots() {
				for _, m := range g.Members {
					if !m.Probed || m.ProbeAt.IsZero() {
						continue
					}
					p := memberObservation(m)
					if priorProbes[m.Name].At.Before(p.At) {
						priorProbes[m.Name] = p
					}
				}
			}
		}
	}
	if pendingID != "" && isDownload {
		r, _ := sourceJSON(d)
		subs, _ := subscriptionsOf(r)
		for i := range subs {
			if subs[i].ID == pendingID {
				subs[i].Updated = time.Now().Unix()
			}
		}
		r["subscriptions"] = rawJSON(subs)
		if completed, err := renderSubscriptionSource(d, r); err == nil {
			if parsed, err := parseDocument(completed, h.workspace, d.format); err == nil {
				d = parsed
			}
		}
	}
	tx, se := h.saveDocumentContextLocked(ctx, d)
	if se != nil {
		return nil, se
	}
	var next *httpBridge
	var nextMixed *mixedBridge
	sameHTTPPortHostSwap := h.server != nil && d.client.HTTPPort == h.doc.client.HTTPPort && d.client.AllowLAN != h.doc.client.AllowLAN
	sameMixedPortHostSwap := h.server != nil && d.client.MixedPort > 0 && d.client.MixedPort == h.doc.client.MixedPort && d.client.AllowLAN != h.doc.client.AllowLAN
	if h.server != nil && d.client.HTTPPort != h.doc.client.HTTPPort {
		var err error
		next, err = newHTTPBridgeWithBind(d.client.HTTPPort, d.client.SOCKSPort, d.client.AllowLAN, h.logs.record)
		if err != nil {
			if tx.rollback() != nil {
				return nil, fail("rollback_failed", "text", "Runtime retained; cannot restore accepted source")
			}
			return nil, fail("apply_failed", "client.http_port", "HTTP port unavailable; file and runtime unchanged")
		}
		defer func() {
			if next != nil {
				next.close()
			}
		}()
	}
	if h.server != nil && d.client.MixedPort > 0 && d.client.MixedPort != h.doc.client.MixedPort {
		targetHTTP := h.bridge
		if next != nil {
			targetHTTP = next
		}
		var err error
		nextMixed, err = newMixedBridge(d.client.MixedPort, d.client.AllowLAN, targetHTTP, d.client.SOCKSPort)
		if err != nil {
			if tx.rollback() != nil {
				return nil, fail("rollback_failed", "text", "Runtime retained; cannot restore accepted source")
			}
			return nil, fail("apply_failed", "client.mixed_port", "Mixed port unavailable; file and runtime unchanged")
		}
		defer func() {
			if nextMixed != nil {
				nextMixed.close()
			}
		}()
	}
	if e := tx.checkPublished(); e != nil {
		if tx.rollback() != nil {
			return nil, fail("rollback_failed", "text", "Runtime retained; saved files changed externally; backup retained")
		}
		return nil, e
	}

	if selection && h.server != nil {
		changed := manualSelectionChanges(h.doc.config, d.config)
		var ids []uint64
		if d.client.CloseOnSwitch == nil || *d.client.CloseOnSwitch {
			ids = h.server.ClientGroupConnectionIDsContext(ctx, changed)
		}
		changes := []kernel.GroupConfig{}
		for _, gc := range d.config.Groups {
			for _, name := range changed {
				if gc.Name == name {
					changes = append(changes, gc)
				}
			}
		}
		if err := h.server.ClientApplySelections(ctx, changes); err != nil {
			if tx.rollback() != nil {
				return nil, fail("rollback_failed", "text", "Cannot restore accepted source")
			}
			if ctx.Err() != nil {
				return nil, requestCanceled()
			}
			return nil, fail("apply_failed", "kernel.groups", "Selection retained; source restored")
		}
		tx.accept()
		h.doc = d
		h.publishFastSnapshotLocked()
		if len(ids) > 0 {
			h.server.ClientCloseConnections(ids)
		}
		return map[string]any{"text": d.text, "path": h.path, "applied": true, "format": d.format, "selection_only": true}, nil
	}
	applyRuntime := true
	if pendingID != "" {
		before, _ := sourceJSON(h.doc)
		after, _ := sourceJSON(d)
		applyRuntime = !sameJSON(before["kernel"], after["kernel"]) || !sameJSON(before["client"], after["client"])
	}
	applied := h.server != nil && applyRuntime
	var switchedIDs []uint64
	var routeSwitch *kernel.ClientRouteSwitch
	// Subscription refresh is not a user selection. Failed/canceled writes do
	// not close anything; commit first, then close the captured old flows only.
	if applied && pending == nil && (d.client.CloseOnSwitch == nil || *d.client.CloseOnSwitch) {
		switchedIDs = h.server.ClientGroupConnectionIDsContext(ctx, manualSelectionChanges(h.doc.config, d.config))
		if manualRouteSwitch(h.doc.client, d.client) {
			routeSwitch = h.server.ClientCaptureRouteSwitchContext(ctx)
		}
	}
	tunExcludeUpdated := false
	if h.tun != nil && !prefixesEqual(h.doc.tunExcludeCIDRs, d.tunExcludeCIDRs) {
		if err := h.tun.SetExcludeCIDRs(ctx, d.tunExcludeCIDRs); err != nil {
			h.syncTUNEgressLocked()
			fileErr := tx.rollback()
			if fileErr == nil && ctx.Err() != nil && tunplatform.Describe("route_install", err).Code != "RECOVERY_PENDING" && !h.tun.Status().CleanupPending {
				return nil, requestCanceled()
			}
			failure := h.tunFailure(err)
			if fileErr != nil {
				out := fail("rollback_failed", "text", "TUN routes failed to update; file restoration FAILED; retry previous document")
				out.Tun = failure.Tun
				return nil, out
			}
			return nil, failure
		}
		tunExcludeUpdated = true
	}
	if applied {
		// The saved candidate is still reversible until the kernel admits
		// commit. After that call succeeds, finish acceptance even if the
		// caller cancels: never report cancellation for a committed change.
		reload, err := h.server.ApplyConfigContext(ctx, h.runtimeConfig(d))
		if err != nil {
			lostSOCKS := !h.ownsSOCKSLocked()
			if failure := h.rollbackApplyLocked(tx, tunExcludeUpdated, lostSOCKS); failure != nil {
				return nil, failure
			}
			if lostSOCKS {
				return nil, fail("rollback_failed", "client.socks_port", "SOCKS listener could not be restored; free the port and reload or restart core")
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, requestCanceled()
			}
			applyFailure = fail("apply_failed", "kernel", "Previous file and running generation restored")
			return nil, applyFailure
		}
		appliedGeneration = reload.Generation
		if sameHTTPPortHostSwap {
			old := h.bridge
			old.retire()
			swapped, err := newHTTPBridgeWithBind(d.client.HTTPPort, d.client.SOCKSPort, d.client.AllowLAN, h.logs.record)
			if err != nil {
				rollbackFailed := false
				// Best-effort restore previous HTTP listener host
				if restored, rerr := newHTTPBridgeWithBind(h.doc.client.HTTPPort, h.doc.client.SOCKSPort, h.doc.client.AllowLAN, h.logs.record); rerr == nil {
					restored.setServer(h.server)
					restored.start()
					h.bridge = restored
					h.retireBridgeLocked(old)
					if h.mixed != nil {
						h.mixed.updateTargets(h.bridge, h.doc.client.SOCKSPort)
					}
				} else {
					rollbackFailed = true
				}
				if _, rerr := h.server.ApplyConfig(h.runtimeConfig(h.doc)); rerr != nil {
					rollbackFailed = true
				}
				if failure := h.rollbackApplyLocked(tx, tunExcludeUpdated, rollbackFailed); failure != nil {
					return nil, failure
				}
				if rollbackFailed {
					return nil, fail("rollback_failed", "client.http_port", "HTTP port unavailable; local listener rollback failed, restart core required")
				}
				return nil, fail("apply_failed", "client.http_port", "HTTP port unavailable; file and runtime unchanged")
			}
			next = swapped
		}
		httpBridgeSwapped := false
		if next != nil {
			next.setServer(h.server)
			old := h.bridge
			h.bridge = next
			next = nil
			h.bridge.start()
			if !sameHTTPPortHostSwap {
				old.retire()
			}
			h.retireBridgeLocked(old)
			httpBridgeSwapped = true
		} else {
			h.bridge.setSOCKSPort(d.client.SOCKSPort)
		}
		if sameMixedPortHostSwap && h.mixed != nil {
			oldM := h.mixed
			oldM.retire()
			swappedM, err := newMixedBridge(d.client.MixedPort, d.client.AllowLAN, h.bridge, d.client.SOCKSPort)
			if err != nil {
				rollbackFailed := false
				if httpBridgeSwapped {
					swappedBridge := h.bridge
					swappedBridge.retire()
					if restoredHTTP, rerr := newHTTPBridgeWithBind(h.doc.client.HTTPPort, h.doc.client.SOCKSPort, h.doc.client.AllowLAN, h.logs.record); rerr == nil {
						restoredHTTP.setServer(h.server)
						restoredHTTP.start()
						h.bridge = restoredHTTP
						h.retireBridgeLocked(swappedBridge)
					} else {
						rollbackFailed = true
					}
				} else {
					h.bridge.setSOCKSPort(h.doc.client.SOCKSPort)
				}
				if restoredM, rerr := newMixedBridge(h.doc.client.MixedPort, h.doc.client.AllowLAN, h.bridge, h.doc.client.SOCKSPort); rerr == nil {
					restoredM.start()
					h.mixed = restoredM
					h.retireMixedLocked(oldM)
				} else {
					h.retireMixedLocked(oldM)
					h.mixed = nil
					rollbackFailed = true
				}
				if _, rerr := h.server.ApplyConfig(h.runtimeConfig(h.doc)); rerr != nil {
					rollbackFailed = true
				}
				if failure := h.rollbackApplyLocked(tx, tunExcludeUpdated, rollbackFailed); failure != nil {
					return nil, failure
				}
				if rollbackFailed {
					return nil, fail("rollback_failed", "client.mixed_port", "Mixed port unavailable; local listener rollback failed, restart core required")
				}
				return nil, fail("apply_failed", "client.mixed_port", "Mixed port unavailable; file and runtime unchanged")
			}
			nextMixed = swappedM
			h.retireMixedLocked(oldM)
			h.mixed = nil
		}
		if nextMixed != nil {
			nextMixed.updateTargets(h.bridge, d.client.SOCKSPort)
			oldM := h.mixed
			h.mixed = nextMixed
			nextMixed = nil
			h.mixed.start()
			if oldM != nil {
				oldM.retire()
				h.retireMixedLocked(oldM)
			}
		} else if d.client.MixedPort == 0 && h.mixed != nil {
			oldM := h.mixed
			h.mixed = nil
			oldM.retire()
			h.retireMixedLocked(oldM)
		} else if h.mixed != nil {
			h.mixed.updateTargets(h.bridge, d.client.SOCKSPort)
		}
	}
	tx.accept()
	if applied && len(switchedIDs) > 0 {
		h.server.ClientCloseConnections(switchedIDs)
	}
	acceptedSwitch = routeSwitch
	previous := h.doc
	acceptedDir := ""
	isSubscription := pending != nil
	if pending != nil {
		acceptedDir = pending.Dir
	}
	h.doc = d
	h.publishFastSnapshotLocked()
	if previous.client.IPv6 != d.client.IPv6 {
		h.setIPPolicy(!d.client.IPv6)
		h.cancelBootstrapLocked()
		h.egressSwitch.SetIPv6(d.client.IPv6)
		if h.tunSession == nil && h.egress != nil {
			h.egress.SetIPv6(d.client.IPv6)
		}
	}
	if pendingID != "" && isDownload {
		h.recordSubscriptionStatusLocked(pendingID, nil)
	}
	if pending != nil {
		for id, p := range h.fullCandidates {
			if p == pending {
				delete(h.fullCandidates, id)
			}
		}
		if h.fullPending == pending {
			h.fullPending = nil
		}
	}
	h.pruneStaleCandidatesLocked(acceptedDir)
	if applied {
		h.resetManualLocked()
		h.refreshLocalLocked()
	}
	if !isSubscription && !applied {
		h.resetProbeResultsLocked(0)
	}
	if isSubscription {
		// Carry over unchanged node history only, never group observations
		// from a replaced runtime generation.
		h.probes = priorProbes
		oldNodes, newNodes := map[string]json.RawMessage{}, map[string]json.RawMessage{}
		a, _ := sourceJSON(previous)
		b, _ := sourceJSON(d)
		for _, n := range rawArrayMust(a["kernel"], "outbounds") {
			oldNodes[rawName(n)] = n
		}
		for _, n := range rawArrayMust(b["kernel"], "outbounds") {
			newNodes[rawName(n)] = n
		}
		for _, n := range rawArrayMust(a["kernel"], "groups") {
			oldNodes[rawName(n)] = n
		}
		for _, n := range rawArrayMust(b["kernel"], "groups") {
			newNodes[rawName(n)] = n
		}
		for name := range h.probes {
			if name == "direct" || name == "reject" {
				continue
			}
			if !sameJSON(oldNodes[name], newNodes[name]) {
				delete(h.probes, name)
			}
		}
	}
	h.collectResourceVersionsLocked(previous, acceptedDir)
	// Return the exact accepted source, including recorded subscription state.
	// Echoing the submitted text leaves the client's next selection based on a
	// stale document and can turn a hot preference change into a full reload.
	return map[string]any{"text": d.text, "path": h.path, "applied": applied, "format": d.format}, nil
}

func (h *Host) ownsSOCKSLocked() bool {
	return h.server.OwnsListener(listenAddress(h.doc.client.AllowLAN, h.doc.client.SOCKSPort))
}

func (h *Host) refreshLocalLocked() {
	// A different process may answer a valid SOCKS greeting after a
	// failed rollback. Never use a probe to infer socket ownership.
	if !h.ownsSOCKSLocked() {
		h.localReady, h.state = false, "error"
		return
	}
	h.localReady = h.checkLocal()
	if h.localReady && h.state == "error" {
		h.state = "running"
	}
}

func (h *Host) startLocked() *Error {
	if e := h.doc.dnsEnableError(); e != nil {
		h.state = "error"
		return e
	}
	if h.server != nil {
		if h.state == "error" && !h.localReady {
			return fail("not_ready", "local", "Local listener unavailable; reload or restart core")
		}
		return nil
	}
	h.state = "starting"
	h.publishFastSnapshotLocked()
	h.starting.Store(true)
	defer h.starting.Store(false)
	b, e := newHTTPBridgeWithBind(h.doc.client.HTTPPort, h.doc.client.SOCKSPort, h.doc.client.AllowLAN, h.logs.record)
	if e != nil {
		h.state = "error"
		return fail("start_failed", "client.http_port", "HTTP port unavailable")
	}
	var m *mixedBridge
	if h.doc.client.MixedPort > 0 {
		m, e = newMixedBridge(h.doc.client.MixedPort, h.doc.client.AllowLAN, b, h.doc.client.SOCKSPort)
		if e != nil {
			b.close()
			h.state = "error"
			return fail("start_failed", "client.mixed_port", "Mixed port unavailable")
		}
	}
	// The switch is shared by all generations. Initialize it from accepted
	// state; subsequent family changes happen only after a successful apply.
	if clientegress.Supported {
		h.egressSwitch.SetIPv6(h.doc.client.IPv6)
	}
	s, e := kernel.Start(h.runtimeConfig(h.doc))
	if e != nil {
		if m != nil {
			m.close()
		}
		b.close()
		h.state = "error"
		return fail("start_failed", "kernel", "Kat could not start; document retained")
	}
	b.setServer(s)
	h.server, h.bridge, h.mixed = s, b, m
	h.connectionInstance = rand.Text()
	h.probeCtx, h.probeCancel = context.WithCancel(context.Background())
	h.resetManualLocked()
	h.history.resetBaseline()
	h.speed.resetBaseline()
	now := time.Now()
	h.sampleSpeedLocked(now)
	h.recentMemory.sample(now)
	h.speedTicker.Reset(speedInterval)
	h.sampleMemoryLocked(time.Now())
	h.state = "running"
	b.start()
	if m != nil {
		m.start()
	}
	h.refreshLocalLocked()
	if !h.localReady {
		_ = h.stopLocked()
		h.state = "error"
		return fail("not_ready", "local", "Local proxy protocol check failed")
	}
	return nil
}
func (h *Host) Start() (any, *Error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.startLocked()
	return h.statusLocked(), e
}
func (h *Host) stopLocked() *Error {
	return h.stopWithDrainLocked(2*time.Second, false)
}
func (h *Host) stopWithDrainLocked(drain time.Duration, allowTimeout bool) *Error {
	h.cancelBootstrapLocked()
	if h.tun != nil {
		if e := h.tun.Close(); e != nil {
			return h.tunFailure(e)
		}
		h.tun = nil
	}
	h.localReady = false
	if h.server == nil {
		h.state = "stopped"
		return nil
	}
	h.probeCancel()
	h.probeWG.Wait()
	h.manualWG.Wait()
	if h.mixed != nil {
		h.mixed.close()
		h.mixed = nil
	}
	for _, m := range h.retiredMixed {
		m.close()
	}
	h.retiredMixed = nil
	h.bridge.close()
	for _, b := range h.retiredBridges {
		b.close()
	}
	h.retiredBridges = nil
	ctx, cancel := context.WithTimeout(context.Background(), drain)
	defer cancel()
	e := h.server.Close(ctx)
	h.speedTicker.Stop()
	now := time.Now()
	h.sampleSpeedLocked(now)
	h.sampleLocked(now)
	_ = h.saveHistory()
	h.server = nil
	h.resetProbeResultsLocked(0)
	h.recentMemory = recentMemory{}
	h.speed.resetBaseline()
	if h.speed.dirty {
		_ = h.saveSpeedHistory(false)
	}
	h.connectionInstance = ""
	h.bridge = nil
	h.state = "stopped"
	if e != nil && !allowTimeout {
		return fail("drain_timeout", "runtime", "Core stopped after drain timeout")
	}
	return nil
}
func (h *Host) Stop() (any, *Error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.stopLocked()
	return h.statusLocked(), e
}
func (h *Host) Reload() (any, *Error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.server == nil {
		return nil, fail("not_running", "runtime", "Core is stopped")
	}
	if e := h.checkSourceLocked(); e != nil {
		return nil, e
	}
	// Reload only the already accepted source, never a new candidate or edited
	// external bytes. Original YAML comments and scalar tokens stay untouched.
	if _, e := h.server.ApplyConfig(h.runtimeConfig(h.doc)); e != nil {
		if !h.ownsSOCKSLocked() {
			h.localReady, h.state = false, "error"
			return nil, fail("reload_failed", "client.socks_port", "SOCKS listener unavailable; free the port and retry")
		}
		return nil, fail("reload_failed", "kernel", "Reload rejected; previous runtime retained")
	}
	if h.state == "error" && !h.localReady {
		h.refreshLocalLocked()
	}
	h.resetManualLocked()
	return h.statusLocked(), nil
}
func (h *Host) Close() error {
	h.closing.Store(true)
	h.ipMu.Lock()
	if h.ipCancel != nil {
		h.ipCancel()
	}
	h.ipMu.Unlock()
	h.iconMu.Lock()
	h.iconClosed = true
	if h.iconCancel != nil {
		h.iconCancel()
	}
	h.iconMu.Unlock()
	h.iconWG.Wait()
	h.cancel()
	<-h.done
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clearFullPendingLocked()
	e := h.stopWithDrainLocked(150*time.Millisecond, true)
	if h.updatePrepared {
		if se := h.checkSourceLocked(); se != nil && e == nil {
			e = fail("update_source_failed", "text", "Accepted source changed after update prepare")
		}
	}
	if he := h.saveHistory(); he != nil && e == nil {
		e = fail("history_save_failed", "traffic", "Cannot save history")
	}
	_ = h.saveSpeedHistory(false)
	if h.release != nil {
		if rows := h.trend.pending(time.Now(), true); rows != nil {
			_ = h.persistMemoryTrend(rows)
		}
		h.release()
		h.release = nil
	}
	if e != nil {
		return e
	}
	return nil
}

// Both the sidebar and tray edit the document. A stored global preference
// is inert in rule mode; direct-mode transitions are not selection changes.
func manualRouteSwitch(before, after Client) bool {
	return before.Mode == "rule" && after.Mode == "global" ||
		before.Mode == "global" && after.Mode == "rule" ||
		before.Mode == "global" && after.Mode == "global" && before.GlobalGroup != after.GlobalGroup
}

func manualSelectionChanges(before, after kernel.Config) []string {
	old := map[string][2]string{}
	for _, g := range before.Groups {
		old[g.Name] = [2]string{g.Selected, g.Fixed}
	}
	changed := []string{}
	for _, g := range after.Groups {
		if prev, ok := old[g.Name]; ok && prev != [2]string{g.Selected, g.Fixed} {
			changed = append(changed, g.Name)
		}
	}
	return changed
}

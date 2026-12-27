package clientcore

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shui1iao/Kat/internal/elevated"
	"github.com/shui1iao/Kat/internal/tunplatform"
	"github.com/shui1iao/Kat/internal/tunstack"
	"time"
)

// AttachElevated is native bootstrap only, after authenticated activation and
// unique writer acquisition. No JSON field can install this capability.
func (h *Host) AttachElevated(s *elevated.Session) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s == nil || h.tunSession != nil {
		return elevated.ErrIdentity
	}
	h.tunSession = s
	return nil
}
func (h *Host) makeTUNLocked() error {
	if h.tun != nil {
		return nil
	}
	if h.tunSession == nil {
		return tunplatform.At("make_session", "CORE_IDENTITY", elevated.ErrIdentity)
	}
	if h.server == nil || !h.localReady {
		return tunplatform.At("make_running", "CORE_NOT_READY", fail("not_ready", "runtime", "Start the core before enabling TUN"))
	}
	// Resolve the server-only ingress BEFORE OS creates/transfers any device.
	// It follows server.current() per flow, so reloads remain valid. From the
	// factory call onward every device/error close is exclusively DATA's.
	ingress, e := h.server.NewTUNIngress()
	if e != nil {
		return tunplatform.At("make_ingress", "CORE_INGRESS", e)
	}
	manager, e := tunplatform.New(tunplatform.Config{Launch: h.tunSession.Binding.TunLaunch, Broker: &tunplatform.JournalClient{Launch: h.tunSession.Binding.TunLaunch, Exchange: h.tunSession.Exchange}, Egress: &h.egressSwitch, ExcludeCIDRs: h.doc.tunExcludeCIDRs, Observe: func(d tunplatform.Diagnostic) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		h.tunSession.ReportTUN(ctx, d)
	}, Start: func(ctx context.Context, dev tunplatform.Device, fc tunplatform.FlowContext) (tunplatform.DataPlane, error) {
		return tunstack.StartManaged(ctx, tunstack.Config{Device: dev, Ingress: ingress, Admitting: fc.Admitting, Epoch: fc.Epoch})
	}})
	if e != nil {
		return e
	}
	h.tun = manager
	return nil
}
func (h *Host) tunFailure(e error) *Error {
	if e == nil {
		return nil
	}
	d := tunplatform.Describe("active_failure", e)
	if d.Code == "WAITING_NETWORK" && h.tun != nil {
		st := h.tun.Status()
		if st.State == "waiting_network" && st.CleanupComplete && !st.CleanupPending && st.Failure == nil {
			out := fail("WAITING_NETWORK", "network.tun", "Waiting for a usable physical network")
			out.Tun = &d
			return out
		}
	}
	if h.tunSession != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		recorded := h.tunSession.ReportTUN(ctx, d)
		cancel()
		d.Recorded = &recorded
	}
	out := fail("TUN_OPERATION_FAILED", "network.tun", "Owned core TUN operation did not complete; recovery state retained")
	out.Tun = &d
	return out
}

// All outer apply failures come here. A failed reverse update may itself
// have compensated back to the rejected candidate. Never leave it admitting.
func (h *Host) rollbackApplyLocked(tx *documentSave, routesChanged, localFailed bool) *Error {
	var failure *Error
	if routesChanged {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		err := h.tun.SetExcludeCIDRs(ctx, h.doc.tunExcludeCIDRs)
		cancel()
		if err != nil {
			h.cancelBootstrapLocked()
			stop, done := context.WithTimeout(context.Background(), 45*time.Second)
			st, stopErr := h.tun.Disable(stop)
			done()
			h.syncTUNEgressLocked()
			if stopErr != nil || st.Enabled || st.CleanupPending || !st.CleanupComplete {
				err = tunplatform.ServiceFailure("route_install", "RECOVERY_PENDING", nil, nil, errors.Join(err, stopErr))
			}
			failure = fail("rollback_failed", "client.tun_exclude_cidrs", "TUN route rollback failed; check TUN recovery before enabling again")
			failure.Tun = h.tunFailure(err).Tun
		}
	}
	if localFailed {
		h.localReady = h.checkLocal()
	}
	if tx.rollback() != nil {
		message := "Runtime retained; file restoration FAILED; retry previous document"
		if failure != nil {
			message = "Runtime rollback failed (restart core required); file restoration FAILED; retry previous document"
		} else if localFailed {
			message = "Local listener rollback failed (restart core required); file restoration FAILED; retry previous document"
		}
		out := fail("rollback_failed", "text", message)
		if failure != nil {
			out.Tun = failure.Tun
		}
		return out
	}
	if localFailed && failure != nil {
		failure.Message = "TUN and local listener rollback failed; restart core required"
	}
	return failure
}

func (h *Host) tunPrepare(ctx context.Context, params json.RawMessage) (any, *Error) {
	if e := decodeParams(params, &struct{}{}); e != nil {
		return nil, e
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := h.makeTUNLocked(); e != nil {
		return nil, h.tunFailure(e)
	}
	h.cancelBootstrapLocked()
	defer h.syncTUNEgressLocked()
	// A failed reverse update may have left the now-disabled manager's
	// dormant configuration at B. Only the accepted document can rearm it.
	if st := h.tun.Status(); !st.Enabled && (st.State == "off" || st.CleanupComplete) {
		if e := h.tun.SetExcludeCIDRs(ctx, h.doc.tunExcludeCIDRs); e != nil {
			return nil, h.tunFailure(e)
		}
	}
	p, e := h.tun.Prepare(ctx)
	return map[string]any{"token": p.Token, "tun": h.tun.Status()}, h.tunFailure(e)
}
func (h *Host) tunCommit(ctx context.Context, params json.RawMessage) (any, *Error) {
	var p struct {
		Token uint64 `json:"token"`
	}
	if e := decodeParams(params, &p); e != nil {
		return nil, e
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tun == nil || p.Token == 0 {
		return nil, h.tunFailure(tunplatform.At("commit_guard", "TUN_PREPARED_STALE", fail("invalid_params", "token", "Prepared TUN token required")))
	}
	h.cancelBootstrapLocked()
	defer h.syncTUNEgressLocked()
	s, e := h.tun.Commit(ctx, p.Token)
	return s, h.tunFailure(e)
}
func (h *Host) tunDisable(ctx context.Context, params json.RawMessage) (any, *Error) {
	if e := decodeParams(params, &struct{}{}); e != nil {
		return nil, e
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tun == nil {
		return tunplatform.Status{State: "off", CleanupComplete: true}, nil
	}
	h.cancelBootstrapLocked()
	defer h.syncTUNEgressLocked()
	s, e := h.tun.Disable(ctx)
	return s, h.tunFailure(e)
}
func (h *Host) tunStatus(params json.RawMessage) (any, *Error) {
	if e := decodeParams(params, &struct{}{}); e != nil {
		return nil, e
	}
	// A device transaction can take seconds. Never hold the sampling lock
	// while waiting for it, and never return a retired manager's answer.
	for {
		h.mu.Lock()
		manager := h.tun
		h.mu.Unlock()
		if manager == nil {
			return tunplatform.Status{State: "off", CleanupComplete: true}, nil
		}
		status := manager.Status()
		h.mu.Lock()
		current := h.tun == manager
		h.mu.Unlock()
		if current {
			return status, nil
		}
	}
}

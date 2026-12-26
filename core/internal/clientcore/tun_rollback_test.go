package clientcore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/tunplatform"
)

type rollbackTUN struct {
	fakeTUNManager
	t           *testing.T
	stage       string
	cancel      context.CancelFunc
	state       tunplatform.Status
	sets, stops int
}

func (m *rollbackTUN) Status() tunplatform.Status { return m.state }
func (m *rollbackTUN) checkRecovery(ctx context.Context) {
	deadline, ok := ctx.Deadline()
	if ctx.Err() != nil || !ok || time.Until(deadline) > 45*time.Second {
		m.t.Fatalf("rollback missing independent live deadline: %v %v", deadline, ctx.Err())
	}
}
func (m *rollbackTUN) SetExcludeCIDRs(ctx context.Context, p []netip.Prefix) error {
	m.sets++
	if m.sets == 1 {
		if len(p) != 1 || p[0].String() != "10.0.0.0/8" {
			m.t.Fatal(p)
		}
		switch m.stage {
		case "forward":
			m.cancel()
			m.state = tunplatform.Status{State: "error", CleanupPending: true}
			return tunplatform.ServiceFailure("route_install", "RECOVERY_PENDING", nil, nil, ctx.Err())
		case "kernel":
			m.cancel() // force kernel commit to reject the candidate
		}
		return nil
	}
	if len(p) != 0 {
		m.t.Fatal("old exclusions not requested", p)
	}
	if m.sets > 2 {
		return nil
	} // rearming the disabled manager
	m.checkRecovery(ctx)
	// The failed reverse transaction self-compensated to B, still enabled.
	return tunplatform.At("wal_write", "JOURNAL_WRITE", errors.New("reverse failed"))
}
func (m *rollbackTUN) Disable(ctx context.Context) (tunplatform.Status, error) {
	m.checkRecovery(ctx)
	m.stops++
	if m.stage == "kernel" {
		m.state = tunplatform.Status{State: "error", CleanupPending: true}
		return m.state, errors.New("withdrawal interrupted")
	}
	m.state = tunplatform.Status{State: "off", CleanupComplete: true, NetworkClear: true}
	return m.state, nil
}

func TestTUNApplyRecoverySurvivesCancellationAndOuterRollback(t *testing.T) {
	for _, stage := range []string{"forward", "kernel", "http", "mixed"} {
		t.Run(stage, func(t *testing.T) {
			h, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			hp, sp, mp := reserveFreeTCPPort(t), reserveFreeTCPPort(t), reserveFreeTCPPort(t)
			doc := func(lan bool, excludes string) string {
				return fmt.Sprintf(`{"schema_version":1,"client":{"mode":"direct","global_group":"","probe_url":"https://www.gstatic.com/generate_204","http_port":%d,"socks_port":%d,"mixed_port":%d,"allow_lan":%v,"ipv6":false,"tun_exclude_cidrs":%s},"kernel":{"security":{"allow_loopback":true}}}`, hp, sp, mp, lan, excludes)
			}
			if _, e := h.Apply(doc(false, `[]`)); e != nil {
				t.Fatal(e)
			}
			if _, e := h.Start(); e != nil {
				t.Fatal(e)
			}
			before, err := os.ReadFile(h.path)
			if err != nil {
				t.Fatal(err)
			}
			lan := stage == "http" || stage == "mixed"
			if lan {
				port := hp
				if stage == "mixed" {
					port = mp
				}
				blocker, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.2:%d", port))
				if err != nil {
					t.Fatal(err)
				}
				defer blocker.Close()
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m := &rollbackTUN{t: t, stage: stage, cancel: cancel, state: tunplatform.Status{Enabled: true, State: "on"}}
			h.mu.Lock()
			h.tun = m
			h.mu.Unlock()
			_, e := h.applyContext(ctx, doc(lan, `["10.0.0.0/8"]`))
			if e == nil || e.Tun == nil || m.state.Enabled {
				t.Fatalf("failure hidden or B still active: %+v %+v", e, m.state)
			}
			if stage == "forward" {
				if e.Code != "TUN_OPERATION_FAILED" || m.sets != 1 || m.stops != 0 {
					t.Fatal(e, m.sets, m.stops)
				}
			} else if e.Code != "rollback_failed" || m.sets != 2 || m.stops != 1 {
				t.Fatal(e, m.sets, m.stops)
			}
			if lan {
				if e.Tun.Code != "JOURNAL_WRITE" {
					t.Fatal(e.Tun)
				}
				if _, e := h.tunPrepare(context.Background(), []byte(`{}`)); e != nil || m.sets != 3 {
					t.Fatal("rearm did not restore A", e)
				}
			} else if e.Tun.Code != "RECOVERY_PENDING" || !m.state.CleanupPending {
				t.Fatal(e.Tun, m.state)
			}
			after, err := os.ReadFile(h.path)
			if err != nil || string(before) != string(after) || len(h.doc.tunExcludeCIDRs) != 0 {
				t.Fatal("accepted document lost", err)
			}
		})
	}
}

package group

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
)

// emptyGroup is a dynamic group (use / include_all*) whose providers and
// filters currently yield no member. Every connection fails with
// ErrNoMember until a provider update brings members.
type emptyGroup struct {
	mu  sync.Mutex // protects only the retained fixed preference
	cfg config
}

func (g *emptyGroup) ClientAlive() bool               { return false }
func (g *emptyGroup) ClientHealth() (bool, time.Time) { return false, time.Time{} }
func (g *emptyGroup) Name() string                    { return g.cfg.name }
func (g *emptyGroup) Type() string                    { return g.cfg.kind }
func (g *emptyGroup) Close() error                    { return nil }
func (g *emptyGroup) Start(context.Context)           {}
func (g *emptyGroup) Members() []string               { return []string{} }
func (g *emptyGroup) Current() string                 { return "" }
func (g *emptyGroup) UDP() bool                       { return false }
func (g *emptyGroup) Snapshot() Snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	return Snapshot{Name: g.cfg.name, Type: g.cfg.kind, Fixed: g.cfg.fixed, Members: []MemberSnapshot{}, SelectionMode: g.cfg.scope, Reason: "insufficient_data", ConfirmRequired: g.cfg.confirms}
}

// A dynamic filter can remove even the pinned member. Unpinning must
// still be admitted by the same selection-only transaction as a live group.
func (g *emptyGroup) SetFixed(name string) error {
	if name != "" || g.cfg.kind == TypeSelect {
		return fmt.Errorf("group %q: cannot fix %q", g.cfg.name, name)
	}
	g.mu.Lock()
	g.cfg.fixed = ""
	g.mu.Unlock()
	return nil
}

func (g *emptyGroup) Select(name string) error {
	return fmt.Errorf("group %q: %q is not a member", g.cfg.name, name)
}
func (g *emptyGroup) DialTCP(context.Context, outbound.Addr) (net.Conn, error) {
	return nil, noMember(g.cfg.name, "TCP")
}
func (g *emptyGroup) ListenPacket(context.Context) (outbound.PacketConn, error) {
	return nil, noMember(g.cfg.name, "UDP")
}

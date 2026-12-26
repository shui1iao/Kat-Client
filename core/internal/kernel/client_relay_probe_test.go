package kernel

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/outbound/group"
)

func TestSmartColdStartWithOnlyRelay(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer web.Close()
	cfg := socksCfg("127.0.0.1:0")
	for _, name := range []string{"a", "b"} {
		hop := groupsStart(t, socksCfg("127.0.0.1:0"))
		cfg.Outbounds = append(cfg.Outbounds, OutboundConfig{Name: name, Type: "socks5", Server: "127.0.0.1", Port: uint16(hop.Addresses()[0].(*net.TCPAddr).Port)})
	}
	cfg.Groups = []GroupConfig{
		{Name: "chain", Type: group.TypeRelay, Members: []string{"a", "b"}},
		{Name: "smart", Type: group.TypeSmart, Members: []string{"chain"}, Probe: &group.ProbeOptions{URL: web.URL + "/"}},
	}
	s := groupsStart(t, cfg)
	dst := outbound.Addr{Host: "127.0.0.1", Port: rcEchoTCP(t)}
	if err := rcTCPEcho(s.rt.nodes["smart"], dst); err != nil {
		t.Fatal("first connection through Smart and two-hop relay:", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.prepareManualProbe(ctx, "chain"); err != nil {
		t.Fatal("manual probe through relay:", err)
	}
}

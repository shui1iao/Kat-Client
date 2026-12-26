package clientcore

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	originURL       = "https://ipwho.is/?fields=success,city,latitude,longitude"
	originBodyLimit = 4096
)

type originLocation struct {
	City string  `json:"city"`
	Lat  float64 `json:"lat"`
	Lon  float64 `json:"lon"`
}

// Called under originRun, never through the SOCKS diagnostic worker or its cache.
func (h *Host) diagnosticOrigin(ctx context.Context) *originLocation {
	h.mu.Lock()
	epoch := h.manualCtx
	if h.server == nil || !h.localReady || epoch == nil || epoch.Err() != nil {
		h.mu.Unlock()
		return nil
	}
	h.syncTUNEgressLocked()
	if !h.hostEgressReadyLocked() {
		h.mu.Unlock()
		return nil
	}
	if h.tun != nil {
		// In particular, OFF accepted with cleanup pending is not proof that
		// an unbound socket can safely use the ordinary default route.
		st := h.tun.Status()
		if st.Enabled != (h.egress != nil) || !st.Enabled && (st.Intent || !st.NetworkClear) {
			h.mu.Unlock()
			return nil
		}
	}
	policy := h.egress
	ctx, stopBootstrap := h.bootstrapContextLocked(ctx)
	ctx, stopIP := h.ipContext(ctx)
	h.manualWG.Add(1)
	h.mu.Unlock()
	// Stop/Apply can wait under h.mu. Leave manualWG before stopBootstrap
	// reacquires that lock to deregister the canceled request.
	defer stopBootstrap()
	defer h.manualWG.Done()
	defer stopIP()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(epoch, cancel)
	defer stop()
	lease, ok := ctx.Value(hostEgressKey{}).(hostEgressRequest)
	if !ok || lease.switcher != &h.egressSwitch || lease.policy != policy || epoch.Err() != nil || checkHostEgress(ctx) != nil {
		return nil
	}

	tr := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSHandshakeTimeout:    5 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		// net/http can detach a dial from request cancellation. Use our one
		// request's actual deadline and bootstrap/IPv6 lifecycle throughout.
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != "ipwho.is:443" || checkHostEgress(ctx) != nil {
				return nil, context.Canceled
			}
			ips, err := checkedImportAddresses(lease.switcher.Bootstrap(ctx, ipNetwork(ctx), "ipwho.is"))
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if ipDisabled(ctx) && ip.Is6() {
					continue
				}
				peer := netip.AddrPortFrom(ip, 443).String()
				if c, err := dialHostEgress(ctx, lease.switcher, network, peer); err == nil {
					return c, nil
				}
			}
			return nil, dl("connect", "egress_unavailable")
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	if h.diagTransport != nil {
		client.Transport = h.diagTransport(tr)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, originURL, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > originBodyLimit {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, originBodyLimit+1))
	if err != nil || len(b) > originBodyLimit || epoch.Err() != nil || checkHostEgress(ctx) != nil {
		return nil
	}
	return parseOrigin(b)
}

func parseOrigin(b []byte) *originLocation {
	var fields map[string]json.RawMessage
	if uniqueJSON(b) != nil || json.Unmarshal(b, &fields) != nil || len(fields) != 4 || string(fields["success"]) != "true" {
		return nil
	}
	var city string
	var lat, lon *float64 // absent/null must not silently turn into zero
	if json.Unmarshal(fields["city"], &city) != nil || json.Unmarshal(fields["latitude"], &lat) != nil || json.Unmarshal(fields["longitude"], &lon) != nil ||
		lat == nil || lon == nil || *lat < -90 || *lat > 90 || *lon < -180 || *lon > 180 {
		return nil
	}
	city = strings.Trim(city, " ")
	if utf8.RuneCountInString(city) > 80 || strings.EqualFold(city, "unknown") || strings.EqualFold(city, "null") {
		return nil
	}
	letter := false
	for _, r := range city {
		if unicode.IsLetter(r) {
			letter = true
		} else if !unicode.IsMark(r) && !strings.ContainsRune(" .,'’·-–()", r) {
			return nil
		}
	}
	if !letter {
		return nil
	}
	return &originLocation{City: city, Lat: *lat, Lon: *lon}
}

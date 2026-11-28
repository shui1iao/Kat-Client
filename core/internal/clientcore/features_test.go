package clientcore

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestAllowLANAndMixedPortValidation(t *testing.T) {
	ws := t.TempDir()
	base := func(extra string) string {
		return fmt.Sprintf(`{"schema_version":1,"client":{"mode":"rule","global_group":"","probe_url":"https://www.gstatic.com/generate_204","http_port":17890,"socks_port":17891,"ipv6":false%s},"kernel":{}}`, extra)
	}

	// Valid defaults (allow_lan=false, mixed_port=0)
	d, err := parseDocument(base(""), ws)
	if err != nil {
		t.Fatalf("default doc failed: %v", err)
	}
	if d.client.AllowLAN || d.client.MixedPort != 0 {
		t.Fatalf("unexpected defaults: %+v", d.client)
	}

	// Valid allow_lan=true and mixed_port=17892
	d, err = parseDocument(base(`,"allow_lan":true,"mixed_port":17892`), ws)
	if err != nil {
		t.Fatalf("valid allow_lan+mixed_port failed: %v", err)
	}
	if !d.client.AllowLAN || d.client.MixedPort != 17892 {
		t.Fatalf("unexpected parsed fields: %+v", d.client)
	}
	if d.config.Inbounds[0].Listen != "0.0.0.0:17891" {
		t.Fatalf("expected 0.0.0.0:17891 inbound when allow_lan=true, got %q", d.config.Inbounds[0].Listen)
	}

	// Invalid cases
	badCases := []string{
		`,"allow_lan":"yes"`,
		`,"allow_lan":null`,
		`,"mixed_port":-1`,
		`,"mixed_port":65536`,
		`,"mixed_port":17890`, // conflicts with http_port
		`,"mixed_port":17891`, // conflicts with socks_port
		`,"mixed_port":"7892"`,
		`,"mixed_port":null`,
		`,"mixed_port":7892.5`,
	}
	for _, extra := range badCases {
		if _, err := parseDocument(base(extra), ws); err == nil {
			t.Fatalf("expected parseDocument to reject %s", extra)
		}
	}
}

func TestAllowLANMixedPortRuntimeProtocolMuxAndHotReload(t *testing.T) {
	// Target HTTP server on loopback
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Target", "ok")
		_, _ = io.WriteString(w, "mixed-ok")
	}))
	defer targetSrv.Close()
	targetURL, err := url.Parse(targetSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	targetHost, targetPortStr, err := net.SplitHostPort(targetURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	targetPort, err := strconv.Atoi(targetPortStr)
	if err != nil {
		t.Fatal(err)
	}

	hp := reserveFreeTCPPort(t)
	sp := reserveFreeTCPPort(t)
	mp1 := reserveFreeTCPPort(t)
	mp2 := reserveFreeTCPPort(t)

	ws := t.TempDir()
	h, err := Open(ws)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	makeDoc := func(allowLAN bool, mixedPort int) string {
		return fmt.Sprintf(`{
			"schema_version":1,
			"client":{
				"mode":"direct",
				"global_group":"",
				"probe_url":"https://www.gstatic.com/generate_204",
				"http_port":%d,
				"socks_port":%d,
				"allow_lan":%v,
				"mixed_port":%d,
				"ipv6":false
			},
			"kernel":{"security":{"allow_loopback":true}}
		}`, hp, sp, allowLAN, mixedPort)
	}

	// Step 1: Start with allow_lan=false, mixed_port=0 -> local.mixed must be omitted
	if _, aerr := h.Apply(makeDoc(false, 0)); aerr != nil {
		t.Fatalf("Apply step 1 failed: %v", aerr)
	}
	stAny, serr := h.Start()
	if serr != nil {
		t.Fatalf("Start failed: %v", serr)
	}
	st := stAny.(map[string]any)
	local := st["local"].(map[string]any)
	if _, hasMixed := local["mixed"]; hasMixed {
		t.Fatalf("expected local.mixed to be omitted when mixed_port=0, got %+v", local)
	}
	if local["http"].(map[string]any)["host"] != "127.0.0.1" || local["socks"].(map[string]any)["host"] != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 hosts when allow_lan=false, got %+v", local)
	}

	// Step 2: Hot reload to allow_lan=true, mixed_port=mp1 (same http/socks port host swap!)
	if _, aerr := h.Apply(makeDoc(true, mp1)); aerr != nil {
		t.Fatalf("Apply step 2 (allow_lan=true, mixed_port=%d) failed: %v", mp1, aerr)
	}
	st = h.Status().(map[string]any)
	local = st["local"].(map[string]any)
	for _, k := range []string{"http", "socks", "mixed"} {
		entry, ok := local[k].(map[string]any)
		if !ok {
			t.Fatalf("missing local.%s: %+v", k, local)
		}
		if entry["host"] != "0.0.0.0" || entry["ready"] != true {
			t.Fatalf("expected local.%s host=0.0.0.0 ready=true, got %+v", k, entry)
		}
	}
	if local["mixed"].(map[string]any)["port"] != mp1 {
		t.Fatalf("unexpected mixed port: %+v", local["mixed"])
	}

	// Verify Mixed port handles BOTH HTTP proxy (plain + CONNECT) and SOCKS5 on the same port!
	mixedAddr := portAddress(mp1)

	// 2a. Plain HTTP via Mixed port
	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: mixedAddr}),
		},
		Timeout: 3 * time.Second,
	}
	resp, err := httpClient.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("HTTP GET via mixed port failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "mixed-ok" {
		t.Fatalf("unexpected HTTP via mixed response: %d %q", resp.StatusCode, string(body))
	}

	// 2b. HTTP CONNECT via Mixed port
	conn, err := net.DialTimeout("tcp", mixedAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(conn, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetURL.Host, targetURL.Host))
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		conn.Close()
		t.Fatalf("CONNECT via mixed failed: %q %v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+targetURL.Host+"\r\nConnection: close\r\n\r\n")
	cResp, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		t.Fatalf("HTTP over CONNECT via mixed failed: %v", err)
	}
	cBody, _ := io.ReadAll(cResp.Body)
	cResp.Body.Close()
	conn.Close()
	if string(cBody) != "mixed-ok" {
		t.Fatalf("unexpected CONNECT body via mixed: %q", string(cBody))
	}

	// 2c. SOCKS5 (0x05) via Mixed port
	sc, err := net.DialTimeout("tcp", mixedAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = sc.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := sc.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var mrep [2]byte
	if _, err := io.ReadFull(sc, mrep[:]); err != nil || mrep != [2]byte{5, 0} {
		sc.Close()
		t.Fatalf("SOCKS5 method via mixed failed: %v %v", mrep, err)
	}
	ip4 := net.ParseIP(targetHost).To4()
	req := []byte{5, 1, 0, 1, ip4[0], ip4[1], ip4[2], ip4[3], byte(targetPort >> 8), byte(targetPort)}
	if _, err := sc.Write(req); err != nil {
		sc.Close()
		t.Fatal(err)
	}
	var srep [10]byte
	if _, err := io.ReadFull(sc, srep[:]); err != nil || srep[1] != 0 {
		sc.Close()
		t.Fatalf("SOCKS5 connect via mixed failed: %v %v", srep, err)
	}
	_, _ = io.WriteString(sc, "GET / HTTP/1.1\r\nHost: "+targetURL.Host+"\r\nConnection: close\r\n\r\n")
	sResp, err := http.ReadResponse(bufio.NewReader(sc), nil)
	if err != nil {
		sc.Close()
		t.Fatalf("HTTP over SOCKS5 via mixed failed: %v", err)
	}
	sBody, _ := io.ReadAll(sResp.Body)
	sResp.Body.Close()
	sc.Close()
	if string(sBody) != "mixed-ok" {
		t.Fatalf("unexpected SOCKS5 body via mixed: %q", string(sBody))
	}

	// Step 3: Hot reload to allow_lan=false, mixed_port=mp2
	if _, aerr := h.Apply(makeDoc(false, mp2)); aerr != nil {
		t.Fatalf("Apply step 3 (allow_lan=false, mixed_port=%d) failed: %v", mp2, aerr)
	}
	st = h.Status().(map[string]any)
	local = st["local"].(map[string]any)
	if local["mixed"].(map[string]any)["host"] != "127.0.0.1" || local["mixed"].(map[string]any)["port"] != mp2 {
		t.Fatalf("unexpected local.mixed after reload: %+v", local["mixed"])
	}
	if !probeSOCKS5Ready(portAddress(mp2)) || !probeHTTPReady(portAddress(mp2)) {
		t.Fatal("new mixed port not ready for both protocols")
	}
	// Old mixed port mp1 should no longer accept connections
	if c, err := net.DialTimeout("tcp", portAddress(mp1), 200*time.Millisecond); err == nil {
		c.Close()
		t.Fatalf("old mixed port %d should be closed after reload", mp1)
	}

	// Step 4: Disable mixed_port via hot reload -> omitted again
	if _, aerr := h.Apply(makeDoc(false, 0)); aerr != nil {
		t.Fatalf("Apply step 4 (mixed_port=0) failed: %v", aerr)
	}
	st = h.Status().(map[string]any)
	local = st["local"].(map[string]any)
	if _, hasMixed := local["mixed"]; hasMixed {
		t.Fatalf("expected local.mixed to be omitted after disabling, got %+v", local)
	}

	if _, serr := h.Stop(); serr != nil {
		t.Fatalf("Stop failed: %v", serr)
	}
}

func TestTUNExcludeCIDRsValidationAndJSONEmptySlice(t *testing.T) {
	ws := t.TempDir()
	makeDoc := func(extra string) string {
		return fmt.Sprintf(`{"schema_version":1,"client":{"mode":"rule","global_group":"","probe_url":"https://www.gstatic.com/generate_204","http_port":17890,"socks_port":17891,"ipv6":false%s},"kernel":{}}`, extra)
	}

	// Empty array is accepted and preserved as non-nil []string{} (never JSON null)
	d, err := parseDocument(makeDoc(`,"tun_exclude_cidrs":[]`), ws)
	if err != nil {
		t.Fatalf("empty tun_exclude_cidrs failed: %v", err)
	}
	if d.client.TUNExcludeCIDRs == nil || len(d.client.TUNExcludeCIDRs) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", d.client.TUNExcludeCIDRs)
	}
	b, jerr := json.Marshal(d.client.TUNExcludeCIDRs)
	if jerr != nil || string(b) != "[]" {
		t.Fatalf("empty slice must serialize to [], got %q err=%v", string(b), jerr)
	}

	// Normalization & deduplication
	d, err = parseDocument(makeDoc(`,"tun_exclude_cidrs":["10.1.2.3/8","10.0.0.0/8","fd12:3456::1/32"]`), ws)
	if err != nil {
		t.Fatalf("valid tun_exclude_cidrs failed: %v", err)
	}
	if len(d.client.TUNExcludeCIDRs) != 2 || d.client.TUNExcludeCIDRs[0] != "10.0.0.0/8" || d.client.TUNExcludeCIDRs[1] != "fd12:3456::/32" {
		t.Fatalf("unexpected normalized cidrs: %v", d.client.TUNExcludeCIDRs)
	}

	// Invalid cases
	for _, extra := range []string{
		`,"tun_exclude_cidrs":null`,
		`,"tun_exclude_cidrs":"10.0.0.0/8"`,
		`,"tun_exclude_cidrs":[123]`,
		`,"tun_exclude_cidrs":["0.0.0.0/0"]`,
		`,"tun_exclude_cidrs":["::/0"]`,
		`,"tun_exclude_cidrs":["not-a-cidr"]`,
		`,"tun_exclude_cidrs":["198.18.0.0/15"]`,
		`,"tun_exclude_cidrs":["198.19.0.0/16"]`,
		`,"tun_exclude_cidrs":["fd4b:6174::/64"]`,
		`,"tun_exclude_cidrs":["fc00::/7"]`,
		`,"tun_exclude_cidrs":["0.0.0.0/1","128.0.0.0/1"]`,
	} {
		if _, err := parseDocument(makeDoc(extra), ws); err == nil {
			t.Fatalf("expected rejection for %s", extra)
		}
	}
}

func TestDNSRespectRulesAndDoTAllowedByAdvancedDNSGate(t *testing.T) {
	ws := t.TempDir()
	doc := `{
		"schema_version": 1,
		"client": {
			"mode": "rule",
			"global_group": "",
			"probe_url": "https://www.gstatic.com/generate_204",
			"http_port": 17890,
			"socks_port": 17891,
			"ipv6": false
		},
		"kernel": {
			"dns": {
				"servers": ["tls://dns.google", "tls://1.1.1.1:853"],
				"respect_rules": true
			}
		}
	}`
	d, err := parseDocument(doc, ws)
	if err != nil {
		t.Fatalf("parseDocument with DoT and respect_rules failed: %v", err)
	}
	if d.advancedDNS {
		t.Fatal("respect_rules and tls:// must NOT be flagged as retired advancedDNS")
	}
	if d.config.DNS == nil || !d.config.DNS.RespectRules {
		t.Fatalf("expected config.DNS.RespectRules=true, got %+v", d.config.DNS)
	}

	// Direct check on advancedDNSFields helper
	clientFields := map[string]json.RawMessage{}
	kernelFields := map[string]json.RawMessage{
		"dns": json.RawMessage(`{"servers":["tls://dns.google"],"respect_rules":true}`),
	}
	if advancedDNSFields(clientFields, kernelFields) {
		t.Fatal("advancedDNSFields must allow respect_rules")
	}
}

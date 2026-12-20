package kernel

import (
	"context"
	"net"
	"runtime"
	"testing"

	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/tunstack"
)

func TestProcessAttributionDetailsReadLastProofOnly(t *testing.T) {
	old := lookupTUNApplication
	defer func() { lookupTUNApplication = old }()
	calls := 0
	lookupTUNApplication = func(context.Context, procattr.Query) procattr.Identity {
		calls++
		if calls == 1 {
			return procattr.Identity{Status: "ambiguous"}
		}
		return procattr.Identity{Status: "known", Name: "known.exe"}
	}
	// Without a packet once-cell an unintended re-query would change the result.
	ctx, cancel := context.WithCancel(stage4ProcessContext(context.Background(), tunstack.UDP))
	defer cancel()
	lookup, cause, details := processAttributionDetails(ctx, "udp", Address{})
	if stage, method := details(); stage != "unknown" || method != "unknown" || calls != 0 {
		t.Fatal("eager lookup", stage, method, calls)
	}
	if _, status := lookup(); status != "ambiguous" {
		t.Fatal(status)
	}
	for range 2 {
		if stage, method := details(); stage != "owner_ambiguous" || method != "tun_tuple" || calls != 1 {
			t.Fatal(stage, method, calls)
		}
		if c, code := cause(); c != "process:ambiguous" || code != 0 {
			t.Fatal(c, code)
		}
	}
	if name, status := lookup(); status != "known" || name != "known.exe" || calls != 2 {
		t.Fatal("per-datagram lookup changed", status, calls)
	}
	if stage, method := details(); stage != "unknown" || method != "unknown" {
		t.Fatal("stale diagnostic", stage, method)
	}
	cancel()
	lookup()
	if stage, method := details(); stage != "canceled" || method != "tun_tuple" || calls != 2 {
		t.Fatal(stage, method, calls)
	}
}

func TestProcessAttributionDetailsTCPAndHTTPOrigin(t *testing.T) {
	old := lookupApplication
	defer func() { lookupApplication = old }()
	calls := 0
	lookupApplication = func(context.Context, procattr.Query) procattr.Identity {
		calls++
		return procattr.Identity{Status: "denied", Win32: 5}
	}
	ctx := withInboundMeta(context.Background(), &Inbound{Protocol: "socks5"}, &net.TCPAddr{}, &net.TCPAddr{})
	lookup, cause, details := processAttributionDetails(ctx, "tcp", Address{})
	lookup()
	if c, code := cause(); c != "local_denied" || code != 5 {
		t.Fatal(c, code)
	}
	want := "unknown"
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		want = runtime.GOOS + "_local"
	}
	if stage, method := details(); stage != "unknown" || method != want {
		t.Fatal("generic access denial attributed to a specific API", stage, method)
	}
	legacy, legacyCause := processAttribution(ctx, "tcp", Address{})
	legacy()
	if c, code := legacyCause(); c != "local_denied" || code != 5 || calls != 1 {
		t.Fatal("TCP cache or compatibility changed", c, code, calls)
	}
	ctx = context.WithValue(ctx, httpDirectOriginKey{}, &httpDirectOrigin{origin: procattr.NewOrigin(nil, nil)})
	lookup, _, details = processAttributionDetails(ctx, "tcp", Address{})
	lookup()
	if _, method := details(); method != "http_origin" || calls != 1 {
		t.Fatal(method, calls)
	}
	lookup, _, details = processAttributionDetails(context.Background(), "tcp", Address{})
	lookup()
	if stage, method := details(); stage != "query" || method != "unknown" || calls != 1 {
		t.Fatal(stage, method, calls)
	}
}

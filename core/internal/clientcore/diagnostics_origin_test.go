package clientcore

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/shui1iao/Kat/internal/elevated"
	"github.com/shui1iao/Kat/internal/kernel"
)

func TestOriginOfflineIPC(t *testing.T) {
	// Exercise the host switch even on non-Windows builders. No listener,
	// resolver, service or actual transport is started.
	h := &Host{workspace: t.TempDir(), tunSession: &elevated.Session{}, manualCtx: context.Background()}
	h.setIPPolicy(true)
	defer h.ipCancel()
	const run = `{"kind":"origin","run":true}`
	const valid = `{"success":true,"city":" São Paulo ","latitude":0,"longitude":-46.6}`
	body, status, hits := valid, 200, 0
	h.diagTransport = func(tr *http.Transport) http.RoundTripper {
		if tr.Proxy != nil || tr.DialContext == nil || tr.TLSClientConfig != nil || tr.MaxResponseHeaderBytes != 16<<10 {
			t.Fatal("unexpected transport")
		}
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hits++
			if !h.mu.TryLock() {
				t.Fatal("host lock held during I/O")
			}
			h.mu.Unlock()
			if _, ok := r.Context().Deadline(); !ok || !ipDisabled(r.Context()) || hostEgress(r.Context()) != &h.egressSwitch {
				t.Fatal("missing lifecycle")
			}
			if r.Method != "GET" || r.URL.String() != "https://ipwho.is/?fields=success,city,latitude,longitude" || r.Body != nil || len(r.Header) != 0 {
				t.Fatal("unexpected request")
			}
			if _, e := h.diagnosticsNetwork(context.Background(), []byte(run)); e == nil || e.Code != "diagnostic_busy" {
				t.Fatal("duplicate origin admitted")
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://other.invalid/"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
	}
	check := func(params, want string, count int) {
		t.Helper()
		v, e := h.Request(context.Background(), "diagnostics.network", json.RawMessage(params))
		b, err := json.Marshal(Response{ID: "1", OK: true, Result: v})
		if e != nil || err != nil || string(b) != `{"id":"1","ok":true,"result":`+want+`}` || hits != count {
			t.Fatal(string(b), e, err, hits)
		}
	}
	check(run, "null", 0)
	h.server, h.localReady = &kernel.Server{}, true
	for _, raw := range []string{`{"kind":"origin","run":false,"Run":true}`, `{"kind":"origin","run":true,"urls":["https://other.invalid/"]}`} {
		if _, e := h.diagnosticsNetwork(context.Background(), []byte(raw)); e == nil || e.Code != "invalid_params" {
			t.Fatal(raw)
		}
	}
	check(`{"kind":"origin"}`, "null", 0)
	check(run, `{"city":"São Paulo","lat":0,"lon":-46.6}`, 1)
	check(`{"kind":"origin","run":false}`, "null", 1)
	status = 302
	check(run, "null", 2)
	body, status = valid+strings.Repeat(" ", originBodyLimit), 200
	check(run, "null", 3)
	h.egressSwitch.FreezeNew()
	check(run, "null", 3)
	if files, err := os.ReadDir(h.workspace); err != nil || len(files) != 0 || len(h.diagCache) != 0 || len(h.bootstrapRequests) != 0 {
		t.Fatal("unexpected cache or outstanding request")
	}
}

func TestOriginRejectsInvalidResponses(t *testing.T) {
	for _, raw := range []string{
		`{"success":false,"city":"A","latitude":1,"longitude":2}`,
		`{"success":true,"city":"A","latitude":"1","longitude":2}`,
		`{"success":true,"city":"A","latitude":null,"longitude":2}`,
		`{"success":true,"city":"A","latitude":91,"longitude":2}`,
		`{"success":true,"city":"A","latitude":1,"longitude":-181}`,
		`{"success":true,"city":"A\nB","latitude":1,"longitude":2}`,
		`{"success":true,"city":"203.0.113.1","latitude":1,"longitude":2}`,
		`{"success":true,"city":"A","city":"B","latitude":1,"longitude":2}`,
	} {
		if parseOrigin([]byte(raw)) != nil {
			t.Fatal(raw)
		}
	}
}

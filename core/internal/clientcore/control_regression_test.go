package clientcore

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/procattr"
	"gopkg.in/yaml.v3"
)

func TestSubscriptionEditedPreviewSurvivesReopen(t *testing.T) {
	h := fullHost(t)
	fixture, _ := cacheFixture(t, h)
	p := fullPreview(t, h, fixture, "")
	dir := h.fullPending.Dir
	if dir == "" {
		t.Fatal("missing staged version")
	}
	if _, e := h.Apply(p.Text+" \n", p.Format); e != nil {
		t.Fatal(e)
	}
	if h.fullPending != nil || len(h.fullCandidates) != 0 {
		t.Fatal("stale candidate retained")
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(h.workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	for _, name := range []string{"set-0", "source.raw", "snapshot.json", acceptedResourceMarker} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	v, e := reopened.readSubscription(rawJSON(map[string]string{"id": p.ID}))
	if e != nil || v.(subscriptionReadReply).Raw != fixture {
		t.Fatal("accepted raw source lost", e)
	}
}

func TestSubscriptionAttemptNullAndHistoricalIDs(t *testing.T) {
	h, id, second := auditSubscriptionPair(t)
	path := filepath.Join(h.workspace, "subscription-attempts.json")
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, data := range []string{"null", "null{}", strings.Repeat(" ", 65537)} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if got := h.subscriptionStatusesLocked(); got == nil || len(got) != 0 {
			t.Fatal("expected writable empty map")
		}
		h.recordSubscriptionStatusLocked(id, nil)
		if !h.subscriptionStatusesLocked()[id].Success {
			t.Fatal("attempt not recorded")
		}
	}
	stale := map[string]subscriptionStatus{id: {Success: true, Finished: 1}}
	for i := range 18 {
		stale[fmt.Sprintf("%032x", i)] = subscriptionStatus{}
	}
	if err := os.WriteFile(path, rawJSON(stale), 0600); err != nil {
		t.Fatal(err)
	}
	if got := h.subscriptionStatusesLocked(); len(got) != 1 || !got[id].Success {
		t.Fatal("lost current status or exposed historical IDs", got)
	}
	h.recordSubscriptionStatusLocked(second, fail("subscription_fetch_failed", "subscription", "offline"))
	b, err := os.ReadFile(path)
	var saved map[string]subscriptionStatus
	if err != nil || json.Unmarshal(b, &saved) != nil || len(saved) != 2 || !saved[id].Success || saved[second].Reason != "network_connect" {
		t.Fatal("stale history was not pruned", err, saved)
	}
}

func TestInactiveSubscriptionCounts(t *testing.T) {
	h := fullHost(t)
	bAccept(t, h, fullPreview(t, h, fullFixture, ""))
	other := strings.ReplaceAll(fullFixture, "pick", "other")
	other = strings.Replace(other, "rules:\n", "rules:\n  - DOMAIN,another.invalid,other\n", 1)
	p := fullPreview(t, h, other, "")
	if p.Counts["rules"] != 2 || !strings.Contains(strings.Join(p.Changes, "\n"), "非活动订阅；当前 1 条规则保持原顺序") {
		t.Fatalf("incorrect inactive changes: %+v", p.Changes)
	}
	bAccept(t, h, p)
	root, _ := sourceJSON(h.doc)
	subs, _ := subscriptionsOf(root)
	for _, s := range subs {
		if s.ID == p.ID {
			if s.SnapshotFile == nil {
				t.Fatal("expected external inactive snapshot")
			}
			if err := os.Remove(s.SnapshotFile.Path); err != nil {
				t.Fatal(err)
			}
		}
	}
	v, e := h.readSubscription(rawJSON(map[string]string{"id": p.ID}))
	if e != nil || v.(subscriptionReadReply).Counts.Rules != 2 {
		t.Fatal("stored inactive counts lost", e)
	}
	if _, e := h.selectSubscription(rawJSON(map[string]string{"id": p.ID})); e == nil {
		t.Fatal("counts must not authorize activation")
	}
}

func TestHTMLHeadUnicodeByteOffsets(t *testing.T) {
	base, _ := url.Parse("https://example.org/")
	for _, prefix := range []string{strings.Repeat("Ⱥ", 64), strings.Repeat("K", 64)} {
		s := prefix + `<link rel="icon" href="/head.ico"></HeAd><link rel="icon" href="/body.ico">`
		if got := extractHTMLIconURLs([]byte(s), base); !slices.Equal(got, []string{"https://example.org/head.ico"}) {
			t.Fatalf("unexpected head icons %v", got)
		}
	}
}

func TestMixedSOCKSOriginalSocketLifetime(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	m, err := newMixedBridge(0, false, nil, ln.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	m.start()
	c, err := net.DialTimeout("tcp4", m.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{5}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	_ = ln.SetDeadline(deadline)
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetReadDeadline(deadline)
	var first [1]byte
	if _, err := io.ReadFull(peer, first[:]); err != nil || first[0] != 5 {
		t.Fatal(err)
	}
	q := procattr.Query{Network: "tcp", ControlSource: procattr.Addr(peer.RemoteAddr()), ControlDestination: procattr.Addr(peer.LocalAddr())}
	if source, kind, ok := procattr.HTTPFlowOrigin(q); !ok || kind != "socks" || source != c.LocalAddr().String() || procattr.PublicTargetSocket(peer) {
		t.Fatal("mixed bridge lost original socket or granted internal scope", source)
	}
	m.close()
	if _, _, ok := procattr.HTTPFlowOrigin(q); ok {
		t.Fatal("stale mixed origin after close")
	}
}

func TestIPCRejectNullAndHoldIDUntilWrite(t *testing.T) {
	if _, e := decodeRequest([]byte(`{"id":null,"method":"hello"}`)); e == nil || e.Path != "id" {
		t.Fatal("null ID accepted")
	}
	if _, e := decodeRequest([]byte(`{"id":"","method":"hello"}`)); e != nil {
		t.Fatal("string ID rejected", e)
	}
	h := newHost(t)
	in, send := io.Pipe()
	recv, out := io.Pipe()
	defer send.Close()
	defer recv.Close()
	done := make(chan error, 1)
	go func() { done <- h.Serve(context.Background(), in, out); out.Close() }()
	const frame = `{"id":"same","method":"hello"}`
	if _, err := fmt.Fprintln(send, frame); err != nil {
		t.Fatal(err)
	}
	// Only consume one byte: the first write is in progress, not completed.
	var first [1]byte
	if _, err := io.ReadFull(recv, first[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(send, frame); err != nil {
		t.Fatal(err)
	}
	_ = send.Close()
	time.Sleep(20 * time.Millisecond)
	s := bufio.NewScanner(io.MultiReader(strings.NewReader(string(first[:])), recv))
	for i := range 2 {
		var r Response
		if !s.Scan() || json.Unmarshal(s.Bytes(), &r) != nil || r.ID != "same" {
			t.Fatal("missing reply", i)
		}
		if i == 0 && !r.OK || i == 1 && (r.Error == nil || r.Error.Code != "duplicate_id") {
			t.Fatalf("reply %d: %+v", i, r)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestHistoryRankBoundedExactPrefix(t *testing.T) {
	records := map[string]domainRecord{}
	var want []domainRecord
	for i := range 1000 {
		r := domainRecord{Name: fmt.Sprintf("d%d", i), Up: uint64(i % 9), Down: uint64(i % 5)}
		records[r.Name] = r
		if r.Up+r.Down > 0 {
			want = append(want, r)
		}
	}
	sort.Slice(want, func(i, j int) bool {
		a, b := want[i], want[j]
		if a.Up+a.Down == b.Up+b.Down {
			return a.Name < b.Name
		}
		return a.Up+a.Down > b.Up+b.Down
	})
	var day daily
	rankDomains(&day, records)
	if day.DomainCount != len(want) || cap(day.Domains) > maxPersistedDomainsPerDay || !slices.Equal(day.Domains, want[:maxPersistedDomainsPerDay]) {
		t.Fatal("rank, count or retained capacity changed")
	}
	rankDomains(&day, nil)
	if day.DomainCount != len(want) || day.Domains == nil || len(day.Domains) != 0 {
		t.Fatal("lost high-water count or empty array")
	}
}

func TestSubscriptionYAMLMergeDuplicateComments(t *testing.T) {
	var a, b yaml.Node
	if err := yaml.Unmarshal([]byte("first: 1 # unchanged\nremoved: true\nrules:\n  - x # one\n  - x # two\n"), &a); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte("rules: [x, y, x]\nnew: 3\nfirst: 1\n"), &b); err != nil {
		t.Fatal(err)
	}
	mergeSubscriptionYAML(a.Content[0], b.Content[0])
	c := a.Content[0].Content
	if len(c) != 6 || c[0].Value != "first" || c[1].LineComment != "# unchanged" || c[2].Value != "rules" || c[4].Value != "new" || c[3].Content[0].LineComment != "# one" || c[3].Content[2].LineComment != "# two" {
		t.Fatal("mapping order or repeated rule comments changed")
	}
}

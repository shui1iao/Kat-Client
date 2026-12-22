package clientcore

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shui1iao/Kat/internal/kernel"
)

func TestSparseDiagnosticPage(t *testing.T) {
	var r logRing
	r.record(kernel.ClientLogEvent{Level: "info", Event: "reload_ok"})
	for _, network := range []string{"tcp", "udp", "udp"} {
		a := &kernel.AttributionEvidence{Network: network, Stage: "owner_ambiguous", Method: "tun_tuple"}
		r.record(kernel.ClientLogEvent{Level: "info", Event: "process_rule_skipped", Rule: 1, Reason: "ambiguous", Cause: "process:ambiguous", Detail: &kernel.EventDetail{Attribution: a}})
		a.Network = "private"
	}
	if len(r.read(0, 1).Details) != 0 {
		t.Fatal("evidence outside page")
	}
	page := r.read(1, 10)
	if len(page.Entries) != 2 || len(page.Details) != 2 || page.Details[0].Seq != 2 || page.Details[1].Seq != 3 {
		t.Fatal("incorrect page or suppression key")
	}
	b, _ := json.Marshal(page.Entries)
	if strings.Contains(string(b), "detail") || strings.Contains(string(b), "network") {
		t.Fatal("changed strict v1 entry shape")
	}
	page.Details[0].Detail.Attribution.Network = "private"
	if got := r.read(1, 1).Details[0].Detail.Attribution.Network; got != "tcp" {
		t.Fatal("mutable evidence", got)
	}
	r.record(kernel.ClientLogEvent{Level: "info", Event: "reload_ok", Detail: page.Details[1].Detail})
	if len(r.read(3, 1).Entries) != 0 {
		t.Fatal("mismatched detail accepted")
	}
}

func TestMemoryTrendWindow(t *testing.T) {
	var trend memoryTrend
	start := time.Unix(1700000000, 0)
	empty, _ := json.Marshal(trend.snapshot(start))
	if string(empty) != "[]" {
		t.Fatal("empty trend must be an array")
	}
	for i := 0; i <= trendCapacity; i++ {
		now := start.Add(time.Duration(i) * trendStep)
		trend.push(now, memoryPoint{UnixMS: now.UnixMilli(), TCP: uint64(i)})
	}
	got := trend.snapshot(start.Add(24 * time.Hour))
	if len(got) != trendCapacity || got[0].TCP != 1 || got[len(got)-1].TCP != trendCapacity {
		t.Fatal("lost ring chronology")
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "private_bytes") {
		t.Fatal("invented private bytes")
	}
	if len(trend.snapshot(start.Add(49*time.Hour))) != 0 {
		t.Fatal("expired samples retained after sleep")
	}
}

func TestSSReadPageKeepsLegacyShape(t *testing.T) {
	var r logRing
	e := kernel.ClientLogEvent{Time: time.Now(), Level: "warn", Event: "failure", Code: "stream_io", Detail: &kernel.EventDetail{Stream: &kernel.StreamEvidence{Inbound: "http", Outbound: "shadowsocks", Direction: "download", Operation: "read", Category: "protocol", SSIssue: "obfs_invalid"}}}
	r.record(e)
	e.Detail.Stream.SSIssue = "private.example"
	r.record(e)
	page := r.read(0, 10)
	b, err := json.Marshal(page)
	if err != nil || len(page.Entries) != 1 || len(page.SSReads) != 1 || page.SSReads[0].Seq != page.Entries[0].Seq || strings.Count(string(b), "obfs_invalid") != 1 || strings.Contains(string(b), "ss_issue") || strings.Contains(string(b), "private") {
		t.Fatal(string(b), err)
	}
	if n, err := json.Marshal(r.read(page.NextSeq, 10)); err != nil || strings.Contains(string(n), "ss_reads") || strings.Contains(string(n), "entries\":null") {
		t.Fatal(string(n), err)
	}
}

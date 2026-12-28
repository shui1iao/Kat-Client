package kernel

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestLocalDNSNameKeepsPublicReverseLookupsOnConfiguredDNS(t *testing.T) {
	for name, want := range map[string]bool{
		"8.8.8.8.in-addr.arpa":     false,
		"8.8.8.8.in-addr.arpa.":    false,
		"1.1.168.192.in-addr.arpa": true,
		"1.0.0.10.in-addr.arpa":    true,
		"1.0.0.127.in-addr.arpa":   true,
		"1.1.254.169.in-addr.arpa": true,
		"1.0.64.100.in-addr.arpa":  true,
		"1.0.128.100.in-addr.arpa": false,
		"168.192.in-addr.arpa":     true,
		"8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa": false,
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa": true,
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa": true,
		"2.0.18.198.in-addr.arpa": true, "nas.local": true, "printer": true, "example.com": false,
	} {
		if got := localDNSName(name); got != want {
			t.Errorf("localDNSName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestDNSHostMapRetiredReaderKeepsNewMapping(t *testing.T) {
	m := newDNSHostMap()
	ip := netip.MustParseAddr("8.8.4.4")
	now := time.Now()
	m.now = func() time.Time { return now }
	m.entries[ip] = dnsHostEntry{host: "new.example", expires: now.Add(time.Minute), scope: dnsHostScope{genID: 2, netEpoch: 2, rev: m.rev}}
	if host, _ := m.lookupScoped(ip, 1, 1); host != "" {
		t.Fatalf("retired reader got %q", host)
	}
	if host, _ := m.lookupScoped(ip, 2, 2); host != "new.example" {
		t.Fatal("a retired reader removed the live mapping")
	}
	now = now.Add(2 * time.Minute)
	if host, _ := m.lookupScoped(ip, 2, 2); host != "" || len(m.entries) != 0 {
		t.Fatal("an expired mapping was kept")
	}
}

func TestWireReplyNeverExceedsTCPLengthPrefix(t *testing.T) {
	r := &internalDNS{}
	wire := make([]byte, maxDNSMessage-4)
	for _, hasOPT := range []bool{false, true} {
		var event []byte
		out, ok := buildWireReply(r, dnsWireEntry{wire: wire}, dnsmessage.Message{Header: dnsmessage.Header{ID: 7}}, time.Now(), r.dnsEpoch(), maxDNSMessage, hasOPT, true, dnsHostScope{}, &event, false)
		if !ok || len(out) != len(wire) {
			t.Fatalf("opt=%v: ok=%v len=%d", hasOPT, ok, len(out))
		}
	}
}

func TestActivityClockNeverMovesBackwards(t *testing.T) {
	var a activityClock
	now := time.Now()
	a.touch(now)
	a.touch(now.Add(-time.Hour)) // a slower writer finishing late
	if !a.active(time.Minute) || time.Until(a.deadline(time.Minute)) < 50*time.Second {
		t.Fatal("late update shortened the idle period")
	}
}

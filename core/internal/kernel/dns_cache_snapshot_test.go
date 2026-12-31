package kernel

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSCacheSnapshotExpiryAndEviction(t *testing.T) {
	now := time.Now()
	r := &internalDNS{capacity: 3, now: func() time.Time { return now }, cache: make(map[string]dnsCacheEntry)}
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	put := func(k string, ttl time.Duration) { r.cachePut(k, ips, ttl) }
	put("old", time.Second)
	put("keep", time.Minute)
	now = now.Add(time.Second)
	put("other", time.Minute*2)
	var rows []DNSCacheItem
	r.collectCache(&rows, map[string]bool{})
	if len(rows) != 2 {
		t.Fatalf("expired row published: %v", rows)
	}
	put("new", time.Minute*3)
	if len(r.cache) != 3 {
		t.Fatal("expired slot not recovered")
	}
	put("keep", time.Minute*4)
	put("next", time.Minute*5)
	if _, ok := r.cached("other"); ok {
		t.Fatal("earliest expiry was not evicted")
	}
	ips[0] = netip.MustParseAddr("192.0.2.2")
	if got, ok := r.cached("keep"); !ok || got[0].String() != "192.0.2.1" {
		t.Fatal("cache shares its caller's buffer")
	}
	r.cache["previous-network"] = dnsCacheEntry{epoch: 77, expires: now.Add(time.Hour)}
	delete(r.cache, "next")
	put("last", time.Hour)
	if _, ok := r.cache["previous-network"]; ok || len(r.cache) != 3 {
		t.Fatal("stale network entry displaced a current answer")
	}
}

func TestDNSCacheSnapshotWireRows(t *testing.T) {
	now := time.Now()
	packet := func(name string, ips ...string) dnsWireEntry {
		q, _, err := dnsQuestion(name, dnsmessage.TypeA)
		if err != nil {
			t.Fatal(err)
		}
		return dnsWireEntry{wire: dnsReply(q, ips, 120), expires: now.Add(time.Minute), server: "local"}
	}
	r := &internalDNS{now: func() time.Time { return now }, wireCache: map[string]dnsWireEntry{
		"a": packet("test.invalid", "192.0.2.1", "192.0.2.1", "192.0.2.2"), "b": packet("empty.invalid"),
		"invalid": {wire: []byte{0}, expires: now.Add(time.Minute)},
	}}
	var rows []DNSCacheItem
	r.collectCache(&rows, map[string]bool{})
	if len(rows) != 2 {
		t.Fatalf("unexpected snapshot: %v", rows)
	}
	for _, row := range rows {
		if row.Addresses == nil || row.TTLSec != 60 || row.Server != "local" || row.QType != "A" {
			t.Fatalf("invalid row: %+v", row)
		}
		if row.Name == "test.invalid" && (len(row.Addresses) != 2 || row.Addresses[1] != "192.0.2.2") {
			t.Fatalf("addresses: %v", row.Addresses)
		}
		if row.Name == "empty.invalid" && len(row.Addresses) != 0 {
			t.Fatal("unexpected addresses")
		}
	}
}

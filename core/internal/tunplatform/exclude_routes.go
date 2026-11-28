package tunplatform

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const (
	MaxExcludeCIDRs = 32
	MaxWintunRoutes = 192
)

var (
	baseV4Routes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
	}
	baseV6Routes = []netip.Prefix{
		netip.MustParsePrefix("::/1"),
		netip.MustParsePrefix("8000::/1"),
	}
	reservedTUNPrefixes = []netip.Prefix{
		netip.MustParsePrefix("198.18.0.0/30"),        // Kat TUN IPv4 interface/DNS
		netip.MustParsePrefix("198.19.0.0/16"),        // Kat FakeIP IPv4
		netip.MustParsePrefix("fd4b:6174::/126"),      // Kat TUN IPv6 interface/DNS
		netip.MustParsePrefix("fd4b:6174:6661::/112"), // Kat FakeIP IPv6
	}
)

func checkReservedExcludeOverlap(p netip.Prefix) error {
	for _, reserved := range reservedTUNPrefixes {
		if p.Overlaps(reserved) {
			return fmt.Errorf("exclude cidr %s overlaps reserved Kat TUN/FakeIP range %s", p, reserved)
		}
	}
	return nil
}

// NormalizeExcludeCIDRs validates, masks, and deduplicates user-supplied TUN exclude CIDRs.
// Returns non-nil empty slices when raw is empty so JSON consumers never observe null.
func NormalizeExcludeCIDRs(raw []string) ([]netip.Prefix, []string, error) {
	if len(raw) > MaxExcludeCIDRs {
		return nil, nil, fmt.Errorf("too many TUN exclude CIDRs (max %d)", MaxExcludeCIDRs)
	}
	prefixes := make([]netip.Prefix, 0, len(raw))
	normalized := make([]string, 0, len(raw))
	seen := make(map[netip.Prefix]bool, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			return nil, nil, errors.New("empty CIDR entry")
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.IsValid() || p.Addr().Zone() != "" {
			return nil, nil, fmt.Errorf("invalid CIDR %q", item)
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.Bits() == 0 {
			return nil, nil, fmt.Errorf("default route CIDR %q cannot be excluded", item)
		}
		p = p.Masked()
		if err := checkReservedExcludeOverlap(p); err != nil {
			return nil, nil, err
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		prefixes = append(prefixes, p)
		normalized = append(normalized, p.String())
	}
	if err := ValidateExcludeCIDRs(prefixes); err != nil {
		return nil, nil, err
	}
	return prefixes, normalized, nil
}

// ValidateExcludeCIDRs verifies that subtracting excludes from the split-default Wintun
// routes stays within MaxExcludeCIDRs and MaxWintunRoutes.
func ValidateExcludeCIDRs(excludes []netip.Prefix) error {
	if len(excludes) > MaxExcludeCIDRs {
		return fmt.Errorf("too many TUN exclude CIDRs (max %d)", MaxExcludeCIDRs)
	}
	for _, p := range excludes {
		if !p.IsValid() || p.Addr().Zone() != "" || p.Bits() == 0 {
			return fmt.Errorf("invalid exclude CIDR %q", p.String())
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			if p.Bits() == 0 {
				return fmt.Errorf("default route CIDR %q cannot be excluded", p.String())
			}
		}
		if err := checkReservedExcludeOverlap(p.Masked()); err != nil {
			return err
		}
	}
	_, err := ComputeWintunRoutes(excludes)
	return err
}

// splitPrefix splits a masked prefix p into its two half-size child prefixes.
func splitPrefix(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits()
	nextBits := bits + 1
	left := netip.PrefixFrom(p.Addr(), nextBits)
	if p.Addr().Is4() {
		a := p.Addr().As4()
		a[bits/8] |= 1 << (7 - uint(bits%8))
		return left, netip.PrefixFrom(netip.AddrFrom4(a), nextBits)
	}
	a := p.Addr().As16()
	a[bits/8] |= 1 << (7 - uint(bits%8))
	return left, netip.PrefixFrom(netip.AddrFrom16(a), nextBits)
}

func subtractOne(cur []netip.Prefix, excl netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cur)+8)
	for _, p := range cur {
		if !p.Overlaps(excl) {
			out = append(out, p)
			continue
		}
		if excl.Bits() <= p.Bits() && excl.Contains(p.Addr()) {
			// excl completely covers p; drop p.
			continue
		}
		// p strictly contains excl: bisect along the path to excl.
		node := p
		for node.Bits() < excl.Bits() {
			left, right := splitPrefix(node)
			if left.Contains(excl.Addr()) {
				out = append(out, right)
				node = left
			} else {
				out = append(out, left)
				node = right
			}
		}
	}
	return out
}

func sortPrefixes(ps []netip.Prefix) {
	sort.Slice(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if cmp := bytes.Compare(a.Addr().AsSlice(), b.Addr().AsSlice()); cmp != 0 {
			return cmp < 0
		}
		return a.Bits() < b.Bits()
	})
}

// ComputeWintunRoutes subtracts excludes from IPv4 {0.0.0.0/1, 128.0.0.0/1} and
// IPv6 {::/1, 8000::/1}, returning non-overlapping prefixes bound to Kat's Wintun adapter.
// When excludes is empty, it returns the exact baseline 4 split-default routes in order.
func ComputeWintunRoutes(excludes []netip.Prefix) ([]netip.Prefix, error) {
	v4 := append([]netip.Prefix(nil), baseV4Routes...)
	v6 := append([]netip.Prefix(nil), baseV6Routes...)
	hasV4Excl, hasV6Excl := false, false
	for _, raw := range excludes {
		if !raw.IsValid() || raw.Addr().Zone() != "" || raw.Bits() == 0 {
			return nil, fmt.Errorf("invalid exclude CIDR %q", raw.String())
		}
		p := raw
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			if p.Bits() == 0 {
				return nil, fmt.Errorf("default route CIDR %q cannot be excluded", raw.String())
			}
		}
		p = p.Masked()
		if err := checkReservedExcludeOverlap(p); err != nil {
			return nil, err
		}
		if p.Addr().Is4() {
			hasV4Excl = true
			v4 = subtractOne(v4, p)
		} else {
			hasV6Excl = true
			v6 = subtractOne(v6, p)
		}
		if len(v4)+len(v6) > MaxWintunRoutes {
			return nil, fmt.Errorf("excluded CIDRs produce more than %d Wintun routes", MaxWintunRoutes)
		}
	}
	if len(v4) == 0 {
		return nil, errors.New("excluded CIDRs leave no IPv4 Wintun routes")
	}
	if len(v6) == 0 {
		return nil, errors.New("excluded CIDRs leave no IPv6 Wintun routes")
	}
	if hasV4Excl {
		sortPrefixes(v4)
	}
	if hasV6Excl {
		sortPrefixes(v6)
	}
	out := make([]netip.Prefix, 0, len(v4)+len(v6))
	out = append(out, v4...)
	out = append(out, v6...)
	if len(out) > MaxWintunRoutes {
		return nil, fmt.Errorf("excluded CIDRs produce %d Wintun routes (max %d)", len(out), MaxWintunRoutes)
	}
	return out, nil
}

func routeChangesFor(excludes []netip.Prefix) ([]Change, error) {
	if len(excludes) == 0 {
		return routeChanges(), nil
	}
	prefixes, err := ComputeWintunRoutes(excludes)
	if err != nil {
		return nil, err
	}
	out := make([]Change, 0, len(prefixes))
	for _, p := range prefixes {
		hop := "0.0.0.0"
		if p.Addr().Is6() {
			hop = "::"
		}
		dest := p.Addr().String()
		bits := uint8(p.Bits())
		v := Value{Route: &RouteValue{
			Destination:       dest,
			Prefix:            bits,
			NextHop:           hop,
			Metric:            5,
			Protocol:          3,
			ValidLifetime:     ^uint32(0),
			PreferredLifetime: ^uint32(0),
		}}
		out = append(out, Change{
			ID:        fmt.Sprintf("route:%s/%d", dest, bits),
			Installed: v,
			Desired:   true,
			State:     "pending",
		})
	}
	return out, nil
}

func isValidWintunRouteChange(c Change) bool {
	if c.Installed.Route == nil || c.Installed.Address != nil || c.Installed.Interface != nil || c.Installed.DNS != nil {
		return false
	}
	r := c.Installed.Route
	ip, err := netip.ParseAddr(r.Destination)
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	maxBits := uint8(32)
	wantHop := "0.0.0.0"
	if ip.Is6() {
		maxBits = 128
		wantHop = "::"
	}
	if r.Prefix < 1 || r.Prefix > maxBits {
		return false
	}
	p := netip.PrefixFrom(ip, int(r.Prefix))
	if p.Masked().Addr() != ip || r.Destination != ip.String() {
		return false
	}
	if c.ID != fmt.Sprintf("route:%s/%d", r.Destination, r.Prefix) {
		return false
	}
	return r.NextHop == wantHop &&
		r.Scope == 0 &&
		r.Metric == 5 &&
		r.Protocol == 3 &&
		r.SitePrefix == 0 &&
		r.ValidLifetime == ^uint32(0) &&
		r.PreferredLifetime == ^uint32(0) &&
		!r.Loopback &&
		!r.Autoconfigure &&
		!r.Publish &&
		!r.Immortal &&
		r.Origin == 0
}

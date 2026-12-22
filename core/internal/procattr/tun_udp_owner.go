package procattr

import "net/netip"

// A wildcard socket doesn't identify the source interface. Only consider it
// for the two local addresses assigned by Kat's Windows TUN setup. A packet
// forwarded from another host must not inherit a wildcard local application.
var katTUN4 = netip.MustParseAddr("198.18.0.1")
var katTUN6 = netip.MustParseAddr("fd4b:6174::1")

type udpEvidence struct {
	pid             uint32
	exact, wildcard int
}

// This is a candidate only. Both snapshots must agree on the whole binding
// shape, and resolveCurrent must verify creation time and the live handle.
func tunCandidate(rows []Row, q Query) (udpEvidence, string) {
	var v udpEvidence
	ip := q.Source.Addr()
	if !q.tunUDP || q.Network != "udp" || (ip != katTUN4 && ip != katTUN6) || q.Source.Port() == 0 {
		pid, status := unique(rows, q)
		return udpEvidence{pid: pid}, status
	}
	for _, row := range rows {
		a := row.Source.Addr()
		if row.Source.Port() != q.Source.Port() || a.Is4() != ip.Is4() || (a != ip && !a.IsUnspecified()) {
			continue
		}
		if v.exact+v.wildcard != 0 && (v.pid != row.PID || row.PID == 0) {
			return udpEvidence{}, "ambiguous"
		}
		v.pid = row.PID
		if a == ip {
			v.exact++
		} else {
			v.wildcard++
		}
	}
	if v.pid == 0 {
		return udpEvidence{}, "closed"
	}
	// Reused binds identify a process, not a socket. Count every row so a
	// changing set of wildcard binds cannot pass the second snapshot.
	return v, "known"
}

func (v udpEvidence) extended() bool { return v.wildcard > 0 || v.exact > 1 }

// An IPv6 wildcard could also receive IPv4. The owner table does not expose
// IPV6_V6ONLY. Treat a competing PID (including PID zero) as a conflict.
func competingDualStack(rows []Row, q Query, pid uint32) bool {
	for _, row := range rows {
		if row.Source.Port() != q.Source.Port() {
			continue
		}
		addr := row.Source.Addr().Unmap()
		if (addr.IsUnspecified() || addr == q.Source.Addr()) && row.PID != pid {
			return true
		}
	}
	return false
}

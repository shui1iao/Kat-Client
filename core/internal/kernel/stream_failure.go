package kernel

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"syscall"

	"github.com/shui1iao/Kat/internal/outbound"
)

// Keep the original error separate from observations: relay callers, flow
// accounting and quietFailure all need the exact error returned by the I/O.
type streamResult struct {
	err              error
	direction        string
	op               string
	drain            bool
	readDrainExpired bool   // source deadline installation and expiration confirmed
	ssIssue          string // optional, from the failed SS Read, never from an error string
	ssOrigin         string // only for a classified HTTP obfs failure
}

type streamFailure struct {
	flow *flow
	streamResult
}

// Classify only the warning, never the underlying error, flow accounting or
// the decision about which half of a relay failed. In particular a reset
// reading from a remote server is still useful evidence, even during drain.
func (r streamResult) clientClose() bool {
	if r.err == nil {
		return false
	}
	op := r.operation()
	// A lazy first send inside Read is a write, not a drain read timeout.
	if r.ssIssue == "first_send" || r.ssIssue == "first_send_short_write" {
		return false
	}
	if op == "read" && (r.direction == "upload" || r.direction == "download") &&
		r.drain && r.readDrainExpired {
		// Accept wrappers around the exact sentinel, but not a joined
		// failure that also contains a reset or another independent error.
		for err := r.err; err != nil; err = errors.Unwrap(err) {
			if err == os.ErrDeadlineExceeded {
				return true
			}
		}
	}
	// Only an explicit close from transfer's CloseWrite identifies the
	// client endpoint. A nested OpError during a bulk copy may be remote.
	readClient := r.direction == "upload" && op == "read"
	toClient := r.direction == "download" && (op == "write" || r.op == "close")
	if runtime.GOOS != "windows" || !(readClient || toClient) {
		return false
	}
	// Winsock's WSAECONNABORTED / WSAECONNRESET are not Go's synthetic
	// syscall.ECONNABORTED / ECONNRESET on Windows. Unwrap net.OpError too.
	return errors.Is(r.err, syscall.Errno(10053)) || errors.Is(r.err, syscall.Errno(10054))
}

// emptyClose is a clean close of an HTTP obfs hop before any response byte.
// Without obfs the same close is a quiet EOF. Only the client warning is
// affected: the error, relay teardown and group observations are unchanged.
func (r streamResult) emptyClose() bool {
	return r.direction == "download" && r.op == "read" && r.ssIssue == "obfs_no_response"
}

func (r streamResult) ordinaryClose() bool { return r.clientClose() || r.emptyClose() }

func (s *Server) tcpFailure(protocol string, inbound int, f *flow, result streamResult) {
	if !quietFailure(result.err) && !(s.cfg.clientLog != nil && result.ordinaryClose()) {
		s.failure(failTCPIO, protocol, inbound, streamFailure{f, result})
	}
}

// Use the chosen leaf of this flow's generation, never the group's current
// selection or a protocol-looking name. A relay borrows its last hop's clone.
func streamOutboundKind(f *flow) string {
	if f == nil || f.s == nil || f.s.rt == nil {
		return "unknown"
	}
	f.mu.Lock()
	var node outbound.Outbound
	if n := len(f.chain); n != 0 {
		node = f.s.rt.nodes[f.chain[n-1]]
	}
	f.mu.Unlock()
	for {
		r, ok := node.(relayOutbound)
		if !ok {
			break
		}
		node = r.Outbound
	}
	if node != nil {
		switch kind := node.Type(); kind {
		case "direct", "socks5", "shadowsocks", "anytls", "trojan", "http":
			return kind
		}
	}
	return "unknown"
}

// ReadFrom and WriteTo can fail on either side. Trust only an observed
// operation, not the name of the bulk copy method.
func (r streamResult) operation() string {
	if r.op != "" {
		return r.op
	}
	for err := r.err; err != nil; err = errors.Unwrap(err) {
		if op, ok := err.(*net.OpError); ok && op != nil && op.Op != "readfrom" && op.Op != "writeto" {
			return op.Op
		}
	}
	return ""
}

// Called only after the original warn-level gate and stream_io bucket admit
// the event. Do not format the error or pass arbitrary Op/Type values through.
func (d streamFailure) appendFields(line []byte, inKind string) []byte {
	switch inKind {
	case "http", "socks5", "shadowsocks", "anytls", "trojan", "tun":
	default:
		inKind = "unknown"
	}
	switch d.direction {
	case "upload", "download", "response":
	default:
		d.direction = "unknown"
	}
	d.op = d.operation()
	switch d.op {
	case "read", "write", "close":
	default:
		d.op = "unknown"
	}
	category, native := outbound.Category(d.err)
	if category == "unknown" && d.op == "read" {
		// Keep the existing stream schema and host allowlist. Never infer a
		// category from error text or replace the actual routed leaf.
		switch c, _ := safeProtocolFailure(d.err); c {
		case "authentication_integrity", "authentication_rejected", "protocol", "rejected", "read_failed":
			category = c
		}
	}
	outKind := streamOutboundKind(d.flow)
	if d.ssIssue != "" && validSSIssue(outKind, d.direction, d.op, d.ssIssue) {
		line = fmt.Appendf(line, " ss_issue=%s", d.ssIssue)
		if validSSOrigin(d.ssIssue, d.ssOrigin) {
			line = fmt.Appendf(line, " ss_origin=%s", d.ssOrigin)
		}
		if category == "unknown" || category == "read_failed" {
			switch d.ssIssue {
			case "first_send", "first_send_short_write":
				category = "write_failed"
			case "obfs_invalid":
				category = "protocol"
			case "obfs_limit":
				category = "frame_limit"
			case "response_read":
				// Only the phase is established. Preserve unknown rather than
				// relabeling a failure whose underlying type is not recognized.
			default:
				category = "read_failed"
			}
		}
	}
	line = fmt.Appendf(line, " in_kind=%s out_kind=%s direction=%s io_op=%s category=%s", inKind, outKind, d.direction, d.op, category)
	if native != nil {
		line = fmt.Appendf(line, " native=%d", *native)
	}
	if d.drain {
		line = append(line, " drain=true"...)
	}
	return line
}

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
	err                error
	direction          string
	op                 string
	drain              bool
	clientDrainExpired bool // both deadline installation and expiration confirmed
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
	readClient := r.direction == "upload" && r.operation() == "read"
	if readClient && r.drain && r.clientDrainExpired && errors.Is(r.err, os.ErrDeadlineExceeded) {
		return true
	}
	if runtime.GOOS != "windows" || !(readClient || r.direction == "download" && r.operation() == "write") {
		return false
	}
	// Winsock's WSAECONNABORTED / WSAECONNRESET are not Go's synthetic
	// syscall.ECONNABORTED / ECONNRESET on Windows. Unwrap net.OpError too.
	return errors.Is(r.err, syscall.Errno(10053)) || errors.Is(r.err, syscall.Errno(10054))
}

func (s *Server) tcpFailure(protocol string, inbound int, f *flow, result streamResult) {
	if !quietFailure(result.err) && !(s.cfg.clientLog != nil && result.clientClose()) {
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
	line = fmt.Appendf(line, " in_kind=%s out_kind=%s direction=%s io_op=%s category=%s", inKind, streamOutboundKind(d.flow), d.direction, d.op, category)
	if native != nil {
		line = fmt.Appendf(line, " native=%d", *native)
	}
	if d.drain {
		line = append(line, " drain=true"...)
	}
	return line
}

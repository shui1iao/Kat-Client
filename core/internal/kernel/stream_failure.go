package kernel

import (
	"errors"
	"fmt"
	"net"

	"github.com/shui1iao/Kat/internal/outbound"
)

// Keep the original error separate from observations: relay callers, flow
// accounting and quietFailure all need the exact error returned by the I/O.
type streamResult struct {
	err       error
	direction string
	op        string
	drain     bool
}

type streamFailure struct {
	flow *flow
	streamResult
}

func (s *Server) tcpFailure(protocol string, inbound int, f *flow, result streamResult) {
	if !quietFailure(result.err) {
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
	if d.op == "" {
		// ReadFrom and WriteTo can fail on either side. Only trust a concrete
		// operation in the error, not the name of the bulk copy method.
		for err := d.err; err != nil; err = errors.Unwrap(err) {
			op, ok := err.(*net.OpError)
			if !ok || op == nil || op.Op == "readfrom" || op.Op == "writeto" {
				continue
			}
			d.op = op.Op
			break
		}
	}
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

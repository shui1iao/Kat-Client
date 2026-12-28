// Kat-owned ICMP/ICMPv6 Echo adapter and return packet encoder (zero gVisor).
package tunstack

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const maxICMPInFlight = 64

func ICMPReply(src, dst netip.Addr, ident, seq uint16, ttl uint8, payload []byte, id uint32) ([][]byte, error) {
	if !src.IsValid() || !dst.IsValid() || src.Is4() != dst.Is4() || src.Zone() != "" || dst.Zone() != "" || src.IsUnspecified() || dst.IsUnspecified() {
		return nil, errors.New("TUN_ICMP_INVALID_PEER")
	}
	if ttl == 0 {
		ttl = 64
	}
	maxPayload := 65527
	if src.Is4() {
		maxPayload = 65507
	}
	if len(payload) > maxPayload {
		return nil, errors.New("TUN_ICMP_MESSAGE_TOO_LARGE")
	}
	icmpLen := 8 + len(payload)
	if src.Is4() {
		a, b := src.As4(), dst.As4()
		if icmpLen <= UDPMTU-20 {
			p := make([]byte, 20+icmpLen)
			p[0] = 0x45
			p[8] = ttl
			p[9] = 1
			binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
			binary.BigEndian.PutUint16(p[4:6], uint16(id))
			copy(p[12:16], a[:])
			copy(p[16:20], b[:])
			binary.BigEndian.PutUint16(p[10:12], folded(sum16(p[:20])))

			ic := p[20:]
			ic[0] = 0 // Echo Reply
			ic[1] = 0
			binary.BigEndian.PutUint16(ic[4:6], ident)
			binary.BigEndian.PutUint16(ic[6:8], seq)
			copy(ic[8:], payload)
			binary.BigEndian.PutUint16(ic[2:4], folded(sum16(ic)))
			return [][]byte{p}, nil
		}
		ic := make([]byte, icmpLen)
		binary.BigEndian.PutUint16(ic[4:6], ident)
		binary.BigEndian.PutUint16(ic[6:8], seq)
		copy(ic[8:], payload)
		binary.BigEndian.PutUint16(ic[2:4], folded(sum16(ic)))
		out := make([][]byte, 0, (icmpLen+(UDPMTU-20)-1)/(UDPMTU-20))
		for off := 0; off < len(ic); {
			n := len(ic) - off
			if n > UDPMTU-20 {
				n = (UDPMTU - 20) &^ 7
			}
			p := make([]byte, 20+n)
			p[0] = 0x45
			p[8] = ttl
			p[9] = 1
			binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
			binary.BigEndian.PutUint16(p[4:6], uint16(id))
			frag := uint16(off / 8)
			if off+n < len(ic) {
				frag |= 0x2000
			}
			binary.BigEndian.PutUint16(p[6:8], frag)
			copy(p[12:16], a[:])
			copy(p[16:20], b[:])
			binary.BigEndian.PutUint16(p[10:12], folded(sum16(p[:20])))
			copy(p[20:], ic[off:off+n])
			out = append(out, p)
			off += n
		}
		return out, nil
	}

	a, b := src.As16(), dst.As16()
	pseudoSum := sum16(a[:]) + sum16(b[:]) + uint32(icmpLen>>16) + uint32(icmpLen&0xffff) + 58
	if icmpLen+40 <= UDPMTU {
		p := make([]byte, 40+icmpLen)
		p[0] = 0x60
		p[6] = 58
		p[7] = ttl
		binary.BigEndian.PutUint16(p[4:6], uint16(icmpLen))
		copy(p[8:24], a[:])
		copy(p[24:40], b[:])

		ic := p[40:]
		ic[0] = 129 // ICMPv6 Echo Reply
		ic[1] = 0
		binary.BigEndian.PutUint16(ic[4:6], ident)
		binary.BigEndian.PutUint16(ic[6:8], seq)
		copy(ic[8:], payload)
		binary.BigEndian.PutUint16(ic[2:4], folded(pseudoSum+sum16(ic)))
		return [][]byte{p}, nil
	}
	ic := make([]byte, icmpLen)
	ic[0] = 129
	binary.BigEndian.PutUint16(ic[4:6], ident)
	binary.BigEndian.PutUint16(ic[6:8], seq)
	copy(ic[8:], payload)
	binary.BigEndian.PutUint16(ic[2:4], folded(pseudoSum+sum16(ic)))
	var out [][]byte
	for off := 0; off < len(ic); {
		hdr := 48
		n := len(ic) - off
		if n > UDPMTU-hdr {
			n = (UDPMTU - hdr) &^ 7
		}
		p := make([]byte, hdr+n)
		p[0] = 0x60
		p[6] = 44
		p[7] = ttl
		binary.BigEndian.PutUint16(p[4:6], uint16(len(p)-40))
		copy(p[8:24], a[:])
		copy(p[24:40], b[:])
		p[40] = 58
		bits := uint16(off) & 0xfff8
		if off+n < len(ic) {
			bits |= 1
		}
		binary.BigEndian.PutUint16(p[42:44], bits)
		binary.BigEndian.PutUint32(p[44:48], id)
		copy(p[hdr:], ic[off:off+n])
		out = append(out, p)
		off += n
	}
	return out, nil
}

func (r *Runtime) icmpPacket4(pkt ipPacket) bool {
	if len(pkt.payload) < 8 {
		return false
	}
	if pkt.payload[0] != 8 { // ICMPv4 Echo Request
		return false
	}
	if pkt.payload[1] != 0 || !verifyICMP4Checksum(pkt.payload) {
		r.dropped.Add(1)
		return true
	}
	body := pkt.payload[8:]
	if len(body) > 65507 {
		r.dropped.Add(1)
		return true
	}
	src, dst := pkt.src, pkt.dst
	if !src.IsValid() || !dst.IsValid() || src.IsUnspecified() || dst.IsUnspecified() || src.IsMulticast() || dst.IsMulticast() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || pkt.ttl == 0 {
		r.dropped.Add(1)
		return true
	}
	req := ICMPEchoRequest{
		Source:      src,
		Destination: dst,
		Ident:       binary.BigEndian.Uint16(pkt.payload[4:6]),
		Sequence:    binary.BigEndian.Uint16(pkt.payload[6:8]),
		TTL:         pkt.ttl,
		TOS:         pkt.tos,
		DF:          pkt.df,
	}
	r.admitICMPEpoch(req, body, pkt.reassembled, pkt.fragment)
	return true
}

func (r *Runtime) icmpPacket6(pkt ipPacket) bool {
	if len(pkt.payload) < 8 {
		return false
	}
	if pkt.payload[0] != 128 { // ICMPv6 Echo Request
		return false
	}
	body := pkt.payload[8:]
	if pkt.payload[1] != 0 || len(body) > 65527 {
		r.dropped.Add(1)
		return true
	}
	if !verifyICMP6Checksum(pkt.src, pkt.dst, pkt.payload) {
		r.dropped.Add(1)
		return true
	}
	src, dst := pkt.src, pkt.dst
	if !src.IsValid() || !dst.IsValid() || src.IsUnspecified() || dst.IsUnspecified() || src.IsMulticast() || dst.IsMulticast() || pkt.ttl == 0 {
		r.dropped.Add(1)
		return true
	}
	req := ICMPEchoRequest{
		Source:      src,
		Destination: dst,
		Ident:       binary.BigEndian.Uint16(pkt.payload[4:6]),
		Sequence:    binary.BigEndian.Uint16(pkt.payload[6:8]),
		TTL:         pkt.ttl,
	}
	r.admitICMPEpoch(req, body, pkt.reassembled, pkt.fragment)
	return true
}

func (r *Runtime) admitICMP(req ICMPEchoRequest, body []byte) {
	r.admitICMPEpoch(req, body, false, fragmentStamp{})
}

func (r *Runtime) admitICMPEpoch(req ICMPEchoRequest, body []byte, reassembled bool, stamp fragmentStamp) {
	hook, ok := r.cfg.Ingress.(ICMPIngress)
	if !ok {
		r.dropped.Add(1)
		return
	}
	r.mu.Lock()
	if r.stopping || r.paused || !r.cfg.Admitting() || r.ctx.Err() != nil {
		r.dropped.Add(1)
		r.mu.Unlock()
		return
	}
	req.Epoch = r.cfg.Epoch()
	if reassembled && !r.fragmentCurrent(stamp, req.Epoch) || req.Epoch != r.cfg.Epoch() || !r.cfg.Admitting() {
		r.dropped.Add(1)
		r.mu.Unlock()
		return
	}
	if r.icmpInFlight >= maxICMPInFlight || r.pending >= maxHandlers {
		r.dropped.Add(1)
		r.mu.Unlock()
		return
	}
	req.Payload = append([]byte(nil), body...)
	r.icmpInFlight++
	r.pending++
	r.wg.Add(1)
	r.mu.Unlock()

	go func() {
		defer func() {
			r.mu.Lock()
			r.icmpInFlight--
			r.pending--
			r.mu.Unlock()
			r.wg.Done()
		}()
		rep, send := hook.HandleICMP(r.ctx, req)
		if !send {
			return
		}
		replyBody := rep.Payload
		if replyBody == nil {
			replyBody = req.Payload
		}
		packets, err := ICMPReply(req.Destination, req.Source, req.Ident, req.Sequence, rep.TTL, replyBody, r.packetID.Add(1))
		if err != nil {
			return
		}
		current := func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return !r.stopping && !r.paused && r.cfg.Admitting() && r.cfg.Epoch() == req.Epoch && r.ctx.Err() == nil
		}
		_ = r.writeReply(packets, &ringRetry{}, nil, nil, nil, current, nil)
	}()
}

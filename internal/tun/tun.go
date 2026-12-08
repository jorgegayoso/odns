// Package tun parses and builds the IPv4/IPv6 UDP packets that flow
// through the Android app's DNS-only tunnel.
package tun

import (
	"encoding/binary"
	"net/netip"
)

// UDP is one UDP datagram with its addresses.
type UDP struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Payload          []byte
}

// ParseUDP decodes an IPv4 or IPv6 packet carrying UDP. Fragments, IPv6
// extension headers and anything that is not UDP are rejected.
func ParseUDP(b []byte) (UDP, bool) {
	if len(b) < 1 {
		return UDP{}, false
	}
	var p UDP
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return p, false
		}
		ihl := int(b[0]&0x0F) * 4
		total := int(binary.BigEndian.Uint16(b[2:]))
		if ihl < 20 || total < ihl || total > len(b) || b[9] != 17 {
			return p, false
		}
		if binary.BigEndian.Uint16(b[6:])&0x3FFF != 0 { // MF flag or fragment offset
			return p, false
		}
		p.Src = netip.AddrFrom4([4]byte(b[12:16]))
		p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
		l4 = b[ihl:total]
	case 6:
		if len(b) < 40 || b[6] != 17 {
			return p, false
		}
		plen := int(binary.BigEndian.Uint16(b[4:]))
		if 40+plen > len(b) {
			return p, false
		}
		p.Src = netip.AddrFrom16([16]byte(b[8:24]))
		p.Dst = netip.AddrFrom16([16]byte(b[24:40]))
		l4 = b[40 : 40+plen]
	default:
		return p, false
	}
	if len(l4) < 8 {
		return p, false
	}
	ulen := int(binary.BigEndian.Uint16(l4[4:]))
	if ulen < 8 || ulen > len(l4) {
		return p, false
	}
	p.SrcPort = binary.BigEndian.Uint16(l4[0:])
	p.DstPort = binary.BigEndian.Uint16(l4[2:])
	p.Payload = l4[8:ulen]
	return p, true
}

func sum(b []byte, acc uint32) uint32 {
	for len(b) >= 2 {
		acc += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		acc += uint32(b[0]) << 8
	}
	return acc
}

func fold(acc uint32) uint16 {
	for acc > 0xFFFF {
		acc = acc>>16 + acc&0xFFFF
	}
	return ^uint16(acc)
}

// BuildUDP encodes a UDP datagram in an IPv4 or IPv6 packet (by the
// address family of src and dst, which must match), with valid checksums.
func BuildUDP(p UDP) []byte {
	ulen := 8 + len(p.Payload)
	udp := make([]byte, ulen)
	binary.BigEndian.PutUint16(udp[0:], p.SrcPort)
	binary.BigEndian.PutUint16(udp[2:], p.DstPort)
	binary.BigEndian.PutUint16(udp[4:], uint16(ulen))
	copy(udp[8:], p.Payload)

	src, dst := p.Src.AsSlice(), p.Dst.AsSlice()
	pseudo := sum(src, 0)
	pseudo = sum(dst, pseudo)
	pseudo += 17 + uint32(ulen)
	ck := fold(sum(udp, pseudo))
	if ck == 0 {
		ck = 0xFFFF
	}
	binary.BigEndian.PutUint16(udp[6:], ck)

	if p.Src.Is4() {
		h := make([]byte, 20, 20+ulen)
		h[0] = 0x45
		binary.BigEndian.PutUint16(h[2:], uint16(20+ulen))
		binary.BigEndian.PutUint16(h[6:], 0x4000) // don't fragment
		h[8] = 64
		h[9] = 17
		copy(h[12:16], src)
		copy(h[16:20], dst)
		binary.BigEndian.PutUint16(h[10:], fold(sum(h, 0)))
		return append(h, udp...)
	}
	h := make([]byte, 40, 40+ulen)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(ulen))
	h[6] = 17
	h[7] = 64
	copy(h[8:24], src)
	copy(h[24:40], dst)
	return append(h, udp...)
}

// ChecksumsValid verifies the IPv4 header and UDP checksums (for tests).
func ChecksumsValid(b []byte) bool {
	p, ok := ParseUDP(b)
	if !ok {
		return false
	}
	var udp []byte
	if b[0]>>4 == 4 {
		ihl := int(b[0]&0x0F) * 4
		if fold(sum(b[:ihl], 0)) != 0 {
			return false
		}
		udp = b[ihl:]
	} else {
		udp = b[40:]
	}
	udp = udp[:8+len(p.Payload)]
	pseudo := sum(p.Src.AsSlice(), 0)
	pseudo = sum(p.Dst.AsSlice(), pseudo)
	pseudo += 17 + uint32(len(udp))
	return fold(sum(udp, pseudo)) == 0
}

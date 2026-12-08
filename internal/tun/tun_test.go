package tun

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, pair := range [][2]string{{"10.111.222.1", "10.111.222.2"}, {"fd00:6f64:6e73::1", "fd00:6f64:6e73::2"}} {
		for _, n := range []int{0, 1, 33, 512, 3000} {
			in := UDP{Src: netip.MustParseAddr(pair[0]), Dst: netip.MustParseAddr(pair[1]),
				SrcPort: 40000, DstPort: 53, Payload: bytes.Repeat([]byte{0xA5}, n)}
			b := BuildUDP(in)
			if !ChecksumsValid(b) {
				t.Fatalf("%s, %d bytes: bad checksum", pair[0], n)
			}
			out, ok := ParseUDP(b)
			if !ok || out.Src != in.Src || out.Dst != in.Dst || out.SrcPort != 40000 || out.DstPort != 53 || !bytes.Equal(out.Payload, in.Payload) {
				t.Fatalf("%s, %d bytes: round trip failed", pair[0], n)
			}
		}
	}
}

// A hand-built IPv4 UDP DNS query for example.com, laid out as a kernel sends it.
func TestKnownPacket(t *testing.T) {
	pkt := []byte{
		0x45, 0x00, 0x00, 0x38, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, // checksum filled below
		10, 111, 222, 1, 10, 111, 222, 2,
		0x9c, 0x40, 0x00, 0x35, 0x00, 0x24, 0x00, 0x00,
		0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0x00, 0x01, 0x00, 0x01,
	}
	p, ok := ParseUDP(pkt)
	if !ok || p.DstPort != 53 || p.SrcPort != 40000 || len(p.Payload) != 28 || p.Payload[0] != 0xab {
		t.Fatalf("parse: %+v %v", p, ok)
	}
}

func TestRejects(t *testing.T) {
	good := BuildUDP(UDP{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("10.0.0.2"), SrcPort: 1, DstPort: 53, Payload: []byte("x")})
	tcp := append([]byte(nil), good...)
	tcp[9] = 6
	frag := append([]byte(nil), good...)
	frag[6] |= 0x20 // more fragments
	short := good[:25]
	for name, b := range map[string][]byte{"tcp": tcp, "fragment": frag, "short": short, "empty": nil} {
		if _, ok := ParseUDP(b); ok {
			t.Fatalf("%s accepted", name)
		}
	}
}

// Package dnsmsg is a small DNS wire-format codec (RFC 1035) with just what
// ODNS needs: parsing and packing messages, name compression, and rdata
// handling for the record types that embed domain names.
//
// Names keep the exact bytes and letter case they arrived with, so a
// response can echo a 0x20-randomised question unchanged.
package dnsmsg

import (
	"encoding/binary"
	"errors"
	"strings"
)

// Record types and classes used by ODNS.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeDNAME uint16 = 39
	TypeOPT   uint16 = 41
	TypeRRSIG uint16 = 46
	TypeNSEC  uint16 = 47
	TypeNSEC3 uint16 = 50
	TypeSVCB  uint16 = 64
	TypeHTTPS uint16 = 65
	TypeANY   uint16 = 255

	ClassINET uint16 = 1
)

// Response codes.
const (
	RcodeSuccess  = 0
	RcodeFormErr  = 1
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeNotImp   = 4
	RcodeRefused  = 5
)

// Header flag bits.
const (
	FlagQR uint16 = 1 << 15
	FlagAA uint16 = 1 << 10
	FlagTC uint16 = 1 << 9
	FlagRD uint16 = 1 << 8
	FlagRA uint16 = 1 << 7
	FlagAD uint16 = 1 << 5
	FlagCD uint16 = 1 << 4
)

// Name is a domain name as a list of raw labels, without the root label.
type Name []string

// ParseName turns "www.Example.com." or "www.example.com" into a Name.
// It does not handle escaped dots; ODNS never needs them.
func ParseName(s string) (Name, error) {
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return Name{}, nil
	}
	n := Name(strings.Split(s, "."))
	for _, l := range n {
		if l == "" || len(l) > 63 {
			return nil, errors.New("dnsmsg: bad label")
		}
	}
	if n.WireLen() > 255 {
		return nil, errors.New("dnsmsg: name too long")
	}
	return n, nil
}

// MustName is ParseName for constants.
func MustName(s string) Name {
	n, err := ParseName(s)
	if err != nil {
		panic(err)
	}
	return n
}

// String returns the name in presentation form with a trailing dot.
func (n Name) String() string {
	if len(n) == 0 {
		return "."
	}
	return strings.Join(n, ".") + "."
}

// Lower returns the lowercased presentation form, without trailing dot.
func (n Name) Lower() string { return strings.ToLower(strings.Join(n, ".")) }

// WireLen is the uncompressed wire length including the root label.
func (n Name) WireLen() int {
	l := 1
	for _, lab := range n {
		l += 1 + len(lab)
	}
	return l
}

// HasSuffix reports whether n is equal to or below zone (case-insensitive).
func (n Name) HasSuffix(zone Name) bool {
	if len(zone) > len(n) {
		return false
	}
	off := len(n) - len(zone)
	for i := range zone {
		if !strings.EqualFold(n[off+i], zone[i]) {
			return false
		}
	}
	return true
}

// EqualFold compares names case-insensitively.
func (n Name) EqualFold(o Name) bool { return len(n) == len(o) && n.HasSuffix(o) }

// Header is the fixed DNS header minus the section counts.
type Header struct {
	ID    uint16
	Flags uint16
}

func (h Header) Rcode() int       { return int(h.Flags & 0xF) }
func (h *Header) SetRcode(rc int) { h.Flags = h.Flags&^0xF | uint16(rc&0xF) }
func (h Header) Opcode() int      { return int(h.Flags>>11) & 0xF }

type Question struct {
	Name  Name
	Type  uint16
	Class uint16
}

// RR is a resource record. Data holds the rdata with any embedded names
// stored uncompressed, so it can be packed into another message.
type RR struct {
	Name  Name
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
}

type Msg struct {
	Header
	Question   []Question
	Answer     []RR
	Authority  []RR
	Additional []RR
}

var (
	errShort   = errors.New("dnsmsg: message too short")
	errPointer = errors.New("dnsmsg: bad compression pointer")
	errLabel   = errors.New("dnsmsg: bad label")
)

// readName reads a possibly compressed name at off in msg.
func readName(msg []byte, off int) (Name, int, error) {
	var n Name
	end := -1
	jumps := 0
	total := 1
	for {
		if off >= len(msg) {
			return nil, 0, errShort
		}
		c := int(msg[off])
		switch c & 0xC0 {
		case 0x00:
			if c == 0 {
				off++
				if end < 0 {
					end = off
				}
				return n, end, nil
			}
			if off+1+c > len(msg) {
				return nil, 0, errShort
			}
			total += 1 + c
			if total > 255 {
				return nil, 0, errLabel
			}
			n = append(n, string(msg[off+1:off+1+c]))
			off += 1 + c
		case 0xC0:
			if off+2 > len(msg) {
				return nil, 0, errShort
			}
			if end < 0 {
				end = off + 2
			}
			jumps++
			if jumps > 64 {
				return nil, 0, errPointer
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			if ptr >= off {
				return nil, 0, errPointer
			}
			off = ptr
		default:
			return nil, 0, errLabel
		}
	}
}

func appendNameUncompressed(b []byte, n Name) []byte {
	for _, l := range n {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// rdata layouts for types that embed names: bytes before the name(s),
// number of names, bytes after.
type nameLayout struct {
	pre, names, post int
	compress         bool
}

var layouts = map[uint16]nameLayout{
	TypeNS:    {0, 1, 0, true},
	TypeCNAME: {0, 1, 0, true},
	TypePTR:   {0, 1, 0, true},
	TypeDNAME: {0, 1, 0, false},
	TypeMX:    {2, 1, 0, true},
	TypeSOA:   {0, 2, 20, true},
	TypeSRV:   {6, 1, 0, false},
}

// Parse decodes a DNS message.
func Parse(msg []byte) (*Msg, error) {
	if len(msg) < 12 {
		return nil, errShort
	}
	m := &Msg{Header: Header{ID: binary.BigEndian.Uint16(msg), Flags: binary.BigEndian.Uint16(msg[2:])}}
	counts := [4]int{}
	for i := range counts {
		counts[i] = int(binary.BigEndian.Uint16(msg[4+2*i:]))
	}
	off := 12
	for i := 0; i < counts[0]; i++ {
		name, o, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		if o+4 > len(msg) {
			return nil, errShort
		}
		m.Question = append(m.Question, Question{name, binary.BigEndian.Uint16(msg[o:]), binary.BigEndian.Uint16(msg[o+2:])})
		off = o + 4
	}
	sections := []*[]RR{&m.Answer, &m.Authority, &m.Additional}
	for s, sec := range sections {
		for i := 0; i < counts[s+1]; i++ {
			name, o, err := readName(msg, off)
			if err != nil {
				return nil, err
			}
			if o+10 > len(msg) {
				return nil, errShort
			}
			rr := RR{Name: name,
				Type:  binary.BigEndian.Uint16(msg[o:]),
				Class: binary.BigEndian.Uint16(msg[o+2:]),
				TTL:   binary.BigEndian.Uint32(msg[o+4:])}
			rdlen := int(binary.BigEndian.Uint16(msg[o+8:]))
			start := o + 10
			if start+rdlen > len(msg) {
				return nil, errShort
			}
			data, err := expandRdata(msg, start, rdlen, rr.Type)
			if err != nil {
				return nil, err
			}
			rr.Data = data
			*sec = append(*sec, rr)
			off = start + rdlen
		}
	}
	return m, nil
}

func expandRdata(msg []byte, start, rdlen int, t uint16) ([]byte, error) {
	lay, ok := layouts[t]
	if !ok {
		return append([]byte(nil), msg[start:start+rdlen]...), nil
	}
	end := start + rdlen
	if start+lay.pre > end {
		return nil, errShort
	}
	out := append([]byte(nil), msg[start:start+lay.pre]...)
	off := start + lay.pre
	for i := 0; i < lay.names; i++ {
		n, o, err := readName(msg[:end], off)
		if err != nil {
			return nil, err
		}
		out = appendNameUncompressed(out, n)
		off = o
	}
	if off+lay.post != end {
		return nil, errors.New("dnsmsg: bad rdata length")
	}
	return append(out, msg[off:end]...), nil
}

// packer builds a message with name compression.
type packer struct {
	b     []byte
	table map[string]int
}

func (p *packer) name(n Name, compress bool) {
	for i := range n {
		key := strings.ToLower(strings.Join(n[i:], "."))
		if compress {
			if ptr, ok := p.table[key]; ok {
				p.b = binary.BigEndian.AppendUint16(p.b, 0xC000|uint16(ptr))
				return
			}
		}
		if len(p.b) < 0x3FFF {
			if _, ok := p.table[key]; !ok {
				p.table[key] = len(p.b)
			}
		}
		p.b = append(p.b, byte(len(n[i])))
		p.b = append(p.b, n[i]...)
	}
	p.b = append(p.b, 0)
}

func (p *packer) rdata(rr RR) error {
	lenAt := len(p.b)
	p.b = append(p.b, 0, 0)
	lay, ok := layouts[rr.Type]
	if !ok {
		p.b = append(p.b, rr.Data...)
	} else {
		d := rr.Data
		if len(d) < lay.pre {
			return errShort
		}
		p.b = append(p.b, d[:lay.pre]...)
		off := lay.pre
		for i := 0; i < lay.names; i++ {
			n, o, err := readName(d, off)
			if err != nil {
				return err
			}
			p.name(n, lay.compress)
			off = o
		}
		p.b = append(p.b, d[off:]...)
	}
	rdlen := len(p.b) - lenAt - 2
	if rdlen > 0xFFFF {
		return errors.New("dnsmsg: rdata too long")
	}
	binary.BigEndian.PutUint16(p.b[lenAt:], uint16(rdlen))
	return nil
}

// Pack encodes the message with name compression.
func (m *Msg) Pack() ([]byte, error) {
	p := &packer{b: make([]byte, 12, 512), table: map[string]int{}}
	binary.BigEndian.PutUint16(p.b[0:], m.ID)
	binary.BigEndian.PutUint16(p.b[2:], m.Flags)
	binary.BigEndian.PutUint16(p.b[4:], uint16(len(m.Question)))
	binary.BigEndian.PutUint16(p.b[6:], uint16(len(m.Answer)))
	binary.BigEndian.PutUint16(p.b[8:], uint16(len(m.Authority)))
	binary.BigEndian.PutUint16(p.b[10:], uint16(len(m.Additional)))
	for _, q := range m.Question {
		p.name(q.Name, true)
		p.b = binary.BigEndian.AppendUint16(p.b, q.Type)
		p.b = binary.BigEndian.AppendUint16(p.b, q.Class)
	}
	for _, sec := range [][]RR{m.Answer, m.Authority, m.Additional} {
		for _, rr := range sec {
			p.name(rr.Name, true)
			p.b = binary.BigEndian.AppendUint16(p.b, rr.Type)
			p.b = binary.BigEndian.AppendUint16(p.b, rr.Class)
			p.b = binary.BigEndian.AppendUint32(p.b, rr.TTL)
			if err := p.rdata(rr); err != nil {
				return nil, err
			}
		}
	}
	if len(p.b) > 0xFFFF {
		return nil, errors.New("dnsmsg: message too long")
	}
	return p.b, nil
}

// OPT returns the message's EDNS OPT record, if any.
func (m *Msg) OPT() *RR {
	for i := range m.Additional {
		if m.Additional[i].Type == TypeOPT {
			return &m.Additional[i]
		}
	}
	return nil
}

// UDPSize is the requester's advertised UDP payload size (512 without EDNS).
func (m *Msg) UDPSize() int {
	if o := m.OPT(); o != nil && o.Class >= 512 {
		return int(o.Class)
	}
	return 512
}

// NewOPT builds an OPT record with the given UDP size and no options.
func NewOPT(udpSize uint16) RR {
	return RR{Name: Name{}, Type: TypeOPT, Class: udpSize}
}

// TXTData encodes data as TXT rdata: character-strings of up to 255 bytes.
func TXTData(data []byte) []byte {
	out := make([]byte, 0, len(data)+len(data)/255+1)
	for len(data) > 0 {
		n := min(len(data), 255)
		out = append(out, byte(n))
		out = append(out, data[:n]...)
		data = data[n:]
	}
	if len(out) == 0 {
		out = append(out, 0)
	}
	return out
}

// TXTJoin concatenates the character-strings of TXT rdata.
func TXTJoin(rdata []byte) ([]byte, error) {
	var out []byte
	for len(rdata) > 0 {
		n := int(rdata[0])
		if 1+n > len(rdata) {
			return nil, errShort
		}
		out = append(out, rdata[1:1+n]...)
		rdata = rdata[1+n:]
	}
	return out, nil
}

// NameData encodes a single name as rdata (NS, CNAME, PTR).
func NameData(n Name) []byte { return appendNameUncompressed(nil, n) }

// SOAData encodes SOA rdata.
func SOAData(mname, rname Name, serial, refresh, retry, expire, minimum uint32) []byte {
	b := appendNameUncompressed(nil, mname)
	b = appendNameUncompressed(b, rname)
	for _, v := range []uint32{serial, refresh, retry, expire, minimum} {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

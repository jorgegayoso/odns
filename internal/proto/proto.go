// Package proto implements the ODNS v1 wire format described in the design
// document: fixed-size encrypted queries carried in the query name, and
// padded encrypted responses carried in a TXT record.
package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jorgegayoso/odns/internal/dnsmsg"
	"github.com/jorgegayoso/odns/internal/hpke"
)

const (
	Version = 1

	KindFirst  = 0x10 // version 1, first fragment
	KindSecond = 0x11 // version 1, second fragment

	FlagPair  = 1 << 0 // a second fragment follows
	FlagDecoy = 1 << 1 // the second fragment carries no name data
	FlagRaw   = 1 << 2 // name in DNS wire format instead of packed

	StatusAnswer     = 0
	StatusAck        = 1
	StatusStale      = 2
	StatusMalformed  = 3
	StatusOverloaded = 4

	HintUnknownKey = 1
	HintInvalid    = 2
	HintOrphan     = 3

	// TimestampWindow is how far a query's timestamp may be from server time.
	TimestampWindow = 60 * time.Second

	firstHeader  = 2 + hpke.NEnc // kind, key_id, enc
	secondHeader = 1 + 8         // kind, lookup ID
	plainHeader  = 8             // timestamp, qtype, flags, name length

	respVersion = 0x01
	respNonce   = 16
	respHeader  = 7 // status, server time, message length
)

// Buckets are the padded plaintext sizes of responses. The first three fit
// in a 1232-byte UDP response; the last needs TCP.
var Buckets = []int{192, 448, 832, 4032}

var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Layout fixes the size of every query for a given zone.
type Layout struct {
	Zone      dnsmsg.Name
	LabelLens []int
	BlobLen   int // bytes carried per query
}

// NewLayout computes the largest query that fits a 253-character name under zone.
func NewLayout(zone string) (*Layout, error) {
	z, err := dnsmsg.ParseName(zone)
	if err != nil {
		return nil, err
	}
	avail := 253 - len(strings.Join(z, ".")) - 1 // characters left, incl. dots between our labels
	if avail < 64 {
		return nil, errors.New("proto: zone name too long")
	}
	nLabels := (avail + 1 + 63) / 64
	chars := avail - (nLabels - 1)
	blob := chars * 5 / 8
	chars = (blob*8 + 4) / 5 // exact base32 length of blob bytes
	l := &Layout{Zone: z, BlobLen: blob}
	for chars > 0 {
		n := min(chars, 63)
		l.LabelLens = append(l.LabelLens, n)
		chars -= n
	}
	if l.FirstNameCap() < 32 {
		return nil, errors.New("proto: zone name leaves too little room")
	}
	return l, nil
}

// FirstNameCap is the name-data capacity of a first fragment, in bytes.
func (l *Layout) FirstNameCap() int { return l.BlobLen - firstHeader - hpke.NT - plainHeader }

// SecondNameCap is the name-data capacity of a second fragment, in bytes.
func (l *Layout) SecondNameCap() int { return l.BlobLen - secondHeader - hpke.NT }

// EncodeName turns a blob into a query name under the zone.
func (l *Layout) EncodeName(blob []byte) dnsmsg.Name {
	s := b32.EncodeToString(blob)
	var n dnsmsg.Name
	for _, ln := range l.LabelLens {
		n = append(n, s[:ln])
		s = s[ln:]
	}
	return append(n, l.Zone...)
}

// DecodeName extracts the blob from a query name. ok is false when the name
// does not have the exact ODNS shape.
func (l *Layout) DecodeName(n dnsmsg.Name) (blob []byte, ok bool) {
	if len(n) != len(l.LabelLens)+len(l.Zone) || !n.HasSuffix(l.Zone) {
		return nil, false
	}
	var sb strings.Builder
	for i, ln := range l.LabelLens {
		if len(n[i]) != ln {
			return nil, false
		}
		sb.WriteString(strings.ToLower(n[i]))
	}
	b, err := b32.DecodeString(sb.String())
	if err != nil || len(b) != l.BlobLen {
		return nil, false
	}
	return b, true
}

// ---- name packing ----

const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-._"

var symbol [256]int8

func init() {
	for i := range symbol {
		symbol[i] = -1
	}
	for i := 0; i < len(alphabet); i++ {
		symbol[alphabet[i]] = int8(i)
	}
}

// packName encodes a name, packed 6 bits per character when possible,
// else as DNS wire format. Returns the data, the length field and whether
// the RAW flag applies.
func packName(n dnsmsg.Name) (data []byte, length int, raw bool) {
	s := n.Lower()
	packable := len(s) <= 253
	for i := 0; i < len(s) && packable; i++ {
		packable = symbol[s[i]] >= 0
	}
	if packable {
		data = make([]byte, (len(s)*6+7)/8)
		for i := 0; i < len(s); i++ {
			v := uint(symbol[s[i]])
			bit := i * 6
			for j := 0; j < 6; j++ {
				if v&(1<<(5-j)) != 0 {
					data[(bit+j)/8] |= 0x80 >> ((bit + j) % 8)
				}
			}
		}
		return data, len(s), false
	}
	w := make([]byte, 0, n.WireLen())
	for _, lab := range n {
		w = append(w, byte(len(lab)))
		w = append(w, strings.ToLower(lab)...)
	}
	w = append(w, 0)
	return w, len(w), true
}

func unpackName(data []byte, length int, raw bool) (dnsmsg.Name, error) {
	if raw {
		if length > len(data) {
			return nil, errors.New("proto: name data short")
		}
		w := data[:length]
		var n dnsmsg.Name
		off := 0
		for {
			if off >= len(w) {
				return nil, errors.New("proto: bad raw name")
			}
			c := int(w[off])
			if c == 0 {
				if off != len(w)-1 {
					return nil, errors.New("proto: bad raw name")
				}
				return n, nil
			}
			if c > 63 || off+1+c > len(w) {
				return nil, errors.New("proto: bad raw name")
			}
			n = append(n, string(w[off+1:off+1+c]))
			off += 1 + c
		}
	}
	if (length*6+7)/8 > len(data) || length > 253 {
		return nil, errors.New("proto: name data short")
	}
	var sb strings.Builder
	for i := 0; i < length; i++ {
		bit := i * 6
		v := 0
		for j := 0; j < 6; j++ {
			if data[(bit+j)/8]&(0x80>>((bit+j)%8)) != 0 {
				v |= 1 << (5 - j)
			}
		}
		if v >= len(alphabet) {
			return nil, errors.New("proto: bad packed symbol")
		}
		sb.WriteByte(alphabet[v])
	}
	return dnsmsg.ParseName(sb.String())
}

// ---- key derivation ----

func queryInfo(keyID byte) []byte { return append([]byte("odns v1 query"), keyID) }

// Secrets are the values both sides derive from one lookup's HPKE context.
type Secrets struct {
	Enc      []byte
	Response []byte
	Ack      []byte
	Fragment []byte
}

func deriveSecrets(enc []byte, ctx *hpke.Context) Secrets {
	return Secrets{
		Enc:      enc,
		Response: ctx.Export([]byte("odns v1 response"), 16),
		Ack:      ctx.Export([]byte("odns v1 ack"), 16),
		Fragment: ctx.Export([]byte("odns v1 fragment"), 16),
	}
}

// LookupID links the two fragments of a lookup: SHA-256(enc)[:8].
func LookupID(enc []byte) [8]byte {
	s := sha256.Sum256(enc)
	var id [8]byte
	copy(id[:], s[:8])
	return id
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

// ---- client side ----

// ServerKey is a server HPKE public key as published in the key record.
type ServerKey struct {
	ID  byte
	Pub *ecdh.PublicKey
}

// ClientLookup is one lookup as built by the client.
type ClientLookup struct {
	Queries [][]byte // one or two blobs
	Secrets Secrets
}

// ErrNameTooLong means the name does not fit even in two queries.
var ErrNameTooLong = errors.New("proto: name too long for ODNS")

// BuildLookup encrypts a lookup of name/qtype. decoy forces a pair even for
// a short name.
func (l *Layout) BuildLookup(key ServerKey, name dnsmsg.Name, qtype uint16, now time.Time, decoy bool) (*ClientLookup, error) {
	data, length, raw := packName(name)
	cap1, cap2 := l.FirstNameCap(), l.SecondNameCap()
	if len(data) > cap1+cap2 || length > 255 {
		return nil, ErrNameTooLong
	}
	pair := decoy || len(data) > cap1

	pt := make([]byte, plainHeader+cap1)
	binary.BigEndian.PutUint32(pt[0:], uint32(now.Unix()))
	binary.BigEndian.PutUint16(pt[4:], qtype)
	var flags byte
	if pair {
		flags |= FlagPair
		if len(data) <= cap1 {
			flags |= FlagDecoy
		}
	}
	if raw {
		flags |= FlagRaw
	}
	pt[6] = flags
	pt[7] = byte(length)
	n1 := copy(pt[plainHeader:], data)

	enc, ctx, err := hpke.SetupBaseS(key.Pub, queryInfo(key.ID), nil)
	if err != nil {
		return nil, err
	}
	q1 := make([]byte, 0, l.BlobLen)
	q1 = append(q1, KindFirst, key.ID)
	q1 = append(q1, enc...)
	ct, err := ctx.Seal(q1[:2], pt)
	if err != nil {
		return nil, err
	}
	q1 = append(q1, ct...)
	cl := &ClientLookup{Queries: [][]byte{q1}, Secrets: deriveSecrets(enc, ctx)}

	if pair {
		pt2 := make([]byte, cap2)
		copy(pt2, data[n1:])
		id := LookupID(enc)
		q2 := make([]byte, 0, l.BlobLen)
		q2 = append(q2, KindSecond)
		q2 = append(q2, id[:]...)
		q2 = gcm(cl.Secrets.Fragment).Seal(q2, make([]byte, 12), pt2, q2[:secondHeader])
		cl.Queries = append(cl.Queries, q2)
	}
	for _, q := range cl.Queries {
		if len(q) != l.BlobLen {
			panic(fmt.Sprintf("proto: query is %d bytes, want %d", len(q), l.BlobLen))
		}
	}
	return cl, nil
}

// ---- server side ----

// First is a decrypted first fragment.
type First struct {
	Secrets   Secrets
	LookupID  [8]byte
	Timestamp time.Time
	QType     uint16
	Flags     byte
	NameLen   int
	NameData  []byte
}

// Errors from OpenFirst that the server maps to clear hints.
var (
	ErrUnknownKey = errors.New("proto: unknown key id")
	ErrInvalid    = errors.New("proto: invalid query")
)

// Kind returns the kind byte of a blob.
func Kind(blob []byte) byte { return blob[0] }

// OpenFirst decrypts a first fragment with the matching private key.
func (l *Layout) OpenFirst(blob []byte, keys map[byte]*ecdh.PrivateKey) (*First, error) {
	if len(blob) != l.BlobLen || blob[0] != KindFirst {
		return nil, ErrInvalid
	}
	sk, ok := keys[blob[1]]
	if !ok {
		return nil, ErrUnknownKey
	}
	enc := blob[2:firstHeader]
	ctx, err := hpke.SetupBaseR(enc, sk, queryInfo(blob[1]))
	if err != nil {
		return nil, ErrInvalid
	}
	pt, err := ctx.Open(blob[:2], blob[firstHeader:])
	if err != nil {
		return nil, ErrInvalid
	}
	f := &First{
		Secrets:   deriveSecrets(append([]byte(nil), enc...), ctx),
		LookupID:  LookupID(enc),
		Timestamp: time.Unix(int64(binary.BigEndian.Uint32(pt[0:])), 0),
		QType:     binary.BigEndian.Uint16(pt[4:]),
		Flags:     pt[6],
		NameLen:   int(pt[7]),
		NameData:  pt[plainHeader:],
	}
	return f, nil
}

// SecondID returns the lookup ID of a second fragment.
func SecondID(blob []byte) (id [8]byte) {
	copy(id[:], blob[1:9])
	return id
}

// OpenSecond decrypts a second fragment with the first fragment's secrets.
func (l *Layout) OpenSecond(blob []byte, s Secrets) ([]byte, error) {
	if len(blob) != l.BlobLen || blob[0] != KindSecond {
		return nil, ErrInvalid
	}
	pt, err := gcm(s.Fragment).Open(nil, make([]byte, 12), blob[secondHeader:], blob[:secondHeader])
	if err != nil {
		return nil, ErrInvalid
	}
	return pt, nil
}

// Name reassembles the queried name from the first fragment and, for a
// real (non-decoy) pair, the second fragment's plaintext.
func (f *First) Name(second []byte) (dnsmsg.Name, error) {
	data := f.NameData
	if f.Flags&FlagPair != 0 && f.Flags&FlagDecoy == 0 {
		data = append(append([]byte(nil), data...), second...)
	}
	return unpackName(data, f.NameLen, f.Flags&FlagRaw != 0)
}

// ---- responses ----

func respKeys(secret, enc, nonce []byte) (key, iv []byte) {
	salt := append(append([]byte(nil), enc...), nonce...)
	prk, err := hkdf.Extract(sha256.New, secret, salt)
	if err != nil {
		panic(err)
	}
	key, _ = hkdf.Expand(sha256.New, prk, "odns key", 16)
	iv, _ = hkdf.Expand(sha256.New, prk, "odns nonce", 12)
	return key, iv
}

// MaxMessage is the largest DNS message a response can carry.
var MaxMessage = Buckets[len(Buckets)-1] - respHeader

// SealResponse encrypts a status and optional DNS message under secret
// (Secrets.Response or Secrets.Ack), padded to the smallest bucket.
func SealResponse(secret, enc []byte, status byte, serverTime time.Time, msg []byte) ([]byte, error) {
	need := respHeader + len(msg)
	size := -1
	for _, b := range Buckets {
		if need <= b {
			size = b
			break
		}
	}
	if size < 0 {
		return nil, errors.New("proto: response too large")
	}
	pt := make([]byte, size)
	pt[0] = status
	binary.BigEndian.PutUint32(pt[1:], uint32(serverTime.Unix()))
	binary.BigEndian.PutUint16(pt[5:], uint16(len(msg)))
	copy(pt[respHeader:], msg)

	out := make([]byte, 1+respNonce, 1+respNonce+size+16)
	out[0] = respVersion
	if _, err := rand.Read(out[1 : 1+respNonce]); err != nil {
		return nil, err
	}
	key, iv := respKeys(secret, enc, out[1:1+respNonce])
	return gcm(key).Seal(out, iv, pt, out[:1+respNonce]), nil
}

// Response is a decrypted response.
type Response struct {
	Status     byte
	ServerTime time.Time
	Msg        []byte
}

// ErrClearHint is returned by OpenResponse for an unauthenticated hint.
type ErrClearHint struct{ Code byte }

func (e ErrClearHint) Error() string { return fmt.Sprintf("proto: server hint %d", e.Code) }

// OpenResponse decrypts a response blob.
func OpenResponse(secret, enc, blob []byte) (*Response, error) {
	if len(blob) == 2 && blob[0] == 0 {
		return nil, ErrClearHint{blob[1]}
	}
	if len(blob) < 1+respNonce+respHeader+16 || blob[0] != respVersion {
		return nil, errors.New("proto: bad response")
	}
	key, iv := respKeys(secret, enc, blob[1:1+respNonce])
	pt, err := gcm(key).Open(nil, iv, blob[1+respNonce:], blob[:1+respNonce])
	if err != nil {
		return nil, errors.New("proto: response authentication failed")
	}
	n := int(binary.BigEndian.Uint16(pt[5:]))
	if respHeader+n > len(pt) {
		return nil, errors.New("proto: bad response length")
	}
	return &Response{
		Status:     pt[0],
		ServerTime: time.Unix(int64(binary.BigEndian.Uint32(pt[1:])), 0),
		Msg:        pt[respHeader : respHeader+n],
	}, nil
}

// ClearHint builds the unauthenticated 2-byte hint for undecryptable queries.
func ClearHint(code byte) []byte { return []byte{0, code} }

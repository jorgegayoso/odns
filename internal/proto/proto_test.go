package proto

import (
	"bytes"
	"crypto/ecdh"
	"strings"
	"testing"
	"time"

	"github.com/jorgegayoso/odns/internal/dnsmsg"
	"github.com/jorgegayoso/odns/internal/hpke"
)

const zone = "odns.jorgegayoso.com"

func layout(t *testing.T) *Layout {
	l, err := NewLayout(zone)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestLayoutMatchesDesign(t *testing.T) {
	l := layout(t)
	if l.BlobLen != 143 {
		t.Fatalf("blob %d, want 143", l.BlobLen)
	}
	want := []int{63, 63, 63, 40}
	for i := range want {
		if l.LabelLens[i] != want[i] {
			t.Fatalf("labels %v, want %v", l.LabelLens, want)
		}
	}
	if l.FirstNameCap() != 85 || l.SecondNameCap() != 118 {
		t.Fatalf("caps %d/%d, want 85/118", l.FirstNameCap(), l.SecondNameCap())
	}
	n := l.EncodeName(make([]byte, 143))
	if got := len(strings.TrimSuffix(n.String(), ".")); got != 253 {
		t.Fatalf("query name is %d chars, want 253", got)
	}
}

func TestNamePacking(t *testing.T) {
	for _, s := range []string{"www.netflix.com", "a-b_c.0123456789.example", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63)} {
		n := dnsmsg.MustName(s)
		d, ln, raw := packName(n)
		if raw {
			t.Fatalf("%s packed raw", s)
		}
		back, err := unpackName(d, ln, raw)
		if err != nil || back.Lower() != s {
			t.Fatalf("%s -> %v %v", s, back, err)
		}
	}
	n := dnsmsg.Name{"we*rd", "example"}
	d, ln, raw := packName(n)
	if !raw {
		t.Fatal("expected raw")
	}
	back, err := unpackName(d, ln, raw)
	if err != nil || back.Lower() != "we*rd.example" {
		t.Fatal("raw round trip")
	}
}

func keyPair(t *testing.T) (ServerKey, map[byte]*ecdh.PrivateKey) {
	sk, err := hpke.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return ServerKey{ID: 7, Pub: sk.PublicKey()}, map[byte]*ecdh.PrivateKey{7: sk}
}

func roundTrip(t *testing.T, name string, decoy bool) {
	l := layout(t)
	pub, priv := keyPair(t)
	n := dnsmsg.MustName(name)
	now := time.Now()
	cl, err := l.BuildLookup(pub, n, dnsmsg.TypeAAAA, now, decoy)
	if err != nil {
		t.Fatal(err)
	}
	wantPair := decoy || len(name) > 113
	if (len(cl.Queries) == 2) != wantPair {
		t.Fatalf("%d queries for %d chars (decoy=%v)", len(cl.Queries), len(name), decoy)
	}
	// Through the DNS name and back, with letter case randomised (0x20).
	blobs := make([][]byte, len(cl.Queries))
	for i, q := range cl.Queries {
		qn := l.EncodeName(q)
		for j := range qn[:4] {
			qn[j] = strings.ToUpper(qn[j][:5]) + qn[j][5:]
		}
		b, ok := l.DecodeName(qn)
		if !ok || !bytes.Equal(b, q) {
			t.Fatal("name encoding round trip")
		}
		blobs[i] = b
	}
	f, err := l.OpenFirst(blobs[0], priv)
	if err != nil {
		t.Fatal(err)
	}
	if f.QType != dnsmsg.TypeAAAA || f.Timestamp.Unix() != now.Unix() {
		t.Fatal("header fields")
	}
	var second []byte
	if len(blobs) == 2 {
		if SecondID(blobs[1]) != f.LookupID {
			t.Fatal("lookup ID mismatch")
		}
		if second, err = l.OpenSecond(blobs[1], f.Secrets); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.Name(second)
	if err != nil || got.Lower() != strings.ToLower(name) {
		t.Fatalf("name %v %v", got, err)
	}

	// Response under the shared secret.
	msg := []byte("pretend this is a DNS message")
	r, err := SealResponse(f.Secrets.Response, f.Secrets.Enc, StatusAnswer, now, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(r) != 1+16+192+16 {
		t.Fatalf("response blob %d bytes", len(r))
	}
	resp, err := OpenResponse(cl.Secrets.Response, cl.Secrets.Enc, r)
	if err != nil || !bytes.Equal(resp.Msg, msg) {
		t.Fatalf("open response: %v", err)
	}
	if _, err := OpenResponse(cl.Secrets.Ack, cl.Secrets.Enc, r); err == nil {
		t.Fatal("ack secret must not open an answer")
	}
}

func TestSingle(t *testing.T)    { roundTrip(t, "WWW.Netflix.com", false) }
func TestDecoyPair(t *testing.T) { roundTrip(t, "example.com", true) }
func TestBoundary113(t *testing.T) {
	roundTrip(t, strings.Repeat("a", 60)+"."+strings.Repeat("b", 48)+".test", false)
}
func TestLongPair(t *testing.T) {
	roundTrip(t, strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 61), false)
}

func TestTamperedQueryRejected(t *testing.T) {
	l := layout(t)
	pub, priv := keyPair(t)
	cl, _ := l.BuildLookup(pub, dnsmsg.MustName("example.com"), 1, time.Now(), false)
	q := append([]byte(nil), cl.Queries[0]...)
	q[100] ^= 1
	if _, err := l.OpenFirst(q, priv); err != ErrInvalid {
		t.Fatalf("got %v", err)
	}
	q[1] = 9
	if _, err := l.OpenFirst(q, priv); err != ErrUnknownKey {
		t.Fatalf("got %v", err)
	}
}

func TestBuckets(t *testing.T) {
	s := make([]byte, 16)
	for _, c := range []struct{ msg, blob int }{{0, 225}, {185, 225}, {186, 481}, {825, 865}, {826, 4065}} {
		r, err := SealResponse(s, s, 0, time.Now(), make([]byte, c.msg))
		if err != nil || len(r) != c.blob {
			t.Fatalf("msg %d: blob %d (%v), want %d", c.msg, len(r), err, c.blob)
		}
	}
	if _, err := SealResponse(s, s, 0, time.Now(), make([]byte, MaxMessage+1)); err == nil {
		t.Fatal("oversize accepted")
	}
}

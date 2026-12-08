// Package e2e tests the whole path: client -> fake ISP resolver -> ODNS
// server -> fake Unbound, over real UDP and TCP sockets on localhost.
package e2e

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"math/rand/v2"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jorgegayoso/odns/internal/client"
	"github.com/jorgegayoso/odns/internal/dnsio"
	"github.com/jorgegayoso/odns/internal/dnsmsg"
	"github.com/jorgegayoso/odns/internal/hpke"
	"github.com/jorgegayoso/odns/internal/keys"
	"github.com/jorgegayoso/odns/internal/server"
)

const zone = "odns.jorgegayoso.com"

var longName = strings.Repeat("l", 60) + "." + strings.Repeat("o", 60) + ".long.example.com"

// fakeUnbound answers like a recursive resolver.
func fakeUnbound(_ context.Context, q *dnsmsg.Msg) (*dnsmsg.Msg, error) {
	qq := q.Question[0]
	r := &dnsmsg.Msg{Header: dnsmsg.Header{Flags: dnsmsg.FlagQR | dnsmsg.FlagRD | dnsmsg.FlagRA}, Question: q.Question}
	soa := dnsmsg.RR{Name: dnsmsg.MustName("example.com"), Type: dnsmsg.TypeSOA, Class: 1, TTL: 300,
		Data: dnsmsg.SOAData(dnsmsg.MustName("ns.example.com"), dnsmsg.MustName("h.example.com"), 1, 2, 3, 4, 300)}
	switch n := qq.Name.Lower(); {
	case n == "www.example.com" && qq.Type == dnsmsg.TypeA:
		r.Flags |= dnsmsg.FlagAD
		r.Answer = []dnsmsg.RR{
			{Name: qq.Name, Type: dnsmsg.TypeCNAME, Class: 1, TTL: 300, Data: dnsmsg.NameData(dnsmsg.MustName("edge.example.net"))},
			{Name: dnsmsg.MustName("edge.example.net"), Type: dnsmsg.TypeA, Class: 1, TTL: 60, Data: []byte{192, 0, 2, 7}},
			{Name: qq.Name, Type: dnsmsg.TypeRRSIG, Class: 1, TTL: 300, Data: make([]byte, 100)},
		}
	case n == longName:
		r.Answer = []dnsmsg.RR{{Name: qq.Name, Type: dnsmsg.TypeA, Class: 1, TTL: 30, Data: []byte{198, 51, 100, 1}}}
	case n == "big.example.com":
		for i := 0; i < 8; i++ {
			r.Answer = append(r.Answer, dnsmsg.RR{Name: qq.Name, Type: dnsmsg.TypeTXT, Class: 1, TTL: 30,
				Data: dnsmsg.TXTData([]byte(strings.Repeat("x", 200)))})
		}
	case n == "www.example.com":
		r.Authority = []dnsmsg.RR{soa} // NODATA
	default:
		r.SetRcode(dnsmsg.RcodeNXDomain)
		r.Authority = []dnsmsg.RR{soa}
	}
	return r, nil
}

func randomCase(n dnsmsg.Name) dnsmsg.Name {
	out := make(dnsmsg.Name, len(n))
	for i, l := range n {
		b := []byte(l)
		for j := range b {
			if rand.IntN(2) == 0 {
				b[j] = byte(strings.ToUpper(string(b[j]))[0])
			}
		}
		out[i] = string(b)
	}
	return out
}

// fakeISP forwards queries to the ODNS server like a recursive resolver
// that uses 0x20 case randomisation and checks the echoed question.
type fakeISP struct {
	server  string
	caseBad atomic.Int32
}

func (f *fakeISP) handle(req []byte, udp bool, _ net.Addr) []byte {
	m, err := dnsmsg.Parse(req)
	if err != nil {
		return nil
	}
	q := m.Question[0]
	up := &dnsmsg.Msg{Header: dnsmsg.Header{Flags: dnsmsg.FlagRD},
		Question:   []dnsmsg.Question{{Name: randomCase(q.Name), Type: q.Type, Class: q.Class}},
		Additional: []dnsmsg.RR{dnsmsg.NewOPT(1232)}}
	sent := up.Question[0].Name.String()
	resp, err := dnsio.Exchange(context.Background(), f.server, up, 5*time.Second)
	if err != nil {
		return nil
	}
	if resp.Question[0].Name.String() != sent {
		f.caseBad.Add(1)
	}
	r := &dnsmsg.Msg{Header: dnsmsg.Header{ID: m.ID, Flags: dnsmsg.FlagQR | dnsmsg.FlagRD | dnsmsg.FlagRA | uint16(resp.Rcode())},
		Question: m.Question, Answer: resp.Answer, Additional: []dnsmsg.RR{dnsmsg.NewOPT(1232)}}
	for i := range r.Answer { // rename to the client's spelling
		r.Answer[i].Name = q.Name
	}
	b, _ := r.Pack()
	if udp && len(b) > m.UDPSize() {
		r.Answer = nil
		r.Flags |= dnsmsg.FlagTC
		b, _ = r.Pack()
	}
	return b
}

func listen(t *testing.T, h dnsio.Handler) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	go dnsio.ServeUDP(pc, h, 64)
	go dnsio.ServeTCP(ln, h, 64)
	t.Cleanup(func() { pc.Close(); ln.Close() })
	return addr
}

type env struct {
	client *client.Client
	isp    *fakeISP
}

func setup(t *testing.T, serverSkew time.Duration) *env {
	rootPub, root, _ := ed25519.GenerateKey(nil)
	sk, _ := hpke.GenerateKeyPair()
	now := time.Now()
	rec, err := keys.BuildRecord(root, now.Add(-time.Hour), now.Add(24*time.Hour),
		[]keys.Config{{ID: 1, Pub: sk.PublicKey(), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Config{Zone: zone, NS: "ns-odns.jorgegayoso.com",
		Keys: map[byte]*ecdh.PrivateKey{1: sk}, KeyRecord: rec, Resolve: fakeUnbound,
		Now: func() time.Time { return time.Now().Add(serverSkew) }})
	if err != nil {
		t.Fatal(err)
	}
	isp := &fakeISP{server: listen(t, srv.Handle)}
	ispAddr := listen(t, isp.handle)
	c, err := client.New(zone, []ed25519.PublicKey{rootPub}, func() string { return ispAddr }, 0)
	if err != nil {
		t.Fatal(err)
	}
	return &env{client: c, isp: isp}
}

func lookup(t *testing.T, e *env, name string, qtype uint16) *dnsmsg.Msg {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m, err := e.client.Lookup(ctx, dnsmsg.Question{Name: dnsmsg.MustName(name), Type: qtype, Class: 1})
	if err != nil {
		t.Fatalf("lookup %s: %v", name, err)
	}
	return m
}

func TestEndToEnd(t *testing.T) {
	e := setup(t, 0)

	m := lookup(t, e, "WWW.example.com", dnsmsg.TypeA)
	if m.Rcode() != 0 || len(m.Answer) != 2 || m.Flags&dnsmsg.FlagAD == 0 {
		t.Fatalf("A: rcode %d, %d answers, flags %x", m.Rcode(), len(m.Answer), m.Flags)
	}
	if a := m.Answer[1]; a.Type != dnsmsg.TypeA || string(a.Data) != string([]byte{192, 0, 2, 7}) {
		t.Fatal("A record wrong")
	}

	m = lookup(t, e, "nope.example.com", dnsmsg.TypeA)
	if m.Rcode() != dnsmsg.RcodeNXDomain || len(m.Authority) != 1 {
		t.Fatalf("NXDOMAIN: rcode %d", m.Rcode())
	}

	m = lookup(t, e, "www.example.com", dnsmsg.TypeAAAA)
	if m.Rcode() != 0 || len(m.Answer) != 0 || len(m.Authority) != 1 {
		t.Fatal("NODATA wrong")
	}

	m = lookup(t, e, longName, dnsmsg.TypeA)
	if len(m.Answer) != 1 {
		t.Fatal("long name (two queries) failed")
	}

	m = lookup(t, e, "big.example.com", dnsmsg.TypeTXT)
	if len(m.Answer) != 8 {
		t.Fatalf("large answer: %d records", len(m.Answer))
	}

	if n := e.isp.caseBad.Load(); n != 0 {
		t.Fatalf("%d answers did not echo the 0x20 question case", n)
	}
}

func TestClockSkewCorrected(t *testing.T) {
	e := setup(t, 5*time.Minute)
	if m := lookup(t, e, "www.example.com", dnsmsg.TypeA); len(m.Answer) != 2 {
		t.Fatal("lookup after clock correction failed")
	}
}

func TestDuplicateQueryGetsSameAnswer(t *testing.T) {
	sk, _ := hpke.GenerateKeyPair()
	srv, _ := server.New(server.Config{Zone: zone, NS: "ns-odns.jorgegayoso.com",
		Keys: map[byte]*ecdh.PrivateKey{1: sk}, Resolve: fakeUnbound})
	// A syntactically valid but undecryptable query: same name twice must
	// give byte-identical payloads.
	name := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 40) + "." + zone
	q := &dnsmsg.Msg{Question: []dnsmsg.Question{{Name: dnsmsg.MustName(name), Type: dnsmsg.TypeTXT, Class: 1}}}
	b, _ := q.Pack()
	r1, r2 := srv.Handle(b, true, nil), srv.Handle(b, true, nil)
	if string(r1) != string(r2) {
		t.Fatal("duplicate answered differently")
	}
	m, _ := dnsmsg.Parse(r1)
	if m.Rcode() != 0 || len(m.Answer) != 1 {
		t.Fatal("well-shaped query must get NOERROR + TXT")
	}
}

func TestZoneBehaviour(t *testing.T) {
	srv, _ := server.New(server.Config{Zone: zone, NS: "ns-odns.jorgegayoso.com", Resolve: fakeUnbound})
	ask := func(name string, qtype uint16) *dnsmsg.Msg {
		q := &dnsmsg.Msg{Question: []dnsmsg.Question{{Name: dnsmsg.MustName(name), Type: qtype, Class: 1}}}
		b, _ := q.Pack()
		m, err := dnsmsg.Parse(srv.Handle(b, true, nil))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := ask("example.com", dnsmsg.TypeA); m.Rcode() != dnsmsg.RcodeRefused {
		t.Fatal("out-of-zone query not refused")
	}
	if m := ask("partial."+zone, dnsmsg.TypeA); m.Rcode() != 0 || len(m.Authority) != 1 {
		t.Fatal("QNAME-minimisation step must be NOERROR/NODATA")
	}
	if m := ask(zone, dnsmsg.TypeSOA); len(m.Answer) != 1 || m.Flags&dnsmsg.FlagAA == 0 {
		t.Fatal("apex SOA")
	}
}

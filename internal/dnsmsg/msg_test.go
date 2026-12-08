package dnsmsg

import (
	"bytes"
	"testing"
)

func TestRoundTripWithCompression(t *testing.T) {
	m := &Msg{
		Header:   Header{ID: 0x1234, Flags: FlagQR | FlagRD | FlagRA},
		Question: []Question{{MustName("WwW.Example.COM"), TypeA, ClassINET}},
		Answer: []RR{
			{Name: MustName("www.example.com"), Type: TypeCNAME, Class: ClassINET, TTL: 300, Data: NameData(MustName("cdn.example.net"))},
			{Name: MustName("cdn.example.net"), Type: TypeA, Class: ClassINET, TTL: 60, Data: []byte{192, 0, 2, 1}},
		},
		Authority: []RR{{Name: MustName("example.net"), Type: TypeSOA, Class: ClassINET, TTL: 0,
			Data: SOAData(MustName("ns.example.net"), MustName("host.example.net"), 1, 2, 3, 4, 5)}},
		Additional: []RR{NewOPT(1232)},
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Question[0].Name.String() != "WwW.Example.COM." {
		t.Fatalf("question case not kept: %s", m2.Question[0].Name)
	}
	if !bytes.Equal(m2.Answer[0].Data, m.Answer[0].Data) || !bytes.Equal(m2.Authority[0].Data, m.Authority[0].Data) {
		t.Fatal("rdata changed in round trip")
	}
	if m2.UDPSize() != 1232 {
		t.Fatal("OPT lost")
	}
	b2, _ := m2.Pack()
	if !bytes.Equal(b, b2) {
		t.Fatal("repack differs")
	}
	// Compression must have shortened the message.
	// The answer's owner name must point back at the question (offset 12).
	if !bytes.Contains(b, []byte{0xC0, 12}) {
		t.Fatal("no compression happened")
	}
}

func TestPointerLoop(t *testing.T) {
	msg := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1}
	if _, err := Parse(msg); err == nil {
		t.Fatal("pointer loop accepted")
	}
}

func TestTXT(t *testing.T) {
	data := bytes.Repeat([]byte{0xAB}, 600)
	rd := TXTData(data)
	if len(rd) != 603 {
		t.Fatalf("len %d", len(rd))
	}
	back, err := TXTJoin(rd)
	if err != nil || !bytes.Equal(back, data) {
		t.Fatal("TXT round trip")
	}
}

func TestHasSuffix(t *testing.T) {
	n := MustName("abc.ODNS.jorgegayoso.com")
	if !n.HasSuffix(MustName("odns.jorgegayoso.com")) || n.HasSuffix(MustName("x.jorgegayoso.com")) {
		t.Fatal("HasSuffix")
	}
}

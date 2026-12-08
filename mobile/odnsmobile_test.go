//go:build unix

package odnsmobile

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jorgegayoso/odns/internal/dnsio"
	"github.com/jorgegayoso/odns/internal/dnsmsg"
	"github.com/jorgegayoso/odns/internal/hpke"
	"github.com/jorgegayoso/odns/internal/keys"
	"github.com/jorgegayoso/odns/internal/server"
	"github.com/jorgegayoso/odns/internal/tun"
)

type testLogger struct{ t *testing.T }

func (l testLogger) Log(msg string) { l.t.Log(msg) }

func fakeUnbound(_ context.Context, q *dnsmsg.Msg) (*dnsmsg.Msg, error) {
	r := &dnsmsg.Msg{Header: dnsmsg.Header{Flags: dnsmsg.FlagQR | dnsmsg.FlagRA}, Question: q.Question}
	if q.Question[0].Type == dnsmsg.TypeA {
		r.Answer = []dnsmsg.RR{{Name: q.Question[0].Name, Type: dnsmsg.TypeA, Class: 1, TTL: 60, Data: []byte{192, 0, 2, 55}}}
	}
	return r, nil
}

// startServer runs an ODNS server on localhost and returns its address and
// the matching client config JSON.
func startServer(t *testing.T) (string, string) {
	rootPub, root, _ := ed25519.GenerateKey(nil)
	sk, _ := hpke.GenerateKeyPair()
	now := time.Now()
	rec, _ := keys.BuildRecord(root, now.Add(-time.Hour), now.Add(time.Hour),
		[]keys.Config{{ID: 1, Pub: sk.PublicKey(), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}})
	srv, err := server.New(server.Config{Zone: "odns.jorgegayoso.com", NS: "ns-odns.jorgegayoso.com",
		Keys: map[byte]*ecdh.PrivateKey{1: sk}, KeyRecord: rec, Resolve: fakeUnbound})
	if err != nil {
		t.Fatal(err)
	}
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ln, _ := net.Listen("tcp", pc.LocalAddr().String())
	go dnsio.ServeUDP(pc, srv.Handle, 64)
	go dnsio.ServeTCP(ln, srv.Handle, 64)
	t.Cleanup(func() { pc.Close(); ln.Close() })
	cfg, _ := json.Marshal(map[string]any{"zone": "odns.jorgegayoso.com", "root_keys": []string{keys.RootPubString(rootPub)}})
	return pc.LocalAddr().String(), string(cfg)
}

// tunnelPair returns the engine's end (non-blocking, like Android's
// tunnel fd) and the test's end of a packet socket pair.
func tunnelPair(t *testing.T) (int, *os.File) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatal(err)
	}
	syscall.SetNonblock(fds[0], true)
	return fds[0], os.NewFile(uintptr(fds[1]), "test-end")
}

func query(t *testing.T, side *os.File, src, dst string, name string, id uint16) *dnsmsg.Msg {
	q := &dnsmsg.Msg{Header: dnsmsg.Header{ID: id, Flags: dnsmsg.FlagRD},
		Question: []dnsmsg.Question{{Name: dnsmsg.MustName(name), Type: dnsmsg.TypeA, Class: 1}}}
	b, _ := q.Pack()
	pkt := tun.BuildUDP(tun.UDP{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), SrcPort: 41000, DstPort: 53, Payload: b})
	if _, err := side.Write(pkt); err != nil {
		t.Fatal(err)
	}
	side.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 65536)
	n, err := side.Read(buf)
	if err != nil {
		t.Fatalf("no answer through the tunnel: %v", err)
	}
	if !tun.ChecksumsValid(buf[:n]) {
		t.Fatal("answer packet has bad checksums")
	}
	p, ok := tun.ParseUDP(buf[:n])
	if !ok || p.Src.String() != dst || p.Dst.String() != src || p.SrcPort != 53 || p.DstPort != 41000 {
		t.Fatalf("answer addressed wrongly: %+v", p)
	}
	m, err := dnsmsg.Parse(p.Payload)
	if err != nil || m.ID != id {
		t.Fatal("bad DNS answer")
	}
	return m
}

func TestEngineThroughTunnel(t *testing.T) {
	addr, cfg := startServer(t)
	fd, side := tunnelPair(t)
	defer side.Close()
	if err := Start(fd, cfg, "  "+addr+" ,", testLogger{t}); err != nil {
		t.Fatal(err)
	}
	if !Running() {
		t.Fatal("not running")
	}
	for i, fam := range [][2]string{{"10.111.222.1", "10.111.222.2"}, {"fd00:6f64:6e73::1", "fd00:6f64:6e73::2"}} {
		m := query(t, side, fam[0], fam[1], "www.example.com", uint16(100+i))
		if m.Rcode() != 0 || len(m.Answer) != 1 || string(m.Answer[0].Data) != string([]byte{192, 0, 2, 55}) {
			t.Fatalf("%s: wrong answer (rcode %d, %d answers)", fam[0], m.Rcode(), len(m.Answer))
		}
	}
	// With no upstream (e.g. offline) lookups fail closed with SERVFAIL.
	SetUpstreams("")
	if m := query(t, side, "10.111.222.1", "10.111.222.2", "other.example.com", 7); m.Rcode() != dnsmsg.RcodeServFail {
		t.Fatalf("rcode %d without upstream, want SERVFAIL", m.Rcode())
	}
	start := time.Now()
	Stop()
	if Running() || time.Since(start) > time.Second {
		t.Fatalf("stop took %s", time.Since(start))
	}
}

func TestBadConfig(t *testing.T) {
	fd, side := tunnelPair(t)
	defer side.Close()
	if err := Start(fd, `{"zone":"odns.jorgegayoso.com"}`, "", nil); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("missing root key not reported: %v", err)
	}
	// The engine must have closed its end, so the other end sees EOF.
	side.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := side.Read(make([]byte, 10)); err == nil && n > 0 {
		t.Fatal("tunnel left open after a failed start")
	}
}

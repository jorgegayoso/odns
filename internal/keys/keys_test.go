package keys

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"github.com/jorgegayoso/odns/internal/hpke"
)

func TestRecord(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(nil)
	sk, _ := hpke.GenerateKeyPair()
	now := time.Now()
	cfg := Config{ID: 1, Pub: sk.PublicKey(), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	rec, err := BuildRecord(root, now.Add(-time.Hour), now.Add(48*time.Hour), []Config{cfg})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec) != 1+certLen+1+configLen+64 {
		t.Fatalf("record %d bytes", len(rec))
	}
	roots := []ed25519.PublicKey{root.Public().(ed25519.PublicKey)}
	got, err := VerifyRecord(rec, roots, now)
	if err != nil || len(got) != 1 || !got[0].Pub.Equal(sk.PublicKey()) {
		t.Fatalf("verify: %v", err)
	}
	if _, err := VerifyRecord(rec, roots, now.Add(25*time.Hour)); err == nil {
		t.Fatal("expired config accepted")
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if _, err := VerifyRecord(rec, []ed25519.PublicKey{other.Public().(ed25519.PublicKey)}, now); err == nil {
		t.Fatal("wrong root accepted")
	}
	bad := append([]byte(nil), rec...)
	bad[1+certLen+1+10] ^= 1 // flip a bit of the HPKE public key
	if _, err := VerifyRecord(bad, roots, now); err == nil {
		t.Fatal("tampered record accepted")
	}
}

func TestKeyFiles(t *testing.T) {
	dir := t.TempDir()
	pub, err := GenerateRoot(filepath.Join(dir, "root.key"), filepath.Join(dir, "root.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateRoot(filepath.Join(dir, "root.key"), filepath.Join(dir, "x.pub")); err == nil {
		t.Fatal("overwrote root key")
	}
	priv, err := LoadRoot(filepath.Join(dir, "root.key"))
	if err != nil || !priv.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("root reload")
	}
	if err := GenerateHPKE(3, filepath.Join(dir, "h.key"), filepath.Join(dir, "h.pub")); err != nil {
		t.Fatal(err)
	}
	id, sk, err := LoadHPKE(filepath.Join(dir, "h.key"))
	if err != nil || id != 3 {
		t.Fatal(err)
	}
	id2, pk, err := LoadHPKEPub(filepath.Join(dir, "h.pub"))
	if err != nil || id2 != 3 || !pk.Equal(sk.PublicKey()) {
		t.Fatal("hpke pub reload")
	}
	if _, err := ParseRootPub(RootPubString(pub)); err != nil {
		t.Fatal(err)
	}
}

func TestOnlineCert(t *testing.T) {
	rootPub, root, _ := ed25519.GenerateKey(nil)
	_, online, _ := ed25519.GenerateKey(nil)
	sk, _ := hpke.GenerateKeyPair()
	now := time.Now()
	cert := MakeCert(root, online.Public().(ed25519.PublicKey), now.Add(-time.Hour), now.Add(365*24*time.Hour))
	c, err := VerifyCert(cert, []ed25519.PublicKey{rootPub})
	if err != nil || !c.Online.Equal(online.Public()) {
		t.Fatal(err)
	}
	cfg := Config{ID: 2, Pub: sk.PublicKey(), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	rec, err := BuildRecordWithCert(cert, online, []Config{cfg})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRecord(rec, []ed25519.PublicKey{rootPub}, now); err != nil {
		t.Fatal(err)
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if _, err := BuildRecordWithCert(cert, other, []Config{cfg}); err == nil {
		t.Fatal("signed with a key the certificate does not name")
	}
}

func TestOnlineKeyFiles(t *testing.T) {
	dir := t.TempDir()
	pub, err := GenerateOnline(filepath.Join(dir, "online.key"), filepath.Join(dir, "online.pub"))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := LoadOnline(filepath.Join(dir, "online.key"))
	if err != nil || !priv.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("online reload")
	}
	p2, err := LoadOnlinePub(filepath.Join(dir, "online.pub"))
	if err != nil || !p2.Equal(pub) {
		t.Fatal("online pub reload")
	}
	if _, err := LoadRoot(filepath.Join(dir, "online.key")); err == nil {
		t.Fatal("online key accepted as root key")
	}
}

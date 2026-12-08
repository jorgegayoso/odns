package hpke

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// RFC 9180 Appendix A.1.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode.
func TestRFC9180VectorA11(t *testing.T) {
	info := h("4f6465206f6e2061204772656369616e2055726e")
	skE, err := DeriveKeyPair(h("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234"))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(skE.Bytes()); got != "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736" {
		t.Fatalf("skEm = %s", got)
	}
	skR, err := DeriveKeyPair(h("6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037"))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(skR.PublicKey().Bytes()); got != "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d" {
		t.Fatalf("pkRm = %s", got)
	}

	enc, sctx, err := SetupBaseS(skR.PublicKey(), info, skE)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(enc); got != "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431" {
		t.Fatalf("enc = %s", got)
	}
	if got := hex.EncodeToString(sctx.baseNonce); got != "56d890e5accaaf011cff4b7d" {
		t.Fatalf("base_nonce = %s", got)
	}
	if got := hex.EncodeToString(sctx.exporterSecret); got != "45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8" {
		t.Fatalf("exporter_secret = %s", got)
	}

	pt := h("4265617574792069732074727574682c20747275746820626561757479")
	aad := h("436f756e742d30")
	ct, err := sctx.Seal(aad, pt)
	if err != nil {
		t.Fatal(err)
	}
	want := "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"
	if got := hex.EncodeToString(ct); got != want {
		t.Fatalf("ct = %s", got)
	}

	rctx, err := SetupBaseR(enc, skR, info)
	if err != nil {
		t.Fatal(err)
	}
	got, err := rctx.Open(aad, ct)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("open: %v", err)
	}

	exports := []struct{ ctx, want string }{
		{"", "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee"},
		{"00", "2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5"},
		{"54657374436f6e74657874", "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931"},
	}
	for _, e := range exports {
		if got := hex.EncodeToString(rctx.Export(h(e.ctx), 32)); got != e.want {
			t.Fatalf("export(%q) = %s", e.ctx, got)
		}
	}
}

func TestSingleUse(t *testing.T) {
	sk, _ := GenerateKeyPair()
	_, ctx, _ := SetupBaseS(sk.PublicKey(), nil, nil)
	if _, err := ctx.Seal(nil, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := ctx.Seal(nil, []byte("b")); err == nil {
		t.Fatal("second Seal must fail")
	}
}

// Package keys handles ODNS key files and the signed key record published
// at _keys.<zone>.
//
// Record layout (all integers big-endian):
//
//	version (1) = 1
//	certificate: online public key (32), not-before (4), not-after (4), root signature (64)
//	config count (1)
//	per config: key_id (1), KEM id (2), KDF id (2), AEAD id (2), public key (32), not-before (4), not-after (4)
//	signature by the online key over everything above (64)
//
// In the MVP the root key is also the online key: the certificate names the
// root's own public key.
package keys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jorgegayoso/odns/internal/hpke"
	"github.com/jorgegayoso/odns/internal/proto"
)

const (
	recordVersion = 1
	certLen       = 32 + 4 + 4 + 64
	configLen     = 1 + 2 + 2 + 2 + 32 + 4 + 4

	tagRootPriv = "odns-root-private-v1"
	tagRootPub  = "odns-root-public-v1"
	tagHPKEPriv = "odns-hpke-private-v1"
	tagHPKEPub  = "odns-hpke-public-v1"

	tagOnlinePriv = "odns-online-private-v1"
	tagOnlinePub  = "odns-online-public-v1"

	// CertLen is the size of an online-key certificate file.
	CertLen = certLen
)

var (
	certContext = []byte("odns cert v1")
	listContext = []byte("odns keys v1")
)

// Config is one HPKE key entry of the record.
type Config struct {
	ID        byte
	Pub       *ecdh.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
}

// ---- key files ----

func writeFile(path, content string, private bool) error {
	mode := os.FileMode(0o644)
	if private {
		mode = 0o600
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(content + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func readFields(path, tag string, n int) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f := strings.Fields(string(b))
	if len(f) != n || f[0] != tag {
		return nil, fmt.Errorf("%s: not a %s file", path, tag)
	}
	return f[1:], nil
}

// GenerateRoot creates root.key and root.pub. It refuses to overwrite.
func GenerateRoot(keyPath, pubPath string) (ed25519.PublicKey, error) {
	return generateSigning(keyPath, pubPath, tagRootPriv, tagRootPub)
}

// GenerateOnline creates online.key and online.pub. It refuses to overwrite.
func GenerateOnline(keyPath, pubPath string) (ed25519.PublicKey, error) {
	return generateSigning(keyPath, pubPath, tagOnlinePriv, tagOnlinePub)
}

func generateSigning(keyPath, pubPath, privTag, pubTag string) (ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := writeFile(keyPath, privTag+" "+base64.StdEncoding.EncodeToString(priv.Seed()), true); err != nil {
		return nil, err
	}
	return pub, writeFile(pubPath, pubTag+" "+base64.StdEncoding.EncodeToString(pub), false)
}

// LoadOnline reads an online private key file.
func LoadOnline(path string) (ed25519.PrivateKey, error) { return loadSigning(path, tagOnlinePriv) }

// LoadOnlinePub reads an online public key file.
func LoadOnlinePub(path string) (ed25519.PublicKey, error) {
	f, err := readFields(path, tagOnlinePub, 2)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(f[0])
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("keys: bad online public key")
	}
	return ed25519.PublicKey(b), nil
}

// RootPubString is the text form of a root public key, as used in configs.
func RootPubString(pub ed25519.PublicKey) string {
	return tagRootPub + " " + base64.StdEncoding.EncodeToString(pub)
}

// ParseRootPub parses "odns-root-public-v1 <base64>" or bare base64.
func ParseRootPub(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), tagRootPub))
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("keys: bad root public key")
	}
	return ed25519.PublicKey(b), nil
}

// LoadRoot reads a root private key file.
func LoadRoot(path string) (ed25519.PrivateKey, error) { return loadSigning(path, tagRootPriv) }

func loadSigning(path, tag string) (ed25519.PrivateKey, error) {
	f, err := readFields(path, tag, 2)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(f[0])
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("keys: bad key file " + path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// GenerateHPKE creates an HPKE private key file and its public key file.
func GenerateHPKE(id byte, keyPath, pubPath string) error {
	sk, err := hpke.GenerateKeyPair()
	if err != nil {
		return err
	}
	if err := writeFile(keyPath, fmt.Sprintf("%s %d %s", tagHPKEPriv, id, base64.StdEncoding.EncodeToString(sk.Bytes())), true); err != nil {
		return err
	}
	return writeFile(pubPath, HPKEPubString(id, sk.PublicKey()), false)
}

// HPKEPubString is the text form of an HPKE public key.
func HPKEPubString(id byte, pub *ecdh.PublicKey) string {
	return fmt.Sprintf("%s %d %s", tagHPKEPub, id, base64.StdEncoding.EncodeToString(pub.Bytes()))
}

func parseID(s string) (byte, error) {
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 || v > 255 {
		return 0, errors.New("keys: bad key id")
	}
	return byte(v), nil
}

// LoadHPKE reads an HPKE private key file.
func LoadHPKE(path string) (byte, *ecdh.PrivateKey, error) {
	f, err := readFields(path, tagHPKEPriv, 3)
	if err != nil {
		return 0, nil, err
	}
	id, err := parseID(f[0])
	if err != nil {
		return 0, nil, err
	}
	b, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return 0, nil, err
	}
	sk, err := ecdh.X25519().NewPrivateKey(b)
	return id, sk, err
}

// LoadHPKEPub reads an HPKE public key file.
func LoadHPKEPub(path string) (byte, *ecdh.PublicKey, error) {
	f, err := readFields(path, tagHPKEPub, 3)
	if err != nil {
		return 0, nil, err
	}
	id, err := parseID(f[0])
	if err != nil {
		return 0, nil, err
	}
	b, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return 0, nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	return id, pub, err
}

// ---- record ----

func u32(t time.Time) uint32 { return uint32(t.Unix()) }

// BuildRecord signs configs with the root key acting as online key.
func BuildRecord(root ed25519.PrivateKey, certNotBefore, certNotAfter time.Time, configs []Config) ([]byte, error) {
	cert := MakeCert(root, root.Public().(ed25519.PublicKey), certNotBefore, certNotAfter)
	return BuildRecordWithCert(cert, root, configs)
}

// MakeCert has the root vouch for an online key until notAfter.
func MakeCert(root ed25519.PrivateKey, online ed25519.PublicKey, notBefore, notAfter time.Time) []byte {
	cert := append([]byte(nil), online...)
	cert = binary.BigEndian.AppendUint32(cert, u32(notBefore))
	cert = binary.BigEndian.AppendUint32(cert, u32(notAfter))
	return append(cert, ed25519.Sign(root, append(append([]byte(nil), certContext...), cert...))...)
}

// Cert is a parsed online-key certificate.
type Cert struct {
	Online    ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
}

// VerifyCert checks a certificate against the roots. It does not check
// the validity window; callers compare NotBefore/NotAfter themselves.
func VerifyCert(cert []byte, roots []ed25519.PublicKey) (*Cert, error) {
	if len(cert) != certLen {
		return nil, errors.New("keys: bad certificate length")
	}
	signed := append(append([]byte(nil), certContext...), cert[:40]...)
	for _, r := range roots {
		if ed25519.Verify(r, signed, cert[40:]) {
			return &Cert{
				Online:    ed25519.PublicKey(append([]byte(nil), cert[:32]...)),
				NotBefore: time.Unix(int64(binary.BigEndian.Uint32(cert[32:])), 0),
				NotAfter:  time.Unix(int64(binary.BigEndian.Uint32(cert[36:])), 0),
			}, nil
		}
	}
	return nil, errors.New("keys: certificate not signed by a pinned root")
}

// BuildRecordWithCert signs configs with the online key named in cert.
func BuildRecordWithCert(cert []byte, online ed25519.PrivateKey, configs []Config) ([]byte, error) {
	if len(configs) == 0 || len(configs) > 8 {
		return nil, errors.New("keys: need 1 to 8 configs")
	}
	if len(cert) != certLen || !ed25519.PublicKey(cert[:32]).Equal(online.Public()) {
		return nil, errors.New("keys: certificate is for a different online key")
	}
	b := []byte{recordVersion}
	b = append(b, cert...)
	b = append(b, byte(len(configs)))
	for _, c := range configs {
		b = append(b, c.ID)
		b = binary.BigEndian.AppendUint16(b, hpke.KEMID)
		b = binary.BigEndian.AppendUint16(b, hpke.KDFID)
		b = binary.BigEndian.AppendUint16(b, hpke.AEADID)
		b = append(b, c.Pub.Bytes()...)
		b = binary.BigEndian.AppendUint32(b, u32(c.NotBefore))
		b = binary.BigEndian.AppendUint32(b, u32(c.NotAfter))
	}
	sig := ed25519.Sign(online, append(append([]byte(nil), listContext...), b...))
	return append(b, sig...), nil
}

// VerifyRecord checks a record against the pinned roots at time now and
// returns the configs valid now, newest first.
func VerifyRecord(rec []byte, roots []ed25519.PublicKey, now time.Time) ([]Config, error) {
	if len(rec) < 1+certLen+1+64 || rec[0] != recordVersion {
		return nil, errors.New("keys: bad record")
	}
	c, err := VerifyCert(rec[1:1+certLen], roots)
	if err != nil {
		return nil, err
	}
	online := c.Online
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return nil, errors.New("keys: certificate expired or not yet valid")
	}
	body := rec[:len(rec)-64]
	if !ed25519.Verify(online, append(append([]byte(nil), listContext...), body...), rec[len(rec)-64:]) {
		return nil, errors.New("keys: bad record signature")
	}
	n := int(rec[1+certLen])
	list := rec[1+certLen+1 : len(rec)-64]
	if len(list) != n*configLen {
		return nil, errors.New("keys: bad config count")
	}
	var out []Config
	for i := 0; i < n; i++ {
		c := list[i*configLen:]
		if binary.BigEndian.Uint16(c[1:]) != hpke.KEMID || binary.BigEndian.Uint16(c[3:]) != hpke.KDFID || binary.BigEndian.Uint16(c[5:]) != hpke.AEADID {
			continue // unknown suite: skip
		}
		pub, err := ecdh.X25519().NewPublicKey(c[7:39])
		if err != nil {
			continue
		}
		cfg := Config{ID: c[0], Pub: pub,
			NotBefore: time.Unix(int64(binary.BigEndian.Uint32(c[39:])), 0),
			NotAfter:  time.Unix(int64(binary.BigEndian.Uint32(c[43:])), 0)}
		if now.Before(cfg.NotBefore) || now.After(cfg.NotAfter) {
			continue
		}
		out = append(out, cfg)
	}
	if len(out) == 0 {
		return nil, errors.New("keys: no config valid now")
	}
	for i := 1; i < len(out); i++ { // newest not-before first
		for j := i; j > 0 && out[j].NotBefore.After(out[j-1].NotBefore); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

// ServerKey converts a config for use with proto.BuildLookup.
func (c Config) ServerKey() proto.ServerKey { return proto.ServerKey{ID: c.ID, Pub: c.Pub} }

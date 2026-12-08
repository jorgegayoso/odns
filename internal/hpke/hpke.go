// Package hpke implements the subset of HPKE (RFC 9180) that ODNS uses:
// base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM.
// Each context seals or opens exactly one message (sequence number 0),
// which is all ODNS needs; Export is available on both sides.
package hpke

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	KEMID  uint16 = 0x0020 // DHKEM(X25519, HKDF-SHA256)
	KDFID  uint16 = 0x0001 // HKDF-SHA256
	AEADID uint16 = 0x0001 // AES-128-GCM

	NEnc = 32 // encapsulated key length
	NPk  = 32
	NSk  = 32
	NK   = 16 // AEAD key length
	NN   = 12 // AEAD nonce length
	NT   = 16 // AEAD tag length
)

var (
	kemSuiteID  = []byte{'K', 'E', 'M', 0x00, 0x20}
	hpkeSuiteID = []byte{'H', 'P', 'K', 'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x01}
)

func labeledExtract(suite []byte, salt []byte, label string, ikm []byte) []byte {
	in := make([]byte, 0, 7+len(suite)+len(label)+len(ikm))
	in = append(in, "HPKE-v1"...)
	in = append(in, suite...)
	in = append(in, label...)
	in = append(in, ikm...)
	prk, err := hkdf.Extract(sha256.New, in, salt)
	if err != nil {
		panic(err) // cannot happen with SHA-256
	}
	return prk
}

func labeledExpand(suite []byte, prk []byte, label string, info []byte, l int) []byte {
	in := make([]byte, 0, 2+7+len(suite)+len(label)+len(info))
	in = binary.BigEndian.AppendUint16(in, uint16(l))
	in = append(in, "HPKE-v1"...)
	in = append(in, suite...)
	in = append(in, label...)
	in = append(in, info...)
	out, err := hkdf.Expand(sha256.New, prk, string(in), l)
	if err != nil {
		panic(err)
	}
	return out
}

// DeriveKeyPair derives an X25519 key pair from ikm (RFC 9180 section 7.1.3).
func DeriveKeyPair(ikm []byte) (*ecdh.PrivateKey, error) {
	dkp := labeledExtract(kemSuiteID, nil, "dkp_prk", ikm)
	sk := labeledExpand(kemSuiteID, dkp, "sk", nil, NSk)
	return ecdh.X25519().NewPrivateKey(sk)
}

// GenerateKeyPair returns a fresh random X25519 key pair.
func GenerateKeyPair() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func extractAndExpand(dh, kemContext []byte) []byte {
	prk := labeledExtract(kemSuiteID, nil, "eae_prk", dh)
	return labeledExpand(kemSuiteID, prk, "shared_secret", kemContext, 32)
}

// Context is an HPKE context for a single message.
type Context struct {
	aead           cipher.AEAD
	baseNonce      []byte
	exporterSecret []byte
	used           bool
}

func keySchedule(sharedSecret, info []byte) (*Context, error) {
	pskIDHash := labeledExtract(hpkeSuiteID, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(hpkeSuiteID, nil, "info_hash", info)
	ksc := make([]byte, 0, 1+32+32)
	ksc = append(ksc, 0x00) // mode_base
	ksc = append(ksc, pskIDHash...)
	ksc = append(ksc, infoHash...)
	secret := labeledExtract(hpkeSuiteID, sharedSecret, "secret", nil)
	key := labeledExpand(hpkeSuiteID, secret, "key", ksc, NK)
	baseNonce := labeledExpand(hpkeSuiteID, secret, "base_nonce", ksc, NN)
	exp := labeledExpand(hpkeSuiteID, secret, "exp", ksc, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Context{aead: aead, baseNonce: baseNonce, exporterSecret: exp}, nil
}

// SetupBaseS creates a sender context to pkR. If ephemeral is nil a fresh
// key is generated; tests pass a fixed one.
func SetupBaseS(pkR *ecdh.PublicKey, info []byte, ephemeral *ecdh.PrivateKey) (enc []byte, ctx *Context, err error) {
	if ephemeral == nil {
		if ephemeral, err = GenerateKeyPair(); err != nil {
			return nil, nil, err
		}
	}
	dh, err := ephemeral.ECDH(pkR)
	if err != nil {
		return nil, nil, err
	}
	enc = ephemeral.PublicKey().Bytes()
	kemContext := append(append([]byte{}, enc...), pkR.Bytes()...)
	ctx, err = keySchedule(extractAndExpand(dh, kemContext), info)
	return enc, ctx, err
}

// SetupBaseR creates a receiver context from enc and the private key skR.
func SetupBaseR(enc []byte, skR *ecdh.PrivateKey, info []byte) (*Context, error) {
	if len(enc) != NEnc {
		return nil, errors.New("hpke: bad enc length")
	}
	pkE, err := ecdh.X25519().NewPublicKey(enc)
	if err != nil {
		return nil, err
	}
	dh, err := skR.ECDH(pkE)
	if err != nil {
		return nil, err
	}
	kemContext := append(append([]byte{}, enc...), skR.PublicKey().Bytes()...)
	return keySchedule(extractAndExpand(dh, kemContext), info)
}

var errUsed = errors.New("hpke: context already used")

// Seal encrypts the one message of this context.
func (c *Context) Seal(aad, pt []byte) ([]byte, error) {
	if c.used {
		return nil, errUsed
	}
	c.used = true
	return c.aead.Seal(nil, c.baseNonce, pt, aad), nil
}

// Open decrypts the one message of this context.
func (c *Context) Open(aad, ct []byte) ([]byte, error) {
	if c.used {
		return nil, errUsed
	}
	c.used = true
	return c.aead.Open(nil, c.baseNonce, ct, aad)
}

// Export derives a secret bound to this context (RFC 9180 section 5.3).
func (c *Context) Export(exporterContext []byte, l int) []byte {
	return labeledExpand(hpkeSuiteID, c.exporterSecret, "sec", exporterContext, l)
}

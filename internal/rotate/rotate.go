// Package rotate gives the ODNS server a fresh HPKE key every UTC day and
// keeps the published key record signed, using the online key that the
// root key certified. No manual step is needed until the certificate
// itself nears expiry; the laptop renews that (odns-keytool renew).
//
// Schedule for the key of day D (start S = D 00:00 UTC):
//   - generated and published from S-24h (in the record as "next")
//   - preferred by clients from S to S+24h
//   - accepted by the server until S+24h+Grace+1h, then deleted
//
// Publishing a day ahead is far longer than the record's 1-hour cache
// time, so every client holds the new key before it is needed.
package rotate

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/jorgegayoso/odns/internal/keys"
)

const (
	Period = 24 * time.Hour
	// Grace is how long a key stays valid after its day ends.
	Grace = 2 * time.Hour
	// CertWarn is when to start warning about the certificate.
	CertWarn = 30 * 24 * time.Hour
)

// Rotator is not safe for concurrent use; the server calls Tick from one
// goroutine.
type Rotator struct {
	StateDir string                    // writable, e.g. /var/lib/odns
	Online   ed25519.PrivateKey        // online signing key
	CertPath string                    // certificate from the laptop
	Roots    []ed25519.PublicKey       // pinned roots, to check uploaded certificates
	Static   map[byte]*ecdh.PrivateKey // older fixed keys, still accepted
	Now      func() time.Time

	cert     []byte
	certInfo *keys.Cert
}

// Result is the outcome of one Tick.
type Result struct {
	Keys     map[byte]*ecdh.PrivateKey
	Record   []byte
	CertEnds time.Time
	Warning  string
}

func dayOf(t time.Time) int64            { return t.Unix() / 86400 }
func startOf(d int64) time.Time          { return time.Unix(d*86400, 0) }
func keyID(d int64) byte                 { return 128 | byte(d%128) } // 128-255; 0-127 stay free for static keys
func keyFile(dir string, d int64) string { return filepath.Join(dir, fmt.Sprintf("day-%d.key", d)) }

var dayFile = regexp.MustCompile(`^day-(\d+)\.(key|pub)$`)

func (r *Rotator) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Rotator) ensureKey(d int64) (*ecdh.PrivateKey, error) {
	p := keyFile(r.StateDir, d)
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		pub := filepath.Join(r.StateDir, fmt.Sprintf("day-%d.pub", d))
		os.Remove(pub)
		if err := keys.GenerateHPKE(keyID(d), p, pub); err != nil {
			return nil, err
		}
	}
	id, sk, err := keys.LoadHPKE(p)
	if err != nil {
		return nil, err
	}
	if id != keyID(d) {
		return nil, fmt.Errorf("rotate: %s has key id %d, want %d", p, id, keyID(d))
	}
	return sk, nil
}

// loadCert reads the certificate file and adopts it if it is valid for our
// online key. A bad upload leaves the previous certificate in use.
func (r *Rotator) loadCert(now time.Time) error {
	b, err := os.ReadFile(r.CertPath)
	if err == nil && !bytes.Equal(b, r.cert) {
		var c *keys.Cert
		if len(r.Roots) > 0 {
			c, err = keys.VerifyCert(b, r.Roots)
		} else if len(b) == keys.CertLen {
			c = &keys.Cert{Online: ed25519.PublicKey(b[:32])}
		} else {
			err = errors.New("bad certificate length")
		}
		switch {
		case err != nil:
		case !c.Online.Equal(r.Online.Public()):
			err = errors.New("certificate is for a different online key")
		case len(r.Roots) > 0 && now.After(c.NotAfter):
			err = errors.New("certificate has expired")
		default:
			r.cert, r.certInfo = b, c
		}
	}
	if r.cert == nil {
		if err == nil {
			err = errors.New("no certificate")
		}
		return fmt.Errorf("rotate: %s: %w", r.CertPath, err)
	}
	return nil
}

// Tick makes sure today's and tomorrow's keys exist, removes expired ones,
// and returns the keys to accept and a freshly signed record.
func (r *Rotator) Tick() (*Result, error) {
	now := r.now()
	if err := r.loadCert(now); err != nil {
		return nil, err
	}
	d := dayOf(now)
	accept := map[byte]*ecdh.PrivateKey{}
	for id, k := range r.Static {
		accept[id] = k
	}
	var configs []keys.Config
	for _, day := range []int64{d, d + 1} {
		sk, err := r.ensureKey(day)
		if err != nil {
			return nil, err
		}
		accept[keyID(day)] = sk
		configs = append(configs, keys.Config{ID: keyID(day), Pub: sk.PublicKey(),
			NotBefore: startOf(day), NotAfter: startOf(day).Add(Period + Grace)})
	}
	// Yesterday's key: accepted through the grace period plus one hour of
	// slack for clock skew, then deleted with anything older.
	if now.Before(startOf(d).Add(Grace + time.Hour)) {
		if _, sk, ok := r.load(d - 1); ok {
			accept[keyID(d-1)] = sk
		}
	}
	if err := r.cleanup(now, d); err != nil {
		return nil, err
	}
	rec, err := keys.BuildRecordWithCert(r.cert, r.Online, configs)
	if err != nil {
		return nil, err
	}
	res := &Result{Keys: accept, Record: rec}
	if r.certInfo != nil && !r.certInfo.NotAfter.IsZero() {
		res.CertEnds = r.certInfo.NotAfter
		if left := r.certInfo.NotAfter.Sub(now); left < CertWarn {
			res.Warning = fmt.Sprintf("online-key certificate expires in %d days; run odns-keytool renew on the laptop", int(left.Hours()/24))
		}
	}
	return res, nil
}

func (r *Rotator) load(d int64) (byte, *ecdh.PrivateKey, bool) {
	id, sk, err := keys.LoadHPKE(keyFile(r.StateDir, d))
	return id, sk, err == nil
}

// cleanup deletes key files no longer accepted.
func (r *Rotator) cleanup(now time.Time, d int64) error {
	entries, err := os.ReadDir(r.StateDir)
	if err != nil {
		return err
	}
	keepFrom := d - 1
	if !now.Before(startOf(d).Add(Grace + time.Hour)) {
		keepFrom = d
	}
	for _, e := range entries {
		m := dayFile.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		day, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || day >= keepFrom {
			continue
		}
		if err := os.Remove(filepath.Join(r.StateDir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

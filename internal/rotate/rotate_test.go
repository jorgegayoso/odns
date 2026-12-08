package rotate

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jorgegayoso/odns/internal/keys"
)

type fixture struct {
	r     *Rotator
	roots []ed25519.PublicKey
	root  ed25519.PrivateKey
	now   time.Time
}

func newFixture(t *testing.T) *fixture {
	dir := t.TempDir()
	rootPub, root, _ := ed25519.GenerateKey(nil)
	_, online, _ := ed25519.GenerateKey(nil)
	f := &fixture{roots: []ed25519.PublicKey{rootPub}, root: root,
		now: time.Date(2026, 12, 8, 21, 30, 0, 0, time.UTC)}
	certPath := filepath.Join(dir, "online.cert")
	cert := keys.MakeCert(root, online.Public().(ed25519.PublicKey), f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	if err := os.WriteFile(certPath, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	os.Mkdir(state, 0o700)
	f.r = &Rotator{StateDir: state, Online: online, CertPath: certPath, Roots: f.roots,
		Now: func() time.Time { return f.now }}
	return f
}

// clientKey is what a client would choose from a record at time now.
func clientKey(t *testing.T, rec []byte, roots []ed25519.PublicKey, now time.Time) byte {
	cfgs, err := keys.VerifyRecord(rec, roots, now)
	if err != nil {
		t.Fatalf("client rejects record at %s: %v", now, err)
	}
	for _, c := range cfgs {
		if !now.Before(c.NotBefore) && !now.After(c.NotAfter) {
			return c.ID
		}
	}
	t.Fatalf("no usable key at %s", now)
	return 0
}

func TestRotationAcrossDays(t *testing.T) {
	f := newFixture(t)
	var history [][]byte // records, one per simulated hour
	for step := 0; step < 24*4; step++ {
		res, err := f.r.Tick()
		if err != nil {
			t.Fatalf("tick at %s: %v", f.now, err)
		}
		history = append(history, res.Record)
		// A client using a fresh record, or one cached by a resolver for up
		// to the record TTL (1 hour), must pick a key the server accepts.
		for back := 0; back <= 1 && back < len(history); back++ {
			rec := history[len(history)-1-back]
			id := clientKey(t, rec, f.roots, f.now)
			if _, ok := res.Keys[id]; !ok {
				t.Fatalf("at %s a client with a record %dh old uses key %d, which the server no longer accepts", f.now, back, id)
			}
		}
		// Also just before the next tick (the server ticks hourly).
		later := f.now.Add(59 * time.Minute)
		id := clientKey(t, res.Record, f.roots, later)
		if _, ok := res.Keys[id]; !ok {
			t.Fatalf("at %s the key %d chosen from the current record is not accepted", later, id)
		}
		files, _ := filepath.Glob(filepath.Join(f.r.StateDir, "day-*.key"))
		if len(files) > 3 {
			t.Fatalf("at %s %d key files kept", f.now, len(files))
		}
		f.now = f.now.Add(time.Hour)
	}
}

func TestCertificateReload(t *testing.T) {
	f := newFixture(t)
	if _, err := f.r.Tick(); err != nil {
		t.Fatal(err)
	}
	old := f.r.cert
	// A garbage upload is ignored.
	os.WriteFile(f.r.CertPath, []byte("garbage"), 0o600)
	if _, err := f.r.Tick(); err != nil || string(f.r.cert) != string(old) {
		t.Fatal("garbage certificate replaced the good one")
	}
	// A certificate for another online key is ignored.
	_, other, _ := ed25519.GenerateKey(nil)
	os.WriteFile(f.r.CertPath, keys.MakeCert(f.root, other.Public().(ed25519.PublicKey), f.now, f.now.Add(time.Hour)), 0o600)
	f.r.Tick()
	if string(f.r.cert) != string(old) {
		t.Fatal("certificate for another key accepted")
	}
	// A renewed certificate is adopted.
	renewed := keys.MakeCert(f.root, f.r.Online.Public().(ed25519.PublicKey), f.now, f.now.Add(400*24*time.Hour))
	os.WriteFile(f.r.CertPath, renewed, 0o600)
	res, err := f.r.Tick()
	if err != nil || string(f.r.cert) != string(renewed) {
		t.Fatal("renewed certificate not adopted")
	}
	if res.Warning != "" {
		t.Fatal("unexpected warning")
	}
}

func TestCertificateWarning(t *testing.T) {
	f := newFixture(t)
	f.now = f.now.Add(340 * 24 * time.Hour)
	res, err := f.r.Tick()
	if err != nil || res.Warning == "" {
		t.Fatalf("expected an expiry warning, got %q (%v)", res.Warning, err)
	}
}

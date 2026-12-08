// Command odns-keytool manages ODNS keys.
//
//	odns-keytool root-gen [-dir DIR]              root signing key (on the laptop)
//	odns-keytool hpke-gen -id N [-dir DIR]        server encryption key (on the VPS)
//	odns-keytool sign -root FILE -hpke FILE [-days 90] [-out keys.rec]
//	odns-keytool verify -rec FILE -root-pub FILE
//
// Automatic rotation (see README):
//
//	odns-keytool online-gen [-dir DIR]            online signing key (on the VPS)
//	odns-keytool certify -online FILE [-days 365] root vouches for the online key (laptop)
//	odns-keytool renew [-force]                   renew + upload the certificate if due (laptop)
//	odns-keytool renew-install                    run renew weekly in the background (laptop, admin)
package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jorgegayoso/odns/internal/keys"
)

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  odns-keytool root-gen [-dir DIR]
  odns-keytool hpke-gen -id N [-dir DIR]
  odns-keytool sign -root FILE -hpke FILE [-days 90] [-out keys.rec]
  odns-keytool verify -rec FILE -root-pub FILE
  odns-keytool online-gen [-dir DIR]
  odns-keytool certify [-online FILE] [-days 365] [-out FILE]
  odns-keytool renew [-force] [-days 365] [-threshold 60]
  odns-keytool renew-install
`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "root-gen":
		err = rootGen(os.Args[2:])
	case "hpke-gen":
		err = hpkeGen(os.Args[2:])
	case "sign":
		err = sign(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	case "online-gen":
		err = onlineGen(os.Args[2:])
	case "certify":
		err = certify(os.Args[2:])
	case "renew":
		err = renew(os.Args[2:])
	case "renew-install":
		err = renewInstall(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func defaultRootDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return filepath.Join(home, ".odns")
}

// insideGitRepo reports whether dir or a parent contains .git.
func insideGitRepo(dir string) bool {
	d, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	for {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return true
		}
		p := filepath.Dir(d)
		if p == d {
			return false
		}
		d = p
	}
}

func rootGen(args []string) error {
	fs := flag.NewFlagSet("root-gen", flag.ExitOnError)
	dir := fs.String("dir", defaultRootDir(), "directory for root.key and root.pub")
	fs.Parse(args)
	if insideGitRepo(*dir) {
		return errors.New(*dir + " is inside a git repository; keep the root key outside any repository")
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	pub, err := keys.GenerateRoot(filepath.Join(*dir, "root.key"), filepath.Join(*dir, "root.pub"))
	if err != nil {
		return err
	}
	fmt.Printf("Wrote %s (private: keep it on this machine, back it up offline)\n", filepath.Join(*dir, "root.key"))
	fmt.Printf("Wrote %s\n\nPublic key for the stub's config.json \"root_keys\":\n  %s\n", filepath.Join(*dir, "root.pub"), keys.RootPubString(pub))
	return nil
}

func hpkeGen(args []string) error {
	fs := flag.NewFlagSet("hpke-gen", flag.ExitOnError)
	id := fs.Int("id", -1, "key id, 0-255")
	dir := fs.String("dir", "/etc/odns", "directory for hpke-<id>.key and hpke-<id>.pub")
	fs.Parse(args)
	if *id < 0 || *id > 255 {
		return errors.New("-id must be 0-255")
	}
	if err := os.MkdirAll(*dir, 0o750); err != nil {
		return err
	}
	k := filepath.Join(*dir, fmt.Sprintf("hpke-%d.key", *id))
	p := filepath.Join(*dir, fmt.Sprintf("hpke-%d.pub", *id))
	if err := keys.GenerateHPKE(byte(*id), k, p); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (private, stays on the server)\nWrote %s (copy this one to the laptop for signing)\n", k, p)
	return nil
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	rootFile := fs.String("root", filepath.Join(defaultRootDir(), "root.key"), "root private key")
	var hpkeFiles multiFlag
	fs.Var(&hpkeFiles, "hpke", "HPKE public key file (repeatable)")
	days := fs.Int("days", 90, "validity in days")
	out := fs.String("out", "keys.rec", "output record file")
	fs.Parse(args)
	if len(hpkeFiles) == 0 {
		return errors.New("at least one -hpke file is needed")
	}
	root, err := keys.LoadRoot(*rootFile)
	if err != nil {
		return err
	}
	now := time.Now()
	nb, na := now.Add(-time.Hour), now.Add(time.Duration(*days)*24*time.Hour)
	var cfgs []keys.Config
	for _, f := range hpkeFiles {
		id, pub, err := keys.LoadHPKEPub(f)
		if err != nil {
			return err
		}
		cfgs = append(cfgs, keys.Config{ID: id, Pub: pub, NotBefore: nb, NotAfter: na})
	}
	rec, err := keys.BuildRecord(root, nb, na, cfgs)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, rec, 0o644); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (%d bytes), valid until %s\n", *out, len(rec), na.Format("2006-01-02"))
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	recFile := fs.String("rec", "keys.rec", "record file")
	pubFile := fs.String("root-pub", filepath.Join(defaultRootDir(), "root.pub"), "root public key file")
	fs.Parse(args)
	rec, err := os.ReadFile(*recFile)
	if err != nil {
		return err
	}
	pb, err := os.ReadFile(*pubFile)
	if err != nil {
		return err
	}
	pub, err := keys.ParseRootPub(string(pb))
	if err != nil {
		return err
	}
	cfgs, err := keys.VerifyRecord(rec, []ed25519.PublicKey{pub}, time.Now())
	if err != nil {
		return err
	}
	for _, c := range cfgs {
		fmt.Printf("key %d valid %s to %s: %s\n", c.ID, c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"), keys.HPKEPubString(c.ID, c.Pub))
	}
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return fmt.Sprint(*m) }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

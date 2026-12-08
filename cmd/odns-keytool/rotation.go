package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/jorgegayoso/odns/internal/keys"
)

const defaultUploadHost = "odnscert@ns-odns.jorgegayoso.com"

func onlineGen(args []string) error {
	fs := flag.NewFlagSet("online-gen", flag.ExitOnError)
	dir := fs.String("dir", "/etc/odns", "directory for online.key and online.pub")
	fs.Parse(args)
	if err := os.MkdirAll(*dir, 0o750); err != nil {
		return err
	}
	k, p := filepath.Join(*dir, "online.key"), filepath.Join(*dir, "online.pub")
	if _, err := keys.GenerateOnline(k, p); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (private, stays on the server)\nWrote %s (copy this one to the laptop)\n", k, p)
	return nil
}

func makeCert(dir string, days int) ([]byte, time.Time, error) {
	root, err := keys.LoadRoot(filepath.Join(dir, "root.key"))
	if err != nil {
		return nil, time.Time{}, err
	}
	online, err := keys.LoadOnlinePub(filepath.Join(dir, "online.pub"))
	if err != nil {
		return nil, time.Time{}, err
	}
	now := time.Now()
	na := now.Add(time.Duration(days) * 24 * time.Hour)
	return keys.MakeCert(root, online, now.Add(-time.Hour), na), na, nil
}

func certify(args []string) error {
	fs := flag.NewFlagSet("certify", flag.ExitOnError)
	dir := fs.String("dir", defaultRootDir(), "directory with root.key and online.pub")
	days := fs.Int("days", 365, "validity in days")
	out := fs.String("out", "", "output file (default DIR/online.cert)")
	fs.Parse(args)
	if *out == "" {
		*out = filepath.Join(*dir, "online.cert")
	}
	cert, na, err := makeCert(*dir, *days)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, cert, 0o644); err != nil {
		return err
	}
	fmt.Printf("Wrote %s, valid until %s\n", *out, na.Format("2006-01-02"))
	return nil
}

// renew renews the online-key certificate when it is due and uploads it
// through the restricted upload account. Meant to run unattended.
func renew(args []string) error {
	fs := flag.NewFlagSet("renew", flag.ExitOnError)
	dir := fs.String("dir", defaultRootDir(), "directory with root.key, root.pub, online.pub, online.cert, upload_key")
	days := fs.Int("days", 365, "validity of a new certificate, in days")
	threshold := fs.Int("threshold", 60, "renew when fewer than this many days are left")
	host := fs.String("host", defaultUploadHost, "upload account on the VPS")
	force := fs.Bool("force", false, "renew and upload now, whatever the expiry")
	fs.Parse(args)

	logf := func(format string, a ...any) {
		line := time.Now().Format("2006-01-02 15:04:05 ") + fmt.Sprintf(format, a...)
		fmt.Println(line)
		if f, err := os.OpenFile(filepath.Join(*dir, "renew.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintln(f, line)
			f.Close()
		}
	}

	certPath := filepath.Join(*dir, "online.cert")
	if !*force {
		if cur, err := os.ReadFile(certPath); err == nil {
			pb, err := os.ReadFile(filepath.Join(*dir, "root.pub"))
			if err != nil {
				return err
			}
			rootPub, err := keys.ParseRootPub(string(pb))
			if err != nil {
				return err
			}
			c, err := keys.VerifyCert(cur, []ed25519.PublicKey{rootPub})
			if err == nil && time.Until(c.NotAfter) > time.Duration(*threshold)*24*time.Hour {
				logf("certificate valid until %s; nothing to do", c.NotAfter.Format("2006-01-02"))
				return nil
			}
		}
	}

	cert, na, err := makeCert(*dir, *days)
	if err != nil {
		logf("renewal failed: %v", err)
		return err
	}
	if err := upload(cert, *host, filepath.Join(*dir, "upload_key")); err != nil {
		logf("upload failed: %v", err)
		return err
	}
	if err := os.WriteFile(certPath, cert, 0o644); err != nil {
		return err
	}
	logf("renewed and uploaded certificate, valid until %s (the server picks it up within an hour)", na.Format("2006-01-02"))
	return nil
}

// upload sends the certificate on stdin to the restricted account, whose
// forced command stores it. The key can do nothing else.
func upload(cert []byte, host, keyPath string) error {
	if _, err := os.Stat(keyPath); err != nil {
		return fmt.Errorf("upload key %s: %w", keyPath, err)
	}
	args := []string{"-i", keyPath, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes"}
	if home, err := os.UserHomeDir(); err == nil {
		args = append(args, "-o", "UserKnownHostsFile="+filepath.Join(home, ".ssh", "known_hosts"))
	}
	cmd := exec.Command("ssh", append(args, host)...)
	cmd.Stdin = bytes.NewReader(cert)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%v: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return nil
}

func renewInstall(args []string) error {
	fs := flag.NewFlagSet("renew-install", flag.ExitOnError)
	dir := fs.String("dir", defaultRootDir(), "directory with the keys")
	fs.Parse(args)
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		fmt.Printf("Add this line to your crontab (crontab -e):\n  17 12 * * 0 %s renew -dir %s\n", exe, abs)
		return nil
	}
	script := `$ErrorActionPreference = 'Stop'
$a = New-ScheduledTaskAction -Execute $env:ODNS_EXE -Argument ('renew -dir "' + $env:ODNS_DIR + '"')
$t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 12:17
$p = New-ScheduledTaskPrincipal -UserId ($env:USERDOMAIN + '\' + $env:USERNAME) -LogonType S4U -RunLevel Limited
$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName 'ODNS Certificate Renewal' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = append(os.Environ(), "ODNS_EXE="+exe, "ODNS_DIR="+abs)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := string(bytes.TrimSpace(out))
		if bytes.Contains(out, []byte("Access is denied")) {
			msg = "access denied: run this from an administrator terminal"
		}
		return errors.New(msg)
	}
	fmt.Println("Installed: every Sunday (or at the next chance if the laptop was off) the certificate is renewed if it has")
	fmt.Println("fewer than 60 days left. It runs in the background, logged on or not. Log: " + filepath.Join(abs, "renew.log"))
	return nil
}

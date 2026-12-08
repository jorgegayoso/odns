// Command odns-server runs the ODNS server on the VPS.
//
//	odns-server -zone odns.jorgegayoso.com -ns ns-odns.jorgegayoso.com \
//	    -listen 192.0.2.1:53,[2001:db8::1]:53 \
//	    -keys /etc/odns -state /var/lib/odns -upstream 127.0.0.1:5353
//
// With /etc/odns/online.key present the server rotates its HPKE key daily
// and signs the key record itself, using the certificate uploaded by the
// laptop (-cert). Without it, it serves the fixed hpke-*.key files and the
// keys.rec signed on the laptop.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jorgegayoso/odns/internal/keys"
	"github.com/jorgegayoso/odns/internal/rotate"
	"github.com/jorgegayoso/odns/internal/server"
)

func main() {
	zone := flag.String("zone", "odns.jorgegayoso.com", "ODNS zone this server is authoritative for")
	ns := flag.String("ns", "ns-odns.jorgegayoso.com", "host name of this nameserver")
	listen := flag.String("listen", "", "comma-separated host:port list to serve on (required)")
	keyDir := flag.String("keys", "/etc/odns", "directory with online.key, root.pub and/or hpke-*.key + keys.rec")
	stateDir := flag.String("state", "/var/lib/odns", "writable directory for rotated keys")
	certPath := flag.String("cert", "/var/lib/odns-cert/online.cert", "online-key certificate uploaded by the laptop")
	upstream := flag.String("upstream", "127.0.0.1:5353", "recursive resolver (Unbound)")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.LUTC)
	if *listen == "" {
		log.Fatal("-listen is required")
	}

	static := map[byte]*ecdh.PrivateKey{}
	files, _ := filepath.Glob(filepath.Join(*keyDir, "hpke-*.key"))
	for _, f := range files {
		id, sk, err := keys.LoadHPKE(f)
		if err != nil {
			log.Fatalf("loading %s: %v", f, err)
		}
		static[id] = sk
	}

	var rot *rotate.Rotator
	var initial *rotate.Result
	onlinePath := filepath.Join(*keyDir, "online.key")
	if online, err := keys.LoadOnline(onlinePath); err == nil {
		rot = &rotate.Rotator{StateDir: *stateDir, Online: online, CertPath: *certPath, Static: static}
		if b, err := os.ReadFile(filepath.Join(*keyDir, "root.pub")); err == nil {
			if pub, err := keys.ParseRootPub(string(b)); err == nil {
				rot.Roots = []ed25519.PublicKey{pub}
			}
		}
		if rot.Roots == nil {
			log.Printf("warning: no %s; uploaded certificates are not checked against the root", filepath.Join(*keyDir, "root.pub"))
		}
		if initial, err = rot.Tick(); err != nil {
			log.Fatalf("key rotation: %v", err)
		}
		log.Printf("key rotation on; certificate valid until %s", initial.CertEnds.UTC().Format("2006-01-02"))
	} else if !errors.Is(err, os.ErrNotExist) {
		log.Fatalf("loading %s: %v", onlinePath, err)
	}

	cfg := server.Config{Zone: *zone, NS: *ns, Resolve: server.UpstreamResolver(*upstream)}
	if initial != nil {
		cfg.Keys, cfg.KeyRecord = initial.Keys, initial.Record
	} else {
		if len(static) == 0 {
			log.Fatalf("no keys: create %s (odns-keytool online-gen) or hpke-*.key files in %s", onlinePath, *keyDir)
		}
		rec, err := os.ReadFile(filepath.Join(*keyDir, "keys.rec"))
		if err != nil {
			log.Fatalf("reading key record: %v", err)
		}
		cfg.Keys, cfg.KeyRecord = static, rec
	}
	srv, err := server.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if rot != nil {
		go rotateLoop(ctx, rot, srv)
	}
	log.Printf("odns-server: zone %s, listening on %s", *zone, *listen)
	if err := srv.ListenAndServe(ctx, strings.Split(*listen, ",")); err != nil {
		log.Fatal(err)
	}
	log.Printf("odns-server: stopped")
}

// rotateLoop ticks hourly and on SIGHUP, swapping keys into the server.
func rotateLoop(ctx context.Context, rot *rotate.Rotator, srv *server.Server) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	lastWarn := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-hup:
		}
		res, err := rot.Tick()
		if err != nil {
			log.Printf("key rotation failed (keeping current keys): %v", err)
			continue
		}
		srv.SetKeys(res.Keys, res.Record)
		if res.Warning != "" && time.Since(lastWarn) > 24*time.Hour {
			log.Printf("warning: %s", res.Warning)
			lastWarn = time.Now()
		}
	}
}

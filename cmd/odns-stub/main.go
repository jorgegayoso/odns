// Command odns-stub is the ODNS client for Windows: a local DNS server on
// 127.0.0.1 and ::1 that Windows sends its lookups to, and which sends them
// on as ODNS queries through the network's own resolver.
//
//	odns-stub lookup NAME [TYPE]   one ODNS lookup, for testing (changes nothing)
//	odns-stub status               upstream resolvers, adapters, key check
//	odns-stub install              start at boot as a scheduled task (admin)
//	odns-stub uninstall            stop, remove the task, restore DNS (admin)
//	odns-stub run                  run in the foreground (admin; Ctrl+C restores DNS)
//	odns-stub restore              put the adapters' DNS settings back (admin)
//	odns-stub pause 5m | resume    plain DNS for a while, e.g. for captive portals
//
// Every command takes -config FILE; the default is %ProgramData%\ODNS\config.json.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jorgegayoso/odns/internal/dnsio"
	"github.com/jorgegayoso/odns/internal/dnsmsg"
	"github.com/jorgegayoso/odns/internal/stubcore"
)

// Config is config.json.
type Config = stubcore.Config

func defaultConfigPath() string { return filepath.Join(dataDir(), "config.json") }

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	c, err := stubcore.ParseConfig(b)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if len(c.Listen) == 0 {
		c.Listen = []string{"127.0.0.1:53", "[::1]:53"}
	}
	// A root.pub next to the config (written by install.cmd) is trusted
	// too, so reinstalling with a new root key updates it.
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(path), "root.pub")); err == nil {
		c.RootKeys = append(c.RootKeys, strings.TrimSpace(string(b)))
	}
	if len(c.RootKeys) == 0 {
		return nil, errors.New("no root key: add root_keys to the config or put root.pub next to it")
	}
	return c, nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: odns-stub lookup|status|install|uninstall|run|restore|pause|resume [-config FILE]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file")
	noAdapters := fs.Bool("no-adapters", false, "run: do not change adapter DNS settings")
	fs.Parse(os.Args[2:])

	var err error
	switch cmd {
	case "lookup":
		err = cmdLookup(*cfgPath, fs.Args())
	case "status":
		err = cmdStatus(*cfgPath)
	case "run":
		err = cmdRun(*cfgPath, !*noAdapters)
	case "install":
		err = cmdInstall(*cfgPath)
	case "uninstall":
		err = cmdUninstall()
	case "restore":
		err = cmdRestore()
	case "pause":
		err = cmdPause(fs.Args())
	case "resume":
		err = os.Remove(pauseFile())
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err == nil {
			fmt.Println("ODNS resumed.")
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown command", cmd)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// ---- upstream discovery ----

// upstreams tracks the network's own resolvers, refreshed periodically.
type upstreams struct {
	fixed string
	mu    sync.Mutex
	list  []string
	saved []string // from the adapters' pre-ODNS settings
}

func (u *upstreams) refresh() {
	if u.fixed != "" {
		return
	}
	list := liveDHCPServers()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(list) == 0 {
		list = u.saved
	}
	u.list = list
}

func (u *upstreams) current() string {
	if u.fixed != "" {
		return hostPort(u.fixed)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.list) == 0 {
		return ""
	}
	return hostPort(u.list[0])
}

func hostPort(ip string) string {
	if _, _, err := net.SplitHostPort(ip); err == nil {
		return ip
	}
	return net.JoinHostPort(ip, "53")
}

func usableServer(ip string) bool {
	a := net.ParseIP(strings.TrimSpace(ip))
	return a != nil && a.To4() != nil && !a.IsLoopback() && !a.IsUnspecified()
}

func newCore(cfg *Config, up *upstreams) (*stubcore.Core, error) {
	return stubcore.NewCore(cfg, up.current)
}

// ---- commands ----

func cmdLookup(cfgPath string, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: odns-stub lookup NAME [TYPE]")
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	up := &upstreams{fixed: cfg.Upstream}
	if st, err := loadSaved(); err == nil {
		up.saved = savedServers(st)
	}
	up.refresh()
	if up.current() == "" {
		return errors.New("no upstream resolver found; set \"upstream\" in the config")
	}
	core, err := newCore(cfg, up)
	if err != nil {
		return err
	}
	c := core.Client()
	qtype := dnsmsg.TypeA
	if len(args) > 1 {
		if qtype, err = parseType(args[1]); err != nil {
			return err
		}
	}
	name, err := dnsmsg.ParseName(args[0])
	if err != nil {
		return err
	}
	fmt.Printf("Sending through %s as ODNS...\n", up.current())
	start := time.Now()
	m, err := c.Lookup(context.Background(), dnsmsg.Question{Name: name, Type: qtype, Class: dnsmsg.ClassINET})
	if err != nil {
		return err
	}
	fmt.Printf("rcode %d, AD=%v, %d answer(s), %s\n", m.Rcode(), m.Flags&dnsmsg.FlagAD != 0, len(m.Answer), time.Since(start).Round(time.Millisecond))
	for _, rr := range m.Answer {
		fmt.Printf("  %s %d %s\n", rr.Name, rr.TTL, describe(rr))
	}
	return nil
}

func parseType(s string) (uint16, error) {
	switch strings.ToUpper(s) {
	case "A":
		return dnsmsg.TypeA, nil
	case "AAAA":
		return dnsmsg.TypeAAAA, nil
	case "CNAME":
		return dnsmsg.TypeCNAME, nil
	case "TXT":
		return dnsmsg.TypeTXT, nil
	case "MX":
		return dnsmsg.TypeMX, nil
	case "NS":
		return dnsmsg.TypeNS, nil
	case "HTTPS":
		return dnsmsg.TypeHTTPS, nil
	case "SVCB":
		return dnsmsg.TypeSVCB, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v <= 0 || v > 65535 {
		return 0, fmt.Errorf("unknown type %q", s)
	}
	return uint16(v), nil
}

func describe(rr dnsmsg.RR) string {
	switch rr.Type {
	case dnsmsg.TypeA, dnsmsg.TypeAAAA:
		return net.IP(rr.Data).String()
	case dnsmsg.TypeCNAME, dnsmsg.TypeNS, dnsmsg.TypePTR:
		return fmt.Sprintf("type %d -> %x", rr.Type, rr.Data)
	}
	return fmt.Sprintf("type %d, %d bytes", rr.Type, len(rr.Data))
}

func cmdStatus(cfgPath string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	up := &upstreams{fixed: cfg.Upstream}
	if st, err := loadSaved(); err == nil {
		up.saved = savedServers(st)
		fmt.Println("Saved pre-ODNS adapter settings exist (DNS is redirected to the stub).")
	} else {
		fmt.Println("No saved adapter settings (DNS is not redirected).")
	}
	up.refresh()
	fmt.Printf("Upstream resolver: %q\n", up.current())
	if t, ok := pausedUntil(); ok {
		fmt.Printf("Paused until %s\n", t.Format(time.Kitchen))
	}
	as, err := captureAdapters()
	if err == nil {
		for _, a := range as {
			fmt.Printf("Adapter %q: DNS %v %v, DHCP DNS %q\n", a.Alias, a.V4, a.V6, a.Dhcp4)
		}
	}
	core, err := newCore(cfg, up)
	if err != nil {
		return err
	}
	c := core.Client()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.RefreshKeys(ctx); err != nil {
		fmt.Println("Key record: FAILED:", err)
	} else {
		fmt.Println("Key record: verified")
	}
	return nil
}

// ---- running ----

func cmdRun(cfgPath string, manage bool) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir(), 0o755); err != nil {
		return err
	}
	setupLog()

	up := &upstreams{fixed: cfg.Upstream}
	if manage {
		st, err := loadSaved()
		if err != nil { // first start: record the current settings
			if st, err = captureAdapters(); err != nil {
				return fmt.Errorf("reading adapter settings: %w", err)
			}
			if err := saveState(st); err != nil {
				return err
			}
		}
		up.saved = savedServers(st)
		warnVPN(st)
	}
	up.refresh()
	if up.current() == "" {
		return errors.New("no upstream resolver found; set \"upstream\" in the config")
	}
	core, err := newCore(cfg, up)
	if err != nil {
		return err
	}
	c := core.Client()
	var pause pauseCache
	core.Paused = pause.active
	handle := func(req []byte, udp bool, _ net.Addr) []byte { return core.Handle(req, udp) }

	var closers []io.Closer
	errc := make(chan error, 4)
	for _, a := range cfg.Listen {
		pc, err := net.ListenPacket("udp", a)
		if err != nil {
			if strings.HasPrefix(a, "[::1]") {
				log.Printf("IPv6 loopback unavailable (%v); continuing on IPv4 only", err)
				continue
			}
			return fmt.Errorf("cannot listen on %s: %w (is another DNS server using port 53?)", a, err)
		}
		ln, err := net.Listen("tcp", a)
		if err != nil {
			pc.Close()
			return fmt.Errorf("cannot listen on %s/tcp: %w", a, err)
		}
		closers = append(closers, pc, ln)
		go func() { errc <- dnsio.ServeUDP(pc, handle, 512) }()
		go func() { errc <- dnsio.ServeTCP(ln, handle, 128) }()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		// Fetch keys once at start (the client refreshes them hourly on
		// use), then follow network changes.
		kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if err := c.RefreshKeys(kctx); err != nil {
			log.Printf("initial key fetch failed: %v", err)
		}
		cancel()
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				up.refresh()
			}
		}
	}()

	if manage {
		st, _ := loadSaved()
		if err := applyLoopback(st); err != nil {
			return fmt.Errorf("redirecting DNS to the stub: %w", err)
		}
		log.Printf("adapters now use the stub; upstream %s", up.current())
	}
	log.Printf("odns-stub running")
	fmt.Println("odns-stub running. Press Ctrl+C to stop and restore DNS settings.")

	select {
	case <-ctx.Done():
	case err := <-errc:
		log.Printf("listener stopped: %v", err)
	}
	for _, cl := range closers {
		cl.Close()
	}
	if manage {
		if err := cmdRestore(); err != nil {
			log.Printf("restoring adapters: %v", err)
			return err
		}
	}
	log.Printf("odns-stub stopped")
	return nil
}

func setupLog() {
	p := filepath.Join(dataDir(), "stub.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 1<<20 {
		os.Rename(p, p+".old")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err == nil {
		log.SetOutput(io.MultiWriter(f, os.Stderr))
	}
}

// ---- pause ----

func pauseFile() string { return filepath.Join(dataDir(), "pause-until") }

func pausedUntil() (time.Time, bool) {
	b, err := os.ReadFile(pauseFile())
	if err != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return t, err == nil && time.Now().Before(t)
}

type pauseCache struct {
	mu      sync.Mutex
	checked time.Time
	paused  bool
}

func (p *pauseCache) active() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Since(p.checked) > time.Second {
		_, p.paused = pausedUntil()
		p.checked = time.Now()
	}
	return p.paused
}

func cmdPause(args []string) error {
	d := 5 * time.Minute
	if len(args) > 0 {
		var err error
		if d, err = time.ParseDuration(args[0]); err != nil {
			return err
		}
	}
	until := time.Now().Add(d)
	if err := os.WriteFile(pauseFile(), []byte(until.Format(time.RFC3339)), 0o644); err != nil {
		return err
	}
	fmt.Printf("ODNS paused until %s: lookups go out as plain DNS.\n", until.Format(time.Kitchen))
	return nil
}

// ---- saved adapter state ----

// adapter is one network adapter's DNS configuration.
type adapter struct {
	Index   int      `json:"Index"`
	Alias   string   `json:"Alias"`
	Desc    string   `json:"Desc"`
	V4      []string `json:"V4"`
	V6      []string `json:"V6"`
	Static4 string   `json:"Static4"`
	Static6 string   `json:"Static6"`
	Dhcp4   string   `json:"Dhcp4"`
}

func stateFile() string { return filepath.Join(dataDir(), "saved-dns.json") }

func loadSaved() ([]adapter, error) {
	b, err := os.ReadFile(stateFile())
	if err != nil {
		return nil, err
	}
	var st []adapter
	return st, json.Unmarshal(b, &st)
}

func saveState(st []adapter) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(stateFile(), b, 0o644)
}

func savedServers(st []adapter) []string {
	var out []string
	for _, a := range st {
		for _, s := range append(strings.Fields(strings.ReplaceAll(a.Dhcp4, ",", " ")), a.V4...) {
			if usableServer(s) {
				out = append(out, s)
			}
		}
	}
	return out
}

func warnVPN(st []adapter) {
	for _, a := range st {
		d := strings.ToLower(a.Desc + " " + a.Alias)
		for _, k := range []string{"vpn", "wireguard", "wintun", "tap-windows", "proton"} {
			if strings.Contains(d, k) {
				log.Printf("warning: VPN adapter %q is up; while it is connected its DNS settings take over and ODNS is inactive", a.Alias)
				break
			}
		}
	}
}

func cmdRestore() error {
	st, err := loadSaved()
	if err != nil {
		// Nothing saved: undo any loopback-only settings we may have left.
		if err := resetLoopbackAdapters(); err != nil {
			return err
		}
		fmt.Println("No saved settings; adapters pointing at the stub were reset to automatic DNS.")
		return nil
	}
	if err := restoreAdapters(st); err != nil {
		return err
	}
	os.Remove(stateFile())
	fmt.Println("Adapter DNS settings restored.")
	return nil
}

func cmdInstall(cfgPath string) error {
	if _, err := loadConfig(cfgPath); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(cfgPath)
	if err != nil {
		return err
	}
	if err := installTask(exe, abs); err != nil {
		return err
	}
	fmt.Println("Installed: odns-stub starts at boot and is running now. Check with: odns-stub status")
	return nil
}

func cmdUninstall() error {
	if err := uninstallTask(); err != nil {
		fmt.Fprintln(os.Stderr, "removing task:", err)
	}
	return cmdRestore()
}

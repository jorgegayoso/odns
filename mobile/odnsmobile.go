// Package odnsmobile is the ODNS engine for the Android app, built into an
// Android library with gomobile:
//
//	gomobile bind -target=android -androidapi 26 -o odnsmobile.aar ./mobile
//
// The app opens a VPN that routes only a fake DNS server address into a
// tunnel, and hands the tunnel's file descriptor to Start. The engine reads
// the DNS queries Android sends there, resolves them through ODNS via the
// real network's resolver, and writes the answers back. The app excludes
// itself from its own VPN, so the engine's queries use the real network.
//
// Only types gomobile can bind (int, string, bool, error, interfaces
// declared here) appear in the exported API.
package odnsmobile

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jorgegayoso/odns/internal/stubcore"
	"github.com/jorgegayoso/odns/internal/tun"
)

// MaxAnswer is the largest DNS answer sent through the tunnel; the app
// sets the tunnel MTU to 4000, leaving room for the IP and UDP headers.
const MaxAnswer = 3900

// Logger receives log lines (never containing looked-up names).
type Logger interface {
	Log(msg string)
}

type engine struct {
	f        *os.File
	core     *stubcore.Core
	ups      atomic.Pointer[[]string]
	wmu      sync.Mutex
	stopping atomic.Bool
	done     chan struct{}
}

var (
	mu  sync.Mutex
	cur *engine
)

type logWriter struct{ l Logger }

func (w logWriter) Write(b []byte) (int, error) {
	w.l.Log(strings.TrimRight(string(b), "\n"))
	return len(b), nil
}

func hostPort(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, "53")
}

func parseList(list string) []string {
	var out []string
	for _, s := range strings.Split(list, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, hostPort(s))
		}
	}
	return out
}

// Start runs the engine on the tunnel file descriptor fd. configJSON is
// the client configuration (zone and root_keys); upstreams is a
// comma-separated list of the real network's DNS servers.
func Start(fd int, configJSON string, upstreams string, logger Logger) error {
	Stop()
	if logger != nil {
		log.SetFlags(0)
		log.SetOutput(logWriter{logger})
	}
	// Own the descriptor from here on: on any error it is closed, which
	// takes the VPN down instead of leaving a tunnel nobody answers.
	f := os.NewFile(uintptr(fd), "odns-tun")
	if f == nil {
		return errors.New("invalid tunnel file descriptor")
	}
	cfg, err := stubcore.ParseConfig([]byte(configJSON))
	if err != nil {
		f.Close()
		return err
	}
	e := &engine{f: f, done: make(chan struct{})}
	list := parseList(upstreams)
	e.ups.Store(&list)
	core, err := stubcore.NewCore(cfg, e.upstream)
	if err != nil {
		f.Close()
		return err
	}
	core.MinUDP = MaxAnswer
	e.core = core

	mu.Lock()
	cur = e
	mu.Unlock()
	go e.loop()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := core.Client().RefreshKeys(ctx); err != nil {
			log.Printf("initial key fetch failed: %v", err)
		}
	}()
	log.Printf("ODNS engine started with %d upstream resolver(s)", len(list))
	return nil
}

// SetUpstreams replaces the real network's DNS servers (call it when the
// network changes).
func SetUpstreams(upstreams string) {
	mu.Lock()
	e := cur
	mu.Unlock()
	if e != nil {
		list := parseList(upstreams)
		e.ups.Store(&list)
	}
}

// Stop shuts the engine down and closes the tunnel.
func Stop() {
	mu.Lock()
	e := cur
	cur = nil
	mu.Unlock()
	if e == nil {
		return
	}
	e.stopping.Store(true)
	e.f.Close()
	select {
	case <-e.done:
	case <-time.After(2 * time.Second):
	}
	log.Printf("ODNS engine stopped")
}

// Running reports whether the engine is running.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return cur != nil
}

func (e *engine) upstream() string {
	l := *e.ups.Load()
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

func (e *engine) loop() {
	defer close(e.done)
	sem := make(chan struct{}, 256)
	buf := make([]byte, 65536)
	for {
		n, err := e.f.Read(buf)
		if err != nil {
			if !e.stopping.Load() {
				log.Printf("tunnel read failed: %v", err)
			}
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case sem <- struct{}{}:
		default:
			continue // overloaded: drop; the system resolver retries
		}
		go func() {
			defer func() { <-sem }()
			e.handle(pkt)
		}()
	}
}

func (e *engine) handle(pkt []byte) {
	defer func() {
		if recover() != nil {
			log.Printf("recovered from panic while handling a query")
		}
	}()
	p, ok := tun.ParseUDP(pkt)
	if !ok || p.DstPort != 53 {
		return
	}
	resp := e.core.Handle(p.Payload, true)
	if resp == nil {
		return
	}
	out := tun.BuildUDP(tun.UDP{Src: p.Dst, Dst: p.Src, SrcPort: 53, DstPort: p.SrcPort, Payload: resp})
	e.wmu.Lock()
	defer e.wmu.Unlock()
	if !e.stopping.Load() {
		e.f.Write(out)
	}
}

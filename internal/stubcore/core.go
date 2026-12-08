// Package stubcore is the part of an ODNS client shared by the Windows stub
// and the Android app: configuration, the bypass rules, and answering one
// ordinary DNS query by sending it on as ODNS.
package stubcore

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/jorgegayoso/odns/internal/client"
	"github.com/jorgegayoso/odns/internal/dnsio"
	"github.com/jorgegayoso/odns/internal/dnsmsg"
	"github.com/jorgegayoso/odns/internal/keys"
)

// Config is the client configuration (config.json on Windows).
type Config struct {
	Zone           string   `json:"zone"`
	RootKeys       []string `json:"root_keys"`
	Upstream       string   `json:"upstream,omitempty"` // optional fixed resolver; default: the network's own
	Listen         []string `json:"listen,omitempty"`
	BypassSuffixes []string `json:"bypass_suffixes,omitempty"`
	BypassMode     string   `json:"bypass_mode,omitempty"` // "plain" (default) or "refuse"
	DecoyRate      float64  `json:"decoy_rate,omitempty"`
}

// ParseConfig parses JSON and fills in defaults.
func ParseConfig(b []byte) (*Config, error) {
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
	if c.Zone == "" {
		c.Zone = "odns.jorgegayoso.com"
	}
	if c.BypassSuffixes == nil {
		c.BypassSuffixes = []string{"local", "lan", "home.arpa", "internal", "localhost"}
	}
	if c.BypassMode == "" {
		c.BypassMode = "plain"
	}
	return c, nil
}

// Roots parses the pinned root keys.
func (c *Config) Roots() ([]ed25519.PublicKey, error) {
	if len(c.RootKeys) == 0 {
		return nil, errors.New("no root key configured")
	}
	var out []ed25519.PublicKey
	for _, s := range c.RootKeys {
		k, err := keys.ParseRootPub(s)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// Core answers DNS queries through ODNS.
type Core struct {
	cfg      *Config
	client   *client.Client
	upstream func() string
	zone     dnsmsg.Name
	suffixes []dnsmsg.Name

	// Paused, if set and true, sends everything as plain DNS.
	Paused func() bool
	// MinUDP raises the UDP answer size limit above what the requester
	// advertises (used where the "network" is a local tunnel).
	MinUDP int
}

// NewCore creates a Core. upstream returns the resolver to use (host:port).
func NewCore(cfg *Config, upstream func() string) (*Core, error) {
	roots, err := cfg.Roots()
	if err != nil {
		return nil, err
	}
	c, err := client.New(cfg.Zone, roots, upstream, cfg.DecoyRate)
	if err != nil {
		return nil, err
	}
	core := &Core{cfg: cfg, client: c, upstream: upstream, zone: c.Zone()}
	for _, x := range cfg.BypassSuffixes {
		if n, err := dnsmsg.ParseName(x); err == nil {
			core.suffixes = append(core.suffixes, n)
		}
	}
	return core, nil
}

// Client returns the underlying ODNS client.
func (c *Core) Client() *client.Client { return c.client }

// Handle answers one DNS request. It never logs names.
func (c *Core) Handle(req []byte, udp bool) []byte {
	m, err := dnsmsg.Parse(req)
	if err != nil || m.Flags&dnsmsg.FlagQR != 0 {
		return nil
	}
	r := &dnsmsg.Msg{Header: dnsmsg.Header{ID: m.ID, Flags: dnsmsg.FlagQR | dnsmsg.FlagRA | m.Flags&dnsmsg.FlagRD}, Question: m.Question}
	if m.OPT() != nil {
		r.Additional = []dnsmsg.RR{dnsmsg.NewOPT(1232)}
	}
	if m.Opcode() != 0 || len(m.Question) != 1 || m.Question[0].Type == dnsmsg.TypeANY {
		r.SetRcode(dnsmsg.RcodeNotImp)
		return c.pack(r, m, udp)
	}
	q := m.Question[0]
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	paused := c.Paused != nil && c.Paused()
	var inner *dnsmsg.Msg
	if paused || bypassed(q.Name, c.zone, c.suffixes) {
		if c.cfg.BypassMode == "refuse" && !paused {
			r.SetRcode(dnsmsg.RcodeRefused)
			return c.pack(r, m, udp)
		}
		inner, err = c.plain(ctx, q)
	} else {
		inner, err = c.client.Lookup(ctx, q)
	}
	if err != nil {
		log.Printf("lookup failed: %v", err) // the error text holds no names
		r.SetRcode(dnsmsg.RcodeServFail)
		return c.pack(r, m, udp)
	}
	r.SetRcode(inner.Rcode())
	r.Flags |= inner.Flags & dnsmsg.FlagTC
	if m.Flags&dnsmsg.FlagAD != 0 {
		r.Flags |= inner.Flags & dnsmsg.FlagAD
	}
	r.Answer, r.Authority = inner.Answer, inner.Authority
	return c.pack(r, m, udp)
}

func (c *Core) plain(ctx context.Context, q dnsmsg.Question) (*dnsmsg.Msg, error) {
	up := c.upstream()
	if up == "" {
		return nil, errors.New("no upstream")
	}
	return dnsio.Exchange(ctx, up, &dnsmsg.Msg{Header: dnsmsg.Header{Flags: dnsmsg.FlagRD},
		Question: []dnsmsg.Question{q}, Additional: []dnsmsg.RR{dnsmsg.NewOPT(1232)}}, 3*time.Second)
}

func (c *Core) pack(r, req *dnsmsg.Msg, udp bool) []byte {
	b, err := r.Pack()
	if err != nil {
		return nil
	}
	if udp && len(b) > max(req.UDPSize(), c.MinUDP) {
		r.Answer, r.Authority = nil, nil
		r.Flags |= dnsmsg.FlagTC
		b, _ = r.Pack()
	}
	return b
}

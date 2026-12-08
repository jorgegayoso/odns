// Package client performs ODNS lookups through an ordinary recursive
// resolver: it fetches and verifies the server's keys, encrypts each lookup
// into one or two queries, and decrypts the answer.
package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jorgegayoso/odns/internal/dnsio"
	"github.com/jorgegayoso/odns/internal/dnsmsg"
	"github.com/jorgegayoso/odns/internal/keys"
	"github.com/jorgegayoso/odns/internal/proto"
)

// Client is safe for concurrent use.
type Client struct {
	layout    *proto.Layout
	roots     []ed25519.PublicKey
	upstream  func() string // current resolver, host:port
	decoyRate float64
	timeout   time.Duration

	mu          sync.Mutex
	configs     []keys.Config
	fetched     time.Time
	clockOffset time.Duration
}

// New creates a client for zone. upstream returns the resolver to use and
// may change over time (for example when the network changes).
func New(zone string, roots []ed25519.PublicKey, upstream func() string, decoyRate float64) (*Client, error) {
	l, err := proto.NewLayout(zone)
	if err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		return nil, errors.New("client: no pinned root keys")
	}
	return &Client{layout: l, roots: roots, upstream: upstream, decoyRate: decoyRate, timeout: 2 * time.Second}, nil
}

// Zone returns the ODNS zone.
func (c *Client) Zone() dnsmsg.Name { return c.layout.Zone }

func (c *Client) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.clockOffset)
}

func (c *Client) query(ctx context.Context, name dnsmsg.Name, qtype uint16) (*dnsmsg.Msg, error) {
	q := &dnsmsg.Msg{Header: dnsmsg.Header{Flags: dnsmsg.FlagRD},
		Question:   []dnsmsg.Question{{Name: name, Type: qtype, Class: dnsmsg.ClassINET}},
		Additional: []dnsmsg.RR{dnsmsg.NewOPT(1232)}}
	up := c.upstream()
	if up == "" {
		return nil, errors.New("client: no upstream resolver known")
	}
	return dnsio.Exchange(ctx, up, q, c.timeout)
}

// RefreshKeys fetches and verifies the key record.
func (c *Client) RefreshKeys(ctx context.Context) error {
	name := append(dnsmsg.Name{"_keys"}, c.layout.Zone...)
	resp, err := c.query(ctx, name, dnsmsg.TypeTXT)
	if err != nil {
		return fmt.Errorf("fetching keys: %w", err)
	}
	for _, rr := range resp.Answer {
		if rr.Type != dnsmsg.TypeTXT || !rr.Name.EqualFold(name) {
			continue
		}
		rec, err := dnsmsg.TXTJoin(rr.Data)
		if err != nil {
			continue
		}
		cfgs, err := keys.VerifyRecord(rec, c.roots, c.now())
		if err != nil {
			return err
		}
		c.mu.Lock()
		c.configs, c.fetched = cfgs, time.Now()
		c.mu.Unlock()
		return nil
	}
	return fmt.Errorf("no key record in answer (rcode %d)", resp.Rcode())
}

// currentKey returns the key to use, refreshing when needed.
func (c *Client) currentKey(ctx context.Context) (proto.ServerKey, error) {
	c.mu.Lock()
	cfgs, fetched := c.configs, c.fetched
	c.mu.Unlock()
	now := c.now()
	stale := len(cfgs) == 0 || time.Since(fetched) > time.Hour || now.After(cfgs[0].NotAfter)
	if stale {
		if err := c.RefreshKeys(ctx); err != nil && len(cfgs) == 0 {
			return proto.ServerKey{}, err
		}
		c.mu.Lock()
		cfgs = c.configs
		c.mu.Unlock()
	}
	for _, cfg := range cfgs {
		if !now.Before(cfg.NotBefore) && !now.After(cfg.NotAfter) {
			return cfg.ServerKey(), nil
		}
	}
	return proto.ServerKey{}, errors.New("client: no valid server key")
}

func (c *Client) decoy() bool {
	if c.decoyRate <= 0 {
		return false
	}
	var b [8]byte
	rand.Read(b[:])
	return float64(binary.BigEndian.Uint64(b[:])>>11)/float64(1<<53) < c.decoyRate
}

// sendOne sends one ODNS query, resending the same bytes once on timeout,
// and returns the TXT payload.
func (c *Client) sendOne(ctx context.Context, blob []byte) ([]byte, error) {
	name := c.layout.EncodeName(blob)
	var resp *dnsmsg.Msg
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		resp, err = c.query(ctx, name, dnsmsg.TypeTXT)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil, err
		}
	}
	if err != nil {
		return nil, err
	}
	for _, rr := range resp.Answer {
		if rr.Type == dnsmsg.TypeTXT && rr.Name.EqualFold(name) {
			return dnsmsg.TXTJoin(rr.Data)
		}
	}
	return nil, fmt.Errorf("no ODNS answer (rcode %d)", resp.Rcode())
}

var errRetry = errors.New("client: retry")

// Lookup resolves q through ODNS and returns the inner DNS message.
func (c *Client) Lookup(ctx context.Context, q dnsmsg.Question) (*dnsmsg.Msg, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		m, err := c.lookupOnce(ctx, q)
		if err == nil {
			return m, nil
		}
		lastErr = err
		if !errors.Is(err, errRetry) || ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (c *Client) lookupOnce(ctx context.Context, q dnsmsg.Question) (*dnsmsg.Msg, error) {
	key, err := c.currentKey(ctx)
	if err != nil {
		return nil, err
	}
	cl, err := c.layout.BuildLookup(key, q.Name, q.Type, c.now(), c.decoy())
	if err != nil {
		return nil, err
	}
	payloads := make([][]byte, len(cl.Queries))
	errs := make([]error, len(cl.Queries))
	var wg sync.WaitGroup
	for i, blob := range cl.Queries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payloads[i], errs[i] = c.sendOne(ctx, blob)
		}()
	}
	wg.Wait()

	last := len(cl.Queries) - 1 // the answer arrives on the last query
	if errs[last] != nil {
		return nil, fmt.Errorf("%w: %v", errRetry, errs[last])
	}
	resp, err := proto.OpenResponse(cl.Secrets.Response, cl.Secrets.Enc, payloads[last])
	var hint proto.ErrClearHint
	if errors.As(err, &hint) {
		switch hint.Code {
		case proto.HintUnknownKey:
			c.RefreshKeys(ctx)
			return nil, fmt.Errorf("%w: server does not know our key", errRetry)
		case proto.HintOrphan:
			return nil, fmt.Errorf("%w: first fragment lost", errRetry)
		}
		return nil, fmt.Errorf("server rejected query (hint %d)", hint.Code)
	}
	if err != nil {
		return nil, err
	}
	switch resp.Status {
	case proto.StatusAnswer:
	case proto.StatusStale:
		c.mu.Lock()
		c.clockOffset = time.Until(resp.ServerTime)
		c.mu.Unlock()
		return nil, fmt.Errorf("%w: clock corrected", errRetry)
	default:
		return nil, fmt.Errorf("server status %d", resp.Status)
	}
	m, err := dnsmsg.Parse(resp.Msg)
	if err != nil {
		return nil, err
	}
	if len(m.Question) != 1 || !m.Question[0].Name.EqualFold(q.Name) || m.Question[0].Type != q.Type {
		return nil, errors.New("client: answer is for a different question")
	}
	return m, nil
}

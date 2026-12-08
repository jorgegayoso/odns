// Package server implements the ODNS server: an authoritative-only DNS
// server for the ODNS zone that decrypts queries, resolves them through a
// local recursive resolver and returns encrypted, padded answers.
//
// The server never logs query names or source addresses.
package server

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jorgegayoso/odns/internal/dnsio"
	"github.com/jorgegayoso/odns/internal/dnsmsg"
	"github.com/jorgegayoso/odns/internal/proto"
)

// ResolveFunc sends a recursive query and returns the response.
type ResolveFunc func(ctx context.Context, q *dnsmsg.Msg) (*dnsmsg.Msg, error)

// Config configures a Server.
type Config struct {
	Zone      string                    // e.g. "odns.jorgegayoso.com"
	NS        string                    // nameserver host name, e.g. "ns-odns.jorgegayoso.com"
	Keys      map[byte]*ecdh.PrivateKey // HPKE private keys by key_id
	KeyRecord []byte                    // signed record served at _keys.<zone>
	Resolve   ResolveFunc               // recursive resolution (Unbound)
	Now       func() time.Time          // clock; nil means time.Now
}

// Server is safe for concurrent use.
type Server struct {
	cfg    Config
	layout *proto.Layout
	zone   dnsmsg.Name
	keysRR dnsmsg.Name
	soa    dnsmsg.RR
	ns     dnsmsg.RR
	now    func() time.Time

	keyState atomic.Pointer[keyState]

	mu      sync.Mutex
	flights map[[32]byte]*flight
	pairs   map[[8]byte]*pair
}

type keyState struct {
	keys   map[byte]*ecdh.PrivateKey
	record []byte
}

// SetKeys replaces the accepted private keys and the published key record.
// Safe to call while serving.
func (s *Server) SetKeys(keys map[byte]*ecdh.PrivateKey, record []byte) {
	s.keyState.Store(&keyState{keys: keys, record: record})
}

type flight struct {
	done    chan struct{}
	payload []byte
	expires time.Time
}

type pair struct {
	ready   chan struct{}
	first   *proto.First
	stale   bool
	expires time.Time
}

// KeyRecordTTL is how long resolvers may cache the key record. Key
// rotation publishes new keys well ahead of this.
const KeyRecordTTL = 3600

const (
	dupTTL       = 120 * time.Second
	maxFlights   = 50000
	pairWait     = 2500 * time.Millisecond
	pairTTL      = 5 * time.Second
	maxPairs     = 10000
	resolveLimit = 4 * time.Second
)

// New creates a server.
func New(cfg Config) (*Server, error) {
	l, err := proto.NewLayout(cfg.Zone)
	if err != nil {
		return nil, err
	}
	ns, err := dnsmsg.ParseName(cfg.NS)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, layout: l, zone: l.Zone, now: cfg.Now,
		flights: map[[32]byte]*flight{}, pairs: map[[8]byte]*pair{}}
	if s.now == nil {
		s.now = time.Now
	}
	s.SetKeys(cfg.Keys, cfg.KeyRecord)
	s.keysRR = append(dnsmsg.Name{"_keys"}, l.Zone...)
	rname := append(dnsmsg.Name{"hostmaster"}, l.Zone...)
	s.soa = dnsmsg.RR{Name: l.Zone, Type: dnsmsg.TypeSOA, Class: dnsmsg.ClassINET, TTL: 0,
		Data: dnsmsg.SOAData(ns, rname, 1, 3600, 600, 86400, 0)}
	s.ns = dnsmsg.RR{Name: l.Zone, Type: dnsmsg.TypeNS, Class: dnsmsg.ClassINET, TTL: 3600,
		Data: dnsmsg.NameData(ns)}
	return s, nil
}

// Janitor removes expired state until ctx ends.
func (s *Server) Janitor(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := s.now()
		s.mu.Lock()
		for k, f := range s.flights {
			if now.After(f.expires) {
				delete(s.flights, k)
			}
		}
		for k, p := range s.pairs {
			if now.After(p.expires) {
				delete(s.pairs, k)
			}
		}
		s.mu.Unlock()
	}
}

// Handle answers one DNS request (a dnsio.Handler).
func (s *Server) Handle(req []byte, udp bool, _ net.Addr) []byte {
	m, err := dnsmsg.Parse(req)
	if err != nil || m.Flags&dnsmsg.FlagQR != 0 {
		return nil
	}
	r := &dnsmsg.Msg{Header: dnsmsg.Header{ID: m.ID, Flags: dnsmsg.FlagQR | m.Flags&dnsmsg.FlagRD}, Question: m.Question}
	if m.OPT() != nil {
		r.Additional = []dnsmsg.RR{dnsmsg.NewOPT(1232)}
	}
	if m.Opcode() != 0 || len(m.Question) != 1 {
		r.SetRcode(dnsmsg.RcodeNotImp)
		return pack(r, m, udp)
	}
	q := m.Question[0]
	if q.Class != dnsmsg.ClassINET || !q.Name.HasSuffix(s.zone) {
		r.SetRcode(dnsmsg.RcodeRefused)
		return pack(r, m, udp)
	}
	r.Flags |= dnsmsg.FlagAA

	switch {
	case q.Name.EqualFold(s.zone):
		switch q.Type {
		case dnsmsg.TypeSOA:
			r.Answer = []dnsmsg.RR{s.soa}
		case dnsmsg.TypeNS:
			r.Answer = []dnsmsg.RR{s.ns}
		default:
			r.Authority = []dnsmsg.RR{s.soa}
		}
		return pack(r, m, udp)
	case q.Name.EqualFold(s.keysRR):
		if rec := s.keyState.Load().record; q.Type == dnsmsg.TypeTXT && len(rec) > 0 {
			r.Answer = []dnsmsg.RR{{Name: q.Name, Type: dnsmsg.TypeTXT, Class: dnsmsg.ClassINET, TTL: KeyRecordTTL,
				Data: dnsmsg.TXTData(rec)}}
		} else {
			r.Authority = []dnsmsg.RR{s.soa}
		}
		return pack(r, m, udp)
	}

	blob, ok := s.layout.DecodeName(q.Name)
	if !ok || q.Type != dnsmsg.TypeTXT {
		// Not an ODNS query (QNAME-minimisation step, probe): NOERROR, no
		// data. Never NXDOMAIN, which RFC 8020 resolvers would apply to the
		// whole subtree.
		r.Authority = []dnsmsg.RR{s.soa}
		return pack(r, m, udp)
	}
	payload := s.dedup(sha256.Sum256([]byte(q.Name.Lower())), func() []byte { return s.process(blob) })
	r.Answer = []dnsmsg.RR{{Name: q.Name, Type: dnsmsg.TypeTXT, Class: dnsmsg.ClassINET, TTL: 0,
		Data: dnsmsg.TXTData(payload)}}
	return pack(r, m, udp)
}

// pack encodes r, or a truncated empty reply if it exceeds the requester's
// UDP size.
func pack(r, req *dnsmsg.Msg, udp bool) []byte {
	b, err := r.Pack()
	if err != nil {
		return nil
	}
	if udp && len(b) > req.UDPSize() {
		r.Answer, r.Authority = nil, nil
		r.Flags |= dnsmsg.FlagTC
		b, _ = r.Pack()
	}
	return b
}

// dedup runs fn once per key within dupTTL; concurrent and repeated
// requests for the same query name get the same payload.
func (s *Server) dedup(key [32]byte, fn func() []byte) []byte {
	now := s.now()
	s.mu.Lock()
	if f, ok := s.flights[key]; ok && now.Before(f.expires) {
		s.mu.Unlock()
		select {
		case <-f.done:
			return f.payload
		case <-time.After(resolveLimit + pairWait + time.Second):
			return proto.ClearHint(proto.HintInvalid)
		}
	}
	f := &flight{done: make(chan struct{}), expires: now.Add(dupTTL)}
	if len(s.flights) < maxFlights {
		s.flights[key] = f
	}
	s.mu.Unlock()
	f.payload = fn()
	close(f.done)
	return f.payload
}

func (s *Server) getPair(id [8]byte) *pair {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pairs[id]
	if !ok {
		if len(s.pairs) >= maxPairs {
			return nil
		}
		p = &pair{ready: make(chan struct{}), expires: s.now().Add(pairTTL)}
		s.pairs[id] = p
	}
	return p
}

func (s *Server) seal(secret []byte, f *proto.First, status byte, msg []byte) []byte {
	b, err := proto.SealResponse(secret, f.Secrets.Enc, status, s.now(), msg)
	if err != nil {
		return proto.ClearHint(proto.HintInvalid)
	}
	return b
}

func (s *Server) process(blob []byte) []byte {
	switch proto.Kind(blob) {
	case proto.KindFirst:
		f, err := s.layout.OpenFirst(blob, s.keyState.Load().keys)
		if err == proto.ErrUnknownKey {
			return proto.ClearHint(proto.HintUnknownKey)
		}
		if err != nil {
			return proto.ClearHint(proto.HintInvalid)
		}
		d := s.now().Sub(f.Timestamp)
		stale := d > proto.TimestampWindow || d < -proto.TimestampWindow
		if f.Flags&proto.FlagPair != 0 {
			p := s.getPair(f.LookupID)
			if p == nil {
				return s.seal(f.Secrets.Ack, f, proto.StatusOverloaded, nil)
			}
			s.mu.Lock()
			if p.first == nil {
				p.first, p.stale = f, stale
				close(p.ready)
			}
			s.mu.Unlock()
			if stale {
				return s.seal(f.Secrets.Ack, f, proto.StatusStale, nil)
			}
			return s.seal(f.Secrets.Ack, f, proto.StatusAck, nil)
		}
		if stale {
			return s.seal(f.Secrets.Response, f, proto.StatusStale, nil)
		}
		name, err := f.Name(nil)
		if err != nil {
			return s.seal(f.Secrets.Response, f, proto.StatusMalformed, nil)
		}
		return s.seal(f.Secrets.Response, f, proto.StatusAnswer, s.resolve(name, f.QType))

	case proto.KindSecond:
		p := s.getPair(proto.SecondID(blob))
		if p == nil {
			return proto.ClearHint(proto.HintOrphan)
		}
		select {
		case <-p.ready:
		case <-time.After(pairWait):
			return proto.ClearHint(proto.HintOrphan)
		}
		f := p.first
		if p.stale {
			return s.seal(f.Secrets.Response, f, proto.StatusStale, nil)
		}
		second, err := s.layout.OpenSecond(blob, f.Secrets)
		if err != nil {
			return proto.ClearHint(proto.HintInvalid)
		}
		name, err := f.Name(second)
		if err != nil {
			return s.seal(f.Secrets.Response, f, proto.StatusMalformed, nil)
		}
		return s.seal(f.Secrets.Response, f, proto.StatusAnswer, s.resolve(name, f.QType))
	}
	return proto.ClearHint(proto.HintInvalid)
}

// resolve asks the recursive resolver and returns the trimmed inner message.
func (s *Server) resolve(name dnsmsg.Name, qtype uint16) []byte {
	q := dnsmsg.Question{Name: name, Type: qtype, Class: dnsmsg.ClassINET}
	inner := &dnsmsg.Msg{Header: dnsmsg.Header{Flags: dnsmsg.FlagQR | dnsmsg.FlagRD | dnsmsg.FlagRA}, Question: []dnsmsg.Question{q}}
	if qtype == dnsmsg.TypeANY {
		inner.SetRcode(dnsmsg.RcodeNotImp)
		return mustPack(inner)
	}
	ctx, cancel := context.WithTimeout(context.Background(), resolveLimit)
	defer cancel()
	up := &dnsmsg.Msg{Header: dnsmsg.Header{Flags: dnsmsg.FlagRD | dnsmsg.FlagAD},
		Question: []dnsmsg.Question{q}, Additional: []dnsmsg.RR{dnsmsg.NewOPT(1232)}}
	resp, err := s.cfg.Resolve(ctx, up)
	if err != nil {
		inner.SetRcode(dnsmsg.RcodeServFail)
		return mustPack(inner)
	}
	inner.Flags |= resp.Flags & dnsmsg.FlagAD
	inner.SetRcode(resp.Rcode())
	for _, rr := range resp.Answer {
		switch rr.Type {
		case dnsmsg.TypeRRSIG, dnsmsg.TypeNSEC, dnsmsg.TypeNSEC3, dnsmsg.TypeOPT:
			continue
		}
		inner.Answer = append(inner.Answer, rr)
	}
	if len(inner.Answer) == 0 {
		for _, rr := range resp.Authority {
			if rr.Type == dnsmsg.TypeSOA {
				inner.Authority = append(inner.Authority, rr)
			}
		}
	}
	b := mustPack(inner)
	for len(b) > proto.MaxMessage && len(inner.Answer) > 0 {
		inner.Answer = inner.Answer[:len(inner.Answer)-1]
		inner.Flags |= dnsmsg.FlagTC
		b = mustPack(inner)
	}
	return b
}

func mustPack(m *dnsmsg.Msg) []byte {
	b, err := m.Pack()
	if err != nil {
		m.Answer, m.Authority = nil, nil
		m.SetRcode(dnsmsg.RcodeServFail)
		b, _ = m.Pack()
	}
	return b
}

// UpstreamResolver returns a ResolveFunc that queries addr (Unbound).
func UpstreamResolver(addr string) ResolveFunc {
	return func(ctx context.Context, q *dnsmsg.Msg) (*dnsmsg.Msg, error) {
		return dnsio.Exchange(ctx, addr, q, resolveLimit)
	}
}

// ListenAndServe serves UDP and TCP on each address until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context, addrs []string) error {
	errc := make(chan error, 2*len(addrs))
	var closers []func() error
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		pc, err := net.ListenPacket("udp", a)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", a)
		if err != nil {
			pc.Close()
			return err
		}
		closers = append(closers, pc.Close, ln.Close)
		go func() { errc <- dnsio.ServeUDP(pc, s.Handle, 4096) }()
		go func() { errc <- dnsio.ServeTCP(ln, s.Handle, 512) }()
	}
	go s.Janitor(ctx)
	select {
	case <-ctx.Done():
	case err := <-errc:
		for _, c := range closers {
			c()
		}
		return err
	}
	for _, c := range closers {
		c()
	}
	return nil
}

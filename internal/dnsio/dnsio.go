// Package dnsio moves DNS messages over UDP and TCP: a client exchange with
// TCP fallback, and small UDP/TCP server loops.
package dnsio

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/jorgegayoso/odns/internal/dnsmsg"
)

// Exchange sends a query to addr (host:port) over UDP and retries over TCP
// if the answer is truncated. It sets a random ID and checks it.
func Exchange(ctx context.Context, addr string, q *dnsmsg.Msg, timeout time.Duration) (*dnsmsg.Msg, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	q.ID = binary.BigEndian.Uint16(idb[:])
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	resp, err := exchangeUDP(ctx, addr, wire, timeout)
	if err != nil {
		return nil, err
	}
	if resp.Flags&dnsmsg.FlagTC != 0 {
		resp, err = exchangeTCP(ctx, addr, wire, timeout)
		if err != nil {
			return nil, err
		}
	}
	if resp.ID != q.ID {
		return nil, errors.New("dnsio: ID mismatch")
	}
	return resp, nil
}

func exchangeUDP(ctx context.Context, addr string, wire []byte, timeout time.Duration) (*dnsmsg.Msg, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	id := binary.BigEndian.Uint16(wire)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n < 12 || binary.BigEndian.Uint16(buf) != id {
			continue // stray packet; keep waiting
		}
		return dnsmsg.Parse(buf[:n])
	}
}

func exchangeTCP(ctx context.Context, addr string, wire []byte, timeout time.Duration) (*dnsmsg.Msg, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if err := WriteTCP(c, wire); err != nil {
		return nil, err
	}
	b, err := ReadTCP(c)
	if err != nil {
		return nil, err
	}
	return dnsmsg.Parse(b)
}

// WriteTCP writes one length-prefixed message.
func WriteTCP(w io.Writer, msg []byte) error {
	b := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(b, uint16(len(msg)))
	copy(b[2:], msg)
	_, err := w.Write(b)
	return err
}

// ReadTCP reads one length-prefixed message.
func ReadTCP(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

// Handler answers one request. udp is true for UDP requests; src is the
// requester's address (handlers must not log it). A nil reply sends nothing.
type Handler func(req []byte, udp bool, src net.Addr) []byte

// ServeUDP answers UDP requests on pc until it is closed. Each request runs
// in its own goroutine, bounded by maxInFlight.
func ServeUDP(pc net.PacketConn, h Handler, maxInFlight int) error {
	sem := make(chan struct{}, maxInFlight)
	buf := make([]byte, 65535)
	for {
		n, src, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		req := append([]byte(nil), buf[:n]...)
		select {
		case sem <- struct{}{}:
		default:
			continue // overloaded: drop
		}
		go func() {
			defer func() { <-sem }()
			defer recoverQuietly()
			if resp := h(req, true, src); resp != nil {
				pc.WriteTo(resp, src)
			}
		}()
	}
}

// ServeTCP answers TCP requests on l until it is closed.
func ServeTCP(l net.Listener, h Handler, maxConns int) error {
	sem := make(chan struct{}, maxConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer c.Close()
			defer recoverQuietly()
			for {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				req, err := ReadTCP(c)
				if err != nil {
					return
				}
				resp := h(req, false, c.RemoteAddr())
				if resp == nil {
					return
				}
				if WriteTCP(c, resp) != nil {
					return
				}
			}
		}()
	}
}

// recoverQuietly stops a panic in one request from taking the process down,
// and logs no request content.
func recoverQuietly() {
	if r := recover(); r != nil {
		log.Printf("recovered from panic while handling a request")
	}
}

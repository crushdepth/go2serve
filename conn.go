// Copyright (c) 2025 Simon Wilkinson. All rights reserved.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ipCounter counts concurrent holders (connections or requests) per client
// IP, with IPv6 aggregated to /64 as for rate limiting. Peers in the
// trusted-proxy list are exempt, since every client behind a proxy shares its
// address.
type ipCounter struct {
	limit   int // 0 = no cap
	trusted []*net.IPNet

	mu     sync.Mutex
	counts map[string]int
}

func newIPCounter(limit int, trusted []*net.IPNet) *ipCounter {
	return &ipCounter{limit: limit, trusted: trusted, counts: make(map[string]int)}
}

// acquire takes a slot for the peer at addr ("host:port"). It returns the key
// to pass to release, or "" if the peer is not counted, and false if the peer
// is already at the cap.
func (c *ipCounter) acquire(addr string) (string, bool) {
	if c.limit <= 0 {
		return "", true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", true
	}
	// Drop an IPv6 zone ("fe80::1%eth0"): net.ParseIP rejects zoned
	// addresses, which would otherwise leave link-local peers uncounted.
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil || ipTrusted(ip, c.trusted) {
		return "", true
	}
	key := bucketKey(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counts[key] >= c.limit {
		return "", false
	}
	c.counts[key]++
	return key, true
}

// release frees a slot taken by acquire. An empty key is a no-op.
func (c *ipCounter) release(key string) {
	if key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counts[key] <= 1 {
		delete(c.counts, key)
	} else {
		c.counts[key]--
	}
}

// guardListener wraps a net.Listener with two per-connection protections:
//
//   - a cap on concurrent connections per client IP (see ipCounter).
//     Connections over the cap are closed immediately, before they reach the
//     server or take a slot in the global connection limit.
//   - a write-stall timeout: every write to the connection gets a fresh write
//     deadline, so each write (net/http writes at most 32 KB at a time, TLS
//     at most one 16 KB record) must complete within the stall period. A
//     large response is never cut off as long as the client keeps reading at
//     more than about 32 KB per stall period (~0.5 KB/s at the 60 s
//     default); a client that stops or nearly stops reading is dropped. This
//     is the slow-read guard when the absolute --write-timeout is disabled.
//     It does not cover HTTP/2 flow control; see streamStallGuard.
type guardListener struct {
	net.Listener
	conns *ipCounter
	stall time.Duration // 0 = no write-stall deadline
}

func newGuardListener(ln net.Listener, perIP int, stall time.Duration, trusted []*net.IPNet) *guardListener {
	return &guardListener{Listener: ln, conns: newIPCounter(perIP, trusted), stall: stall}
}

// Accept returns the next connection that is within its per-IP cap, closing
// any that are over it.
func (l *guardListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key, ok := l.conns.acquire(c.RemoteAddr().String())
		if !ok {
			c.Close()
			continue
		}
		return &guardedConn{Conn: c, l: l, key: key}, nil
	}
}

// guardedConn releases its per-IP slot on Close and applies the write-stall
// deadline before each write. It deliberately does not implement
// io.ReaderFrom, so net/http copies response bodies through Write in bounded
// chunks (each one getting a fresh deadline) rather than handing the whole
// body to a single long-running ReadFrom.
type guardedConn struct {
	net.Conn
	l    *guardListener
	key  string
	once sync.Once
}

func (c *guardedConn) Write(p []byte) (int, error) {
	if c.l.stall > 0 {
		if err := c.Conn.SetWriteDeadline(time.Now().Add(c.l.stall)); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(p)
}

func (c *guardedConn) Close() error {
	err := c.Conn.Close()
	if c.key != "" {
		c.once.Do(func() { c.l.conns.release(c.key) })
	}
	return err
}

// streamStallGuard applies the write-stall timeout to each HTTP/2 stream.
//
// guardedConn's per-write connection deadline is not enough on HTTP/2: a
// client can keep the TCP connection healthy while advertising a zero
// flow-control window for its streams, so the server never writes their DATA
// and each stream's handler blocks indefinitely, holding an open file. One
// connection carries up to 250 such streams. Here every response write on an
// HTTP/2 stream first sets a fresh per-stream write deadline; when it expires
// the stream is reset and the blocked write fails. HTTP/1 responses are
// already covered by guardedConn and pass through unchanged.
func streamStallGuard(next http.Handler, stall time.Duration) http.Handler {
	if stall <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			next.ServeHTTP(w, r)
			return
		}
		sw := &stallWriter{ResponseWriter: w, rc: http.NewResponseController(w), stall: stall}
		sw.extend() // also bounds responses that have headers but no body
		next.ServeHTTP(sw, r)
	})
}

// stallWriter refreshes the stream's write deadline before every write.
type stallWriter struct {
	http.ResponseWriter
	rc    *http.ResponseController
	stall time.Duration
}

func (w *stallWriter) extend() {
	// Ignoring the error is deliberate: it is only ErrNotSupported, for a
	// writer without deadlines, and then there is nothing more to enforce.
	_ = w.rc.SetWriteDeadline(time.Now().Add(w.stall))
}

func (w *stallWriter) Write(p []byte) (int, error) {
	w.extend()
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *stallWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// requestLimit caps the requests one client IP can have in progress at once,
// with the same keying and trusted-proxy exemption as the connection cap.
//
// On HTTP/1 a connection carries one request at a time, so the connection cap
// already bounds this. On HTTP/2 one connection carries many streams, and a
// client that grants them no flow-control window keeps each one's handler
// (and goroutine, and open file) busy until the write-stall deadline fires.
// That includes requests the rate limiter refuses, because a 429 has a body
// too. Without this cap one IP could hold --max-conns-per-ip × streams per
// connection handlers at once.
//
// An admitted HTTP/2 request holds its slot until its response body has been
// flushed, not merely until the handler returns. Requests over the cap get a
// 429 with no body: a header-only HTTP/2 response is not subject to flow
// control, so the refusal itself cannot block.
func requestLimit(next http.Handler, perIP int, trusted []*net.IPNet) http.Handler {
	if perIP <= 0 {
		return next
	}
	inflight := newIPCounter(perIP, trusted)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, ok := inflight.acquire(r.RemoteAddr)
		if !ok {
			w.Header()["Retry-After"] = hdrRetryAfter
			w.Header()["Content-Length"] = hdrZero
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		defer inflight.release(key)
		if r.ProtoMajor != 2 {
			next.ServeHTTP(w, r)
			return
		}
		// On HTTP/2 the handler returning does not mean the response is
		// sent: a small body (a 404, the rate limiter's 429) sits in the
		// stream's buffer, and net/http flushes it after the handler returns,
		// waiting on flow control in the same goroutine. Flush here instead,
		// while the slot is still held, so that wait is counted. The
		// write-stall (or write-timeout) deadline bounds it.
		bw := &bodyWriter{ResponseWriter: w}
		next.ServeHTTP(bw, r)
		if bw.wrote {
			_ = http.NewResponseController(w).Flush()
		}
	})
}

// bodyWriter records whether any response body was written.
type bodyWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *bodyWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		w.wrote = true
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *bodyWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

var (
	hdrRetryAfter = []string{"1"}
	hdrZero       = []string{"0"}
)

// handshakeLogFilter is the http.Server ErrorLog writer. Every failed TLS
// handshake (scanners, junk connections) would otherwise produce a log line,
// letting anyone flood the logs. It passes at most one handshake-error line
// per interval, annotated with how many were suppressed since the last one,
// and passes every other server error through unchanged.
type handshakeLogFilter struct {
	out      io.Writer
	interval time.Duration

	mu         sync.Mutex
	last       time.Time
	suppressed int
}

var handshakeErrMarker = []byte("TLS handshake error")

func (f *handshakeLogFilter) Write(p []byte) (int, error) {
	if !bytes.Contains(p, handshakeErrMarker) {
		return f.out.Write(p)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if !f.last.IsZero() && now.Sub(f.last) < f.interval {
		f.suppressed++
		return len(p), nil
	}
	f.last = now
	line := p
	if f.suppressed > 0 {
		trimmed := bytes.TrimRight(p, "\n")
		line = make([]byte, 0, len(trimmed)+40)
		line = append(line, trimmed...)
		line = append(line, " (+"+strconv.Itoa(f.suppressed)+" similar suppressed)\n"...)
		f.suppressed = 0
	}
	if _, err := f.out.Write(line); err != nil {
		return 0, err
	}
	return len(p), nil
}

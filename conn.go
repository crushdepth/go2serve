// Copyright (c) 2025 Simon Wilkinson. All rights reserved.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// guardListener wraps a net.Listener with two per-connection protections:
//
//   - a cap on concurrent connections per client IP (IPv6 aggregated to /64,
//     as for rate limiting). Connections over the cap are closed immediately,
//     before they reach the server or take a slot in the global connection
//     limit. Peers in the trusted-proxy list are exempt, since every client
//     behind a proxy shares its address.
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
	perIP   int           // 0 = no per-IP cap
	stall   time.Duration // 0 = no write-stall deadline
	trusted []*net.IPNet

	mu     sync.Mutex
	counts map[string]int
}

func newGuardListener(ln net.Listener, perIP int, stall time.Duration, trusted []*net.IPNet) *guardListener {
	return &guardListener{
		Listener: ln,
		perIP:    perIP,
		stall:    stall,
		trusted:  trusted,
		counts:   make(map[string]int),
	}
}

// Accept returns the next connection that is within its per-IP cap, closing
// any that are over it.
func (l *guardListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key, ok := l.admit(c.RemoteAddr())
		if !ok {
			c.Close()
			continue
		}
		return &guardedConn{Conn: c, l: l, key: key}, nil
	}
}

// admit decides whether a connection from addr may proceed. It returns the
// per-IP key to release on close, or "" if the connection is not counted.
func (l *guardListener) admit(addr net.Addr) (string, bool) {
	if l.perIP <= 0 {
		return "", true
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", true
	}
	ip := net.ParseIP(host)
	if ip == nil || ipTrusted(ip, l.trusted) {
		return "", true
	}
	key := bucketKey(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts[key] >= l.perIP {
		return "", false
	}
	l.counts[key]++
	return key, true
}

func (l *guardListener) release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts[key] <= 1 {
		delete(l.counts, key)
	} else {
		l.counts[key]--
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
		c.once.Do(func() { c.l.release(c.key) })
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

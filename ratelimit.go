// Copyright (c) 2025 Simon Wilkinson. All rights reserved.
// SPDX-License-Identifier: MIT

package main

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ipEntry tracks the token bucket state for a single client IP address.
type ipEntry struct {
	mu       sync.Mutex
	tokens   float64
	lastSeen time.Time
}

// rateLimiter implements a per-IP token bucket rate limiter. Each IP address
// gets its own bucket that refills at rate tokens per second up to a maximum of
// burst tokens. When trustedProxies is configured, requests from those IPs are
// rate-limited by the client IP in X-Forwarded-For instead of RemoteAddr.
// A background goroutine periodically evicts stale entries to bound memory usage.
type rateLimiter struct {
	rate           float64
	burst          float64
	trustedProxies []*net.IPNet
	ips            sync.Map
	done           chan struct{}
}

// newRateLimiter creates a rateLimiter that allows rate requests per second
// per IP with an initial and maximum capacity of burst. It starts a background
// cleanup goroutine that must be stopped by calling stop.
func newRateLimiter(rate float64, burst int, trustedProxies []*net.IPNet) *rateLimiter {
	rl := &rateLimiter{
		rate:           rate,
		burst:          float64(burst),
		trustedProxies: trustedProxies,
		done:           make(chan struct{}),
	}
	go rl.cleanup()
	return rl
}

// stop terminates the background cleanup goroutine.
func (rl *rateLimiter) stop() {
	close(rl.done)
}

// allow reports whether a request from ip is permitted under the rate limit.
// It refills the token bucket based on elapsed time since the last request,
// then consumes one token. Returns false when no tokens are available.
func (rl *rateLimiter) allow(ip string) bool {
	val, ok := rl.ips.Load(ip)
	if !ok {
		val, _ = rl.ips.LoadOrStore(ip, &ipEntry{tokens: rl.burst})
	}
	entry := val.(*ipEntry)

	entry.mu.Lock()
	defer entry.mu.Unlock()

	now := time.Now()
	if !entry.lastSeen.IsZero() {
		entry.tokens += now.Sub(entry.lastSeen).Seconds() * rl.rate
		if entry.tokens > rl.burst {
			entry.tokens = rl.burst
		}
	}
	entry.lastSeen = now

	if entry.tokens < 1 {
		return false
	}
	entry.tokens--
	return true
}

// clientIP extracts the client IP for rate limiting. If the direct peer is a
// trusted proxy, the X-Forwarded-For chain is walked right-to-left, skipping
// trusted proxy IPs, to find the first non-trusted client IP.
//
// Only entries to the *left* of the trusted hops are attacker-controlled, so
// the walk must never continue past an entry it cannot interpret: skipping a
// proxy-written "ip:port" or "unknown" would land on a value the client wrote.
// Entries of the form "ip", "ip:port" and "[v6]:port" are accepted; on
// anything else (or an empty entry) the walk stops and the direct peer's
// address is used, so all such requests share the proxy's bucket.
func (rl *rateLimiter) clientIP(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip == "" {
		ip = r.RemoteAddr
	}
	if len(rl.trustedProxies) == 0 {
		return ip
	}
	if !rl.isTrusted(net.ParseIP(ip)) {
		return ip
	}
	xff := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if xff == "" {
		return ip
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		addr, ok := parseForwardedAddr(strings.TrimSpace(parts[i]))
		if !ok {
			return ip
		}
		if !rl.isTrusted(net.IP(addr.AsSlice())) {
			return addr.String()
		}
	}
	return ip
}

// parseForwardedAddr parses one X-Forwarded-For entry: a bare IP, "ip:port"
// or "[v6]:port". IPv4-mapped IPv6 addresses are unmapped so that they share
// the IPv4 bucket and match IPv4 trusted ranges.
func parseForwardedAddr(s string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.WithZone("").Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().WithZone("").Unmap(), true
	}
	return netip.Addr{}, false
}

// bucketKey normalises a client IP into the key used for its rate-limit bucket.
// IPv6 addresses are aggregated to their /64 prefix: a single client is
// routinely assigned a whole /64 (or larger), so keying on the full /128 would
// let one client mint unlimited buckets — exhausting memory between cleanup
// passes and rotating addresses to evade the per-IP limit. IPv4 addresses are
// keyed in full (/32). Unparseable input is returned unchanged.
func bucketKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String()
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String()
}

func (rl *rateLimiter) isTrusted(ip net.IP) bool {
	return ipTrusted(ip, rl.trustedProxies)
}

// ipTrusted reports whether ip falls inside any of the trusted ranges.
func ipTrusted(ip net.IP, trusted []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, cidr := range trusted {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// wrap returns an http.Handler middleware that extracts the client IP and
// rejects requests that exceed the rate limit with 429 Too Many Requests.
func (rl *rateLimiter) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rl.allow(bucketKey(rl.clientIP(r))) {
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// staleAfter is how long an entry must be idle before cleanup evicts it: twice
// the time an empty bucket takes to refill, so an evicted client would have
// had a full bucket anyway. Computed in floating point (truncating burst/rate
// to whole seconds first made it 0 whenever burst < rate, so every entry,
// even a drained one, was evicted on every pass), floored at one second and
// capped at 24 hours to avoid overflow for tiny rates.
func (rl *rateLimiter) staleAfter() time.Duration {
	d := 2 * rl.burst / rl.rate * float64(time.Second)
	switch {
	case d < float64(time.Second):
		return time.Second
	case d > float64(24*time.Hour):
		return 24 * time.Hour
	}
	return time.Duration(d)
}

// cleanup runs in its own goroutine and evicts IP entries that have been idle
// long enough to have fully refilled their token bucket. It runs every 60
// seconds and exits when the done channel is closed.
//
// A request that Loaded an entry just before cleanup Deletes it updates an
// orphaned entry, and that client's next request starts a fresh bucket. The
// window is tiny and the gain at most one extra burst per client per pass, so
// it is accepted rather than paying for a global lock on every request.
func (rl *rateLimiter) cleanup() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-rl.done:
			return
		case <-ticker.C:
			stale := time.Now().Add(-rl.staleAfter())
			rl.ips.Range(func(key, val any) bool {
				entry := val.(*ipEntry)
				entry.mu.Lock()
				if entry.lastSeen.Before(stale) {
					rl.ips.Delete(key)
				}
				entry.mu.Unlock()
				return true
			})
		}
	}
}

// Copyright (c) 2025 Simon Wilkinson. All rights reserved.
// SPDX-License-Identifier: MIT

package main

// Regression tests for the security hardening in v1.2.1.

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// With --no-listing, a directory whose index.html exists but cannot be
// served must never produce a listing.
func TestNoListingFailsClosed(t *testing.T) {
	root := setupRoot(t)
	for _, d := range []string{"a", "b", "c", "d", "e"} {
		writeFile(t, root, d+"/marker.txt", "m")
	}
	// a: index.html is a directory.
	writeFile(t, root, "a/index.html/inner.txt", "x")
	// b: index.html is a symlink to a dotfile.
	if err := os.Symlink(filepath.Join(root, ".env"), filepath.Join(root, "b", "index.html")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	// c: index.html is unreadable (has no effect when running as root).
	idx := writeFile(t, root, "c/index.html", "c-index")
	if err := os.Chmod(idx, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(idx, 0o644) })
	// d: no index.html. e: a normal index.html.
	writeFile(t, root, "e/index.html", "e-index")

	h := newTestHandler(t, root, false)
	for _, d := range []string{"a", "b", "c", "d"} {
		code, body := doGet(t, h, "/"+d+"/")
		if strings.Contains(body, "marker.txt") {
			t.Errorf("GET /%s/: listing produced with --no-listing (code %d)", d, code)
		}
		if d != "c" || os.Getuid() != 0 {
			if code != http.StatusForbidden {
				t.Errorf("GET /%s/: got %d, want 403", d, code)
			}
		}
	}
	if code, body := doGet(t, h, "/e/"); code != http.StatusOK || body != "e-index" {
		t.Errorf("GET /e/: got %d %q, want 200 with index", code, body)
	}
	if code, body := doGet(t, h, "/"); code != http.StatusOK || !strings.Contains(body, "home") {
		t.Errorf("GET /: got %d, want 200 with index", code)
	}
}

// Backstop: even when Open lets a directory through, reading it with
// listings disabled fails rather than returning entries.
func TestNoListingDirectoryReadFails(t *testing.T) {
	root := setupRoot(t)
	sfs, err := newSafeFS(root, false)
	if err != nil {
		t.Fatal(err)
	}
	f, err := sfs.Open("/") // root has a servable index.html, so Open succeeds
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Readdir(-1); !errors.Is(err, errListingDisabled) {
		t.Errorf("Readdir: got %v, want errListingDisabled", err)
	}
	if _, err := f.(listingFile).ReadDir(-1); !errors.Is(err, errListingDisabled) {
		t.Errorf("ReadDir: got %v, want errListingDisabled", err)
	}
}

// A FIFO in the docroot must be refused, not hang the handler.
func TestFifoRefused(t *testing.T) {
	root := setupRoot(t)
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o644); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	h := newTestHandler(t, root, true)
	done := make(chan int, 1)
	go func() {
		code, _ := doGet(t, h, "/pipe")
		done <- code
	}()
	select {
	case code := <-done:
		if code != http.StatusNotFound {
			t.Errorf("GET /pipe: got %d, want 404", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("GET /pipe hung: FIFO was opened")
	}
}

// Escapes, missing paths and malformed paths all look the same.
func TestUniformNotFound(t *testing.T) {
	root := setupRoot(t)
	outside := t.TempDir()
	writeFile(t, outside, "secret.txt", "s")
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	h := newTestHandler(t, root, true)
	for _, p := range []string{
		"/escape/secret.txt",           // exists outside the root
		"/escape/nonexistent",          // does not exist outside the root
		"/escape/",                     // the escaping directory itself
		"/public.txt/x",                // ENOTDIR
		"/" + strings.Repeat("a", 300), // ENAMETOOLONG
		"/nonexistent",
	} {
		if code, body := doGet(t, h, p); code != http.StatusNotFound || strings.Contains(body, "s\n") {
			t.Errorf("GET %s: got %d, want 404", p, code)
		}
	}
}

// .well-known is exempt only at the top level; editor backups hidden.
func TestHiddenFilePolicyEdges(t *testing.T) {
	root := setupRoot(t)
	writeFile(t, root, "sub/.well-known/x.txt", "x")
	writeFile(t, root, "sub/notes.txt~", "backup")
	writeFile(t, root, "sub/#draft#", "autosave")
	h := newTestHandler(t, root, true)
	for _, p := range []string{"/sub/.well-known/x.txt", "/sub/notes.txt~", "/sub/%23draft%23"} {
		if code, _ := doGet(t, h, p); code != http.StatusNotFound {
			t.Errorf("GET %s: got %d, want 404", p, code)
		}
	}
	_, body := doGet(t, h, "/sub/")
	for _, name := range []string{".well-known", "notes.txt~", "draft"} {
		if strings.Contains(body, name) {
			t.Errorf("listing of /sub/ exposes %q", name)
		}
	}
	cases := map[string]bool{
		"/.well-known/x":     false,
		"/sub/.well-known/x": true,
		"/a~":                true,
		"/#a#":               true,
		"/#":                 false,
		"/a#b":               false,
	}
	for name, want := range cases {
		if got := isHidden(name); got != want {
			t.Errorf("isHidden(%q) = %v, want %v", name, got, want)
		}
	}
}

// Only GET and HEAD.
func TestMethodsRestricted(t *testing.T) {
	h := newTestHandler(t, setupRoot(t), true)
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodTrace, http.MethodOptions} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "/public.txt", nil))
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: got %d Allow=%q, want 405 with Allow", m, rec.Code, rec.Header().Get("Allow"))
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/public.txt", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("HEAD: got %d, want 200", rec.Code)
	}
}

// Security headers are present on rate-limited (429) responses.
func TestSecurityHeadersOn429(t *testing.T) {
	rl := newRateLimiter(0.001, 1, nil)
	defer rl.stop()
	h := securityHeaders(rl.wrap(newTestHandler(t, setupRoot(t), true)), "max-age=60", "default-src 'none'")
	var rec *httptest.ResponseRecorder
	for i := 0; i < 2; i++ {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/public.txt", nil))
	}
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second request: got %d, want 429", rec.Code)
	}
	for _, k := range []string{"X-Frame-Options", "Referrer-Policy", "Strict-Transport-Security", "Content-Security-Policy"} {
		if rec.Header().Get(k) == "" {
			t.Errorf("429 response missing %s", k)
		}
	}
}

// Optional Host allow-list.
func TestHostAllowList(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	h := hostAllowList(ok, splitHosts("localhost, files.lan."))
	for host, want := range map[string]int{
		"localhost":        http.StatusOK,
		"localhost:8080":   http.StatusOK,
		"FILES.LAN":        http.StatusOK,
		"files.lan.:80":    http.StatusOK,
		"attacker.example": http.StatusMisdirectedRequest,
		"127.0.0.1":        http.StatusMisdirectedRequest,
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("Host %q: got %d, want %d", host, rec.Code, want)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "anything.example"
	rec := httptest.NewRecorder()
	hostAllowList(ok, nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("empty allow-list must accept any Host, got %d", rec.Code)
	}
}

// The redirect target comes from configuration, not the client.
func TestRedirectUsesConfiguredHost(t *testing.T) {
	h := redirectHandler("example.com")
	for host, want := range map[string]string{
		"example.com":    "https://example.com/a?b=c",
		"example.com:80": "https://example.com/a?b=c",
		"EXAMPLE.COM.":   "https://example.com/a?b=c",
	} {
		req := httptest.NewRequest(http.MethodGet, "/a?b=c", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != want {
			t.Errorf("Host %q: got %d %q, want 301 %q", host, rec.Code, rec.Header().Get("Location"), want)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "evil.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("foreign Host: got %d, want 400", rec.Code)
	}

	// IPv6 literal: matched without brackets, redirected with them.
	req = httptest.NewRequest(http.MethodGet, "/a", nil)
	req.Host = "[2001:db8::1]:80"
	rec = httptest.NewRecorder()
	redirectHandler("2001:db8::1").ServeHTTP(rec, req)
	if want := "https://[2001:db8::1]/a"; rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != want {
		t.Errorf("IPv6: got %d %q, want 301 %q", rec.Code, rec.Header().Get("Location"), want)
	}
}

// The client controls only the path and query of the redirect target. An
// opaque request-target ("http:@evil.com/x"), which net/http accepts, must not
// be able to extend the authority.
func TestRedirectRejectsOpaqueTarget(t *testing.T) {
	srv := httptest.NewServer(redirectHandler("example.com"))
	defer srv.Close()
	for target, want := range map[string]string{
		"http:@evil.com/x":       "",
		"http:evil.com":          "",
		"https:%2f%2fevil.com":   "",
		"/a?b=c":                 "https://example.com/a?b=c",
		"//evil.com/x":           "https://example.com//evil.com/x",
		"http://example.com":     "https://example.com/",
		"http://example.com/p?q": "https://example.com/p?q",
	} {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", target)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		c.Close()
		if err != nil {
			t.Fatalf("%q: %v", target, err)
		}
		loc := resp.Header.Get("Location")
		switch {
		case want == "" && resp.StatusCode != http.StatusBadRequest:
			t.Errorf("%q: got %d Location %q, want 400", target, resp.StatusCode, loc)
		case want != "" && (resp.StatusCode != http.StatusMovedPermanently || loc != want):
			t.Errorf("%q: got %d Location %q, want 301 %q", target, resp.StatusCode, loc, want)
		}
	}
}

// Key, certificate and ACME cache must live outside the docroot.
func TestSecretsOutsideRoot(t *testing.T) {
	root := t.TempDir()
	root, _ = filepath.EvalSymlinks(root)
	outside := t.TempDir()
	link := filepath.Join(outside, "into-root")
	if err := os.Symlink(root, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	for p, want := range map[string]bool{
		root:                                  true,
		filepath.Join(root, "certs"):          true, // does not exist yet
		filepath.Join(root, "a", "b", "c"):    true,
		filepath.Join(link, "key.pem"):        true, // via symlink
		filepath.Join(outside, "certs"):       false,
		filepath.Join(root+"-sibling", "key"): false,
	} {
		got, err := insideRoot(root, p)
		if err != nil {
			t.Fatalf("insideRoot(%q): %v", p, err)
		}
		if got != want {
			t.Errorf("insideRoot(%q) = %v, want %v", p, got, want)
		}
	}
	cfg := config{root: root, cert: filepath.Join(outside, "c.pem"), key: filepath.Join(root, "key.pem"), host: "x"}
	if err := checkSecretsOutsideRoot(cfg); err == nil || !strings.Contains(err.Error(), "--key") {
		t.Errorf("key inside root: got %v, want --key error", err)
	}
	cfg = config{root: root, domain: "example.com", cacheDir: filepath.Join(root, "certs")}
	if err := checkSecretsOutsideRoot(cfg); err == nil {
		t.Error("cache dir inside root: want error")
	}
}

// Manual TLS loads and validates the certificate at startup.
func TestManualTLSFailsFast(t *testing.T) {
	dir := t.TempDir()
	if _, err := manualTLSConfig(filepath.Join(dir, "missing.pem"), filepath.Join(dir, "missing.key")); err == nil {
		t.Error("missing cert/key: want error at startup")
	}
	certPath, keyPath := writeSelfSigned(t, dir)
	cfg, err := manualTLSConfig(certPath, keyPath)
	if err != nil {
		t.Fatalf("valid cert: %v", err)
	}
	if cfg.MinVersion != 0x0303 {
		t.Errorf("MinVersion = %#x, want TLS 1.2", cfg.MinVersion)
	}
}

func writeSelfSigned(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certPath, keyPath
}

// Values that would silently disable a protection are refused.
func TestValidateFlags(t *testing.T) {
	base := config{root: "/srv", timeout: 30 * time.Second, rateLimit: 100, rateBurst: 200, maxConns: 10, maxConnsPerIP: 10, writeStall: time.Minute}
	if err := validateFlags(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := map[string]func(*config){
		"rate NaN":            func(c *config) { c.rateLimit = math.NaN() },
		"rate +Inf":           func(c *config) { c.rateLimit = math.Inf(1) },
		"rate -Inf":           func(c *config) { c.rateLimit = math.Inf(-1) },
		"timeout 0":           func(c *config) { c.timeout = 0 },
		"timeout negative":    func(c *config) { c.timeout = -5 * time.Second },
		"write-timeout neg":   func(c *config) { c.writeTimeout = -time.Second },
		"write-stall neg":     func(c *config) { c.writeStall = -time.Second },
		"max-conns neg":       func(c *config) { c.maxConns = -1 },
		"max-conns-per-ip":    func(c *config) { c.maxConnsPerIP = -1 },
		"hsts negative":       func(c *config) { c.hstsMaxAge = -1 },
		"no root":             func(c *config) { c.root = "" },
		"manual without host": func(c *config) { c.cert, c.key = "c", "k" },
		"host with port":      func(c *config) { c.cert, c.key, c.host = "c", "k", "example.com:8443" },
		"host with scheme":    func(c *config) { c.cert, c.key, c.host = "c", "k", "https://example.com" },
		"host trailing dot":   func(c *config) { c.cert, c.key, c.host = "c", "k", "example.com." },
		"host with path":      func(c *config) { c.cert, c.key, c.host = "c", "k", "example.com/x" },
		"host bracketed v6":   func(c *config) { c.cert, c.key, c.host = "c", "k", "[2001:db8::1]" },
		"domain with port":    func(c *config) { c.domain = "example.com:443" },
	}
	for _, h := range []string{"example.com", "EXAMPLE.com", "192.0.2.1", "2001:db8::1"} {
		c := base
		c.cert, c.key, c.host = "c", "k", h
		if err := validateFlags(c); err != nil {
			t.Errorf("--host %q rejected: %v", h, err)
		}
	}
	for name, mutate := range bad {
		c := base
		mutate(&c)
		if err := validateFlags(c); err == nil {
			t.Errorf("%s: accepted, want error", name)
		}
	}
}

// --root / is refused before anything listens.
func TestRunRefusesFilesystemRoot(t *testing.T) {
	err := run(config{root: "/", timeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "filesystem root") {
		t.Errorf("run(--root /): got %v, want refusal", err)
	}
}

// Flags with no effect are reported; broad proxy ranges are reported.
func TestWarnings(t *testing.T) {
	cfg := config{set: map[string]bool{"hsts-max-age": true, "cache-dir": true}, rateLimit: 100}
	got := strings.Join(ignoredFlags(cfg), "\n")
	if !strings.Contains(got, "--hsts-max-age") || !strings.Contains(got, "--cache-dir") {
		t.Errorf("ignoredFlags = %q, want hsts-max-age and cache-dir", got)
	}
	_, warns, err := parseTrustedProxies("172.17.0.0/16, 10.0.0.5, 2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 2 {
		t.Errorf("broad-range warnings = %d (%q), want 2", len(warns), warns)
	}
	if _, _, err := parseTrustedProxies("not-an-ip"); err == nil {
		t.Error("invalid proxy entry accepted")
	}
}

// X-Forwarded-For entries that are not bare IPs must not let the walk
// reach attacker-written values.
func TestClientIPForwardedForms(t *testing.T) {
	_, trusted, _ := net.ParseCIDR("10.0.0.1/32")
	rl := &rateLimiter{trustedProxies: []*net.IPNet{trusted}}
	cases := []struct{ peer, xff, want string }{
		{"10.0.0.1:1", "6.6.6.6, 203.0.113.7", "203.0.113.7"},
		{"10.0.0.1:1", "6.6.6.6, 203.0.113.7:51234", "203.0.113.7"},
		{"10.0.0.1:1", "6.6.6.6, [2001:db8::1]:443", "2001:db8::1"},
		{"10.0.0.1:1", "6.6.6.6, ::ffff:203.0.113.7", "203.0.113.7"},
		{"10.0.0.1:1", "6.6.6.6, unknown", "10.0.0.1"},
		{"10.0.0.1:1", "6.6.6.6, 203.0.113.7,", "10.0.0.1"},
		{"10.0.0.1:1", "6.6.6.6, 203.0.113.7, 10.0.0.1", "203.0.113.7"},
		{"198.51.100.1:1", "6.6.6.6", "198.51.100.1"},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = c.peer
		req.Header.Set("X-Forwarded-For", c.xff)
		if got := rl.clientIP(req); got != c.want {
			t.Errorf("peer %s XFF %q: got %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
}

// Rotating a spoofed entry no longer mints buckets or bypasses limits.
func TestRateLimitNotBypassedViaPortForm(t *testing.T) {
	_, trusted, _ := net.ParseCIDR("10.0.0.1/32")
	rl := newRateLimiter(0.001, 1, []*net.IPNet{trusted})
	defer rl.stop()
	h := rl.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	allowed := 0
	for i := 0; i < 100; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.1:1"
		req.Header.Set("X-Forwarded-For", "6.6.6."+strconv.Itoa(i)+", 203.0.113.7:51234")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK {
			allowed++
		}
	}
	if allowed != 1 {
		t.Errorf("allowed %d of 100 with rotating spoofed entries, want 1", allowed)
	}
}

// The eviction window is computed without truncation.
func TestStaleAfter(t *testing.T) {
	for _, c := range []struct {
		rate, burst float64
		want        time.Duration
	}{
		{1000, 100, time.Second},    // 0.2 s, floored (was 0)
		{1, 10, 20 * time.Second},   // 2 × 10 / 1
		{4, 10, 5 * time.Second},    // 2 × 2.5 (was 4 s)
		{1e-9, 1e9, 24 * time.Hour}, // capped
	} {
		rl := &rateLimiter{rate: c.rate, burst: c.burst}
		if got := rl.staleAfter(); got != c.want {
			t.Errorf("rate %v burst %v: staleAfter = %v, want %v", c.rate, c.burst, got, c.want)
		}
	}
}

// Per-IP connection cap.
func TestPerIPConnectionCap(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := newGuardListener(ln, 2, 0, nil)
	defer g.Close()
	go func() {
		for {
			c, err := g.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); c.Close() }() // hold until the client closes
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	open := func(c net.Conn) bool { // true if the server has not closed c
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		var ne net.Error
		return errors.As(err, &ne) && ne.Timeout()
	}
	c1, c2, c3 := dial(), dial(), dial()
	if !open(c1) || !open(c2) {
		t.Fatal("first two connections should stay open")
	}
	if open(c3) {
		t.Fatal("third connection from the same IP should be closed")
	}
	c1.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c4 := dial()
		if open(c4) {
			c4.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slot not released after a connection closed")
		}
	}
	c2.Close()
	c3.Close()
}

// Trusted proxies are exempt from the per-IP cap.
func TestPerIPCapExemptsTrustedProxies(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, lo, _ := net.ParseCIDR("127.0.0.1/32")
	g := newGuardListener(ln, 1, 0, []*net.IPNet{lo})
	defer g.Close()
	accepted := make(chan net.Conn, 3)
	go func() {
		for {
			c, err := g.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	for i := 0; i < 3; i++ {
		select {
		case c := <-accepted:
			defer c.Close()
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d of 3 trusted-proxy connections accepted", i)
		}
	}
}

// A client that stops reading is dropped after the stall timeout.
func TestWriteStallTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := newGuardListener(ln, 0, 300*time.Millisecond, nil)
	defer g.Close()
	result := make(chan error, 1)
	go func() {
		c, err := g.Accept()
		if err != nil {
			result <- err
			return
		}
		defer c.Close()
		buf := make([]byte, 64<<10)
		for {
			if _, err := c.Write(buf); err != nil {
				result <- err
				return
			}
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close() // never reads
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("write error = %v, want deadline exceeded", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server write to a non-reading client never timed out")
	}
}

// TLS handshake errors are throttled; other server errors pass through.
func TestHandshakeLogFilter(t *testing.T) {
	var out bytes.Buffer
	f := &handshakeLogFilter{out: &out, interval: time.Hour}
	for i := 0; i < 3; i++ {
		f.Write([]byte("2026/01/01 00:00:00 http: TLS handshake error from 1.2.3.4:5: EOF\n"))
	}
	f.Write([]byte("2026/01/01 00:00:00 http: Accept error: boom\n"))
	if n := strings.Count(out.String(), "TLS handshake error"); n != 1 {
		t.Errorf("handshake lines logged = %d, want 1", n)
	}
	if !strings.Contains(out.String(), "Accept error") {
		t.Error("non-handshake error was suppressed")
	}
	f.last = time.Now().Add(-2 * time.Hour)
	f.Write([]byte("2026/01/01 01:00:00 http: TLS handshake error from 1.2.3.4:6: EOF\n"))
	if !strings.Contains(out.String(), "(+2 similar suppressed)") {
		t.Errorf("suppressed count missing: %q", out.String())
	}
}

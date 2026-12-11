// Copyright (c) 2025 Simon Wilkinson. All rights reserved.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/netutil"
)

// version is the current release. It can be overridden at build time:
//
//	go build -ldflags "-X main.version=vX.Y.Z" .
//
// Stamping a different version changes the binary, so its hash will not match
// a reproducible build of the release (see SECURITY.md).
var version = "v1.2.0"

// maxHeaderBytes caps request headers. A static file server needs a few KB;
// the net/http default of 1 MiB per connection is parsed and held before any
// handler (including the rate limiter) runs.
const maxHeaderBytes = 32 << 10

// maxConcurrentStreams caps HTTP/2 streams per connection (the net/http
// default is 250). 100 matches common server defaults and is ample for a
// browser; the per-IP request cap (requestLimit) is the real bound.
const maxConcurrentStreams = 100

// config holds all runtime configuration parsed from command-line flags.
type config struct {
	root           string
	host           string
	domain         string
	cacheDir       string
	cert           string
	key            string
	httpAddr       string
	httpsAddr      string
	timeout        time.Duration
	writeTimeout   time.Duration
	writeStall     time.Duration
	hstsMaxAge     int
	csp            string
	noListing      bool
	maxConns       int
	maxConnsPerIP  int
	rateLimit      float64
	rateBurst      int
	trustedProxies string
	allowedHosts   string

	// set records which flags were given explicitly, so flags that have no
	// effect in the selected mode can be reported instead of silently ignored.
	set map[string]bool
}

// main parses command-line flags and starts the server.
func main() {
	cfg := config{set: map[string]bool{}}
	showVersion := false
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.StringVar(&cfg.root, "root", "", "document root (required)")
	flag.StringVar(&cfg.domain, "domain", "", "domain for Let's Encrypt (enables HTTPS)")
	flag.StringVar(&cfg.host, "host", "", "expected hostname for HTTP→HTTPS redirect validation (manual HTTPS mode)")
	flag.StringVar(&cfg.cacheDir, "cache-dir", "/certs", "certificate cache directory (Let's Encrypt mode); must be outside --root")
	flag.StringVar(&cfg.cert, "cert", "", "TLS certificate file (manual HTTPS mode); must be outside --root")
	flag.StringVar(&cfg.key, "key", "", "TLS key file (manual HTTPS mode); must be outside --root")
	flag.StringVar(&cfg.httpAddr, "http-addr", ":8080", "HTTP listen address")
	flag.StringVar(&cfg.httpsAddr, "https-addr", ":8443", "HTTPS listen address")
	flag.DurationVar(&cfg.timeout, "timeout", 30*time.Second, "read timeout per request (time to read the full request); keep-alive idle timeout is twice this; must be > 0")
	flag.DurationVar(&cfg.writeTimeout, "write-timeout", 0, "absolute write timeout per response; 0 disables it (recommended for serving large files)")
	flag.DurationVar(&cfg.writeStall, "write-stall-timeout", 60*time.Second, "drop a connection (or HTTP/2 stream) when a single response write, at most 32 KB, does not complete within this long; used when --write-timeout is 0; 0 disables")
	flag.IntVar(&cfg.hstsMaxAge, "hsts-max-age", 0, "Strict-Transport-Security max-age in seconds; 0 disables the header")
	flag.StringVar(&cfg.csp, "csp", "", "Content-Security-Policy header value (omitted if empty)")
	flag.BoolVar(&cfg.noListing, "no-listing", false, "return 403 for directories that have no servable index.html")
	flag.IntVar(&cfg.maxConns, "max-conns", 10000, "maximum concurrent connections per listener (0 = unlimited)")
	flag.IntVar(&cfg.maxConnsPerIP, "max-conns-per-ip", 100, "maximum concurrent connections, and concurrent requests (HTTP/2 streams count), per client IP, IPv6 per /64; --trusted-proxies are exempt (0 = unlimited)")
	flag.Float64Var(&cfg.rateLimit, "rate-limit", 100, "per-IP requests per second (0 = unlimited)")
	flag.IntVar(&cfg.rateBurst, "rate-burst", 200, "per-IP burst allowance")
	flag.StringVar(&cfg.trustedProxies, "trusted-proxies", "", "comma-separated IPs/CIDRs whose X-Forwarded-For header is trusted")
	flag.StringVar(&cfg.allowedHosts, "allowed-hosts", "", "comma-separated hostnames accepted in the Host header for file requests (empty = any); set it for localhost/LAN use to block DNS rebinding")
	flag.Parse()
	flag.Visit(func(f *flag.Flag) { cfg.set[f.Name] = true })

	if showVersion {
		fmt.Println("go2serve", version)
		return
	}

	log.Printf("go2serve %s", version)
	if err := run(cfg); err != nil {
		log.Fatal(err)
	}
}

// modes reports which HTTPS mode, if any, the configuration selects.
func modes(cfg config) (autoMode, manualMode bool) {
	return cfg.domain != "", cfg.cert != "" || cfg.key != ""
}

// validateFlags checks flag values that can be validated without touching the
// filesystem. Every check fails closed: values such as NaN, negative durations
// or negative limits would otherwise silently disable a protection.
func validateFlags(cfg config) error {
	autoMode, manualMode := modes(cfg)
	switch {
	case cfg.root == "":
		return errors.New("--root is required")
	case autoMode && manualMode:
		return errors.New("--domain and --cert/--key are mutually exclusive")
	case manualMode && (cfg.cert == "" || cfg.key == ""):
		return errors.New("--cert and --key must both be provided")
	case manualMode && cfg.host == "":
		return errors.New("--host is required in manual HTTPS mode to prevent open redirects")
	case cfg.domain != "" && !validHost(cfg.domain):
		return fmt.Errorf("--domain %q must be a bare hostname (no scheme, port, path or trailing dot)", cfg.domain)
	case cfg.host != "" && !validHost(cfg.host):
		return fmt.Errorf("--host %q must be a bare hostname or IP address (no scheme, port, path or trailing dot); the redirect always targets port 443", cfg.host)
	case math.IsNaN(cfg.rateLimit) || math.IsInf(cfg.rateLimit, 0):
		return errors.New("--rate-limit must be a finite number")
	case cfg.rateLimit < 0:
		return errors.New("--rate-limit must not be negative")
	case cfg.rateLimit > 0 && cfg.rateBurst < 1:
		return errors.New("--rate-burst must be at least 1 when rate limiting is enabled")
	case cfg.timeout <= 0:
		return errors.New("--timeout must be greater than 0 (it also sets the keep-alive idle timeout)")
	case cfg.writeTimeout < 0:
		return errors.New("--write-timeout must not be negative (0 disables it)")
	case cfg.writeStall < 0:
		return errors.New("--write-stall-timeout must not be negative (0 disables it)")
	case cfg.maxConns < 0:
		return errors.New("--max-conns must not be negative (0 = unlimited)")
	case cfg.maxConnsPerIP < 0:
		return errors.New("--max-conns-per-ip must not be negative (0 = unlimited)")
	case cfg.hstsMaxAge < 0:
		return errors.New("--hsts-max-age must not be negative")
	}
	return nil
}

// ignoredFlags lists explicitly set flags that have no effect in the selected
// configuration, so the operator is not left believing e.g. HSTS is enabled.
func ignoredFlags(cfg config) []string {
	autoMode, manualMode := modes(cfg)
	var out []string
	note := func(name, why string) {
		if cfg.set[name] {
			out = append(out, "--"+name+" "+why)
		}
	}
	if !autoMode && !manualMode {
		note("hsts-max-age", "has no effect in HTTP-only mode (HSTS is only sent over HTTPS)")
		note("https-addr", "has no effect in HTTP-only mode")
	}
	if !manualMode {
		note("host", "is only used in manual HTTPS mode")
	}
	if !autoMode {
		note("cache-dir", "is only used in Let's Encrypt mode")
	}
	if cfg.writeTimeout > 0 {
		note("write-stall-timeout", "has no effect when --write-timeout is set")
	}
	if cfg.rateLimit == 0 {
		note("rate-burst", "has no effect when rate limiting is disabled")
		if cfg.maxConnsPerIP == 0 {
			note("trusted-proxies", "has no effect when rate limiting and --max-conns-per-ip are disabled")
		}
	}
	return out
}

// parseTrustedProxies parses the --trusted-proxies list. Bare IPs become
// single-host ranges. Broad ranges are accepted but reported, since every
// host inside them can set X-Forwarded-For freely.
func parseTrustedProxies(s string) ([]*net.IPNet, []string, error) {
	var nets []*net.IPNet
	var warnings []string
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			if strings.Contains(entry, ":") {
				entry += "/128"
			} else {
				entry += "/32"
			}
		}
		_, cidr, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, nil, fmt.Errorf("--trusted-proxies: invalid entry %q: %w", entry, err)
		}
		if ones, bits := cidr.Mask.Size(); (bits == 32 && ones < 24) || (bits == 128 && ones < 64) {
			warnings = append(warnings, fmt.Sprintf(
				"--trusted-proxies range %s is broad: every host in it (including a Docker bridge gateway) can set X-Forwarded-For; list only your proxies' addresses", cidr))
		}
		nets = append(nets, cidr)
	}
	return nets, warnings, nil
}

// insideRoot reports whether p is, or lies within, the canonical directory
// root. p need not exist yet (the Let's Encrypt cache is created on demand):
// its deepest existing ancestor is resolved so symlinks are accounted for.
func insideRoot(root, p string) (bool, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return false, err
	}
	resolved, err := resolveExisting(abs)
	if err != nil {
		return false, err
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil {
		return false, nil
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)), nil
}

// resolveExisting resolves symlinks in the longest existing prefix of p and
// appends the remaining, not yet existing, components unchanged.
func resolveExisting(p string) (string, error) {
	var rest []string
	for {
		r, err := filepath.EvalSymlinks(p)
		if err == nil {
			return filepath.Join(append([]string{r}, rest...)...), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return filepath.Join(append([]string{p}, rest...)...), nil
		}
		rest = append([]string{filepath.Base(p)}, rest...)
		p = parent
	}
}

// checkSecretsOutsideRoot refuses a configuration in which the TLS key,
// certificate or ACME cache (which holds private keys under predictable,
// non-hidden names) would be served as ordinary files.
func checkSecretsOutsideRoot(cfg config) error {
	autoMode, manualMode := modes(cfg)
	type pathFlag struct{ name, path string }
	var paths []pathFlag
	if manualMode {
		paths = append(paths, pathFlag{"cert", cfg.cert}, pathFlag{"key", cfg.key})
	}
	if autoMode {
		paths = append(paths, pathFlag{"cache-dir", cfg.cacheDir})
	}
	for _, pf := range paths {
		inside, err := insideRoot(cfg.root, pf.path)
		if err != nil {
			return fmt.Errorf("--%s: %w", pf.name, err)
		}
		if inside {
			return fmt.Errorf("--%s %q is inside the document root %q and would be served publicly; move it outside --root", pf.name, pf.path, cfg.root)
		}
	}
	return nil
}

// run validates configuration, constructs the server(s), and blocks until a
// signal is received or a server fails to start.
func run(cfg config) error {
	if err := validateFlags(cfg); err != nil {
		return err
	}
	// Resolve symlinks so the document root is canonical. This prevents an
	// attacker from swapping the root symlink to a different directory after
	// startup.
	canonical, err := filepath.EvalSymlinks(cfg.root)
	if err != nil {
		return fmt.Errorf("document root: %w", err)
	}
	info, err := os.Stat(canonical)
	if err != nil {
		return fmt.Errorf("document root: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("document root %q is not a directory", cfg.root)
	}
	canonical, err = filepath.Abs(canonical)
	if err != nil {
		return fmt.Errorf("document root: %w", err)
	}
	if filepath.Dir(canonical) == canonical {
		return errors.New("refusing to serve the filesystem root; point --root at a dedicated directory")
	}
	cfg.root = canonical

	autoMode, manualMode := modes(cfg)

	if err := checkSecretsOutsideRoot(cfg); err != nil {
		return err
	}
	trustedNets, warnings, err := parseTrustedProxies(cfg.trustedProxies)
	if err != nil {
		return err
	}
	warnings = append(warnings, ignoredFlags(cfg)...)
	for _, w := range warnings {
		log.Printf("warning: %s", w)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// HSTS must not be set in HTTP-only mode. In HTTPS mode it is only
	// reached via the HTTPS listener, so it is safe to include.
	hstsValue := ""
	if (autoMode || manualMode) && cfg.hstsMaxAge > 0 {
		hstsValue = fmt.Sprintf("max-age=%d", cfg.hstsMaxAge)
	}

	fileHandler, err := newFileHandler(cfg.root, !cfg.noListing)
	if err != nil {
		return err
	}
	handler := hostAllowList(fileHandler, splitHosts(cfg.allowedHosts))

	var rl *rateLimiter
	if cfg.rateLimit > 0 {
		rl = newRateLimiter(cfg.rateLimit, cfg.rateBurst, trustedNets)
		defer rl.stop()
		handler = rl.wrap(handler)
	}
	// Outside the rate limiter, so that its 429s (which have a body, and on
	// HTTP/2 can block on flow control) are counted too.
	handler = requestLimit(handler, cfg.maxConnsPerIP, trustedNets)
	// So 429s and other early responses carry the headers too.
	handler = securityHeaders(handler, hstsValue, cfg.csp)

	// The write-stall deadline is the slow-read guard when the absolute
	// write timeout is off; with an absolute timeout it would only extend it.
	// It is applied per connection (listen) and, for HTTP/2, per stream.
	stall := cfg.writeStall
	if cfg.writeTimeout > 0 {
		stall = 0
	}
	handler = streamStallGuard(handler, stall)
	lc := listenConfig{maxConns: cfg.maxConns, perIP: cfg.maxConnsPerIP, stall: stall, trusted: trustedNets}
	errorLog := log.New(&handshakeLogFilter{out: log.Writer(), interval: 10 * time.Second}, "", log.LstdFlags)

	if !autoMode && !manualMode {
		// HTTP-only mode
		srv := newServer(cfg.httpAddr, handler, cfg.timeout, cfg.writeTimeout, errorLog)
		ln, err := listen(cfg.httpAddr, lc)
		if err != nil {
			return err
		}
		errCh := make(chan error, 1)
		go func() {
			log.Printf("serving %s on http://%s", cfg.root, cfg.httpAddr)
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
		select {
		case err := <-errCh:
			return err
		case <-ctx.Done():
		}
		return shutdown(srv)
	}

	// HTTPS mode: HTTP redirect + HTTPS file server
	var tlsConfig *tls.Config
	var httpHandler http.Handler

	if autoMode {
		manager := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.domain),
			Cache:      autocert.DirCache(cfg.cacheDir),
		}
		tlsConfig = manager.TLSConfig()
		// Explicit, so both modes enforce the same floor regardless of the Go
		// default or GODEBUG settings.
		tlsConfig.MinVersion = tls.VersionTLS12
		httpHandler = manager.HTTPHandler(redirectHandler(cfg.domain))
	} else {
		tlsConfig, err = manualTLSConfig(cfg.cert, cfg.key)
		if err != nil {
			return err
		}
		httpHandler = redirectHandler(cfg.host)
	}

	if rl != nil {
		httpHandler = rl.wrap(httpHandler)
	}
	// No HSTS on plain HTTP (RFC 6797 §7.2); CSP is irrelevant to redirects.
	httpHandler = securityHeaders(httpHandler, "", "")

	httpSrv := newServer(cfg.httpAddr, httpHandler, cfg.timeout, cfg.writeTimeout, errorLog)
	httpsSrv := newServer(cfg.httpsAddr, handler, cfg.timeout, cfg.writeTimeout, errorLog)
	httpsSrv.TLSConfig = tlsConfig

	httpLn, err := listen(cfg.httpAddr, lc)
	if err != nil {
		return err
	}
	httpsLn, err := listen(cfg.httpsAddr, lc)
	if err != nil {
		httpLn.Close()
		return err
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		log.Printf("HTTP redirect on %s", cfg.httpAddr)
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	go func() {
		defer wg.Done()
		log.Printf("serving %s on https://%s", cfg.root, cfg.httpsAddr)
		if err := httpsSrv.ServeTLS(httpsLn, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		stop()
		shutdown(httpSrv)
		shutdown(httpsSrv)
		wg.Wait()
		return err
	case <-ctx.Done():
	}

	log.Println("shutting down...")
	if err := shutdown(httpSrv); err != nil {
		log.Printf("HTTP shutdown: %v", err)
	}
	if err := shutdown(httpsSrv); err != nil {
		log.Printf("HTTPS shutdown: %v", err)
	}
	wg.Wait()
	return nil
}

// listenConfig holds the connection-level limits applied to each listener.
type listenConfig struct {
	maxConns int           // global cap per listener (0 = unlimited)
	perIP    int           // per-client-IP cap (0 = unlimited)
	stall    time.Duration // write-stall deadline (0 = none)
	trusted  []*net.IPNet  // peers exempt from the per-IP cap
}

// listen creates a TCP listener wrapped with the per-IP cap and write-stall
// deadline, then the global connection limit. Connections refused by the
// per-IP cap never take a global slot.
func listen(addr string, lc listenConfig) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if lc.perIP > 0 || lc.stall > 0 {
		ln = newGuardListener(ln, lc.perIP, lc.stall, lc.trusted)
	}
	if lc.maxConns > 0 {
		ln = netutil.LimitListener(ln, lc.maxConns)
	}
	return ln, nil
}

// newServer constructs an http.Server with timeouts that limit resource
// exhaustion from slow or idle clients. ReadHeaderTimeout (5 s) is the
// slowloris guard and also bounds TLS handshakes; ReadTimeout bounds reading
// the whole request; IdleTimeout bounds the gap between keep-alive requests.
// writeTimeout is an absolute per-response deadline and is off by default so
// large downloads are not truncated. Slow-read protection then comes from the
// write-stall deadline and per-IP connection cap applied by listen;
// IdleTimeout does not apply while a response is being written.
func newServer(addr string, h http.Handler, readTimeout, writeTimeout time.Duration, errorLog *log.Logger) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       readTimeout * 2,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          errorLog,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: maxConcurrentStreams},
	}
}

// shutdown gracefully stops a server, allowing in-flight requests up to 10
// seconds to complete before forcing closure.
func shutdown(srv *http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(ctx)
}

// hostOnly strips any port, IPv6 brackets and trailing dot from a Host value.
func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else {
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	}
	return strings.TrimSuffix(h, ".")
}

// validHost reports whether h is a bare hostname or IP address, as --host and
// --domain require. Anything else (a scheme, port, path or trailing dot) could
// never equal a request's normalised Host, so every redirect would fail.
func validHost(h string) bool {
	return h != "" && hostOnly(h) == h && !strings.ContainsAny(h, "/\\?#@[]% \t")
}

// splitHosts parses a comma-separated host list, dropping empty entries.
func splitHosts(s string) []string {
	var hosts []string
	for _, h := range strings.Split(s, ",") {
		if h = hostOnly(strings.TrimSpace(h)); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

// hostAllowList rejects requests whose Host header is not in hosts with 421
// Misdirected Request. With an empty list every Host is accepted. On a
// localhost or LAN deployment this blocks DNS rebinding: a page on
// attacker.example that rebinds its name to this server's address still sends
// "Host: attacker.example".
func hostAllowList(next http.Handler, hosts []string) http.Handler {
	if len(hosts) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := hostOnly(r.Host)
		for _, allowed := range hosts {
			if strings.EqualFold(h, allowed) {
				next.ServeHTTP(w, r)
				return
			}
		}
		http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
	})
}

// redirectHandler returns a handler that issues a permanent redirect from HTTP
// to HTTPS on the configured host. Requests whose Host header does not match
// host are rejected with 400. The scheme and authority of the target come from
// host, never from the client's Host header; it always points at the default
// HTTPS port. The client supplies only the path and query, and the path must
// start with "/", so it cannot extend or replace the authority.
func redirectHandler(host string) http.Handler {
	target := "https://" + host
	if strings.Contains(host, ":") {
		target = "https://[" + host + "]" // IPv6 literal
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(hostOnly(r.Host), host) {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		// net/http accepts an opaque request-target such as "http:@evil.com/x"
		// (scheme, no "//", no leading "/"). r.URL.RequestURI() returns that
		// unchanged, so appending it to target would yield
		// "https://example.com@evil.com/x". Only a rooted path is accepted.
		p := r.URL.EscapedPath()
		if r.URL.Opaque != "" || (p != "" && p[0] != '/') {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		if p == "" {
			p = "/"
		}
		loc := target + p
		if r.URL.ForceQuery || r.URL.RawQuery != "" {
			loc += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, loc, http.StatusMovedPermanently)
	})
}

// manualTLSConfig loads the certificate once at startup, so a wrong path,
// unreadable key or mismatched pair fails immediately instead of starting a
// server whose every handshake fails, then returns a config that reloads the
// pair from disk for rotation.
func manualTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	cc := &certCache{certFile: certFile, keyFile: keyFile}
	if _, err := cc.get(nil); err != nil {
		return nil, fmt.Errorf("loading TLS certificate: %w", err)
	}
	return &tls.Config{
		GetCertificate: cc.get,
		MinVersion:     tls.VersionTLS12,
	}, nil
}

// certCache loads a TLS certificate from disk with a 60-second TTL,
// allowing zero-downtime certificate rotation without a server restart.
type certCache struct {
	certFile string
	keyFile  string
	mu       sync.RWMutex
	cert     *tls.Certificate
	loadedAt time.Time
}

// get implements tls.Config.GetCertificate, returning a cached certificate and
// reloading from disk when the 60-second TTL expires. On reload failure the
// existing certificate is kept rather than breaking active TLS connections.
// manualTLSConfig performs the first load at startup, so a certificate is
// always cached once the server is serving.
func (c *certCache) get(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	if c.cert != nil && time.Since(c.loadedAt) < 60*time.Second {
		cert := c.cert
		c.mu.RUnlock()
		return cert, nil
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && time.Since(c.loadedAt) < 60*time.Second {
		return c.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		if c.cert != nil {
			// Keep serving the existing certificate rather than breaking all TLS
			// handshakes. Reset the TTL so we don't hammer the filesystem on
			// every connection.
			log.Printf("certCache: reload failed, keeping existing certificate: %v", err)
			c.loadedAt = time.Now()
			return c.cert, nil
		}
		return nil, err
	}
	c.cert = &cert
	c.loadedAt = time.Now()
	return c.cert, nil
}

# Architecture

A developer's guide to the structure, patterns, and design decisions behind go2serve.

go2serve is a single-binary static file server built almost entirely on the Go standard library. It is small by design — four source files, no framework, no plugin system. This document explains how those pieces fit together so you can navigate and extend the code quickly.

---

## At a glance

- **Language:** Go 1.26, `package main`, no CGO.
- **Dependencies:** only `golang.org/x/crypto` (ACME/Let's Encrypt) and `golang.org/x/net` (connection limiting), plus `golang.org/x/text` indirectly. Everything else is `net/http` and the standard library.
- **Output:** one static binary that runs in a `scratch` Docker image as a non-root user.
- **Design ethos:** standard library first, secure by default, minimal surface area. No config files, no runtime control plane — everything is set via command-line flags at startup.

---

## File organization

The entire program is four files in the root package:

| File | Responsibility |
|------|----------------|
| `main.go` | Entry point, flag validation, server lifecycle, TLS setup, HTTP→HTTPS redirect, Host allow-list, certificate caching. |
| `handler.go` | The file-serving handler: path-traversal-safe filesystem (`safeFS`), method restriction and the security-header middleware. |
| `ratelimit.go` | Per-IP token-bucket rate limiter and `X-Forwarded-For` client-IP resolution. |
| `conn.go` | Connection-level guards: per-IP connection cap, write-stall deadline, and throttling of TLS handshake error logs. |

Supporting files:

| File | Purpose |
|------|---------|
| `Dockerfile` | Multi-stage build producing a `scratch` image with a dedicated non-root user (UID 10847). |
| `.dockerignore` | Allow-list: only `go.mod`, `go.sum` and non-test `.go` files reach the Docker build context. |
| `docker-compose.yml` | Default HTTP-only service definition with container hardening (read-only rootfs, no capabilities, resource and log limits); HTTPS variants are commented out. Local paths go in a git-ignored `docker-compose.override.yml`. |
| `Makefile` | Wrappers around `docker compose` (`make up`, `down`, `restart`, `logs`, `status`), plus `build-bin` (native reproducible build with the pinned toolchain), `verify` and `tag` (both refuse a dirty tree). |
| `.github/` | CI (`go vet`, `go test -race`, `govulncheck`, Docker build; on push and weekly) and Dependabot config. |
| `README.md` / `QUICKSTART.md` | User-facing operation and flag reference. |
| `SECURITY.md` / `CHANGELOG.md` | Threat model, vulnerability reporting and build verification; release history. |

Tests live next to the code: `handler_test.go` and `ratelimit_test.go` cover the core behaviour, and `fixes_test.go` holds regression tests for the December 2026 security review (each test names the finding it covers). There is no `internal/` and no sub-packages. The flat layout is intentional: the program is small enough that splitting it across packages would add ceremony without clarity.

---

## Request lifecycle

A request passes through a small, explicit middleware chain assembled in `run()` (`main.go`):

```
                  ┌─────────────────────────────────────────────┐
  TCP connection  │  LimitListener                               │  --max-conns (per listener)
        │         │   └ guardListener                    (conn.go)│  --max-conns-per-ip, write-stall deadline
        │         └─────────────────────────────────────────────┘
        ▼
  ┌───────────────┐
  │ http.Server   │  header/read/idle timeouts, 32 KiB header cap,
  └───────────────┘  throttled TLS-handshake error log
        │
        ▼
  ┌────────────────┐
  │streamStallGuard│  HTTP/2: per-stream write-stall deadline   (conn.go)
  └────────────────┘
        │
        ▼
  ┌───────────────┐
  │securityHeaders│  headers on every response, incl. 429      (handler.go)
  └───────────────┘
        │
        ▼
  ┌───────────────┐
  │ requestLimit  │  per-IP in-progress requests (HTTP/2       (conn.go)
  │               │  streams count) → header-only 429
  └───────────────┘
        │
        ▼
  ┌───────────────┐
  │ rateLimiter   │  per-IP token bucket → 429 if exhausted   (ratelimit.go)
  │   .wrap()     │
  └───────────────┘
        │
        ▼
  ┌───────────────┐
  │ hostAllowList │  optional --allowed-hosts → 421            (main.go)
  └───────────────┘
        │
        ▼
  ┌───────────────┐
  │ fileHandler   │  GET/HEAD only (else 405), then serve      (handler.go)
  │  http.        │
  │  FileServer   │  ← backed by safeFS (path-traversal guard)
  │  (safeFS)     │
  └───────────────┘
```

The chain is built by plain function composition — `streamStallGuard(securityHeaders(rl.wrap(hostAllowList(fileHandler, …)), …), stall)` — not a middleware framework. Each layer is a standard `http.Handler`, so adding a layer means writing a `func(http.Handler) http.Handler` and inserting it in `run()`.

---

## Operating modes

`run()` selects one of three modes based on which flags are set. This is the central branching logic of the program:

| Mode | Trigger | Behavior |
|------|---------|----------|
| **HTTP-only** | neither `--domain` nor `--cert`/`--key` | Single listener serves files directly over HTTP. For trusted/LAN use. |
| **Let's Encrypt** | `--domain` set | `autocert.Manager` obtains and renews certificates automatically. HTTP listener serves the ACME challenge + redirects to HTTPS. |
| **Manual TLS** | `--cert` and `--key` set | Certificates loaded from disk via `certCache`. HTTP listener redirects to HTTPS (validates `Host` against `--host`). |

`--domain` and `--cert`/`--key` are mutually exclusive; this and the other flag rules (no NaN rate, no negative durations or limits) are checked by `validateFlags` at the top of `run()`, before anything is constructed. `run()` then refuses `--root /` and any TLS key, certificate or ACME cache inside the root, and logs a warning for each explicitly set flag that has no effect in the selected mode. In both HTTPS modes the HTTP listener exists only to redirect (and, for Let's Encrypt, serve the ACME challenge) — it never serves files.

---

## Key components and patterns

### Configuration (`config` struct, `main.go`)

All configuration is a single `config` struct populated entirely from `flag` definitions in `main()`. There is no config file, no environment-variable parsing, no defaults loaded at runtime. `main()` only parses flags and calls `run(cfg)`; `run()` does all validation and construction. This keeps the entry point trivial and makes the full set of tunables discoverable in one place (the `flag.*Var` block).

### Lifecycle and graceful shutdown (`main.go`)

The server listens for `SIGINT`/`SIGTERM` via `signal.NotifyContext`. On signal (or a listener error), it calls `shutdown()` on each server, which uses `srv.Shutdown(ctx)` with a 10-second grace period for in-flight requests. In HTTPS mode both servers run in goroutines coordinated by a `sync.WaitGroup`, and a buffered error channel surfaces startup failures from either listener. There is deliberately **no** HTTP control/shutdown endpoint — exposing one on a public file server would be a security risk.

### Path-traversal-safe filesystem (`safeFS`, `handler.go`)

This is the security core of the file server. `safeFS` implements `http.FileSystem` and is handed to `http.FileServer`. Every `Open` call:

1. **`resolve`** (policy): rejects hidden request paths, cleans and joins the path against the canonical root, resolves symlinks (`EvalSymlinks`), uses `filepath.Rel` to reject anything that escapes the root (`Rel` rather than a string-prefix check, which breaks when root is `/`), and re-applies the hidden-file policy to the *resolved* path.
2. **`open`** (access): opens the resolved relative path through an `os.Root` handle opened once at startup, allowing only regular files and directories (checked with `Lstat` before opening, and again on the open file).

Every refusal is `fs.ErrNotExist`, so `http.FileServer` answers 404 whether a path is hidden, escapes the root, is a FIFO or simply does not exist; the response never reveals what exists outside the root. A permission error on an in-root file stays a 403.

The document root itself is canonicalized (symlinks resolved) **once at startup** in both `run()` and `newSafeFS`, so an attacker cannot swap the root symlink after launch. The `os.Root` handle refers to that directory, not its path: if the directory is later replaced (a new tree renamed into place), go2serve keeps serving the old one, now possibly deleted, until restarted. Until then the policy checks run against the new tree while files are opened from the old one, so treat replacing the root like any other write to it: restart afterwards.

**Why `os.Root`.** Checking a path and then opening it are two separate walks of the filesystem, so a writer who swaps a component for a symlink in between could redirect the open. `os.Root` (Go 1.24+) opens component by component and refuses to leave the root, so such a race can at worst select a different file *inside* the root. The policy decisions themselves (hidden files, listings) are still made on the resolved path before the open, which is why write access to the docroot is treated as trusted (see SECURITY.md).

**`--no-listing`** is enforced in two places. `Open` refuses a directory (403) unless its `index.html` would really be served — `indexServable` runs the same `resolve`/`open` checks on it and requires a regular file. That matters because `http.FileServer` silently falls back to a listing when its own open of `index.html` fails (unreadable file, a directory named `index.html`, a symlink to a hidden file). As a fail-closed backstop, the returned `listingFile` makes every directory read fail when listings are off, which `http.FileServer` turns into a 500 rather than a listing.

**Hidden-file policy.** `isHidden`/`hiddenName` treat as hidden any path segment that starts with `.` (`.git/`, `.env`, `.htpasswd`, Vim `.swp` files) or is an editor backup (`file~`, `#file#`). The single exception is `.well-known` as the **first** path segment (RFC 8615 defines it only at the origin root), the standard public location for `security.txt`, ACME challenges, and app-association files. Blocking access alone is not enough while listings are on, so `listingFile` also omits hidden entries from listings. It implements `ReadDir` (the `fs.ReadDirFile` fast path `http.FileServer` prefers) as well as the legacy `Readdir`, so filtering is just an in-memory slice filter — no per-request stat or measurable overhead.

### Security headers (`securityHeaders`, `handler.go`)

`securityHeaders` wraps everything except `streamStallGuard` (which only adjusts write deadlines), so every response — including 429s from the rate limiter, 405s and redirects — gets `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy`, plus optional `Strict-Transport-Security` (HSTS) and `Content-Security-Policy` when configured. A micro-optimization pattern is used throughout: header values are pre-allocated `[]string` slices assigned directly to the header map (`h["Key"] = slice`) rather than `Header.Set`, bypassing per-request allocation and the canonical-key scan. HSTS is only ever populated for the HTTPS listener (guarded in `run()`; the redirect listener gets the headers without HSTS), since sending it over plain HTTP would be incorrect.

### Certificate caching (`certCache`, `main.go`)

For manual-TLS mode, `manualTLSConfig` loads the pair once at startup, so a wrong path or mismatched key fails immediately instead of producing a server whose every handshake fails. `certCache.get` then implements `tls.Config.GetCertificate` with a 60-second TTL and a read-write mutex (double-checked locking on the write path). This enables **zero-downtime certificate rotation**: drop new cert/key files on disk and they are picked up within 60 seconds with no restart. On reload failure the existing certificate is kept and the TTL reset, so a transient bad file never breaks live TLS handshakes.

### Rate limiting (`rateLimiter`, `ratelimit.go`)

A per-IP token bucket. Each client IP gets an `ipEntry` (tokens + last-seen timestamp) stored in a `sync.Map`. `allow()` lazily refills the bucket based on elapsed time, caps it at `burst`, and consumes one token. A background `cleanup()` goroutine runs every 60 seconds and evicts entries idle for `staleAfter()` — twice the time an empty bucket takes to refill, computed in floating point — which bounds memory under churning client IPs. The goroutine is owned via a `done` channel and stopped in `run()`'s `defer`.

**Client-IP resolution** is the subtle part. By default the direct connection address (`RemoteAddr`) is the rate-limit key. When `--trusted-proxies` is set, and the direct peer is in that trusted set, `clientIP()` walks the `X-Forwarded-For` chain **right-to-left**, skipping trusted-proxy IPs, and uses the first non-trusted IP. Walking right-to-left is a deliberate anti-spoofing measure: a client can prepend fake entries to `X-Forwarded-For`, but cannot forge the rightmost entries appended by your own trusted proxies. Entries may be bare IPs, `ip:port` or `[v6]:port` (some proxies append ports). The walk **stops** at any entry it cannot parse and falls back to the proxy's address: only entries to the *left* of the trusted hops are attacker-controlled, so skipping an uninterpretable proxy-written entry (as earlier versions did) would hand the decision to the client.

**Bucket key normalisation.** Before lookup, the resolved IP is passed through `bucketKey`. IPv4 addresses are keyed in full (`/32`); IPv6 addresses are aggregated to their **`/64` prefix**. A single client is routinely assigned an entire IPv6 `/64` (or larger), so keying on the full `/128` would let one client mint unlimited buckets — exhausting memory between cleanup passes and rotating source addresses to evade the per-IP limit. Aggregating to `/64` closes both. The residual case (a large population of genuine distinct IPv4 clients) is naturally bounded by the active set and reclaimed by the 60-second cleanup.

### Connection limiting and timeouts (`main.go`, `conn.go`)

`listen()` wraps the TCP listener twice. The inner `guardListener` (`conn.go`) caps concurrent connections per client IP (`--max-conns-per-ip`, IPv6 aggregated to /64 like the rate limiter; trusted proxies exempt) by closing extra connections as soon as they are accepted, and wraps each connection so that every write gets a fresh write deadline (`--write-stall-timeout`). The outer `netutil.LimitListener` is the global cap per listener (`--max-conns`); connections refused per-IP never take a global slot.

`newServer()` sets the request-side timeouts: a short `ReadHeaderTimeout` (5s, the slowloris guard, which also bounds TLS handshakes), `ReadTimeout` (`--timeout`) for the whole request, and `IdleTimeout` (2 × `--timeout`) between keep-alive requests. It also caps request headers at 32 KiB (the net/http default is 1 MiB, parsed before any handler runs) and routes server errors through a filter that logs at most one TLS-handshake error per 10 seconds.

The response side deliberately has **no absolute deadline** by default (`--write-timeout 0`), so large downloads are never truncated. `IdleTimeout` does not cover an in-progress transfer, so the slow-read guard is the write-stall deadline instead: each write to the connection (at most 32 KB from `net/http`, one 16 KB record under TLS) must complete within the stall period, 60 seconds by default. A download of any size is never cut off while the client reads faster than about 0.5 KB/s; one that stops or nearly stops reading is dropped. `guardedConn` intentionally does not implement `io.ReaderFrom`, so `net/http` copies response bodies through `Write` in bounded chunks, each getting a fresh deadline.

On HTTP/2 the connection deadline is not enough: a client can keep the TCP connection healthy while granting its streams no flow-control window, so the server never writes their data and each stream's handler would block forever with its file open, up to 100 per connection (`maxConcurrentStreams`; the net/http default is 250). `streamStallGuard` (`conn.go`, the outermost handler) therefore sets a per-stream write deadline through `http.ResponseController` before every response write on an HTTP/2 stream; when it expires the stream is reset and the handler returns. Setting a positive `--write-timeout` switches to an absolute per-response deadline and disables the stall deadline.

The stall deadline bounds how long each stream is held, but not how many: one IP with `--max-conns-per-ip` connections could keep connections × streams of them waiting. The rate limiter does not bound this, because its own 429 has a body that waits on the same flow-control window. `requestLimit` (`conn.go`) therefore applies `--max-conns-per-ip` to in-progress requests too. A request on HTTP/2 holds its slot until its response body has been flushed. net/http would otherwise flush a small body (a 404, a 429) after the handler returns, uncounted, so `requestLimit` flushes it itself. Requests over the cap get a 429 with no body, which as a header-only HTTP/2 response cannot block. On HTTP/1 one connection carries one request at a time, so the connection cap already gives the same bound.

These are defence-in-depth against trivial DoS, independent of the per-IP rate limiter.

---

## Conventions for contributors

- **Standard library first.** Reach for a third-party dependency only when the stdlib genuinely cannot do the job (the two `golang.org/x` deps are the bar). New dependencies should be justified by a security or correctness need, not convenience.
- **Security comments are load-bearing.** The longer comment blocks in `handler.go` and `ratelimit.go` document *why* a non-obvious approach was chosen (`os.Root`, `Rel` vs prefix, right-to-left XFF that stops at unparseable entries, the `--no-listing` fallback). If you change that code, update or preserve the reasoning — don't silently drop it.
- **Secure-by-default.** New flags should default to the safe behavior. Anything that could weaken security (e.g. trusting proxy headers) must be explicitly opt-in.
- **Handlers are plain `http.Handler`s.** Add new middleware as `func(http.Handler) http.Handler` and compose it in `run()`. Don't introduce a router or framework for a server whose job is to serve a directory.
- **No runtime control surface.** Resist adding admin/metrics/shutdown HTTP endpoints to the public listener. Lifecycle is driven by signals (and, in practice, the Docker container lifecycle).
- **Validate in `run()`, not `main()`.** Keep `main()` to flag parsing and the call into `run()`; put validation in `validateFlags` (pure checks) and `run()` (filesystem checks) so it is testable and the failure messages live in one place. New flags must reject values that would silently disable a protection.

---

## Deployment model

The Dockerfile is a two-stage build: compile a static binary (`CGO_ENABLED=0`, stripped with `-ldflags="-s -w"`), then copy it into a `scratch` image alongside CA certificates and a synthetic `passwd`/`group` so it can run as a dedicated non-root user (UID/GID 10847). The `USER` is numeric so orchestrators can verify it is non-root. The webroot is expected to be mounted read-only (`/srv:ro`), and `/certs` is owned by the runtime user for Let's Encrypt or manual certs; `docker-compose.yml` also makes the root filesystem read-only, drops all capabilities, sets `no-new-privileges`, limits memory and processes, and rotates logs. The container lifecycle **is** the server lifecycle: `docker stop` sends `SIGTERM`, triggering graceful shutdown. `docker-compose.yml` ships the HTTP-only configuration as default with HTTPS variants commented out.

# Changelog

All notable changes to go2serve are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Updated the Go toolchain to go1.26.12 (Docker base image `golang:1.26.12-alpine`,
  digest-pinned) and `golang.org/x/net` v0.65.0, `x/crypto` v0.61.0, `x/text` v0.45.0.
  The previous pins carried 24 known vulnerabilities reachable from go2serve, including a
  remote HTTP/2 server crash (GO-2026-6617) and several HTTP/2, `Range` and header-parsing
  denial-of-service issues.
- `--no-listing` no longer fails open. Previously a directory was listed when its
  `index.html` existed but could not be served (unreadable, a directory, or a symlink to
  a hidden file). Directory reads now always fail when listings are disabled.
- Slow-read protection: a new per-IP connection cap (`--max-conns-per-ip`, default 100;
  trusted proxies exempt) and write-stall timeout (`--write-stall-timeout`, default 60s)
  stop a single client from holding every connection slot. The stall timeout also applies
  per HTTP/2 stream, so a client cannot pin handlers and open files by withholding
  HTTP/2 flow-control window. `--max-conns-per-ip` also caps the requests one IP can have
  in progress, counting HTTP/2 streams (and their unsent responses, including 429s), so
  multiplexing cannot multiply it; HTTP/2 connections allow at most 100 concurrent
  streams. Request headers are capped at 32 KiB.
- `X-Forwarded-For` entries in `ip:port` / `[v6]:port` form are now parsed, and the walk
  stops at any entry it cannot parse. Previously such entries were skipped, so a client
  behind a proxy that appends ports could spoof its address and bypass rate limiting.
- The filesystem now opens files through `os.Root`, so a symlink race on a writable
  docroot can no longer reach files outside the root. Only regular files and directories
  are served (a FIFO in the docroot could hang requests). Escapes and malformed paths now
  return 404 instead of 403/500, so responses no longer reveal which files exist outside
  the root.
- go2serve refuses to start when the TLS key, certificate or Let's Encrypt cache is
  inside the document root, when `--root` is `/`, or when a flag would silently disable a
  protection (non-finite `--rate-limit`, `--timeout <= 0`, negative durations or limits).
- Manual TLS: the certificate is loaded at startup and a bad one is a startup error.
  Let's Encrypt mode now sets TLS 1.2 as the minimum explicitly.
- Security headers are now set on every response, including 429s and the HTTP→HTTPS
  redirect listener. Only `GET` and `HEAD` are accepted (others get 405).
- The HTTP→HTTPS redirect target is built from `--host`/`--domain` instead of the
  client's `Host` header, and the client supplies only a rooted path and query: an
  opaque request-target such as `http:@evil.com/x` is rejected with 400 instead of
  producing `https://example.com@evil.com/x`. Both flags must be a bare hostname or IP address; a value with
  a scheme, port or path (which made every redirect fail with 400) is a startup error.
- `.well-known` is exempt from the hidden-file policy only at the top level, and editor
  backups (`file~`, `#file#`) are now hidden.
- TLS handshake errors are logged at most once per 10 seconds (with a count of
  suppressed lines), so junk connections cannot flood the logs.
- Container and build hardening: `.dockerignore` allow-list; numeric `USER`;
  `docker-compose.yml` sets a read-only root filesystem, drops all capabilities, sets
  `no-new-privileges`, limits memory and processes, and rotates logs.

### Added
- `--allowed-hosts`: reject requests for other `Host` names (421). Recommended for
  localhost/LAN use to block DNS rebinding.
- Warnings at startup for flags that have no effect in the selected mode and for broad
  `--trusted-proxies` ranges.
- CI (vet, race tests, `govulncheck`, Docker build; also weekly) and Dependabot.
- Support for a git-ignored `docker-compose.override.yml` for local settings.

### Changed
- The Makefile forces the exact toolchain pinned in `go.mod` (`GOTOOLCHAIN`), and
  `make verify` / `make tag` refuse to run on a dirty tree. `make tag` requires a
  `vX.Y.Z` tag name.
- Documentation: README's trusted-proxy example no longer trusts a whole Docker network;
  QUICKSTART's manual-TLS example includes the required `--host`; SECURITY.md and
  ARCHITECTURE.md describe the current behaviour.

## [1.2.0] — 2026-06-07

### Security
- Supply-chain hardening for verifiable build-it-yourself distribution:
  - The Go toolchain is now pinned (`toolchain` directive in `go.mod`), and the
    Docker base image is pinned by immutable `@sha256` digest (`golang:1.26.3-alpine`).
  - Builds are reproducible: `-trimpath` and `-buildvcs=false` are applied in both
    the Dockerfile and the new native build target, so the same Go version and commit
    produce a byte-identical binary.
  - `go mod verify` now runs during the Docker build, failing if any module deviates
    from `go.sum`.
- Added `SECURITY.md` documenting the threat model, dependency posture, vulnerability
  reporting, and build/source verification.

### Added
- `make build-bin` (native reproducible build), `make verify` (verify modules and print
  the binary sha256), and `make tag TAG=vX.Y.Z` (create a signed release tag).

## [1.1.0] — 2026-06-01

### Security
- Dotfiles (`.git/`, `.env`, `.htpasswd`, editor swap files, etc.) are no
  longer served and are hidden from directory listings. The `.well-known/`
  directory (RFC 8615) is still served. Symlink aliases that resolve to a
  dotfile (e.g. `foo` → `.git`) are also blocked.
- Updated `golang.org/x/net` to v0.55.0, resolving CVE-2026-39821 in
  `x/net/idna`.
- The rate limiter now aggregates IPv6 clients by their /64 prefix, preventing
  per-/128 bucket explosion and source-address-rotation evasion. IPv4 clients
  are still keyed individually (/32).

### Changed
- Read and write timeouts are now independent. A new `--write-timeout` flag
  (default `0`, meaning no response deadline) prevents large downloads from
  being truncated by `--timeout`, which now governs the read side only. The
  5-second header-read timeout (slowloris guard) is unchanged.

## [1.0] — 2026-05-23

- Initial release: static file server with path-traversal-safe filesystem,
  per-IP token-bucket rate limiting, HTTP / Let's Encrypt / manual-TLS modes,
  security headers, and a `scratch`-based non-root Docker image.

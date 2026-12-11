# go2serve

A lightweight static file webserver. Secure defaults, single binary, deploy anywhere with a single command.

## Design principles

- Standard library first — exactly three dependencies, all under `golang.org/x/*` (the Go team's extended stdlib), pinned by hash and verified at build
- Emphasis on secure default operation — path traversal prevention, security headers, per-IP rate and connection limits, TLS 1.2+ when HTTPS is enabled
- Hidden files are never served — dotfiles such as `.git/`, `.env`, `.htpasswd`, Vim `.swp` files, and editor backups (`file~`, `#file#`) return 404 and are omitted from directory listings. The top-level `.well-known/` directory (RFC 8615) is the deliberate exception, so `security.txt`, app-association files, etc. are served normally. Other backup names such as `*.bak` or `*.orig` are **not** hidden — keep them out of the document root.
- Lightweight — no CGO, single static binary, runs in a scratch Docker image

---

## 1. Configure!

Before running go2serve, you must configure which directory to serve. Edit `docker-compose.yml` and replace the placeholder volume path:

```yaml
volumes:
  - /path/to/files:/srv:ro    # <-- change /path/to/files to your intended webroot directory.
```

To keep your local path out of git, put it in a `docker-compose.override.yml` instead (git-ignored, and loaded automatically by `docker compose` and `make up`):

```yaml
services:
  go2serve:
    volumes:
      - /home/your/website:/srv:ro
```

For HTTPS, uncomment the relevant port and command lines in the same file. See the [Usage](#usage) section for details.

A `QUICKSTART.md` guide is included for the fastest path from clone to running server.

---

## 2. Build and install!

### Docker (recommended)

```bash
make up
```

A `docker-compose.yml` is provided with the HTTP-only configuration as the default, and HTTPS variants as comments. Edit the volume path and uncomment the relevant lines for your setup. See `QUICKSTART.md` for a step-by-step walkthrough.

To build the image manually:

```bash
docker build -t go2serve .
```

### From source

Requires Go 1.26+ (the exact toolchain pinned in `go.mod` is downloaded automatically).

```bash
make build-bin
```

This builds a static binary (`CGO_ENABLED=0`) with the same flags as the Docker build, so it is
reproducible (see below). A plain `go build .` also works, but without those flags it may be
dynamically linked and its hash will not match a release build.

To stamp a different version string into the binary (this changes the binary, so its hash will
no longer match a reproducible build of the release):

```bash
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=vX.Y.Z" -o go2serve .
```

The current version is printed at startup and can be checked with:

```bash
go2serve --version
```

---

## Supply chain & reproducible builds

go2serve ships no prebuilt binaries or images — you build it yourself, and you can
*verify* that your build matches the source. Trust rests on three things rather than on
trusting a binary from a stranger:

- **Minimal, pinned dependencies.** Exactly three modules, all `golang.org/x/*` (the Go
  team's extended stdlib), pinned by cryptographic hash in `go.sum` and enforced at build
  with `go mod verify`. CGO is off, so the binary is fully static.
- **Reproducible builds.** The Go toolchain is pinned in `go.mod`, the Docker base image
  is pinned by immutable `@sha256` digest, and builds use `-trimpath` and `-buildvcs=false`.
  For a given **OS and architecture**, the same Go version + same commit ⇒ a
  **byte-identical** binary (a Linux build won't match a macOS build — that's expected;
  reproducibility is per-platform).
- **Signed release tags.** Every release tag is signed; the source is provably the
  maintainer's.

### Build it yourself — and verify

```bash
make verify        # go mod verify, build, and print the binary's sha256
```

Run from a clean checkout of a release tag (`make verify` refuses to run on a modified tree, and
always builds with the toolchain pinned in `go.mod`). The printed `sha256` should match what another
builder **on the same OS and architecture** gets — that is the proof your binary is the
published source and nothing else. A native Linux build of a given architecture matches the
Docker build (`make build`) for that architecture, since both use the same flags and the
digest-pinned toolchain.

### Verify the source is authentic

```bash
git verify-tag vX.Y.Z
```

A valid signature confirms the tagged commit is the maintainer's. See
[`SECURITY.md`](SECURITY.md) for the threat model, dependency detail, and signing setup.

---

## Usage

### HTTP only (LAN / internal)

No certificates needed. Suitable for trusted networks only: traffic is unencrypted.

```bash
go2serve --root /path/to/files
```

On localhost or a LAN, also set `--allowed-hosts` to the names you use to reach the server
(e.g. `--allowed-hosts localhost,files.lan,192.168.1.10`). Without it, a malicious web page
opened by anyone on your network could use DNS rebinding to read your files through their
browser.

Docker:

```bash
docker run -p 80:8080 \
  -v /path/to/files:/srv:ro \
  go2serve --root /srv
```

### HTTPS — Let's Encrypt (automatic)

Requires a public domain name with DNS pointing at this server, and port 80 reachable from the internet for the ACME challenge.

```bash
go2serve --root /path/to/files --domain example.com --cache-dir /path/to/certs
```

Docker (using docker-compose.yml is recommended — see `QUICKSTART.md`):

```bash
docker run -p 80:8080 -p 443:8443 \
  -v /path/to/files:/srv:ro \
  -v go2serve-certs:/certs \
  go2serve --root /srv --domain example.com
```

Certificates are obtained on first connection and renewed automatically. The named volume `go2serve-certs` is managed by Docker — no directory setup needed.

### HTTPS — manual certificates

```bash
go2serve --root /path/to/files --cert /path/to/cert.pem --key /path/to/key.pem --host example.com
```

Docker:

```bash
docker run -p 80:8080 -p 443:8443 \
  -v /path/to/files:/srv:ro \
  -v /path/to/certs:/certs:ro \
  go2serve --root /srv --cert /certs/cert.pem --key /certs/key.pem --host example.com
```

The certificate and key are loaded at startup, and go2serve exits with an error if they are
missing, unreadable or don't match. They are re-read from disk every 60 seconds, so rotation
requires no restart (a bad replacement is logged and the previous certificate kept).

The certificate, key and Let's Encrypt cache directory must be **outside** `--root`; go2serve
refuses to start otherwise, since they would be served as ordinary files. The check compares
paths as go2serve sees them, so it cannot detect a hard link, or (in Docker) a certs
directory on the host that is itself inside the directory mounted as `/srv`. Keep certificates
in a host directory that is not under your content directory.

---

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--version` | | Print version and exit |
| `--root` | *(required)* | Directory to serve files from. It is opened once at startup: changing files inside it takes effect immediately, but replacing the directory itself (renaming a new tree into place, or repointing a symlink) needs a restart. |
| `--domain` | | Domain for Let's Encrypt. Enables HTTPS. Mutually exclusive with `--cert`/`--key`. |
| `--host` | | Hostname for the HTTP→HTTPS redirect (manual HTTPS mode, required there). Must be a bare hostname or IP address (no scheme, port or path). Requests with a different `Host` header are rejected with 400; others are redirected to `https://<host>/…` on port 443. Has no effect in HTTP-only or Let's Encrypt mode. |
| `--cache-dir` | `/certs` | Directory to cache Let's Encrypt certificates and keys. Must be outside `--root`. |
| `--cert` | | TLS certificate file (PEM). Requires `--key`. Must be outside `--root`. |
| `--key` | | TLS private key file (PEM). Requires `--cert`. Must be outside `--root`. |
| `--http-addr` | `:8080` | Address for the HTTP listener |
| `--https-addr` | `:8443` | Address for the HTTPS listener |
| `--timeout` | `30s` | Read timeout per request (time allowed to send the full request). Keep-alive connections idle for twice this long are closed. Header reads are bounded separately at 5s. Must be greater than 0. |
| `--write-timeout` | `0` | Absolute time limit for writing each response. `0` disables it, so large downloads are never truncated; slow readers are then handled by `--write-stall-timeout`. A positive value caps total response time per request. |
| `--write-stall-timeout` | `60s` | When `--write-timeout` is `0`: drop a connection (on HTTP/2, reset the stream) once a single response write, at most 32 KB, does not complete within this long. A download of any size is never cut off while the client reads faster than about 32 KB per period (~0.5 KB/s at the default); a client that stops or nearly stops reading cannot hold its connection, or its HTTP/2 streams, forever. `0` disables. |
| `--hsts-max-age` | `0` | If non-zero, sets `Strict-Transport-Security: max-age=N` on HTTPS responses. Only takes effect in HTTPS mode. Do not enable until HTTPS is confirmed working. |
| `--csp` | | If set, the value is sent as the `Content-Security-Policy` header on every response. The appropriate value depends on the content being served. |
| `--no-listing` | | Disable directory listings. Directories without a servable `index.html` return 403; a listing is never produced. |
| `--max-conns` | `10000` | Maximum concurrent connections per listener. `0` disables the limit. |
| `--max-conns-per-ip` | `100` | Maximum concurrent connections from one client IP (IPv6 per /64), and maximum requests it can have in progress (HTTP/2 streams count). Extra connections are closed immediately; extra requests get 429. `--trusted-proxies` are exempt. `0` disables the limit. The limit applies to the address go2serve sees: if every client arrives from one address (see below), it is shared by all of them. |
| `--rate-limit` | `100` | Per-IP requests per second. `0` disables rate limiting. |
| `--rate-burst` | `200` | Per-IP burst allowance (initial and max tokens). |
| `--trusted-proxies` | | Comma-separated IPs or CIDRs (e.g. `10.0.0.1,10.0.0.2`) whose `X-Forwarded-For` header is trusted for rate limiting, and which are exempt from `--max-conns-per-ip`. Without this, all requests are rate-limited by their direct connection address. |
| `--allowed-hosts` | | Comma-separated hostnames accepted in the `Host` header for file requests; others get 421. Empty accepts any. Recommended for localhost/LAN use (blocks DNS rebinding). |

In HTTPS mode, the HTTP listener redirects all requests to HTTPS. In HTTP-only mode, the HTTP listener serves files directly. Only `GET` and `HEAD` are accepted; other methods get 405.

Invalid values (a negative duration or limit, a non-finite `--rate-limit`, `--root /`) stop go2serve at startup, and flags that have no effect in the selected mode are reported as warnings.

### Rate limiting

Rate limiting is per-IP using a token bucket algorithm. Each client IP gets an independent bucket that refills at `--rate-limit` tokens per second up to `--rate-burst`. Requests that exceed the limit receive a `429 Too Many Requests` response.

When behind a reverse proxy, all traffic arrives from the proxy's IP, which defeats per-IP rate limiting. Use `--trusted-proxies` to tell go2serve to extract the real client IP from the `X-Forwarded-For` header instead:

```bash
# Trust a single reverse proxy
go2serve --root /srv --trusted-proxies 10.0.0.1

# Trust a reverse-proxy container by its fixed address
# (give it a static ipv4_address on a user-defined compose network)
go2serve --root /srv --trusted-proxies 172.20.0.10

# Trust multiple proxies
go2serve --root /srv --trusted-proxies 10.0.0.1,10.0.0.2
```

Only the rightmost non-trusted IP in the `X-Forwarded-For` chain is used, which prevents clients from spoofing their IP by prepending fake entries to the header. Entries may be bare IPs, `ip:port` or `[ipv6]:port`; if go2serve meets an entry it cannot parse, it stops and uses the proxy's own address rather than trusting anything further left.

Only include your actual proxy IPs. In particular, never trust a whole Docker network such as `172.17.0.0/16`: it contains the bridge gateway, and in common setups (Docker Desktop, the userland proxy) every outside client arrives from the gateway address, so every client could set its own `X-Forwarded-For`. go2serve warns at startup about ranges broader than /24 (IPv4) or /64 (IPv6).

In those same setups the rate limit and `--max-conns-per-ip` apply to the gateway address, so they are shared by every client: one client that uses up the limit (100 slow connections, say) locks everyone else out, and a busy site can hit it legitimately. Check which address go2serve sees for an outside client before relying on per-IP limits. If it is always the gateway, publish the port in a way that preserves client addresses (on Linux with Docker's default iptables setup, published ports keep IPv4 client addresses, but clients that reach an IPv4-only container over IPv6 arrive through the userland proxy) or put a reverse proxy in front and list it in `--trusted-proxies`. Failing that, raise `--max-conns-per-ip` or set it to `0` and rely on `--max-conns`.

---

## Stopping and restarting

The server shuts down gracefully on `SIGTERM` or `SIGINT` (Ctrl+C), giving in-flight requests up to 10 seconds to finish before exiting. Longer downloads are cut off (Docker's default stop timeout is also 10 seconds).

There is no built-in HTTP control endpoint — a shutdown endpoint on a public file server would be a security risk.

**Docker:**

```bash
docker stop <container>    # graceful shutdown (sends SIGTERM)
docker start <container>   # start again
docker restart <container> # stop then start
```

The container lifecycle is the server lifecycle — starting and stopping the container starts and stops the server.

To start automatically on boot and restart on crash, add `--restart unless-stopped` to your `docker run` command:

```bash
docker run --restart unless-stopped -p 80:8080 \
  -v /path/to/files:/srv:ro \
  go2serve --root /srv
```

**Bare binary:**

```
Ctrl+C              # interactive
kill <pid>          # from another terminal (SIGTERM)
```

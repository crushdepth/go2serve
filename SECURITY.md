# Security

go2serve is built to be a small, auditable static file server with a deliberately
minimal attack surface. This document describes what it defends against, what it does
*not*, how its dependencies are controlled, and how to verify that a build matches the
published source.

## Reporting a vulnerability

Please report security issues privately via GitHub's **"Report a vulnerability"**
(Security → Advisories) on the [repository](https://github.com/crushdepth/go2serve).
This keeps the report confidential until a fix is available. Please do not open a public
issue for a suspected vulnerability.

## Supported versions

Security fixes are made against the latest tagged release. Older tags are not patched.

## Threat model

### What go2serve defends against

- **Path traversal and symlink escape.** Every request path is cleaned and resolved; a
  path that resolves outside the document root — including via symlinks — gets the same
  404 as a missing file, so responses do not reveal what exists outside the root. The
  final open goes through an `os.Root` handle, which cannot leave the root even if the
  path changes after it was checked.
- **Hidden-file exposure.** Dotfiles (`.git/`, `.env`, `.htpasswd`, Vim `.swp` files,
  etc.) and editor backups (`file~`, `#file#`) return 404 and are omitted from directory
  listings, whether referenced directly or reached through a non-dotfile symlink. The
  top-level `.well-known/` (RFC 8615) is the deliberate exception so `security.txt`, ACME
  challenges, and app-association files are served. Other backup names (`*.bak`, `*.orig`)
  are **not** hidden.
- **Special files.** Only regular files and directories are served; FIFOs, sockets and
  device nodes return 404 (opening a FIFO would otherwise block a request forever).
- **Directory listings.** With `--no-listing`, a directory without a servable
  `index.html` returns 403, and reading a directory fails outright, so a listing is never
  produced.
- **Secrets next to content.** go2serve refuses to start if the TLS key, certificate or
  Let's Encrypt cache is inside the document root, or if the root is `/`. The check is by
  path, as go2serve sees it: it does not detect a hard link, or a Docker bind mount whose
  host directory is inside the one mounted as the document root.
- **Transport security.** When HTTPS is enabled, TLS 1.2+ only (set explicitly in both
  HTTPS modes). The default, HTTP-only mode is unencrypted and meant for trusted networks.
- **Response headers.** Optional HSTS (HTTPS listener only), configurable CSP, and the
  `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy` headers are set on
  every response, including 429s and redirects. Only `GET` and `HEAD` are accepted.
- **Resource exhaustion.** Per-IP token-bucket rate limiting; a per-IP cap on concurrent
  connections and on in-progress requests (HTTP/2 streams count, until their response is
  flushed), and a global connection cap per listener; at most 100 streams per HTTP/2
  connection; a write-stall timeout, per connection and per HTTP/2
  stream, that drops clients that stop (or nearly stop) reading a response; bounded header size (32 KiB) and header/read/idle timeouts with a
  slowloris guard; throttled logging of TLS handshake errors. Flag values that would
  silently disable a limit (NaN, negative durations) are refused.
- **DNS rebinding (opt-in).** `--allowed-hosts` rejects requests for any other `Host`.
  Set it when serving on localhost or a LAN, where network position is the only access
  control; without it, a web page can rebind its own name to your server's address and
  read your files through a visitor's browser.
- **No control surface.** There is no HTTP shutdown or admin endpoint; the process
  lifecycle is the server lifecycle.

### What it does *not* defend against (non-goals)

- **Authentication / authorization.** go2serve serves everything under the document root
  to everyone. Put it behind a reverse proxy or VPN if you need access control.
- **Someone who can write to the document root.** Policy checks (hidden files, listings)
  run on the resolved path before the file is opened. Because the open itself goes
  through `os.Root`, racing that window can never reach a file *outside* the root, but a
  writer who swaps paths at the right moment could get a hidden file *inside* the root
  served, or make a request hang by swapping in a FIFO. Note that `:ro` stops only the
  container from writing; a deploy job, CMS or other user writing to the host directory
  is still a writer. **Treat write access to the document root as full control of what
  is served.**
- **Untrusted uploads.** Everything under the root is served from the site's origin, so
  HTML, SVG or other active content runs as script there. If any part of the root holds
  files from untrusted users, serve it from a separate origin, or set a restrictive
  `--csp` such as `default-src 'none'; sandbox`.
- **CDN / DDoS-scale traffic.** The rate limiter protects a single instance; it is not a
  substitute for an edge network.

## Dependencies

go2serve has exactly **three** dependencies, all under `golang.org/x/*` — the Go team's
own extended standard library:

| Module | Purpose |
|---|---|
| `golang.org/x/crypto` | Let's Encrypt / ACME (`autocert`) |
| `golang.org/x/net` | connection-limit listener (`netutil`) |
| `golang.org/x/text` | indirect (transitive of the above) |

There is no third-party transitive sprawl. All three are pinned by cryptographic hash in
`go.sum`, and the build enforces those hashes with `go mod verify`. CGO is disabled, so the
binary is fully static.

## Reproducible builds

The build is deterministic: the Go toolchain is pinned (`toolchain` in `go.mod`), the
Docker base image is pinned by immutable `@sha256` digest, and builds use `-trimpath`
(strip local paths) and `-buildvcs=false` (drop the VCS stamp). For a given **OS and
architecture**, the same Go version and commit produce a **byte-identical** binary.
Reproducibility is per-platform: a Linux build will not match a macOS build, and a native
Linux build of a given architecture matches the Docker build for that architecture.

### Verify a build

With Go installed:

```bash
make verify        # runs `go mod verify`, builds, and prints the binary sha256
```

Run it from a clean checkout of a release tag; the printed `sha256` should match what
another builder on the same OS/architecture gets.

`make verify` refuses to run on a modified or untracked-file tree (`go build` compiles every
`.go` file present), and the Makefile sets `GOTOOLCHAIN` to the exact version pinned in
`go.mod`, downloading it (checksum-verified) if needed. That matters because the `toolchain`
line in `go.mod` only *upgrades* an older local Go; a newer local Go would otherwise be used
as-is. If you run `go build` by hand, force the pinned compiler the same way:

```bash
GOTOOLCHAIN=go1.26.12 go build ...
```

A hash mismatch from a different toolchain means a different *compiler*, not a tampered
source — but matching the pinned toolchain is what makes the comparison meaningful.

The pinned toolchain and modules do not update themselves. CI runs `govulncheck` against
them on every push and weekly, and Dependabot proposes updates; when the `golang` base
image is bumped, bump the `toolchain` line in `go.mod` to the same version.

## Verify the source is authentic

Release tags are **signed**. After fetching tags:

```bash
git verify-tag vX.Y.Z
```

A valid signature confirms the tagged commit is the maintainer's.

### Release signing key

Tags are signed with a dedicated SSH key (separate from any authentication key). As of this
writing the fingerprint is:

```
SHA256:jcxNYkyxwiNeByLFGSKwAIBNGVGNm+ROVPgFXfM2U1s   (ssh-ed25519)
```

The authoritative, always-current list of the maintainer's signing keys is published by
GitHub at <https://api.github.com/users/crushdepth/ssh_signing_keys> — that list, not the
snapshot above, is canonical if they ever differ. To verify a tag
locally, add the key to your SSH `allowed_signers` file and point git at it:

```bash
mkdir -p ~/.config/git
echo 'simon@isengard.biz ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGRnvWbtyYb2u5k0BGBZagl4qUXqfwXM8ZEe/q0HQBnV' \
  >> ~/.config/git/allowed_signers
git config gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers
git verify-tag vX.Y.Z
```

### Maintainer: one-time signing setup

`make tag TAG=vX.Y.Z` creates a signed tag. The signing config is **repo-local** (it does
not affect your other repositories), so run these from the repo root:

```bash
# Generate a dedicated, passphrase-protected signing key (separate from auth keys):
ssh-keygen -t ed25519 -a 100 -C "go2serve release signing" -f ~/.ssh/id_ed25519_go2serve_signing

# Point this repo's signing at it:
git config --local gpg.format ssh
git config --local user.signingkey ~/.ssh/id_ed25519_go2serve_signing.pub
git config --local tag.gpgsign true
```

Then register the **public** key on GitHub as a **Signing Key** (Settings → SSH and GPG
keys → New SSH key → Key type: *Signing Key*) so signed tags show "Verified".

To avoid re-entering the passphrase each release, load the key into an agent for the
session: `ssh-add ~/.ssh/id_ed25519_go2serve_signing`.

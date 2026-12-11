PROJECT := go2serve
BIN     := go2serve

# Reproducible build flags, identical to the Dockerfile build line. -trimpath
# strips local paths; -buildvcs=false drops the VCS stamp so builds are
# deterministic across git/tarball checkouts.
GO_BUILD_FLAGS := -trimpath -buildvcs=false -ldflags="-s -w"

# Force exactly the toolchain pinned in go.mod. The go.mod `toolchain` line on
# its own only *upgrades* an older local Go; a newer local Go would be used
# as-is and produce a different binary. GOTOOLCHAIN=<version> downloads the
# pinned release (checksum-verified) if it is not installed.
export GOTOOLCHAIN := $(shell sed -n 's/^toolchain //p' go.mod)

.PHONY: build up down restart logs status build-bin verify tag check-clean

build:
	docker compose -p $(PROJECT) build

up: build
	docker compose -p $(PROJECT) up -d

down:
	docker compose -p $(PROJECT) down

restart:
	docker compose -p $(PROJECT) restart

logs:
	docker compose -p $(PROJECT) logs -f

status:
	docker compose -p $(PROJECT) ps

# Native reproducible build (no Docker). Requires Go; GOTOOLCHAIN above makes it
# use the pinned compiler whatever Go version is installed.
build-bin:
	CGO_ENABLED=0 go build $(GO_BUILD_FLAGS) -o $(BIN) .

# Verify dependencies against go.sum, then build and print the binary's sha256 so two
# independent builders (on the same OS/arch) can confirm an identical artifact.
verify: check-clean
	go mod verify
	$(MAKE) build-bin
	@sha256sum $(BIN)

# Cut a signed release tag:  make tag TAG=vX.Y.Z
# Requires a git signing key (see SECURITY.md). Verify with: git verify-tag <tag>
tag: check-clean
	@test -n "$(TAG)" || { echo "usage: make tag TAG=vX.Y.Z"; exit 1; }
	@case "$(TAG)" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "TAG must look like vX.Y.Z"; exit 1;; esac
	git tag -s $(TAG) -m "$(TAG)"
	@echo "Signed tag $(TAG) created. Verify with: git verify-tag $(TAG)"

# `go build .` compiles every .go file in the directory, tracked or not, so a
# release build or tag from a dirty tree would not match the committed source.
# Skipped outside a git checkout (e.g. a release tarball).
check-clean:
	@if git rev-parse --git-dir >/dev/null 2>&1; then \
	  dirty="$$(git status --porcelain; git ls-files --others -- '*.go')"; \
	  if [ -n "$$dirty" ]; then \
	    echo "working tree is not clean (commit or stash first):"; echo "$$dirty"; exit 1; \
	  fi; \
	fi

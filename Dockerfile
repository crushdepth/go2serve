# Base image pinned by immutable digest (multi-arch index, so arm64 is preserved).
# The tag (1.26.12-alpine) is informational; the @sha256 digest is what actually
# fixes the image. Keep the Go patch in lockstep with the toolchain in go.mod.
# To bump: docker buildx imagetools inspect golang:1.26-alpine, then update both.
FROM golang:1.27.0-alpine@sha256:4c9fe60190a2a3350ddc51de80d0224b8a6698d12bdfc999fee45ea9d6c46dbc AS builder
WORKDIR /build
COPY go.mod go.sum ./
# go mod verify fails the build if any cached module deviates from go.sum.
RUN go mod download && go mod verify
COPY . .
# Reproducible build flags: -trimpath strips local filesystem paths; -buildvcs=false
# drops the embedded VCS revision/time/dirty stamp so a git-tree build and a tarball
# build of the same commit produce byte-identical binaries.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags="-s -w" -o go2serve .
RUN echo "go2serve:x:10847:10847::/:" > /etc/go2serve-passwd \
 && echo "go2serve:x:10847:" > /etc/go2serve-group \
 && mkdir /certs && chown 10847:10847 /certs

FROM scratch
COPY --from=builder /build/go2serve /go2serve
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /etc/go2serve-passwd /etc/passwd
COPY --from=builder /etc/go2serve-group /etc/group
COPY --from=builder --chown=10847:10847 /certs /certs
# Numeric UID:GID so orchestrators (e.g. Kubernetes runAsNonRoot) can verify non-root.
USER 10847:10847
EXPOSE 8080 8443
ENTRYPOINT ["/go2serve"]

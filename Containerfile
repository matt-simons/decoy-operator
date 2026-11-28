# Production image. Base images are pinned by digest; update both together
# (`make image-bases` prints the current digests).
#   UBI 9.9 go-toolset (Go 1.27.3), 2026-11-22
#   UBI 9.9 ubi-micro, 2026-11-12
FROM registry.access.redhat.com/ubi9/go-toolset:9.9@sha256:23c7cb17e9c53a65f9ab01f2edf1a4e07c9a9dc2258ed63d69e06925e7cea381 AS build
ARG VERSION=dev
# go.mod pins Go 1.27.4 (GO-2026-6859 is fixed there); this image has
# 1.27.3, so Go fetches 1.27.4, verified against the Go checksum database.
# Use GOTOOLCHAIN=local once Red Hat ships go-toolset with 1.27.4.
ENV GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOFLAGS=-mod=readonly
WORKDIR /opt/app-root/src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/
RUN go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=${VERSION}" -o manager ./cmd

FROM registry.access.redhat.com/ubi9/ubi-micro:9.9@sha256:dbd325b96bcd432dd42816d31412bdf1dc0fb973b79ed310344bc23c76c068db
ARG VERSION=dev
LABEL org.opencontainers.image.title="decoy-operator" \
      org.opencontainers.image.description="Decoy credentials, honey paths and automatic response for Kubernetes and OpenShift" \
      org.opencontainers.image.version="${VERSION}" \
      name="decoy-operator" version="${VERSION}" \
      summary="Decoy credentials and honey paths for OpenShift"
COPY --from=build /opt/app-root/src/manager /manager
# OpenShift assigns an arbitrary non-root UID; this is the fallback.
USER 65532
ENTRYPOINT ["/manager"]

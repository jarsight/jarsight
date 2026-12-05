# syntax=docker/dockerfile:1

# Build stage: a static binary for the target platform, compiled on the
# build platform (no emulation needed for multi-arch images).
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG TARGETOS TARGETARCH
ARG VERSION=dev COMMIT=none DATE=unknown
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
      -o /out/jarsight ./cmd/jarsight

# Runtime stage: distroless "static" has CA certificates (for OSV.dev over
# HTTPS), no shell or package manager, and runs as an unprivileged user
# whose home directory holds the vulnerability cache.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

LABEL org.opencontainers.image.title="jarsight" \
      org.opencontainers.image.description="Security scanner for Android apps: libraries, known vulnerabilities, manifest issues, secrets and trackers" \
      org.opencontainers.image.url="https://jarsight.dev" \
      org.opencontainers.image.source="https://github.com/jarsight/jarsight" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/jarsight /usr/local/bin/jarsight
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/share/doc/jarsight/
COPY data/LICENSE-exodus-trackers.md data/LICENSE-retirejs.md /usr/share/doc/jarsight/

# Mount the directory with the APK here: docker run -v "$PWD:/work" ...
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/jarsight"]
CMD ["--help"]

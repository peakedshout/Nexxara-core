# Multi-stage hardened container build for Nexxara.
# Build profiles:
#   docker build -f deploy/Dockerfile --build-arg PROFILE=full -t nexxara:latest .
#   docker build -f deploy/Dockerfile --build-arg PROFILE=seed -t nexxara-seed:latest .
#   docker build -f deploy/Dockerfile --build-arg PROFILE=core -t nexxara-core:latest .

FROM golang:1.27-alpine AS builder
ARG PROFILE=full
ARG VERSION=v0.1.0
ARG BUILD_COMMIT=unknown
ARG BUILD_DATE=unknown
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN set -eu; \
    case "${PROFILE}" in \
      full) TAGS="" ;; \
      seed) TAGS="no_xray no_nxrpc" ;; \
      core) TAGS="no_xray no_nxrpc no_ssh no_cluster no_graph no_admission no_forward no_proxy" ;; \
      *)    echo "invalid PROFILE=${PROFILE}" >&2; exit 1 ;; \
    esac; \
    LDFLAGS="-s -w -X github.com/peakedshout/Nexxara-core/pkg/model.Version=${VERSION} -X github.com/peakedshout/Nexxara-core/pkg/model.BuildCommit=${BUILD_COMMIT} -X github.com/peakedshout/Nexxara-core/pkg/model.BuildDate=${BUILD_DATE}"; \
    CGO_ENABLED=0 go build -trimpath -tags "${TAGS}" -ldflags="${LDFLAGS}" -o /out/nexxara ./cmd/nexxara

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 nexxara \
    && adduser -S -D -H -u 10001 -G nexxara -s /sbin/nologin nexxara \
    && mkdir -p /etc/nexxara/service /usr/share/doc/nexxara \
    && chown -R nexxara:nexxara /etc/nexxara \
    && chmod 0750 /etc/nexxara

COPY --from=builder /out/nexxara /usr/local/bin/nexxara
COPY --from=builder /src/LICENSE /src/THIRD_PARTY_LICENSES.md /usr/share/doc/nexxara/

USER nexxara
WORKDIR /etc/nexxara
VOLUME ["/etc/nexxara"]
EXPOSE 5202 5203/tcp 5203/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -S --spider http://127.0.0.1:5202/api/v1/health 2>&1 | grep -qE "HTTP/[0-9.]+ (200|401)" || exit 1

ENTRYPOINT ["/usr/local/bin/nexxara"]
CMD ["serve", "-c", "/etc/nexxara/manager.yaml"]

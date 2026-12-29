# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder

ARG VERSION=dev
ARG COMMIT=

RUN apk add --no-cache ca-certificates

WORKDIR /src

COPY go.mod go.sum ./
COPY third_party/pdf/go.mod ./third_party/pdf/
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w -X aruba-sign/internal/app.Version=${VERSION} -X aruba-sign/internal/app.Commit=${COMMIT}" \
    -o /out/aruba-sign \
    ./cmd/aruba-sign

# Minimal writable state/temp and persistent vault directories for non-root UID 65532.
RUN mkdir -p /out/tmp /out/data && chown 65532:65532 /out/tmp /out/data && chmod 0700 /out/tmp /out/data

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/aruba-sign /aruba-sign
COPY --from=builder --chown=65532:65532 /out/tmp /tmp
COPY --from=builder --chown=65532:65532 /out/data /data

USER 65532:65532

ENV HOME=/tmp \
    TMPDIR=/tmp \
    ARUBA_SIGN_NO_INPUT=1 \
    ARUBA_SIGN_NO_UPDATE_CHECK=1

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/aruba-sign", "csc", "healthcheck", "--url", "http://127.0.0.1:8080/healthz"]

ENTRYPOINT ["/aruba-sign"]
CMD ["csc", "serve", "--allow-non-loopback", "--listen", "0.0.0.0:8080", "--tls=false", "--token-env", "ARUBA_CSC_TOKEN", "--state-dir", "/tmp"]

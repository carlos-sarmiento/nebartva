# syntax=docker/dockerfile:1.7
# Nebartva quick start image. DEVELOPMENT ONLY. Build from the repository
# root: docker compose -f examples/quickstart/docker-compose.yaml build
FROM golang:alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg/filetransfers/go.mod pkg/filetransfers/go.sum ./pkg/filetransfers/
RUN go mod download
COPY . .
# The operator UI is served from the committed internal/httpapi/ui assets.
RUN for command in nebartva nebartva-canary nebartva-request-signer nebartva-mcp-proxy nebartva-agent; do \
      CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/$command ./cmd/$command || exit 1; \
    done \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/quickstart ./examples/quickstart/quickstart

FROM alpine:latest
COPY --from=build /out/ /usr/local/bin/
COPY --chmod=0755 examples/quickstart/bin/ /usr/local/bin/
# Mount points start world-writable (sticky) so every container can run as
# any uid:gid; a new named volume copies this mode.
RUN install -d -m 1777 /run/quickstart /run/nebartva-socket /var/lib/nebartva \
    && chmod -R a+rX /usr/local/bin
USER 10001:10001
WORKDIR /tmp

# syntax=docker/dockerfile:1.7
FROM node:alpine AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM golang:alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
# The nested file-transfer module is a local replacement of the root module.
COPY pkg/filetransfers/go.mod pkg/filetransfers/go.sum ./pkg/filetransfers/
RUN go mod download
COPY . .
COPY --from=frontend /src/internal/httpapi/ui ./internal/httpapi/ui
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nebartva ./cmd/nebartva \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nebartva-canary ./cmd/nebartva-canary \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nebartva-e2e ./cmd/nebartva-e2e \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nebartva-mcp-proxy ./cmd/nebartva-mcp-proxy \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nebartva-agent ./cmd/nebartva-agent \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nebartva-http ./cmd/nebartva-http \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nebartva-request-signer ./cmd/nebartva-request-signer

FROM alpine:latest

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 -S nebartva \
    && adduser -u 10001 -S -D -H -G nebartva nebartva \
    && install -d -m 1777 \
        /run/nebartva /run/nebartva-canary /run/nebartva-e2e /run/nebartva-mcp-proxy /run/nebartva-request-signer /var/lib/nebartva

COPY --from=build /out/nebartva /out/nebartva-canary /out/nebartva-e2e /out/nebartva-mcp-proxy /out/nebartva-agent /out/nebartva-request-signer /out/nebartva-http /usr/local/bin/
COPY --chmod=0644 LICENSE frontend/public/licenses/OFL-1.1-Figtree.txt /usr/share/licenses/nebartva/
COPY --from=frontend --chmod=0644 /src/internal/httpapi/ui/licenses/THIRD_PARTY_NOTICES.txt /usr/share/licenses/nebartva/

RUN chmod -R a+rX /usr/local/bin

USER 10001:10001
WORKDIR /var/lib/nebartva
EXPOSE 8680 8681
CMD ["/usr/local/bin/nebartva"]

.PHONY: all build check fmt fmt-check test race vet fuzz-smoke frontend resource-go filetransfers-go

all: check build

fmt:
	gofmt -w $$(find . -name '*.go' -type f)

fmt-check:
	test -z "$$(gofmt -l $$(find . -name '*.go' -type f))"

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fuzz-smoke:
	go test -run='^$$' -fuzz=FuzzCanonicalizeNeverPanics -fuzztime=50000x ./internal/canonicaljson
	go test -run='^$$' -fuzz=FuzzVerifyNeverPanics -fuzztime=50000x ./internal/identity

# The nested resource module (go/nebartvaresource) is its own module, so the
# root ./... patterns skip it. It must stay free of third-party requirements.
resource-go:
	test -z "$$(go -C go/nebartvaresource list -m -f '{{if not .Main}}{{.Path}}{{end}}' all)"
	go -C go/nebartvaresource vet ./...
	go -C go/nebartvaresource test -race -count=1 ./...

# The file-transfer module (pkg/filetransfers) is its own module too; the root
# module builds against it through a local replace and must never import back.
filetransfers-go:
	test -z "$$(go -C pkg/filetransfers list -m all | grep '^github.com/carlos-sarmiento/nebartva ')"
	go -C pkg/filetransfers vet ./...
	go -C pkg/filetransfers test -race -count=1 ./...

check: fmt-check vet test race fuzz-smoke resource-go filetransfers-go

frontend:
	npm ci --prefix frontend
	npm run --prefix frontend build
	npm test --prefix frontend

build: frontend
	go build ./cmd/...
	docker build -t nebartva:local .

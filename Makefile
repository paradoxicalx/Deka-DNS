VERSION ?= dev

.PHONY: build build-linux-arm64 test vet build-edge test-edge lint-edge

build:
	CGO_ENABLED=0 go build -ldflags "-s -w -X main.Version=$(VERSION)" -o bin/deka-dns ./cmd/deka-dns

build-linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "-s -w -X main.Version=$(VERSION)" -o bin/deka-dns-linux-arm64 ./cmd/deka-dns

test:
	go test -race ./...

vet:
	go vet ./...

build-edge:
	cd edge && cargo build --release

test-edge:
	cd edge && cargo test

lint-edge:
	cd edge && cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings

# Local checks: run `make check` before every commit.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
IMAGE   ?= vossken-server
PLATFORMS ?= linux/amd64,linux/arm64
IMAGE_TAGS ?= -t $(IMAGE):$(VERSION) -t $(IMAGE):latest
export CGO_ENABLED := 0

.PHONY: check fmt vet test vuln lint fuzz build dist release-files image image-local image-test

check: fmt vet test vuln

fmt:
	@out=$$(gofmt -l $$(git ls-files '*.go') $$(git ls-files --others --exclude-standard '*.go')); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

# -race needs cgo for the race runtime only; the binaries stay CGO_ENABLED=0.
TESTFLAGS ?=
test:
	CGO_ENABLED=1 go test -race $(TESTFLAGS) ./...

vuln:
	govulncheck ./...

lint:
	golangci-lint run ./...

# Short fuzz runs; raise FUZZTIME for longer sessions.
FUZZTIME ?= 30s
fuzz:
	go test -run '^$$' -fuzz '^FuzzRequestBodies$$' -fuzztime $(FUZZTIME) ./api
	go test -run '^$$' -fuzz '^FuzzPullQuery$$' -fuzztime $(FUZZTIME) ./api

# Binary for this machine.
build:
	go build -trimpath -ldflags '$(LDFLAGS)' -o bin/vossken ./cmd/vossken

# Static Linux binaries for the image, built on the host. So the image and the release hold the
# same programs, and a go.work with your own core works, too. Overwrites in place.
dist:
	mkdir -p dist/rootfs/data
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '$(LDFLAGS)' -o dist/linux_amd64/vossken ./cmd/vossken
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags '$(LDFLAGS)' -o dist/linux_arm64/vossken ./cmd/vossken

# The programs under their release names, with checksums. Used by the release on GitHub.
release-files: dist
	rm -rf dist/release && mkdir -p dist/release
	cp dist/linux_amd64/vossken dist/release/vossken-linux-amd64
	cp dist/linux_arm64/vossken dist/release/vossken-linux-arm64
	cd dist/release && if command -v sha256sum >/dev/null; then sha256sum vossken-*; else shasum -a 256 vossken-*; fi > SHA256SUMS

# Multi-arch image (linux/amd64 + linux/arm64). Stays in the build cache unless the Docker
# image store holds multi-platform images (Docker Desktop's containerd store: IMAGE_FLAGS=--load).
image: dist
	docker buildx build --platform $(PLATFORMS) --build-arg VERSION=$(VERSION) $(IMAGE_TAGS) $(IMAGE_FLAGS) .

# Image for this machine's architecture, loaded into the local Docker (used by image-test).
image-local: dist
	docker buildx build --load --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

image-test: image-local
	./scripts/image-test.sh $(IMAGE):latest

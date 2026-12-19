.PHONY: build install test check dist release

# The git tag is the version: v0.2.0 gives 0.2.0, later commits 0.2.0-3-gabc1234.
VERSION ?= $(shell git describe --tags --match 'v*' --dirty 2>/dev/null | sed 's/^v//' || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null)
LDFLAGS = -s -w -X aruba-sign/internal/app.Version=$(or $(VERSION),dev) -X aruba-sign/internal/app.Commit=$(COMMIT)

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/aruba-sign ./cmd/aruba-sign

PREFIX ?= $(HOME)/.local

install: build
	install -d $(PREFIX)/bin
	install -m 0755 bin/aruba-sign $(PREFIX)/bin/aruba-sign

test:
	go test -race ./...

check:
	go vet ./...
	cd third_party/pdf && go vet ./...

# Archives aruba-sign_<os>_<arch>.tar.gz (.zip on Windows) and checksums.txt.
dist:
	scripts/dist.sh "$(VERSION)" "$(COMMIT)"

# One action: make release VERSION=0.2.0
release:
	scripts/release.sh "$(VERSION)"

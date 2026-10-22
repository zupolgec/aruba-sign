.PHONY: build install test check release darwin-arm64 darwin-amd64 linux-amd64 windows-amd64

build:
	go build -trimpath -o bin/aruba-sign ./cmd/aruba-sign

PREFIX ?= $(HOME)/.local

install: build
	install -d $(PREFIX)/bin
	install -m 0755 bin/aruba-sign $(PREFIX)/bin/aruba-sign

test:
	go test -race ./...

check:
	go vet ./...
	cd third_party/pdf && go vet ./...

darwin-arm64 darwin-amd64 linux-amd64 windows-amd64:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=$(word 1,$(subst -, ,$@)) GOARCH=$(word 2,$(subst -, ,$@)) go build -trimpath -buildvcs=false -o dist/aruba-sign-$@$(if $(findstring windows,$@),.exe,) ./cmd/aruba-sign

release: darwin-arm64 darwin-amd64 linux-amd64 windows-amd64
	cd dist && shasum -a 256 aruba-sign-* > SHA256SUMS

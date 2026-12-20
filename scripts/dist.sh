#!/bin/sh
# Builds the release archives: aruba-sign_<os>_<arch>.tar.gz (.zip on Windows),
# each with the binary, README.md, LICENSE and shell completions, plus
# checksums.txt.
set -eu
version=$1
commit=$2
cd "$(dirname "$0")/.."
rm -rf dist && mkdir -p dist/completions
ldflags="-s -w -X aruba-sign/internal/app.Version=$version -X aruba-sign/internal/app.Commit=$commit"

# Completions are the same everywhere: generate them with a binary for this machine.
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "$ldflags" -o dist/host-aruba-sign ./cmd/aruba-sign
dist/host-aruba-sign completion bash >dist/completions/aruba-sign.bash
dist/host-aruba-sign completion zsh >dist/completions/_aruba-sign
dist/host-aruba-sign completion fish >dist/completions/aruba-sign.fish
dist/host-aruba-sign completion powershell >dist/completions/aruba-sign.ps1
rm dist/host-aruba-sign

for target in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
	os=${target%/*}
	arch=${target#*/}
	name=aruba-sign_${os}_${arch}
	exe=aruba-sign
	[ "$os" = windows ] && exe=aruba-sign.exe
	mkdir -p "dist/$name"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "$ldflags" -o "dist/$name/$exe" ./cmd/aruba-sign
	cp README.md LICENSE "dist/$name/"
	cp -R dist/completions "dist/$name/"
	if [ "$os" = windows ]; then
		(cd dist && zip -qr "$name.zip" "$name")
	else
		tar -C dist -czf "dist/$name.tar.gz" "$name"
	fi
	rm -rf "dist/$name"
done
rm -rf dist/completions
(cd dist && shasum -a 256 aruba-sign_* >checksums.txt)

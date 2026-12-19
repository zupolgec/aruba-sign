#!/bin/sh
# Builds the release archives: aruba-sign_<os>_<arch>.tar.gz (.zip on Windows),
# each with the binary and README.md, plus checksums.txt.
set -eu
version=$1
commit=$2
cd "$(dirname "$0")/.."
rm -rf dist && mkdir -p dist
for target in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
	os=${target%/*}
	arch=${target#*/}
	name=aruba-sign_${os}_${arch}
	exe=aruba-sign
	[ "$os" = windows ] && exe=aruba-sign.exe
	mkdir -p "dist/$name"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
		-ldflags "-s -w -X aruba-sign/internal/app.Version=$version -X aruba-sign/internal/app.Commit=$commit" \
		-o "dist/$name/$exe" ./cmd/aruba-sign
	cp README.md "dist/$name/"
	if [ "$os" = windows ]; then
		(cd dist && zip -qr "$name.zip" "$name")
	else
		tar -C dist -czf "dist/$name.tar.gz" "$name"
	fi
	rm -rf "dist/$name"
done
(cd dist && shasum -a 256 aruba-sign_* > checksums.txt)

#!/bin/sh
# One-action release: scripts/release.sh 0.2.0
# Clean main in sync with origin, a CHANGELOG section for the version, tests,
# archives, smoke test of the built binary, tag, push, GitHub release.
set -eu
version=${1:?usage: scripts/release.sh X.Y.Z}
case $version in
	[0-9]*.[0-9]*.[0-9]*) ;;
	*) echo "error: version must be X.Y.Z, got $version" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
tag=v$version
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || { echo "error: release from main" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "error: working tree not clean" >&2; exit 1; }
git fetch -q origin main
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || { echo "error: main differs from origin/main" >&2; exit 1; }
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && { echo "error: tag $tag exists" >&2; exit 1; }
notes=$(mktemp)
trap 'rm -f "$notes"' EXIT
awk -v v="$version" '
	$0 ~ "^## \\[" v "\\]" { on = 1; next }
	on && /^## \[/ { exit }
	on { print }
' CHANGELOG.md > "$notes"
[ -s "$notes" ] || { echo "error: CHANGELOG.md has no section ## [$version]" >&2; exit 1; }

make test check
commit=$(git rev-parse --short HEAD)
scripts/dist.sh "$version" "$commit"

# Smoke test the archive for this machine.
os=$(go env GOOS)
arch=$(go env GOARCH)
smoke=$(mktemp -d)
tar -C "$smoke" -xzf "dist/aruba-sign_${os}_${arch}.tar.gz"
got=$("$smoke/aruba-sign_${os}_${arch}/aruba-sign" version --json | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
rm -rf "$smoke"
[ "$got" = "$version" ] || { echo "error: built binary reports $got, not $version" >&2; exit 1; }

git tag -a "$tag" -m "aruba-sign $version"
git push -q origin "$tag"
gh release create "$tag" dist/aruba-sign_* dist/checksums.txt --title "aruba-sign $version" --notes-file "$notes"
echo "released $tag"

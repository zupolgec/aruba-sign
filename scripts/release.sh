#!/bin/sh
# One-action release: scripts/release.sh 0.3.0
# Clean main in sync with origin, a CHANGELOG section for the version, tests,
# archives and a smoke test here, then the tag. Pushing the tag starts
# .github/workflows/release.yml, which builds, attests and publishes the
# release: only attested archives are accepted by the installers.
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
[ -n "$(scripts/release-notes.sh "$version")" ] || { echo "error: CHANGELOG.md has no section ## [$version]" >&2; exit 1; }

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

rm -rf dist
git tag -a "$tag" -m "aruba-sign $version"
git push -q origin "$tag"
echo "tag $tag pushed: GitHub Actions builds, attests and publishes the release"
echo "follow it with: gh run watch \$(gh run list --workflow release.yml --limit 1 --json databaseId -q '.[0].databaseId')"

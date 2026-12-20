#!/bin/sh
# Installs aruba-sign from a GitHub release, after checking its SHA-256 and its
# provenance attestation (built by this repository's release workflow).
#
#   curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/zupolgec/aruba-sign/main/install.sh | sh
#
# Or download it, read it, then run it. Settings:
#   ARUBA_SIGN_VERSION      version to install (X.Y.Z), default the latest
#   ARUBA_SIGN_INSTALL_DIR  destination folder, default ~/.local/bin
# Verifying the attestation needs GitHub CLI (gh), without login.
set -eu

main() {
	repo=zupolgec/aruba-sign
	base=${ARUBA_SIGN_DOWNLOAD_BASE:-https://github.com/$repo}
	dest=${ARUBA_SIGN_INSTALL_DIR:-$HOME/.local/bin}

	# Plain http only for a test release server on this machine: the whole
	# host must be loopback, so http://127.0.0.1:80@other.host is refused.
	proto='=https'
	case $base in
		*"
"*) die "ARUBA_SIGN_DOWNLOAD_BASE deve essere https" ;;
	esac
	if printf '%s\n' "$base" | grep -Eq '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/[^@]*)?$'; then
		proto='=https,http'
	else
		case $base in
			https://*) ;;
			*) die "ARUBA_SIGN_DOWNLOAD_BASE deve essere https" ;;
		esac
	fi

	need tar
	if command -v curl >/dev/null 2>&1; then
		fetch() { curl --proto "$proto" --tlsv1.2 --max-filesize 209715200 -fsSL "$@"; }
		location() { curl --proto "$proto" --tlsv1.2 -fsSI "$1" | tr -d '\r' | sed -n 's/^[Ll]ocation: *//p' | tail -1; }
	elif command -v wget >/dev/null 2>&1; then
		fetch() { if [ "$1" = -o ]; then wget -q -O "$2" "$3"; else wget -q -O - "$1"; fi; }
		location() { wget -q -S --max-redirect=0 -O /dev/null "$1" 2>&1 | tr -d '\r' | sed -n 's/^ *[Ll]ocation: *//p' | tail -1; }
	else
		die "serve curl o wget"
	fi
	if command -v sha256sum >/dev/null 2>&1; then
		sha256() { sha256sum "$1" | cut -d' ' -f1; }
	elif command -v shasum >/dev/null 2>&1; then
		sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
	else
		die "serve sha256sum o shasum"
	fi
	command -v gh >/dev/null 2>&1 || die "serve GitHub CLI (gh) per verificare la provenienza della release: https://cli.github.com (non serve fare login)"

	case $(uname -s) in
		Darwin) os=darwin ;;
		Linux) os=linux ;;
		MINGW* | MSYS* | CYGWIN*) die "su Windows usare install.ps1: irm https://raw.githubusercontent.com/$repo/main/install.ps1 | iex" ;;
		*) die "sistema non supportato: $(uname -s)" ;;
	esac
	case $(uname -m) in
		x86_64 | amd64) arch=amd64 ;;
		arm64 | aarch64) arch=arm64 ;;
		*) die "architettura non supportata: $(uname -m)" ;;
	esac

	if [ -n "${ARUBA_SIGN_VERSION:-}" ]; then
		tag=v${ARUBA_SIGN_VERSION#v}
	else
		tag=$(location "$base/releases/latest")
		tag=${tag##*/releases/tag/}
	fi
	printf '%s\n' "$tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' ||
		die "versione non valida o non trovata: $tag (controllare la connessione o $base/releases)"

	name=aruba-sign_${os}_${arch}
	tmp=
	work=$(mktemp -d)
	trap 'rm -rf "$work"; [ -z "$tmp" ] || rm -f "$tmp"' EXIT
	# Same limits as aruba-sign upgrade; checked after the download because
	# wget, and curl before 8.4 on a stream of unknown length, do not stop it.
	get() {
		fetch -o "$work/$1" "$base/releases/download/$tag/$1" || return 1
		[ $(($(wc -c <"$work/$1"))) -le "$2" ] || die "$1 troppo grande: niente installato"
	}
	get "$name.tar.gz" 209715200 || die "release $tag non trovata per $os/$arch"
	get checksums.txt 1048576 || die "checksums.txt della release $tag non trovato"
	get attestations.intoto.jsonl 10485760 || die "attestazione della release $tag non trovata"

	want=$(awk -v n="$name.tar.gz" '$2 == n || $2 == "*" n { print $1 }' "$work/checksums.txt")
	[ -n "$want" ] && [ "$want" = "$(sha256 "$work/$name.tar.gz")" ] || die "SHA-256 dell'archivio non corrispondente: niente installato"
	gh attestation verify "$work/$name.tar.gz" --bundle "$work/attestations.intoto.jsonl" \
		--repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" \
		--source-ref "refs/tags/$tag" --deny-self-hosted-runners >/dev/null 2>&1 ||
		die "provenienza della release non verificata: niente installato"

	tar -xzf "$work/$name.tar.gz" -C "$work" "$name/aruba-sign"
	mkdir -p "$dest"
	tmp=$(mktemp "$dest/.aruba-sign-new.XXXXXX")
	cat "$work/$name/aruba-sign" >"$tmp"
	chmod 755 "$tmp"
	got=$("$tmp" version --json | sed -n 's/.*"version":"\([^"]*\)".*/\1/p') || die "il binario scaricato non parte"
	[ "$got" = "${tag#v}" ] || die "il binario scaricato risponde $got invece di ${tag#v}: niente installato"
	installed="aruba-sign $got"
	mv -f "$tmp" "$dest/aruba-sign"
	tmp=

	echo "$installed installato in $dest/aruba-sign"
	case :$PATH: in
		*:"$dest":*) ;;
		*) echo "aggiungere la cartella al PATH: export PATH=\"$dest:\$PATH\"" ;;
	esac
	echo "Per iniziare: aruba-sign profile add NOME --store 1password|keychain|none; per gli agenti: aruba-sign skill"
}

need() { command -v "$1" >/dev/null 2>&1 || die "serve $1"; }
die() {
	echo "error: $*" >&2
	exit 1
}

main "$@"

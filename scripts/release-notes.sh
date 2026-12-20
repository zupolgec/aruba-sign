#!/bin/sh
# Prints the CHANGELOG.md section of a version: the release notes.
set -eu
cd "$(dirname "$0")/.."
awk -v v="$1" '
	$0 ~ "^## \\[" v "\\]" { on = 1; next }
	on && /^## \[/ { exit }
	on { print }
' CHANGELOG.md

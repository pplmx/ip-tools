#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || -z "${1:-}" ]]; then
    echo "usage: $0 <release-tag>" >&2
    exit 2
fi

raw_tag="$1"
tag="${raw_tag#refs/tags/}"
if [[ ! "$tag" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "invalid release tag '$raw_tag' (expected vX.Y.Z or X.Y.Z)" >&2
    exit 1
fi
version="${tag#v}"

if [[ ! -f Cargo.toml || ! -f CHANGELOG.md ]]; then
    echo "validate-release.sh must run from the repository root" >&2
    exit 1
fi

cargo_version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
if [[ -z "$cargo_version" ]]; then
    echo "could not read package version from Cargo.toml" >&2
    exit 1
fi
if [[ "$version" != "$cargo_version" ]]; then
    echo "release tag '$raw_tag' does not match Cargo.toml version '$cargo_version'" >&2
    exit 1
fi
if ! grep -Fq "## [$cargo_version]" CHANGELOG.md; then
    echo "CHANGELOG.md is missing a '## [$cargo_version]' release section" >&2
    exit 1
fi

#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 || -z "${1:-}" || -z "${2:-}" ]]; then
    echo "usage: $0 <rust-target> <release-tag>" >&2
    exit 2
fi

target="$1"
tag="${2#refs/tags/}"

case "$target" in
    x86_64-apple-darwin)
        os_name=macos
        architecture=x86_64
        postfix=""
        expected_arch='x86_64|x86-64'
        ;;
    aarch64-apple-darwin)
        os_name=macos
        architecture=arm64
        postfix=""
        expected_arch='arm64|aarch64'
        ;;
    x86_64-unknown-linux-gnu)
        os_name=linux
        architecture=x86_64
        postfix=""
        expected_arch='x86_64|x86-64'
        ;;
    aarch64-unknown-linux-gnu)
        os_name=linux
        architecture=arm64
        postfix=""
        expected_arch='aarch64'
        ;;
    i686-unknown-linux-gnu)
        os_name=linux
        architecture=i686
        postfix=""
        expected_arch='80386|i386'
        ;;
    x86_64-pc-windows-msvc)
        os_name=windows
        architecture=x86_64
        postfix=".exe"
        expected_arch=""
        ;;
    *)
        echo "unsupported target '$target'" >&2
        exit 1
        ;;
esac

cd "target/${target}/release"
binary="ip-x${postfix}"

case "$target" in
    aarch64-unknown-linux-gnu) aarch64-linux-gnu-strip "$binary" ;;
    x86_64-unknown-linux-gnu | i686-unknown-linux-gnu) strip "$binary" ;;
    *-apple-darwin) strip "$binary" ;;
esac

if [[ -n "$expected_arch" ]]; then
    file -b "$binary" | grep -Eiq "$expected_arch" || {
        echo "built binary architecture does not match target '$target'" >&2
        exit 1
    }
fi

release_name="ip-x-${tag}-${os_name}-${architecture}"
tar -czf "${release_name}.tar.gz" "$binary"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${release_name}.tar.gz" > "${release_name}.sha256"
else
    shasum -a 256 "${release_name}.tar.gz" > "${release_name}.sha256"
fi
printf 'packaged %s.tar.gz\n' "$release_name"

#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || -z "${1:-}" ]]; then
    echo "usage: $0 <rust-target>" >&2
    exit 2
fi

target="$1"
case "$target" in
    aarch64-unknown-linux-gnu)
        sudo apt-get update
        sudo apt-get install -y binutils-aarch64-linux-gnu gcc-aarch64-linux-gnu
        ;;
    i686-unknown-linux-gnu)
        sudo apt-get update
        sudo apt-get install -y gcc-multilib libc6-dev-i386
        ;;
esac

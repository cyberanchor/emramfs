#!/usr/bin/env bash
# ============================================================================
#  build-static-musl.sh — build a fully static (musl) emramfs via Podman
# ============================================================================
#
#  Uses the Alpine Containerfile to produce ./dist/emramfs with no shared-lib
#  dependencies. Requires podman (or docker) on the build host.
#
#  Usage:
#      ./build-static-musl.sh
#
#  The resulting binary runs on any Linux host, but the RUNTIME host still
#  needs: the kernel 'fuse' module, /dev/fuse, and 'fusermount3' (from the
#  distro 'fuse3' package) unless emramfs runs as root.
# ============================================================================

set -euo pipefail

ENGINE="${ENGINE:-podman}"
if ! command -v "$ENGINE" >/dev/null 2>&1; then
    if command -v docker >/dev/null 2>&1; then
        ENGINE=docker
    else
        echo "error: neither podman nor docker found" >&2
        exit 1
    fi
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "==> Building static binary with $ENGINE"
rm -rf dist
mkdir -p dist

# BuildKit-style local output works on both podman (>=4) and docker buildx.
"$ENGINE" build -f Containerfile.alpine --target export \
    -o type=local,dest=dist .

if [[ ! -f dist/emramfs ]]; then
    echo "error: build did not produce dist/emramfs" >&2
    exit 1
fi

echo
echo "==> Result"
file dist/emramfs || true
ls -la dist/emramfs
echo
echo "Static binary is at: $SCRIPT_DIR/dist/emramfs"
echo "Copy it to the target host, then ensure the host has the FUSE runtime:"
echo "    sudo dnf install -y fuse3        # provides fusermount3 + /dev/fuse rules"
echo "    sudo install -m0755 emramfs /usr/local/bin/emramfs"

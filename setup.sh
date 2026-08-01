#!/usr/bin/env bash
# ============================================================================
#  setup.sh — install emramfs on AlmaLinux / RHEL 9 and derivatives
# ============================================================================
#  Installs the toolchain and dependencies, builds, installs the binary and
#  systemd unit, and optionally enables the service.
#
#      sudo ./setup.sh              # dependencies, build, install
#      sudo ./setup.sh --enable     # ...and enable + start the service
#
#  Safe to re-run.
# ============================================================================

set -euo pipefail

ENABLE_SERVICE=0
[[ "${1:-}" == "--enable" ]] && ENABLE_SERVICE=1

if [[ $EUID -ne 0 ]]; then
    echo "This script must be run as root (use sudo)." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "==> Enabling the repositories that carry the dependencies"
# libsodium comes from EPEL; the fuse3 headers come from CRB (CodeReady).
dnf install -y epel-release || true
dnf install -y dnf-plugins-core
dnf config-manager --set-enabled crb 2>/dev/null || \
    dnf config-manager --set-enabled powertools 2>/dev/null || true

echo "==> Installing the toolchain and dependencies"
dnf install -y \
    gcc make pkgconf-pkg-config \
    fuse3 fuse3-devel \
    libsodium libsodium-devel

echo "==> Building"
make clean
make

echo "==> Installing the binary and systemd unit"
make install
systemctl daemon-reload

if [[ $ENABLE_SERVICE -eq 1 ]]; then
    echo "==> Enabling and starting emramfs.service"
    systemctl enable --now emramfs.service
    sleep 1
    systemctl --no-pager --full status emramfs.service || true
    echo
    findmnt /mnt/secure || echo "(mount not visible yet — check the status above)"
else
    cat <<'MSG'

Install complete.

  Start the service:   systemctl enable --now emramfs
  Or run by hand:      emramfs --size=256 -f /mnt/secure
  Run the test suite:  ./unit_test.sh

Remember: the key is random per boot, so the contents are destroyed on every
restart. This is a scratch area for secrets, not persistent storage.
MSG
fi

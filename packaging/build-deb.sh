#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PKG_NAME="agentwrap"
CARGO_VERSION="$(awk -F'"' '/^version[[:space:]]*=/ {print $2; exit}' Cargo.toml)"
# Convert SemVer prerelease "-alpha.1" -> Debian "~alpha1" (e.g. 3.0.0-alpha.1 -> 3.0.0~alpha1).
DEB_VERSION="$(printf '%s' "$CARGO_VERSION" | sed -E 's/-([a-zA-Z]+)\.([0-9]+)/~\1\2/')"
ARCH="$(dpkg --print-architecture)"

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
    if git rev-parse --verify HEAD >/dev/null 2>&1; then
        SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
    else
        SOURCE_DATE_EPOCH="1700000000"
    fi
fi
export SOURCE_DATE_EPOCH

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

# Build and stage with remapped host paths for bit-for-bit reproducibility.
export RUSTFLAGS="--remap-path-prefix=${ROOT_DIR}=/build/agentwrap --remap-path-prefix=${HOME}=/build/home ${RUSTFLAGS:-}"
make install DESTDIR="$STAGE_DIR" PREFIX=/usr

# Verify staged sudoers with visudo when present.
if command -v visudo >/dev/null 2>&1; then
    visudo -cf "$STAGE_DIR/etc/sudoers.d/agentwrap" >/dev/null
fi

# Generate DEBIAN metadata (zero maintainer scripts, passive install guarantee).
mkdir -p "$STAGE_DIR/DEBIAN"
INSTALLED_SIZE="$(du -sk "$STAGE_DIR" | awk '{print $1}')"

cat >"$STAGE_DIR/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${DEB_VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: ZeePal <pallsjh@gmail.com>
Depends: bubblewrap, util-linux
Recommends: iproute2, nftables, python3, sudo, systemd
Suggests: systemd-resolved | dns-daemon, curl
Description: Defense-in-depth Linux Bubblewrap + netns sandbox launcher
 agentwrap runs semi-trusted AI coding agents inside an unprivileged
 Bubblewrap sandbox with synthetic rootfs, seccomp BPF, composable YAML
 profiles, kernel-verified network namespace isolation,
 and zero-secret-in-sudo AF_UNIX handoff.
EOF

# List every file under /etc/ as a conffile so dpkg preserves admin edits across upgrades.
(
    cd "$STAGE_DIR"
    find etc -type f | sort | sed 's|^|/|' >"$STAGE_DIR/DEBIAN/conffiles"
)

mkdir -p dist
DEB_FILE="dist/${PKG_NAME}_${DEB_VERSION}_${ARCH}.deb"

# Packing a mode-0000 regular file (deny-file) as non-root requires fakeroot so tar can
# open the 0-byte backing file while recording mode 0000 in the archive header.
if [[ "$(id -u)" -eq 0 ]]; then
    find "$STAGE_DIR" -depth -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
    dpkg-deb --build --root-owner-group "$STAGE_DIR" "$DEB_FILE" >/dev/null
else
    command -v fakeroot >/dev/null 2>&1 || {
        echo "build-deb.sh: fakeroot is required to package mode-0000 deny-file as non-root" >&2
        exit 1
    }
    chmod 0600 "$STAGE_DIR/usr/share/agentwrap/deny-file"
    # shellcheck disable=SC2016 # $1/$2/$3 intentionally expand inside the fakeroot subshell.
    fakeroot sh -eu -c '
        chmod 0000 "$1/usr/share/agentwrap/deny-file"
        find "$1" -depth -exec touch -h -d "@$2" {} +
        dpkg-deb --build --root-owner-group "$1" "$3" >/dev/null
    ' _ "$STAGE_DIR" "$SOURCE_DATE_EPOCH" "$DEB_FILE"
fi

(
    cd dist
    sha256sum "$(basename "$DEB_FILE")" >"$(basename "$DEB_FILE").sha256"
)

echo "Built reproducible package: ${DEB_FILE}"
cat "${DEB_FILE}.sha256"

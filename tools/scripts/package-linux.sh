#!/usr/bin/env bash
# LocOps Linux Release Packager (.deb Package + Portable .tar.gz + SHA256SUMS)

set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/share/pnpm:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

if [ -z "${CARGO_TARGET_DIR:-}" ]; then
    export CARGO_TARGET_DIR="$HOME/.cargo-target/locops"
fi

VERSION="$(node -e "const fs=require('fs'); console.log(JSON.parse(fs.readFileSync('apps/desktop/src-tauri/tauri.conf.json','utf8')).version);")"
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?$ ]]; then
    echo "Invalid application version '$VERSION' in apps/desktop/src-tauri/tauri.conf.json" >&2
    exit 1
fi

TRIPLE="$(rustc --print host-tuple)"
BINARIES_DIR="$REPO_ROOT/apps/desktop/src-tauri/binaries"
RELEASE_DIR="$CARGO_TARGET_DIR/release"
OUT_DIR="$REPO_ROOT/dist-release/v$VERSION"
STAGE_TAR_DIR="$(mktemp -d)"
UPDATER_OVERLAY_JSON=""

cleanup() {
    rm -rf "$BINARIES_DIR" "$STAGE_TAR_DIR"
    if [ -n "${UPDATER_OVERLAY_JSON:-}" ] && [ -f "$UPDATER_OVERLAY_JSON" ]; then
        rm -f "$UPDATER_OVERLAY_JSON"
    fi
}
trap cleanup EXIT INT TERM

echo "=========================================================="
echo "  Packaging LocOps v$VERSION (Linux $TRIPLE)"
echo "  CARGO_TARGET_DIR: $CARGO_TARGET_DIR"
echo "=========================================================="

echo "[1/5] Building locops-helper (--release)..."
cargo build --release -p locops-helper

HELPER_BIN="$RELEASE_DIR/locops-helper"
if [ ! -f "$HELPER_BIN" ]; then
    echo "Privileged helper binary not found at $HELPER_BIN" >&2
    exit 1
fi

mkdir -p "$BINARIES_DIR"
cp -f "$HELPER_BIN" "$BINARIES_DIR/locops-helper-$TRIPLE"
chmod 755 "$BINARIES_DIR/locops-helper-$TRIPLE"

echo "[2/5] Building LocOps Desktop + .deb package..."
BUILD_ARGS=(--config src-tauri/tauri.bundle.conf.json --bundles deb)
if [ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ] || [ -n "${LOCOPS_UPDATER_PUBKEY:-}" ] || [ -n "${LOCOPS_UPDATER_ENDPOINT:-}" ]; then
    UPDATER_OVERLAY_JSON="$(mktemp --suffix=.json)"
    node -e '
      const fs = require("fs");
      const hasKey = Boolean(process.env.TAURI_SIGNING_PRIVATE_KEY && process.env.TAURI_SIGNING_PRIVATE_KEY.trim());
      const overlay = {
        bundle: hasKey ? { createUpdaterArtifacts: true } : {},
        plugins: { updater: { requireSignedVersion: true } }
      };
      if (process.env.LOCOPS_UPDATER_PUBKEY && process.env.LOCOPS_UPDATER_PUBKEY.trim()) {
        overlay.plugins.updater.pubkey = process.env.LOCOPS_UPDATER_PUBKEY.trim();
      }
      if (process.env.LOCOPS_UPDATER_ENDPOINT && process.env.LOCOPS_UPDATER_ENDPOINT.trim()) {
        overlay.plugins.updater.endpoints = [process.env.LOCOPS_UPDATER_ENDPOINT.trim()];
      }
      fs.writeFileSync(process.argv[1], JSON.stringify(overlay, null, 2));
    ' "$UPDATER_OVERLAY_JSON"
    BUILD_ARGS+=(--config "$UPDATER_OVERLAY_JSON")
fi

pnpm --filter @locops/desktop tauri build "${BUILD_ARGS[@]}"

DEB_DIR="$RELEASE_DIR/bundle/deb"
DEB_FILE="$(find "$DEB_DIR" -maxdepth 1 -type f -name "*.deb" | head -n 1)"
if [ -z "$DEB_FILE" ] || [ ! -f "$DEB_FILE" ]; then
    echo "Debian package (.deb) was not generated in $DEB_DIR" >&2
    exit 1
fi

echo "[3/5] Verifying .deb metadata and payload contents..."
dpkg-deb -I "$DEB_FILE"
DEB_CONTENTS="$(dpkg-deb -c "$DEB_FILE")"
echo "$DEB_CONTENTS"

if ! echo "$DEB_CONTENTS" | grep -Eq "(^|[[:space:]]|/)usr/bin/locops-desktop$"; then
    echo "Verification failed: usr/bin/locops-desktop missing in .deb" >&2
    exit 1
fi
if ! echo "$DEB_CONTENTS" | grep -Eq "(^|[[:space:]]|/)usr/bin/locops-helper$"; then
    echo "Verification failed: usr/bin/locops-helper missing in .deb (sidecar check)" >&2
    exit 1
fi

DESKTOP_BIN="$RELEASE_DIR/locops-desktop"
if [ ! -f "$DESKTOP_BIN" ]; then
    echo "Desktop release binary missing at $DESKTOP_BIN" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
DEST_DEB="$OUT_DIR/LocOps-$VERSION-linux-amd64.deb"
cp -f "$DEB_FILE" "$DEST_DEB"

if [ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]; then
    SIG_FILE="${DEB_FILE}.sig"
    if [ ! -f "$SIG_FILE" ]; then
        echo "TAURI_SIGNING_PRIVATE_KEY was set, but updater signature '$SIG_FILE' was not generated" >&2
        exit 1
    fi
    DEST_SIG="$OUT_DIR/LocOps-$VERSION-linux-amd64.deb.sig"
    cp -f "$SIG_FILE" "$DEST_SIG"
    node -e '
      const fs = require("fs");
      const [latestPath, version, sigPath] = process.argv.slice(1);
      const sig = fs.readFileSync(sigPath, "utf8").trim();
      const base = (process.env.LOCOPS_UPDATER_BASE_URL || (process.env.LOCOPS_UPDATER_ENDPOINT || "").replace(/\/[^/]*$/, "")).replace(/\/$/, "");
      const url = base ? `${base}/LocOps-${version}-linux-amd64.deb` : `LocOps-${version}-linux-amd64.deb`;
      let manifest = { version, notes: `LocOps v${version}`, pub_date: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"), platforms: {} };
      if (fs.existsSync(latestPath)) {
        try { manifest = JSON.parse(fs.readFileSync(latestPath, "utf8")); } catch {}
      }
      manifest.version = version;
      manifest.pub_date = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
      manifest.platforms = manifest.platforms || {};
      manifest.platforms["linux-x86_64-deb"] = { signature: sig, url };
      fs.writeFileSync(latestPath, JSON.stringify(manifest, null, 2));
    ' "$OUT_DIR/latest.json" "$VERSION" "$DEST_SIG"
else
    echo "[INFO] TAURI_SIGNING_PRIVATE_KEY not set — skipping updater .sig and latest.json generation."
fi

echo "[4/5] Creating Portable .tar.gz archive..."
printf "LocOps portable distribution marker (disables in-place updates; preserves AppPaths).\n" > "$STAGE_TAR_DIR/locops.portable"
cp -f "$DESKTOP_BIN" "$STAGE_TAR_DIR/locops-desktop"
cp -f "$HELPER_BIN" "$STAGE_TAR_DIR/locops-helper"
chmod 755 "$STAGE_TAR_DIR/locops-desktop" "$STAGE_TAR_DIR/locops-helper"
DEST_TAR="$OUT_DIR/LocOps-$VERSION-linux-x64-portable.tar.gz"
tar -C "$STAGE_TAR_DIR" -czf "$DEST_TAR" locops-desktop locops-helper locops.portable

echo "[5/5] Updating SHA256SUMS.txt..."
(
    cd "$OUT_DIR"
    find . -maxdepth 1 -type f ! -name "SHA256SUMS.txt" -printf "%f\0" | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS.txt
)

echo ""
echo "=========================================================="
echo "  Linux release artifacts ready in: $OUT_DIR"
ls -lh "$DEST_DEB" "$DEST_TAR" "$OUT_DIR/SHA256SUMS.txt"
echo "=========================================================="

echo ""
echo "[Cleanup] Pruning stale Cargo cache hashes (preserving active release & dev cache)..."
if ! bash "$REPO_ROOT/tools/scripts/prune-cargo-target.sh"; then
    echo "[WARN] Post-package Cargo cache prune skipped due to non-zero exit." >&2
fi

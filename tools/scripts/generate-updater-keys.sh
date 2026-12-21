#!/usr/bin/env bash
# Generates an Ed25519 / minisign keypair for signing LocOps Tauri updates OUTSIDE the Git repository.
set -euo pipefail

REPO_ROOT="$(cd -P "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEFAULT_KEY_PATH="${HOME}/.locops-signing/locops-updater.key"
OUTPUT_KEY_PATH="${1:-$DEFAULT_KEY_PATH}"

# Resolve nearest existing ancestor physically (following symlinks) BEFORE creating any directory
TARGET_DIR="$(dirname "$OUTPUT_KEY_PATH")"
PROBE_DIR="$TARGET_DIR"
REMAINING_SUFFIX=""
while [ ! -d "$PROBE_DIR" ] && [ "$PROBE_DIR" != "/" ] && [ "$PROBE_DIR" != "." ]; do
    REMAINING_SUFFIX="/$(basename "$PROBE_DIR")${REMAINING_SUFFIX}"
    PROBE_DIR="$(dirname "$PROBE_DIR")"
done
RESOLVED_ANCESTOR="$(cd -P "$PROBE_DIR" && pwd)"
RESOLVED_DIR="${RESOLVED_ANCESTOR}${REMAINING_SUFFIX}"
RESOLVED_OUT="${RESOLVED_DIR}/$(basename "$OUTPUT_KEY_PATH")"

case "$RESOLVED_OUT" in
    "$REPO_ROOT"/*|"$REPO_ROOT")
        echo "SECURITY ERROR: Refusing to write updater private signing key inside repository '$REPO_ROOT'." >&2
        exit 1
        ;;
esac

mkdir -p "$TARGET_DIR"

FORCE_ARGS=()
if [ "${2:-}" = "--force" ]; then
    FORCE_ARGS+=("-f")
fi

echo "Generating Tauri updater signing keypair at: $RESOLVED_OUT"
pnpm --filter @locops/desktop tauri signer generate -w "$RESOLVED_OUT" "${FORCE_ARGS[@]}"

if [ -f "$RESOLVED_OUT" ]; then
    chmod 600 "$RESOLVED_OUT"
fi

PUB_PATH="${RESOLVED_OUT}.pub"
if [ -f "$PUB_PATH" ]; then
    PUB_CONTENT="$(tr -d '\r\n' < "$PUB_PATH")"
    echo ""
    echo "=========================================================="
    echo "  Private key saved (keep secret, outside Git): $RESOLVED_OUT"
    echo "  Public key (.pub): $PUB_PATH"
    echo "=========================================================="
    echo "Export before packaging signed releases:"
    echo "  export TAURI_SIGNING_PRIVATE_KEY=\"\$(cat '$RESOLVED_OUT')\""
    echo "  export LOCOPS_UPDATER_PUBKEY=\"$PUB_CONTENT\""
    echo "  export LOCOPS_UPDATER_ENDPOINT=\"https://your-host.example/releases/latest/download/latest.json\""
fi

#!/usr/bin/env bash
# LocOps Local Quality Gate Runner (Linux / WSL / CI)
# Executes the canonical 8-step quality verification pipeline across the monorepo.

set -euo pipefail

SKIP_RUST=false
SKIP_FRONTEND=false
WITH_FRONTEND=false
for arg in "$@"; do
    case "$arg" in
        --skip-rust) SKIP_RUST=true ;;
        --skip-frontend) SKIP_FRONTEND=true ;;
        --with-frontend) WITH_FRONTEND=true ;;
        *)
            echo "Unknown option: $arg" >&2
            echo "Usage: $0 [--skip-rust] [--skip-frontend] [--with-frontend]" >&2
            exit 2
            ;;
    esac
done

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
MAGENTA='\033[0;35m'
NC='\033[0m' # No Color

if [ "$SKIP_FRONTEND" = false ] && [ "$WITH_FRONTEND" = false ] && [ "${CI:-false}" != "true" ]; then
    if grep -qi microsoft /proc/version 2>/dev/null && [[ "${PWD}" == /mnt/* ]]; then
        SKIP_FRONTEND=true
        echo -e "${YELLOW}[INFO] WSL 9P path detected (${PWD}): auto-skipping OS-independent Node.js frontend checks.${NC}"
        echo -e "${YELLOW}       Run frontend gates natively on Windows or pass --with-frontend to force them here.${NC}"
    fi
fi

echo -e "${MAGENTA}==========================================================${NC}"
echo -e "${MAGENTA}  LocOps Local Quality Gates Pipeline (Linux / CI)       ${NC}"
echo -e "${MAGENTA}==========================================================${NC}"

START_TIME=$(date +%s)
STEP_NUM=0

# Ensure isolated Linux cargo target directory on real disk if not already specified
if [ -z "${CARGO_TARGET_DIR:-}" ]; then
    export CARGO_TARGET_DIR="${HOME:-/tmp}/.cargo-target/locops"
fi

run_step() {
    local name="$1"
    shift
    STEP_NUM=$((STEP_NUM + 1))
    echo -e "\n${CYAN}>>> [Step ${STEP_NUM}] ${name}...${NC}"
    local step_start=$(date +%s)
    "$@"
    local step_end=$(date +%s)
    local elapsed=$((step_end - step_start))
    echo -e "${GREEN} [PASS] ${name} (${elapsed}s)${NC}"
}

if command -v node >/dev/null 2>&1; then
    run_step "Workspace Version Sync Check" node tools/scripts/sync-version.mjs --check
fi

# Step 1: Prettier check
if [ "$SKIP_FRONTEND" = false ]; then
    run_step "Prettier Code Style Check" pnpm prettier --check --cache --cache-location node_modules/.cache/prettier .
fi

# Step 2: Rust format check
if [ "$SKIP_RUST" = false ]; then
    run_step "Rustfmt Format Check" cargo fmt --all -- --check
fi

# Step 3: Svelte and TypeScript strict check
if [ "$SKIP_FRONTEND" = false ]; then
    run_step "Svelte & TypeScript Strict Typecheck" pnpm -r --parallel --filter "@locops/*" check
fi

# Step 4: ESLint and Svelte linter
if [ "$SKIP_FRONTEND" = false ]; then
    run_step "ESLint Code & Svelte Linter" pnpm -r --parallel --filter "@locops/*" lint
fi

# Step 5: Frontend unit tests
if [ "$SKIP_FRONTEND" = false ]; then
    run_step "Frontend Unit Tests (Vitest)" pnpm -r --parallel --filter "@locops/*" test
fi

# Step 6: Frontend production build
if [ "$SKIP_FRONTEND" = false ]; then
    run_step "Frontend Production Build (Vite)" pnpm -r --parallel --filter "@locops/*" build
fi

# Step 7: Cargo Clippy static analysis (includes full rustc typecheck/borrowck across all targets)
if [ "$SKIP_RUST" = false ]; then
    run_step "Cargo Clippy Static Analysis (-D warnings)" cargo clippy --workspace --all-targets -- -D warnings
fi

# Step 8: Cargo workspace unit tests
if [ "$SKIP_RUST" = false ]; then
    run_step "Cargo Workspace Unit Tests" cargo test --workspace

    run_step "Security Static Checks (Clippy Helper / Sinks)" bash "$(dirname "$0")/security-check.sh" --skip-audit

    echo -e "\n${CYAN}>>> [Post-Gate Maintenance] Pruning stale Cargo cache hashes...${NC}"
    if ! bash "$(dirname "$0")/prune-cargo-target.sh"; then
        echo "[WARN] Post-gate Cargo cache prune skipped due to non-zero exit." >&2
    fi
fi

END_TIME=$(date +%s)
TOTAL_ELAPSED=$((END_TIME - START_TIME))

echo -e "\n${GREEN}==========================================================${NC}"
echo -e "${GREEN}  All ${STEP_NUM} quality gate steps passed successfully! (${TOTAL_ELAPSED}s)${NC}"
echo -e "${GREEN}==========================================================${NC}"
exit 0

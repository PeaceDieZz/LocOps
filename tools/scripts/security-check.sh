#!/usr/bin/env bash
# LocOps Static Security & Supply-Chain Verification Script (Linux / WSL / CI)

set -euo pipefail

SKIP_AUDIT=false
REQUIRE_AUDIT=false
for arg in "$@"; do
    case "$arg" in
        --skip-audit) SKIP_AUDIT=true ;;
        --require-audit) REQUIRE_AUDIT=true ;;
        *)
            echo "Unknown option: $arg" >&2
            echo "Usage: $0 [--skip-audit] [--require-audit]" >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

if [ -z "${CARGO_TARGET_DIR:-}" ]; then
    export CARGO_TARGET_DIR="${HOME:-/tmp}/.cargo-target/locops"
fi

FAILED=0

echo ">>> [Security 1/4] Scanning frontend sources for dangerous HTML/eval sinks..."
FRONTEND_MATCHES="$(grep -rnE --include='*.svelte' --include='*.ts' --include='*.js' \
    --exclude='*.test.*' --exclude='*.spec.*' \
    '\{@html\b|\.innerHTML\b|\.outerHTML\b|document\.write\s*\(|\beval\s*\(|new\s+Function\b' \
    apps/desktop/src apps/installer/src 2>/dev/null || true)"
if [ -n "${FRONTEND_MATCHES}" ]; then
    echo "[FAIL] Dangerous frontend DOM/eval sinks detected:" >&2
    echo "${FRONTEND_MATCHES}" >&2
    FAILED=1
else
    echo "[PASS] Zero dangerous DOM/eval sinks in frontend sources"
fi

echo ">>> [Security 2/4] Scanning production Rust code for shell invocations and icacls.exe..."
SHELL_MATCHES=""
ICACLS_COUNT=0
while IFS= read -r -d '' file; do
    # Strip trailing #[cfg(test)] module from file before checking production lines
    prod_content="$(awk '/^[[:space:]]*#\[cfg\(test\)\]/{exit} {print NR ":" $0}' "${file}")"
    hits="$(printf '%s\n' "${prod_content}" | grep -E 'Command::new\([[:space:]]*"(cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe|sh|bash)"[[:space:]]*\)' || true)"
    if [ -n "${hits}" ]; then
        SHELL_MATCHES+="${file}: ${hits}"$'\n'
    fi
    icacls_hits="$(printf '%s\n' "${prod_content}" | grep -cE 'Command::new\([[:space:]]*"icacls(\.exe)?"[[:space:]]*\)' || true)"
    ICACLS_COUNT=$((ICACLS_COUNT + icacls_hits))
done < <(find crates apps -path '*/tests/*' -prune -o -path '*/target/*' -prune -o -path '*/node_modules/*' -prune -o -name '*.rs' -print0)

if [ -n "${SHELL_MATCHES}" ]; then
    echo "[FAIL] Forbidden shell Command::new(...) calls in production Rust code:" >&2
    echo "${SHELL_MATCHES}" >&2
    FAILED=1
else
    echo "[PASS] Zero shell invocations in production Rust code"
fi

ICACLS_BASELINE=0
if [ "${ICACLS_COUNT}" -gt "${ICACLS_BASELINE}" ]; then
    echo "[FAIL] Bare Command::new(\"icacls.exe\") count (${ICACLS_COUNT}) exceeded tracked baseline (${ICACLS_BASELINE})" >&2
    FAILED=1
elif [ "${ICACLS_COUNT}" -gt 0 ]; then
    echo "[WARN] ${ICACLS_COUNT} tracked Wave-1 baseline bare icacls.exe call(s) remain (baseline ${ICACLS_BASELINE})"
else
    echo "[PASS] Zero bare icacls.exe calls in production Rust code"
fi

echo ">>> [Security 3/4] Running strict Clippy security lints on locops-helper..."
if ! cargo clippy -p locops-helper --all-targets -- -D warnings; then
    echo "[FAIL] Strict Clippy check on locops-helper failed" >&2
    FAILED=1
else
    echo "[PASS] locops-helper passed strict Clippy security lints"
fi

if [ "${SKIP_AUDIT}" = true ]; then
    echo ">>> [Security 4/4] Skipping cargo audit (--skip-audit specified)"
else
    echo ">>> [Security 4/4] Running cargo audit against Cargo.lock..."
    if ! command -v cargo-audit >/dev/null 2>&1; then
        if [ "${REQUIRE_AUDIT}" = true ]; then
            echo "[FAIL] cargo-audit is not installed and --require-audit was specified" >&2
            FAILED=1
        else
            echo "[WARN] cargo-audit is not installed; skipping vulnerability database scan"
        fi
    else
        if ! cargo audit; then
            echo "[FAIL] cargo audit reported vulnerabilities in Cargo.lock" >&2
            FAILED=1
        else
            echo "[PASS] cargo audit reported no known vulnerabilities"
        fi
    fi
fi

if [ "${FAILED}" -ne 0 ]; then
    exit 1
fi

echo " [PASS] LocOps static security checks completed successfully"
exit 0

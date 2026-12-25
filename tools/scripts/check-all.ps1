<#
.SYNOPSIS
    LocOps Local Quality Gate Runner (Windows)
.DESCRIPTION
    Executes the canonical 8-step quality verification pipeline across
    the monorepo (formatting, linting, typechecking, tests, build, clippy).
#>

[CmdletBinding()]
param(
    [switch]$SkipRust,
    [switch]$SkipFrontend
)

$ErrorActionPreference = "Stop"

# Auto-detect and configure user-local toolchain paths if not already in PATH
$cargoBin = "$env:USERPROFILE\.cargo\bin"
$mingwBin = "$env:USERPROFILE\scoop\apps\mingw\current\bin"
$distBin = "$PSScriptRoot\..\..\apps\desktop\dist-bin"
if ((Test-Path $cargoBin) -and ($env:PATH -notlike "*$cargoBin*")) {
    $env:PATH = "$cargoBin;$env:PATH"
}
if ((Test-Path $mingwBin) -and ($env:PATH -notlike "*$mingwBin*")) {
    $env:PATH = "$mingwBin;$env:PATH"
}
if ((Test-Path $distBin) -and ($env:PATH -notlike "*$distBin*")) {
    $env:PATH = "$distBin;$env:PATH"
}

$startTime = [System.Diagnostics.Stopwatch]::StartNew()
$stepsCount = 0
$passedCount = 0

function Write-Step {
    param([string]$Message)
    Write-Host "`n>>> [$([DateTime]::Now.ToString('HH:mm:ss'))] $Message" -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host " [PASS] $Message" -ForegroundColor Green
}

function Run-GateStep {
    param(
        [string]$Name,
        [scriptblock]$Action
    )
    $script:stepsCount++
    Write-Step "Step $script:stepsCount : $Name"
    $stepTimer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        & $Action
        if ($LASTEXITCODE -ne 0) {
            throw "Process exited with code $LASTEXITCODE"
        }
        $stepTimer.Stop()
        Write-Success "$Name ($([Math]::Round($stepTimer.Elapsed.TotalSeconds, 2))s)"
        $script:passedCount++
    }
    catch {
        $stepTimer.Stop()
        Write-Host " [FAIL] $Name failed: $_" -ForegroundColor Red
        exit 1
    }
}

Write-Host "==========================================================" -ForegroundColor Magenta
Write-Host "  LocOps Local Quality Gates Pipeline (Windows)           " -ForegroundColor Magenta
Write-Host "==========================================================" -ForegroundColor Magenta

Run-GateStep "Workspace Version Sync Check" {
    node tools/scripts/sync-version.mjs --check
}

# Step 1: Prettier check
if (-not $SkipFrontend) {
    Run-GateStep "Prettier Code Style Check" {
        pnpm prettier --check --cache --cache-location node_modules/.cache/prettier .
    }
}

# Step 2: Rust format check
if (-not $SkipRust) {
    Run-GateStep "Rustfmt Format Check" {
        cargo fmt --all -- --check
    }
}

# Step 3: Svelte and TypeScript strict check
if (-not $SkipFrontend) {
    Run-GateStep "Svelte & TypeScript Strict Typecheck" {
        pnpm -r --parallel --filter "@locops/*" check
    }
}

# Step 4: ESLint and Svelte linter
if (-not $SkipFrontend) {
    Run-GateStep "ESLint Code & Svelte Linter" {
        pnpm -r --parallel --filter "@locops/*" lint
    }
}

# Step 5: Frontend unit tests
if (-not $SkipFrontend) {
    Run-GateStep "Frontend Unit Tests (Vitest)" {
        pnpm -r --parallel --filter "@locops/*" test
    }
}

# Step 6: Frontend production build
if (-not $SkipFrontend) {
    Run-GateStep "Frontend Production Build (Vite)" {
        pnpm -r --parallel --filter "@locops/*" build
    }
}

# Step 7: Cargo Clippy static analysis (includes full rustc typecheck/borrowck across all targets)
if (-not $SkipRust) {
    Run-GateStep "Cargo Clippy Static Analysis (-D warnings)" {
        cargo clippy --workspace --all-targets -- -D warnings
    }
}

# Step 8: Cargo workspace unit tests
if (-not $SkipRust) {
    Run-GateStep "Cargo Workspace Unit Tests" {
        cargo test --workspace
    }

    Run-GateStep "Security Static Checks (Clippy Helper / Sinks / PE IAT)" {
        & "$PSScriptRoot\security-check.ps1" -SkipAudit
    }

    Write-Step "Post-Gate Maintenance : Pruning stale Cargo cache hashes"
    try {
        & "$PSScriptRoot\prune-cargo-target.ps1"
    }
    catch {
        Write-Host " [WARN] Post-gate Cargo cache prune skipped: $_" -ForegroundColor Yellow
    }
}

$startTime.Stop()
Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host "  All $passedCount quality gate steps passed successfully! ($([Math]::Round($startTime.Elapsed.TotalSeconds, 2))s)" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
exit 0

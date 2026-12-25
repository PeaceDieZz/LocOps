<#
.SYNOPSIS
    LocOps Static Security & Supply-Chain Verification Script (Windows)
.DESCRIPTION
    Runs automated static security checks aligned with SECURITY_STANDARDS.md and THREAT_MODEL.md:
      1. Frontend dangerous DOM/eval sink check ({@html, innerHTML, eval, new Function})
      2. Production Rust shell invocation ban (cmd, powershell, pwsh, sh, bash)
      3. Bare `icacls.exe` baseline ratchet (must not exceed tracked Wave-1 baseline of 3)
      4. Strict Clippy security lints on `locops-helper`
      5. PE static IAT DLL import audit (when built binaries exist)
      6. `cargo audit` dependency vulnerability scan (unless `-SkipAudit`)
#>

[CmdletBinding()]
param(
    [switch]$SkipAudit,
    [switch]$RequireAudit,
    [switch]$StrictPe
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")

$cargoBin = "$env:USERPROFILE\.cargo\bin"
$mingwBin = "$env:USERPROFILE\scoop\apps\mingw\current\bin"
if ((Test-Path $cargoBin) -and ($env:PATH -notlike "*$cargoBin*")) {
    $env:PATH = "$cargoBin;$env:PATH"
}
if ((Test-Path $mingwBin) -and ($env:PATH -notlike "*$mingwBin*")) {
    $env:PATH = "$mingwBin;$env:PATH"
}

Push-Location $RepoRoot
try {
    $failed = $false

    # 1. Frontend XSS / dangerous sink scan
    Write-Host ">>> [Security 1/5] Scanning frontend sources for dangerous HTML/eval sinks..." -ForegroundColor Cyan
    $frontendRoots = @("apps/desktop/src", "apps/installer/src") | Where-Object { Test-Path $_ }
    $frontendFiles = Get-ChildItem -Path $frontendRoots -Recurse -File -Include "*.svelte", "*.ts", "*.js" |
        Where-Object { $_.Name -notmatch '\.(test|spec)\.' }
    $sinkHits = $frontendFiles | Select-String -Pattern '\{@html\b|\.innerHTML\b|\.outerHTML\b|document\.write\s*\(|\beval\s*\(|new\s+Function\b'
    if ($sinkHits) {
        Write-Host "[FAIL] Dangerous frontend DOM/eval sinks detected:" -ForegroundColor Red
        $sinkHits | ForEach-Object { Write-Host "  $($_.Path):$($_.LineNumber): $($_.Line.Trim())" -ForegroundColor Red }
        $failed = $true
    } else {
        Write-Host "[PASS] Zero dangerous DOM/eval sinks across $($frontendFiles.Count) frontend files" -ForegroundColor Green
    }

    # 2. Production Rust shell & bare icacls.exe scan
    Write-Host ">>> [Security 2/5] Scanning production Rust code for shell invocations and icacls.exe..." -ForegroundColor Cyan
    $rsFiles = Get-ChildItem -Path "crates", "apps" -Recurse -File -Include "*.rs" |
        Where-Object { $_.FullName -notmatch '[\\/](tests|target|node_modules)[\\/]' }

    $shellHits = @()
    $icaclsHits = @()
    foreach ($file in $rsFiles) {
        $lines = Get-Content -Path $file.FullName
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ($line -match '^\s*#\[cfg\(test\)\]') {
                break
            }
            if ($line -match 'Command::new\(\s*"(cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe|sh|bash)"\s*\)') {
                $shellHits += "$($file.FullName):$($i + 1): $($line.Trim())"
            }
            if ($line -match 'Command::new\(\s*"icacls(\.exe)?"\s*\)') {
                $icaclsHits += "$($file.FullName):$($i + 1): $($line.Trim())"
            }
        }
    }

    if ($shellHits.Count -gt 0) {
        Write-Host "[FAIL] Forbidden shell Command::new(...) calls in production Rust code:" -ForegroundColor Red
        $shellHits | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
        $failed = $true
    } else {
        Write-Host "[PASS] Zero shell invocations in $($rsFiles.Count) production Rust files" -ForegroundColor Green
    }

    # Ratchet: currently 3 tracked legacy calls pending Wave-1 Win32 SetNamedSecurityInfoW migration
    $icaclsBaseline = 3
    if ($icaclsHits.Count -gt $icaclsBaseline) {
        Write-Host "[FAIL] Bare Command::new(`"icacls.exe`") count ($($icaclsHits.Count)) exceeded tracked baseline ($icaclsBaseline):" -ForegroundColor Red
        $icaclsHits | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
        $failed = $true
    } elseif ($icaclsHits.Count -gt 0) {
        Write-Host "[WARN] $($icaclsHits.Count) tracked Wave-1 baseline bare icacls.exe call(s) remain (must not exceed $icaclsBaseline)" -ForegroundColor Yellow
    } else {
        Write-Host "[PASS] Zero bare icacls.exe calls in production Rust code" -ForegroundColor Green
    }

    # 3. Strict Clippy security lints on locops-helper
    Write-Host ">>> [Security 3/5] Running strict Clippy security lints on locops-helper..." -ForegroundColor Cyan
    & cargo clippy -p locops-helper --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] Strict Clippy check on locops-helper failed" -ForegroundColor Red
        $failed = $true
    } else {
        Write-Host "[PASS] locops-helper passed strict Clippy lints (unwrap/expect/panic/undocumented unsafe denied in prod)" -ForegroundColor Green
    }

    # 4. PE Static IAT Audit (Windows binaries)
    Write-Host ">>> [Security 4/5] Auditing PE static IAT DLL imports..." -ForegroundColor Cyan
    $peArgs = @("-ExecutionPolicy", "Bypass", "-File", (Join-Path $PSScriptRoot "check-pe-imports.ps1"))
    if ($StrictPe) {
        $peArgs += "-StrictAll"
    }
    & powershell @peArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] PE static IAT import audit failed" -ForegroundColor Red
        $failed = $true
    }

    # 5. Cargo dependency vulnerability scan (`cargo audit`)
    if ($SkipAudit) {
        Write-Host ">>> [Security 5/5] Skipping cargo audit (-SkipAudit specified)" -ForegroundColor Yellow
    } else {
        Write-Host ">>> [Security 5/5] Running cargo audit against Cargo.lock..." -ForegroundColor Cyan
        $cargoAudit = Get-Command cargo-audit -ErrorAction SilentlyContinue
        if (-not $cargoAudit) {
            if ($RequireAudit) {
                Write-Host "[FAIL] cargo-audit is not installed and -RequireAudit was specified" -ForegroundColor Red
                $failed = $true
            } else {
                Write-Host "[WARN] cargo-audit is not installed; skipping vulnerability database scan" -ForegroundColor Yellow
            }
        } else {
            & cargo audit
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[FAIL] cargo audit reported vulnerabilities in Cargo.lock" -ForegroundColor Red
                $failed = $true
            } else {
                Write-Host "[PASS] cargo audit reported no known vulnerabilities" -ForegroundColor Green
            }
        }
    }

    if ($failed) {
        exit 1
    }
    Write-Host " [PASS] LocOps static security checks completed successfully" -ForegroundColor Green
    exit 0
}
finally {
    Pop-Location
}

<#
.SYNOPSIS
    Audits PE static Import Address Table (IAT) DLL dependencies for LocOps elevated binaries.
.DESCRIPTION
    Inspects static DLL imports using `objdump -p` to detect potential pre-main() DLL search-order
    hijacking vectors (non-KnownDLL static imports such as version.dll, wintrust.dll, crypt32.dll).
    - Strict by default for `locops-helper.exe` (fails on any unexpected non-core DLL).
    - Reports known Wave-2 baseline imports on installer binaries (`locops-setup.exe`,
      `locops-installer.exe`) as warnings unless `-StrictAll` is passed, while failing on any new
      unexpected DLL import.
#>

[CmdletBinding()]
param(
    [string]$TargetDir = "D:\cargo-target\locops",
    [ValidateSet("release", "debug")]
    [string]$Profile = "release",
    [string[]]$BinaryPath = @(),
    [switch]$StrictAll
)

$ErrorActionPreference = "Stop"

$mingwBin = "$env:USERPROFILE\scoop\apps\mingw\current\bin"
if ((Test-Path $mingwBin) -and ($env:PATH -notlike "*$mingwBin*")) {
    $env:PATH = "$mingwBin;$env:PATH"
}

$objdump = Get-Command objdump -ErrorAction SilentlyContinue
if (-not $objdump) {
    Write-Host "[WARN] 'objdump' not found in PATH; skipping PE IAT audit." -ForegroundColor Yellow
    exit 0
}

# Core Windows OS / KnownDLL / CRT / API-set DLLs expected in Rust Windows binaries
$AllowedExactDlls = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($dll in @(
    "kernel32.dll",
    "ntdll.dll",
    "advapi32.dll",
    "user32.dll",
    "gdi32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "ole32.dll",
    "oleaut32.dll",
    "rpcrt4.dll",
    "combase.dll",
    "sechost.dll",
    "ws2_32.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "cryptbase.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
    "imm32.dll",
    "normaliz.dll"
)) {
    [void]$AllowedExactDlls.Add($dll)
}

function Test-AllowedDll {
    param([string]$DllName)
    $lower = $DllName.Trim().ToLowerInvariant()
    if ($AllowedExactDlls.Contains($lower)) {
        return $true
    }
    if ($lower.StartsWith("api-ms-win-") -or $lower.StartsWith("ext-ms-win-")) {
        return $true
    }
    return $false
}

# Tracked Wave-2 installer remediation baseline (non-KnownDLLs pending dynamic LoadLibraryExW migration)
$Wave2BaselineByBinary = @{
    "locops-setup.exe"     = @("wintrust.dll", "version.dll", "crypt32.dll")
    "locops-installer.exe" = @("wintrust.dll", "version.dll", "crypt32.dll", "webview2loader.dll", "comctl32.dll", "dwmapi.dll")
}

$Targets = @()
if ($BinaryPath.Count -gt 0) {
    $Targets = $BinaryPath
} else {
    $profileDir = Join-Path $TargetDir $Profile
    if (-not (Test-Path $profileDir)) {
        $fallbackProfile = if ($Profile -eq "release") { "debug" } else { "release" }
        $fallbackDir = Join-Path $TargetDir $fallbackProfile
        if (Test-Path $fallbackDir) {
            $profileDir = $fallbackDir
        }
    }
    foreach ($name in @("locops-helper.exe", "locops-setup.exe", "locops-installer.exe")) {
        $candidate = Join-Path $profileDir $name
        if (Test-Path $candidate) {
            $Targets += $candidate
        }
    }
}

if ($Targets.Count -eq 0) {
    Write-Host "[WARN] No built PE binaries found under '$TargetDir'; skipping PE IAT audit." -ForegroundColor Yellow
    exit 0
}

$hasFailure = $false

foreach ($bin in $Targets) {
    if (-not (Test-Path $bin)) {
        Write-Host "[FAIL] Target binary not found: $bin" -ForegroundColor Red
        $hasFailure = $true
        continue
    }

    $binName = [System.IO.Path]::GetFileName($bin).ToLowerInvariant()
    $rawImports = & objdump -p $bin 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] objdump failed on ${bin}: $rawImports" -ForegroundColor Red
        $hasFailure = $true
        continue
    }

    $dlls = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($line in $rawImports) {
        if ($line -match 'DLL Name:\s*([^\s]+)') {
            [void]$dlls.Add($Matches[1])
        }
    }

    $unexpected = @()
    $baselineHits = @()
    $knownBaseline = if ($Wave2BaselineByBinary.ContainsKey($binName)) { $Wave2BaselineByBinary[$binName] } else { @() }

    foreach ($dll in $dlls) {
        if (Test-AllowedDll $dll) {
            continue
        }
        $lowerDll = $dll.ToLowerInvariant()
        if ((-not $StrictAll) -and ($knownBaseline -contains $lowerDll)) {
            $baselineHits += $dll
        } else {
            $unexpected += $dll
        }
    }

    if ($unexpected.Count -gt 0) {
        Write-Host "[FAIL] $binName has unexpected non-allowlisted static IAT DLL imports: $($unexpected -join ', ')" -ForegroundColor Red
        $hasFailure = $true
    } elseif ($baselineHits.Count -gt 0) {
        Write-Host "[WARN] $binName still imports tracked Wave-2 baseline non-KnownDLLs: $($baselineHits -join ', ') (use -StrictAll to fail)" -ForegroundColor Yellow
    } else {
        Write-Host "[PASS] $binName static IAT imports verified ($($dlls.Count) DLLs, all allowlisted)" -ForegroundColor Green
    }
}

if ($hasFailure) {
    exit 1
}
exit 0

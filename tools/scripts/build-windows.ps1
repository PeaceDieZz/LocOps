<#
.SYNOPSIS
    LocOps Windows Desktop Application Builder
.DESCRIPTION
    Builds the production or debug Windows executable, ensuring required
    Rust and MinGW toolchain binaries are available in PATH, and places
    a ready-to-run copy in apps/desktop/dist-bin/locops-desktop.exe.
#>

[CmdletBinding()]
param(
    [switch]$DebugMode
)

$ErrorActionPreference = "Stop"

$cargoBin = "$env:USERPROFILE\.cargo\bin"
$mingwBin = "$env:USERPROFILE\scoop\apps\mingw\current\bin"
if ((Test-Path $cargoBin) -and ($env:PATH -notlike "*$cargoBin*")) {
    $env:PATH = "$cargoBin;$env:PATH"
}
if ((Test-Path $mingwBin) -and ($env:PATH -notlike "*$mingwBin*")) {
    $env:PATH = "$mingwBin;$env:PATH"
}

$repoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path
Set-Location $repoRoot

Write-Host "Building LocOps frontend (Vite)..." -ForegroundColor Cyan
pnpm --filter @locops/desktop build

$mode = if ($DebugMode) { "debug" } else { "release" }
$targetDir = if (Test-Path "D:\cargo-target\locops") {
    "D:\cargo-target\locops\$mode"
} elseif ($env:CARGO_TARGET_DIR) {
    Join-Path $env:CARGO_TARGET_DIR $mode
} else {
    "$env:LOCALAPPDATA\cargo-target\locops\$mode"
}

Write-Host "Compiling LocOps Windows desktop application via Tauri CLI ($mode)..." -ForegroundColor Cyan
if ($DebugMode) {
    pnpm --filter @locops/desktop tauri build --debug --no-bundle
} else {
    pnpm --filter @locops/desktop tauri build --no-bundle
}

Write-Host "Compiling LocOps privileged helper ($mode)..." -ForegroundColor Cyan
if ($DebugMode) {
    cargo build -p locops-helper
} else {
    cargo build --release -p locops-helper
}

$builtExe = Join-Path $targetDir "locops-desktop.exe"
if (-not (Test-Path $builtExe)) {
    throw "Build failed: binary not found at $builtExe"
}

$builtHelperExe = Join-Path $targetDir "locops-helper.exe"
if (-not (Test-Path $builtHelperExe)) {
    throw "Build failed: helper binary not found at $builtHelperExe"
}

$distBin = Join-Path $repoRoot "apps\desktop\dist-bin"
if (-not (Test-Path $distBin)) {
    New-Item -ItemType Directory -Path $distBin -Force | Out-Null
}

$destExe = Join-Path $distBin "locops-desktop.exe"
Copy-Item -Path $builtExe -Destination $destExe -Force

$destHelperExe = Join-Path $distBin "locops-helper.exe"
Copy-Item -Path $builtHelperExe -Destination $destHelperExe -Force

$dllFile = Join-Path $targetDir "WebView2Loader.dll"
if (Test-Path $dllFile) {
    Copy-Item -Path $dllFile -Destination (Join-Path $distBin "WebView2Loader.dll") -Force
}

Write-Host "
==========================================================" -ForegroundColor Green
Write-Host "  LocOps Windows binary ready: $destExe" -ForegroundColor Green
Write-Host "  Privileged helper ready:     $destHelperExe" -ForegroundColor Green
Write-Host "  WebView2 runtime helper:     $(Join-Path $distBin 'WebView2Loader.dll')" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green

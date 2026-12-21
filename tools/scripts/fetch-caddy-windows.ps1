<#
.SYNOPSIS
    Fetches and cryptographically verifies the pinned official Caddy v2.11.9 binary for Windows packaging.
.DESCRIPTION
    Downloads caddy_2.11.9_windows_amd64.zip into a local build cache (outside Git), verifies
    BOTH SHA-512 and SHA-256 of the downloaded ZIP, extracts caddy.exe and LICENSE, verifies
    the SHA-256 digest of caddy.exe, and writes caddy.exe, CADDY-LICENSE.txt, and
    caddy.bootstrap.json (127.0.0.1:2019 loopback Admin API config) into -OutputDir.
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDir,

    [string]$CacheRoot = (Join-Path $env:LOCALAPPDATA "locops-build-cache\caddy")
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path
$manifestPath = Join-Path $repoRoot "tools\packaging\caddy-manifest.json"
if (-not (Test-Path $manifestPath)) {
    throw "Caddy packaging manifest not found at $manifestPath"
}

$manifest = Get-Content -Raw -Path $manifestPath | ConvertFrom-Json
$caddyVersion = [string]$manifest.version
$win = $manifest.windows_amd64
if ([string]::IsNullOrWhiteSpace($caddyVersion) -or -not $win) {
    throw "Invalid Caddy manifest schema in $manifestPath"
}

$expectedZipSha512 = ([string]$win.zip_sha512).Trim().ToLowerInvariant()
$expectedZipSha256 = ([string]$win.zip_sha256).Trim().ToLowerInvariant()
$expectedExeSha256 = ([string]$win.exe_sha256).Trim().ToLowerInvariant()
$downloadUrl = [string]$win.url

$versionCacheDir = Join-Path $CacheRoot ("v" + $caddyVersion)
New-Item -ItemType Directory -Path $versionCacheDir -Force | Out-Null
$zipPath = Join-Path $versionCacheDir ("caddy_{0}_windows_amd64.zip" -f $caddyVersion)

if (Test-Path $zipPath) {
    $cachedSha512 = (Get-FileHash -Path $zipPath -Algorithm SHA512).Hash.ToLowerInvariant()
    $cachedSha256 = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($cachedSha512 -ne $expectedZipSha512 -or $cachedSha256 -ne $expectedZipSha256) {
        Write-Warning "Cached Caddy archive checksum mismatch; removing stale cache file $zipPath"
        Remove-Item -Path $zipPath -Force
    }
}

if (-not (Test-Path $zipPath)) {
    Write-Host "Downloading official Caddy v$caddyVersion from $downloadUrl..." -ForegroundColor Cyan
    $tmpDownload = "$zipPath.tmp"
    if (Test-Path $tmpDownload) { Remove-Item -Path $tmpDownload -Force }
    Invoke-WebRequest -Uri $downloadUrl -OutFile $tmpDownload -UseBasicParsing -TimeoutSec 180

    $actualSha512 = (Get-FileHash -Path $tmpDownload -Algorithm SHA512).Hash.ToLowerInvariant()
    $actualSha256 = (Get-FileHash -Path $tmpDownload -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha512 -ne $expectedZipSha512 -or $actualSha256 -ne $expectedZipSha256) {
        Remove-Item -Path $tmpDownload -Force -ErrorAction SilentlyContinue
        throw "Downloaded Caddy archive failed SHA-512/SHA-256 verification (expected sha256=$expectedZipSha256, got $actualSha256)"
    }
    Move-Item -Path $tmpDownload -Destination $zipPath -Force
}

$extractDir = Join-Path $versionCacheDir "extracted"
if (Test-Path $extractDir) {
    Remove-Item -Path $extractDir -Recurse -Force
}
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

$extractedExe = Join-Path $extractDir "caddy.exe"
if (-not (Test-Path $extractedExe)) {
    throw "Extracted Caddy archive missing caddy.exe"
}

$actualExeSha256 = (Get-FileHash -Path $extractedExe -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualExeSha256 -ne $expectedExeSha256) {
    throw "Extracted caddy.exe failed SHA-256 verification (expected $expectedExeSha256, got $actualExeSha256)"
}

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
Copy-Item -Path $extractedExe -Destination (Join-Path $OutputDir "caddy.exe") -Force

$licenseSrc = Join-Path $extractDir "LICENSE"
if (Test-Path $licenseSrc) {
    Copy-Item -Path $licenseSrc -Destination (Join-Path $OutputDir "CADDY-LICENSE.txt") -Force
}

$bootstrapJson = "{}`n"
[System.IO.File]::WriteAllText(
    (Join-Path $OutputDir "caddy.bootstrap.json"),
    $bootstrapJson,
    (New-Object System.Text.UTF8Encoding($false))
)

Write-Host "Verified & staged Caddy v$caddyVersion into $OutputDir (exe sha256=$actualExeSha256)" -ForegroundColor Green

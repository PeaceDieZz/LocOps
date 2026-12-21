<#
.SYNOPSIS
    Generates an Ed25519 / minisign keypair for signing LocOps Tauri updates OUTSIDE the Git repository.
#>
param(
    [string]$OutputKeyPath = "$env:USERPROFILE\.locops-signing\locops-updater.key",
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$repoRoot = [System.IO.Path]::GetFullPath((Resolve-Path "$PSScriptRoot\..\..").Path).TrimEnd('\')
$resolvedOut = [System.IO.Path]::GetFullPath($OutputKeyPath)

# Walk nearest existing ancestor to catch symlinks or junctions pointing inside the repository
$probe = Split-Path -Parent $resolvedOut
$suffixParts = @()
while (-not [string]::IsNullOrEmpty($probe) -and -not (Test-Path -LiteralPath $probe)) {
    $suffixParts = @((Split-Path -Leaf $probe)) + $suffixParts
    $probe = Split-Path -Parent $probe
}
if (-not [string]::IsNullOrEmpty($probe)) {
    $resolvedAncestor = [System.IO.Path]::GetFullPath((Resolve-Path -LiteralPath $probe).Path)
    $ancestorItem = Get-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
    if ($ancestorItem -and $ancestorItem.LinkTarget) {
        $resolvedAncestor = [System.IO.Path]::GetFullPath($ancestorItem.LinkTarget)
    }
    foreach ($part in $suffixParts) {
        $resolvedAncestor = Join-Path $resolvedAncestor $part
    }
    $resolvedAncestor = Join-Path $resolvedAncestor (Split-Path -Leaf $resolvedOut)
    if ($resolvedAncestor.StartsWith($repoRoot + "\", [System.StringComparison]::OrdinalIgnoreCase) -or
        $resolvedAncestor.Equals($repoRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "SECURITY ERROR: Refusing to write updater private signing key inside repository symlink target '$repoRoot'."
    }
}

if ($resolvedOut.StartsWith($repoRoot + "\", [System.StringComparison]::OrdinalIgnoreCase) -or
    $resolvedOut.Equals($repoRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "SECURITY ERROR: Refusing to write updater private signing key inside repository directory '$repoRoot'. Specify a path outside the Git workspace."
}

$parentDir = Split-Path -Parent $resolvedOut
if (-not (Test-Path $parentDir)) {
    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
}

$argsList = @("--filter", "@locops/desktop", "tauri", "signer", "generate", "-w", $resolvedOut)
if ($Force) {
    $argsList += "-f"
}

Write-Host "Generating Tauri updater signing keypair at: $resolvedOut" -ForegroundColor Cyan
& pnpm @argsList
if ($LASTEXITCODE -ne 0) {
    throw "tauri signer generate failed with exit code $LASTEXITCODE"
}

$pubPath = "$resolvedOut.pub"
if (Test-Path $pubPath) {
    $pubKeyContent = (Get-Content -Raw -Path $pubPath).Trim()
    Write-Host "`n==========================================================" -ForegroundColor Green
    Write-Host "  Private key saved (keep secret, outside Git): $resolvedOut" -ForegroundColor Green
    Write-Host "  Public key (.pub): $pubPath" -ForegroundColor Green
    Write-Host "==========================================================" -ForegroundColor Green
    Write-Host "Set before packaging signed releases:" -ForegroundColor Cyan
    Write-Host "  `$env:TAURI_SIGNING_PRIVATE_KEY = (Get-Content -Raw '$resolvedOut')"
    Write-Host "  `$env:LOCOPS_UPDATER_PUBKEY = '$pubKeyContent'"
    Write-Host "  `$env:LOCOPS_UPDATER_ENDPOINT = 'https://your-host.example/releases/latest/download/latest.json'"
}

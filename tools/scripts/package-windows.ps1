<#
.SYNOPSIS
    LocOps Windows Release Packager (Custom Branded UI Installer + Portable ZIP + SHA256SUMS)
.DESCRIPTION
    Builds locops-helper, locops-desktop, and the custom Tauri/Svelte installer stub in release mode,
    assembles the verified LOCOPS_PKG_V1 installer (supporting Current User / All Users and EN/RU selection),
    optionally signs artifacts with Tauri's minisign updater key, and creates the portable ZIP + SHA256SUMS.txt.
#>

[CmdletBinding()]
param()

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

$tauriConfPath = Join-Path $repoRoot "apps\desktop\src-tauri\tauri.conf.json"
$tauriConf = Get-Content -Raw -Path $tauriConfPath | ConvertFrom-Json
$version = [string]$tauriConf.version
if ([string]::IsNullOrWhiteSpace($version)) {
    throw "Could not determine application version from $tauriConfPath"
}

$caddyManifestPath = Join-Path $repoRoot "tools\packaging\caddy-manifest.json"
$caddyManifest = Get-Content -Raw -Path $caddyManifestPath | ConvertFrom-Json
$caddyVersion = [string]$caddyManifest.version
if ([string]::IsNullOrWhiteSpace($caddyVersion)) {
    throw "Could not determine bundled Caddy version from $caddyManifestPath"
}

$targetRoot = if (Test-Path "D:\cargo-target\locops") {
    "D:\cargo-target\locops"
} elseif ($env:CARGO_TARGET_DIR) {
    $env:CARGO_TARGET_DIR
} else {
    "$env:LOCALAPPDATA\cargo-target\locops"
}
$env:CARGO_TARGET_DIR = $targetRoot
$releaseDir = Join-Path $targetRoot "release"

$triple = (& rustc --print host-tuple).Trim()
if ([string]::IsNullOrWhiteSpace($triple)) {
    throw "Failed to determine Rust host target triple via 'rustc --print host-tuple'"
}

$bundleConfPath = Join-Path $repoRoot "apps\desktop\src-tauri\tauri.bundle.conf.json"
$bundleConf = Get-Content -Raw -Path $bundleConfPath | ConvertFrom-Json
$defaultUpdaterEndpoint = [string]($bundleConf.plugins.updater.endpoints | Select-Object -First 1)
$defaultSigningKeyPath = Join-Path $env:USERPROFILE ".locops-signing\locops-updater.key"
$loadedTempSigningKey = $false

$binariesDir = Join-Path $repoRoot "apps\desktop\src-tauri\binaries"
$tempAssetsDir = Join-Path $env:TEMP ("locops-pkg-assets-" + [System.Guid]::NewGuid().ToString("N"))
$tempPayloadDir = Join-Path $env:TEMP ("locops-payload-" + [System.Guid]::NewGuid().ToString("N"))
$tempPortableDir = Join-Path $env:TEMP ("locops-portable-" + [System.Guid]::NewGuid().ToString("N"))

function Write-LatestManifest {
    param(
        [string]$OutDir,
        [string]$Version,
        [string]$SignatureText,
        [string[]]$PlatformKeys
    )

    $baseUrl = if (-not [string]::IsNullOrWhiteSpace($env:LOCOPS_UPDATER_BASE_URL)) {
        $env:LOCOPS_UPDATER_BASE_URL.Trim().TrimEnd('/')
    } elseif (-not [string]::IsNullOrWhiteSpace($env:LOCOPS_UPDATER_ENDPOINT)) {
        ($env:LOCOPS_UPDATER_ENDPOINT.Trim() -replace '/[^/]*$', '')
    } elseif (-not [string]::IsNullOrWhiteSpace($defaultUpdaterEndpoint)) {
        ($defaultUpdaterEndpoint.Trim() -replace '/[^/]*$', '')
    } else {
        ""
    }
    $downloadUrl = if ([string]::IsNullOrWhiteSpace($baseUrl)) {
        "LocOps-$Version-windows-x64-setup.exe"
    } else {
        "$baseUrl/LocOps-$Version-windows-x64-setup.exe"
    }

    $latestPath = Join-Path $OutDir "latest.json"
    $manifest = @{
        version   = $Version
        notes     = "LocOps v$Version"
        pub_date  = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
        platforms = @{}
    }
    if (Test-Path $latestPath) {
        try {
            $existing = Get-Content -Raw -Path $latestPath | ConvertFrom-Json
            if ($existing -and $existing.notes) {
                $manifest.notes = [string]$existing.notes
            }
            if ($existing -and $existing.platforms) {
                foreach ($prop in $existing.platforms.PSObject.Properties) {
                    $manifest.platforms[$prop.Name] = $prop.Value
                }
            }
        }
        catch {
            # Ignore malformed prior latest.json and rebuild cleanly
        }
    }
    foreach ($key in $PlatformKeys) {
        $manifest.platforms[$key] = @{
            signature = $SignatureText
            url       = $downloadUrl
        }
    }
    [System.IO.File]::WriteAllText(
        $latestPath,
        ($manifest | ConvertTo-Json -Depth 6),
        (New-Object System.Text.UTF8Encoding($false))
    )
}

try {
    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host "  Packaging LocOps v$version (Windows x64 - Custom Branded Installer)" -ForegroundColor Cyan
    Write-Host "  Host triple: $triple | Bundled Caddy: v$caddyVersion" -ForegroundColor Cyan
    Write-Host "==========================================================" -ForegroundColor Cyan

    Write-Host "[1/6] Building Installer UI & release binaries (locops-helper, locops-installer, locops-setup)..." -ForegroundColor Cyan
    & pnpm --filter @locops/installer build
    if ($LASTEXITCODE -ne 0) {
        throw "pnpm --filter @locops/installer build failed with exit code $LASTEXITCODE"
    }
    $prevRequireEmbedded = $env:LOCOPS_REQUIRE_EMBEDDED_UI
    $env:LOCOPS_REQUIRE_EMBEDDED_UI = "1"
    try {
        & cargo build --release -p locops-helper -p locops-installer --features locops-installer/custom-protocol --bin locops-helper --bin locops-installer
        if ($LASTEXITCODE -ne 0) {
            throw "Unified cargo build --release failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        if ($null -eq $prevRequireEmbedded) {
            Remove-Item Env:LOCOPS_REQUIRE_EMBEDDED_UI -ErrorAction SilentlyContinue
        } else {
            $env:LOCOPS_REQUIRE_EMBEDDED_UI = $prevRequireEmbedded
        }
    }
    & cargo build --release -p locops-installer --no-default-features --bin locops-setup
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release --no-default-features --bin locops-setup failed with exit code $LASTEXITCODE"
    }
    & cargo build -p locops-installer --no-default-features --bin locops-pack-payload
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build (dev) for locops-pack-payload failed with exit code $LASTEXITCODE"
    }

    $helperExe = Join-Path $releaseDir "locops-helper.exe"
    if (-not (Test-Path $helperExe)) {
        throw "Privileged helper binary missing at $helperExe"
    }

    New-Item -ItemType Directory -Path $binariesDir -Force | Out-Null
    $stagedSidecar = Join-Path $binariesDir "locops-helper-$triple.exe"
    Copy-Item -Path $helperExe -Destination $stagedSidecar -Force

    Write-Host "[2/6] Staging verified bundled Caddy v$caddyVersion into ASCII temp path..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $tempAssetsDir -Force | Out-Null
    $bundledCaddyDir = Join-Path $tempAssetsDir "caddy"
    & "$PSScriptRoot\fetch-caddy-windows.ps1" -OutputDir $bundledCaddyDir
    if ($LASTEXITCODE -ne 0) {
        throw "fetch-caddy-windows.ps1 failed with exit code $LASTEXITCODE"
    }

    $updaterPluginsOverlay = @{
        requireSignedVersion = $true
        windows              = @{
            installMode = "passive"
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($env:LOCOPS_UPDATER_PUBKEY)) {
        $updaterPluginsOverlay.pubkey = $env:LOCOPS_UPDATER_PUBKEY.Trim()
    }
    if (-not [string]::IsNullOrWhiteSpace($env:LOCOPS_UPDATER_ENDPOINT)) {
        $updaterPluginsOverlay.endpoints = @($env:LOCOPS_UPDATER_ENDPOINT.Trim())
    }
    if ([string]::IsNullOrWhiteSpace($env:TAURI_SIGNING_PRIVATE_KEY) -and (Test-Path -LiteralPath $defaultSigningKeyPath)) {
        $env:TAURI_SIGNING_PRIVATE_KEY = (Get-Content -Raw -LiteralPath $defaultSigningKeyPath).Trim()
        $loadedTempSigningKey = $true
    }
    $hasSigningKey = -not [string]::IsNullOrWhiteSpace($env:TAURI_SIGNING_PRIVATE_KEY)

    $outDir = Join-Path $repoRoot "dist-release\v$version"
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    $destSetup = Join-Path $outDir "LocOps-$version-windows-x64-setup.exe"

    $asciiUpdaterOverlay = Join-Path $tempAssetsDir "tauri.updater.overlay.json"
    @{
        plugins = @{
            updater = $updaterPluginsOverlay
        }
    } | ConvertTo-Json -Depth 8 | Set-Content -Path $asciiUpdaterOverlay -Encoding UTF8

    Write-Host "[3/6] Building LocOps Desktop (--no-bundle)..." -ForegroundColor Cyan
    & pnpm --filter @locops/desktop tauri build `
        --no-bundle `
        --config src-tauri/tauri.bundle.conf.json `
        --config $asciiUpdaterOverlay
    if ($LASTEXITCODE -ne 0) {
        throw "tauri build (--no-bundle) failed with exit code $LASTEXITCODE"
    }

    Write-Host "[4/6] Packing Custom Branded Installer (LOCOPS_PKG_V1) & running standalone checks..." -ForegroundColor Cyan
    $setupStubExe = Join-Path $releaseDir "locops-setup.exe"
    $installerUiExe = Join-Path $releaseDir "locops-installer.exe"
    $packToolExe = Join-Path (Join-Path $targetRoot "debug") "locops-pack-payload.exe"
    if (-not (Test-Path $setupStubExe)) { throw "Missing zero-DLL setup stub at $setupStubExe" }
    if (-not (Test-Path $installerUiExe)) { throw "Missing installer UI binary at $installerUiExe" }
    if (-not (Test-Path $packToolExe)) { throw "Missing payload packer tool at $packToolExe" }

    $desktopExe = Join-Path $releaseDir "locops-desktop.exe"
    if (-not (Test-Path $desktopExe)) {
        throw "Desktop release binary missing at $desktopExe"
    }

    New-Item -ItemType Directory -Path $tempPayloadDir -Force | Out-Null
    Copy-Item -Path $desktopExe -Destination (Join-Path $tempPayloadDir "locops-desktop.exe") -Force
    Copy-Item -Path $helperExe -Destination (Join-Path $tempPayloadDir "locops-helper.exe") -Force
    $webviewDll = Join-Path $releaseDir "WebView2Loader.dll"
    if (Test-Path $webviewDll) {
        Copy-Item -Path $webviewDll -Destination (Join-Path $tempPayloadDir "WebView2Loader.dll") -Force
    }
    $payloadInstallerDir = Join-Path $tempPayloadDir "installer"
    New-Item -ItemType Directory -Path $payloadInstallerDir -Force | Out-Null
    Copy-Item -Path $installerUiExe -Destination (Join-Path $payloadInstallerDir "locops-installer.exe") -Force
    Copy-Item -Path $bundledCaddyDir -Destination (Join-Path $tempPayloadDir "caddy") -Recurse -Force

    & $packToolExe --pack `
        --stub $setupStubExe `
        --staging $tempPayloadDir `
        --version $version `
        --caddy-version $caddyVersion `
        --output $destSetup
    if ($LASTEXITCODE -ne 0) {
        throw "locops-pack-payload --pack failed with exit code $LASTEXITCODE"
    }

    & $packToolExe --verify $destSetup
    if ($LASTEXITCODE -ne 0) {
        throw "locops-pack-payload --verify failed with exit code $LASTEXITCODE"
    }

    if (Get-Command objdump -ErrorAction SilentlyContinue) {
        $dllImports = & objdump -p $destSetup | Select-String "DLL Name:"
        if ($dllImports -match "WebView2Loader\.dll") {
            throw "PE IAT regression: '$destSetup' statically imports WebView2Loader.dll and cannot launch standalone!"
        }
    }

    $smokeDir = Join-Path $env:TEMP ("locops-setup-smoke-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $smokeDir -Force | Out-Null
    try {
        $smokeExe = Join-Path $smokeDir "LocOps-setup-smoke.exe"
        Copy-Item -Path $destSetup -Destination $smokeExe -Force
        $smokeProc = Start-Process -FilePath $smokeExe -ArgumentList "--elevated-plan", "only-one-arg" -PassThru -Wait
        $smokeCode = $smokeProc.ExitCode
        if ($smokeCode -ne 2) {
            throw ("Standalone installer smoke launch failed (expected exit code 2, got {0} / 0x{1:X8})" -f $smokeCode, $smokeCode)
        }
        Write-Host "  Standalone zero-DLL PE launch smoke check passed (exit code $smokeCode)." -ForegroundColor Green
    }
    finally {
        Remove-Item -Path $smokeDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($hasSigningKey) {
        Write-Host "Signing custom installer with Tauri minisign key..." -ForegroundColor Cyan
        $destSig = "$destSetup.sig"
        if (Test-Path $destSig) { Remove-Item -Path $destSig -Force }
        & pnpm --filter @locops/desktop tauri signer sign --app-version $version $destSetup
        if ($LASTEXITCODE -ne 0) {
            throw "tauri signer sign failed with exit code $LASTEXITCODE"
        }
        if (-not (Test-Path $destSig)) {
            throw "Expected signature file '$destSig' was not produced by tauri signer sign"
        }
        $sigText = (Get-Content -Raw -Path $destSig).Trim()
        Write-LatestManifest -OutDir $outDir -Version $version -SignatureText $sigText -PlatformKeys @("windows-x86_64", "windows-x86_64-nsis")
        Remove-Item -Path $destSig -Force -ErrorAction SilentlyContinue
    }

    if (-not $hasSigningKey) {
        Write-Host "[INFO] TAURI_SIGNING_PRIVATE_KEY not set — skipping updater .sig and latest.json generation." -ForegroundColor Yellow
    }

    $desktopExeFinal = Join-Path $releaseDir "locops-desktop.exe"
    if (-not (Test-Path $desktopExeFinal)) {
        throw "Desktop release binary missing at $desktopExeFinal"
    }

    Write-Host "[5/6] Creating Portable ZIP package..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $tempPortableDir -Force | Out-Null
    [System.IO.File]::WriteAllText(
        (Join-Path $tempPortableDir "locops.portable"),
        "LocOps portable distribution marker (disables in-place updates; preserves AppPaths).`n",
        (New-Object System.Text.UTF8Encoding($false))
    )
    Copy-Item -Path $desktopExeFinal -Destination (Join-Path $tempPortableDir "locops-desktop.exe") -Force
    Copy-Item -Path $helperExe -Destination (Join-Path $tempPortableDir "locops-helper.exe") -Force
    $webviewDllFinal = Join-Path $releaseDir "WebView2Loader.dll"
    if (Test-Path $webviewDllFinal) {
        Copy-Item -Path $webviewDllFinal -Destination (Join-Path $tempPortableDir "WebView2Loader.dll") -Force
    }
    Copy-Item -Path $bundledCaddyDir -Destination (Join-Path $tempPortableDir "caddy") -Recurse -Force
    $destZip = Join-Path $outDir "LocOps-$version-windows-x64-portable.zip"
    if (Test-Path $destZip) { Remove-Item -Path $destZip -Force }
    Compress-Archive -Path "$tempPortableDir\*" -DestinationPath $destZip -CompressionLevel Optimal

    Write-Host "[6/6] Updating SHA256SUMS.txt..." -ForegroundColor Cyan
    $sumLines = Get-ChildItem -Path $outDir -File |
        Where-Object { $_.Name -ne "SHA256SUMS.txt" -and $_.Extension -ne ".sig" } |
        Sort-Object Name |
        ForEach-Object {
            $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $($_.Name)"
        }
    [System.IO.File]::WriteAllLines((Join-Path $outDir "SHA256SUMS.txt"), $sumLines, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "`n==========================================================" -ForegroundColor Green
    Write-Host "  Windows release artifacts ready in: $outDir" -ForegroundColor Green
    Get-ChildItem -Path $outDir -File | Sort-Object Name | ForEach-Object {
        Write-Host ("    - {0} ({1} bytes)" -f $_.Name, $_.Length) -ForegroundColor Green
    }
    Write-Host "==========================================================" -ForegroundColor Green

    Write-Host "`n[Cleanup] Pruning stale Cargo cache hashes (preserving active release & dev cache)..." -ForegroundColor Cyan
    try {
        & "$PSScriptRoot\prune-cargo-target.ps1"
    }
    catch {
        Write-Host " [WARN] Post-package Cargo cache prune skipped: $_" -ForegroundColor Yellow
    }
}
finally {
    if ($loadedTempSigningKey) {
        Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY -ErrorAction SilentlyContinue
    }
    if (Test-Path $binariesDir) {
        Remove-Item -Path $binariesDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $tempAssetsDir) {
        Remove-Item -Path $tempAssetsDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $tempPayloadDir) {
        Remove-Item -Path $tempPayloadDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $tempPortableDir) {
        Remove-Item -Path $tempPortableDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

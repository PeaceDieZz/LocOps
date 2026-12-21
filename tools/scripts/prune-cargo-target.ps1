<#
.SYNOPSIS
    Graph-exact Cargo target cache pruner for LocOps (Windows).
.DESCRIPTION
    1) Debug profile: queries Cargo's active build graph (`check`, `clippy`, `test --no-run`)
       via `--message-format=json` to compute the exact set of active 16-hex artifact hashes,
       and sweeps dead hashes from `debug/deps`, `debug/build`, and `debug/.fingerprint`,
       plus stale `debug/incremental` sessions. Fail-closed on any Cargo query failure.
    2) Release profile (Option B default): removes transient `release/bundle` and
       `release/incremental`, then traverses the exact offline `.fingerprint/` dependency
       DAG starting from the active `locops-desktop.exe` and `locops-helper.exe` builds
       without triggering any recompilation (fail-closed if any DAG edge is unresolved).
       Pass `-CleanRelease` to remove `release/` completely.
#>

[CmdletBinding()]
param(
    [string]$TargetDir = $(if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "D:\cargo-target\locops" }),
    [int]$KeepIncrementalDirs = 2,
    [switch]$DryRun,
    [switch]$CleanRelease,
    [switch]$DropTestBinaries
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

function Get-DirSizeBytes {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return 0L }
    $sum = (Get-ChildItem -Path $Path -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    if ($null -eq $sum) { return 0L }
    return [long]$sum
}

function Format-Bytes {
    param([long]$Bytes)
    if ($Bytes -ge 1GB) { return "{0:N2} GB" -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return "{0:N2} MB" -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return "{0:N2} KB" -f ($Bytes / 1KB) }
    return "$Bytes B"
}

function Remove-PrunedFile {
    param([System.IO.FileInfo]$File)
    $script:removedFiles++
    $script:freedBytes += $File.Length
    if (-not $DryRun) {
        Remove-Item -LiteralPath $File.FullName -Force -ErrorAction SilentlyContinue
    }
}

function Remove-PrunedDir {
    param([System.IO.DirectoryInfo]$Dir)
    $sz = Get-DirSizeBytes -Path $Dir.FullName
    $script:removedDirs++
    $script:freedBytes += $sz
    if (-not $DryRun) {
        Remove-Item -LiteralPath $Dir.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Add-HashesFromPath {
    param(
        [string]$PathText,
        [System.Collections.Generic.HashSet[string]]$Set
    )
    if ([string]::IsNullOrWhiteSpace($PathText)) { return }
    foreach ($m in [regex]::Matches($PathText, '-([0-9a-f]{16})(?:[\\/\.]|$)')) {
        [void]$Set.Add($m.Groups[1].Value)
    }
}

function Add-TopLevelHardlinkHashes {
    param(
        [string]$ProfileDir,
        [System.Collections.Generic.HashSet[string]]$Set
    )
    if (-not (Test-Path $ProfileDir)) { return }
    $topBins = Get-ChildItem -Path $ProfileDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension.ToLowerInvariant() -in @(".exe", ".dll") }
    foreach ($bin in $topBins) {
        $links = & fsutil hardlink list $bin.FullName 2>$null
        if ($LASTEXITCODE -eq 0 -and $links) {
            foreach ($line in $links) {
                Add-HashesFromPath -PathText ([string]$line) -Set $Set
            }
        }
    }
}

function Collect-GraphHashes {
    param([object[]]$CargoInvocations)

    $hashes = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($cmdArgs in $CargoInvocations) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $out = & cargo @cmdArgs 2>&1
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        if ($code -ne 0) {
            throw ("Cargo graph query failed (exit {0}): cargo {1}" -f $code, ($cmdArgs -join ' '))
        }
        foreach ($line in $out) {
            $text = [string]$line
            if ($text -notlike '{*') { continue }
            try {
                $obj = $text | ConvertFrom-Json
            }
            catch {
                continue
            }
            if ($obj.reason -ne 'compiler-artifact' -and $obj.reason -ne 'build-script-executed') {
                continue
            }
            if ($obj.filenames) {
                foreach ($f in $obj.filenames) {
                    Add-HashesFromPath -PathText ([string]$f) -Set $hashes
                }
            }
            if ($obj.executable) {
                Add-HashesFromPath -PathText ([string]$obj.executable) -Set $hashes
            }
            if ($obj.out_dir) {
                Add-HashesFromPath -PathText ([string]$obj.out_dir) -Set $hashes
            }
        }
    }
    return ,$hashes
}

function Collect-ReleaseHashesFromFingerprints {
    param([string]$ReleaseDir)

    $fpDir = Join-Path $ReleaseDir ".fingerprint"
    if (-not (Test-Path $fpDir)) { return $null }

    # Index byte-swapped 16-hex fingerprint tokens -> @( @{ Hash = <dir_hash>; Json = <json_path> } )
    $swapMap = @{}
    foreach ($d in (Get-ChildItem -Path $fpDir -Directory -ErrorAction SilentlyContinue)) {
        if ($d.Name -notmatch '-([0-9a-f]{16})$') { continue }
        $dirHash = $Matches[1].ToLowerInvariant()
        foreach ($f in (Get-ChildItem -Path $d.FullName -File -ErrorAction SilentlyContinue)) {
            if ($f.Extension -eq "" -and $f.Length -eq 16 -and $f.Name -notlike "dep-*") {
                $val = (Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue)
                if (-not $val) { continue }
                $val = $val.Trim().ToLowerInvariant()
                if ($val -match '^[0-9a-f]{16}$') {
                    $swap = -join (14, 12, 10, 8, 6, 4, 2, 0 | ForEach-Object { $val.Substring($_, 2) })
                    if (-not $swapMap.ContainsKey($swap)) {
                        $swapMap[$swap] = @()
                    }
                    $swapMap[$swap] += @{ Hash = $dirHash; Json = ($f.FullName + ".json") }
                }
            }
        }
    }

    $visited = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $queue = New-Object 'System.Collections.Generic.Queue[string]'

    # Seed from active top-level binaries (hardlinks + newest bin-* fingerprints)
    Add-TopLevelHardlinkHashes -ProfileDir $ReleaseDir -Set $visited
    foreach ($seedHash in @($visited)) {
        foreach ($sd in (Get-ChildItem -Path $fpDir -Directory -Filter "*-$seedHash" -ErrorAction SilentlyContinue)) {
            foreach ($jf in (Get-ChildItem -Path $sd.FullName -Filter "*.json" -ErrorAction SilentlyContinue)) {
                $queue.Enqueue($jf.FullName)
            }
        }
    }

    foreach ($binRule in @(
        @{ DirFilter = "locops-desktop-*"; JsonFilter = "bin-locops-desktop.json" },
        @{ DirFilter = "locops-helper-*"; JsonFilter = "bin-locops-helper.json" },
        @{ DirFilter = "locops-installer-*"; JsonFilter = "bin-locops-installer.json" },
        @{ DirFilter = "locops-installer-*"; JsonFilter = "bin-locops-setup.json" }
    )) {
        $newestJson = Get-ChildItem -Path (Join-Path $fpDir $binRule.DirFilter) -File -Filter $binRule.JsonFilter -ErrorAction SilentlyContinue |
            Sort-Object -Property LastWriteTime -Descending |
            Select-Object -First 1
        if ($newestJson) {
            if ($newestJson.Directory.Name -match '-([0-9a-f]{16})$') {
                [void]$visited.Add($Matches[1])
            }
            $queue.Enqueue($newestJson.FullName)
        }
    }

    if ($queue.Count -eq 0) {
        return $null
    }

    $seenJson = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $edgeMisses = 0
    while ($queue.Count -gt 0) {
        $jp = $queue.Dequeue()
        if (-not $seenJson.Add($jp) -or -not (Test-Path $jp)) { continue }
        try {
            $obj = (Get-Content -LiteralPath $jp -Raw) | ConvertFrom-Json
        }
        catch {
            continue
        }
        if (-not $obj.deps) { continue }
        foreach ($dep in $obj.deps) {
            $hex = "{0:x16}" -f ([uint64]$dep[3])
            if ($swapMap.ContainsKey($hex)) {
                foreach ($node in $swapMap[$hex]) {
                    [void]$visited.Add($node.Hash)
                    if (Test-Path $node.Json) {
                        $queue.Enqueue($node.Json)
                    }
                }
            }
            else {
                $edgeMisses++
            }
        }
    }

    if ($edgeMisses -gt 0 -or $visited.Count -lt 50) {
        throw "Release fingerprint DAG incomplete (visited=$($visited.Count), edgeMisses=$edgeMisses); refusing to prune release cache."
    }

    return ,$visited
}

function Sweep-ProfileByHashes {
    param(
        [string]$ProfileDir,
        [System.Collections.Generic.HashSet[string]]$LiveHashes,
        [bool]$DropActiveTests
    )
    if (-not (Test-Path $ProfileDir)) { return }

    $depsDir = Join-Path $ProfileDir "deps"
    if (Test-Path $depsDir) {
        Get-ChildItem -Path $depsDir -File -ErrorAction SilentlyContinue | ForEach-Object {
            $base = $_.BaseName
            if ($base -match '-([0-9a-f]{16})$') {
                $hash = $Matches[1]
                $isDeadHash = -not $LiveHashes.Contains($hash)
                $isActiveTestDrop = $DropActiveTests -and
                    ($_.Extension.ToLowerInvariant() -eq ".exe") -and
                    ($_.Name -notmatch '^build[_-]script')
                if ($isDeadHash -or $isActiveTestDrop) {
                    Remove-PrunedFile -File $_
                }
            }
        }
    }

    $buildDir = Join-Path $ProfileDir "build"
    if (Test-Path $buildDir) {
        Get-ChildItem -Path $buildDir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Name -match '-([0-9a-f]{16})$') {
                if (-not $LiveHashes.Contains($Matches[1])) {
                    Remove-PrunedDir -Dir $_
                }
            }
        }
    }

    $fpDir = Join-Path $ProfileDir ".fingerprint"
    if (Test-Path $fpDir) {
        Get-ChildItem -Path $fpDir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Name -match '-([0-9a-f]{16})$') {
                if (-not $LiveHashes.Contains($Matches[1])) {
                    Remove-PrunedDir -Dir $_
                }
            }
        }
    }
}

function Prune-IncrementalDir {
    param([string]$IncDir)
    if (-not (Test-Path $IncDir)) { return }

    $crateGroups = Get-ChildItem -Path $IncDir -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^.+-[0-9a-zA-Z]+$' } |
        Group-Object { $_.Name -replace '-[0-9a-zA-Z]+$', '' }

    foreach ($group in $crateGroups) {
        $sortedCrates = $group.Group | Sort-Object -Property LastWriteTime -Descending
        if ($sortedCrates.Count -gt $KeepIncrementalDirs) {
            foreach ($oldCrateDir in ($sortedCrates | Select-Object -Skip $KeepIncrementalDirs)) {
                Remove-PrunedDir -Dir $oldCrateDir
            }
        }

        foreach ($keptCrateDir in ($sortedCrates | Select-Object -First $KeepIncrementalDirs)) {
            $sessions = Get-ChildItem -Path $keptCrateDir.FullName -Directory -Filter "s-*" -ErrorAction SilentlyContinue |
                Sort-Object -Property LastWriteTime -Descending
            if ($sessions.Count -gt 1) {
                foreach ($oldSession in ($sessions | Select-Object -Skip 1)) {
                    Remove-PrunedDir -Dir $oldSession
                }
            }
        }
    }
}

if (-not (Test-Path $TargetDir)) {
    Write-Host "[cargo:prune] Target directory '$TargetDir' does not exist; nothing to prune."
    exit 0
}

$beforeBytes = Get-DirSizeBytes -Path $TargetDir
$modeTag = if ($DryRun) { " [DRY-RUN]" } else { "" }
Write-Host "[cargo:prune]$modeTag Target dir: $TargetDir"
Write-Host "[cargo:prune]$modeTag Size before: $(Format-Bytes $beforeBytes)"

$removedFiles = 0
$removedDirs = 0
[long]$freedBytes = 0

Push-Location $repoRoot
$prevTargetEnv = $env:CARGO_TARGET_DIR
try {
    $env:CARGO_TARGET_DIR = $TargetDir

    $debugDir = Join-Path $TargetDir "debug"
    if (Test-Path $debugDir) {
        $liveDebugHashes = Collect-GraphHashes -CargoInvocations @(
            @('clippy', '--workspace', '--all-targets', '--message-format=json', '--', '-D', 'warnings'),
            @('test', '--workspace', '--no-run', '--message-format=json')
        )
        Add-TopLevelHardlinkHashes -ProfileDir $debugDir -Set $liveDebugHashes

        if ($liveDebugHashes.Count -lt 50) {
            throw "Refusing to prune debug cache: collected only $($liveDebugHashes.Count) live hashes (expected >= 50)."
        }

        Write-Host "[cargo:prune]$modeTag Live debug graph hashes: $($liveDebugHashes.Count)"
        Sweep-ProfileByHashes -ProfileDir $debugDir -LiveHashes $liveDebugHashes -DropActiveTests ([bool]$DropTestBinaries)
        Prune-IncrementalDir -IncDir (Join-Path $debugDir "incremental")
    }

    $releaseDir = Join-Path $TargetDir "release"
    if (Test-Path $releaseDir) {
        if ($CleanRelease) {
            $releaseInfo = Get-Item -LiteralPath $releaseDir
            Remove-PrunedDir -Dir $releaseInfo
        }
        else {
            foreach ($transient in @("bundle", "incremental", "nsis")) {
                $tPath = Join-Path $releaseDir $transient
                if (Test-Path $tPath) {
                    Remove-PrunedDir -Dir (Get-Item -LiteralPath $tPath)
                }
            }

            $liveReleaseHashes = Collect-ReleaseHashesFromFingerprints -ReleaseDir $releaseDir
            if ($null -ne $liveReleaseHashes) {
                Write-Host "[cargo:prune]$modeTag Live release DAG hashes: $($liveReleaseHashes.Count)"
                Sweep-ProfileByHashes -ProfileDir $releaseDir -LiveHashes $liveReleaseHashes -DropActiveTests $false
            }
        }
    }
}
catch {
    Write-Host "[cargo:prune] WARNING: $_ -- aborted without partial pruning." -ForegroundColor Yellow
    exit 1
}
finally {
    if ($null -eq $prevTargetEnv) {
        Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue
    }
    else {
        $env:CARGO_TARGET_DIR = $prevTargetEnv
    }
    Pop-Location
}

$afterBytes = if ($DryRun) { [Math]::Max(0L, $beforeBytes - $freedBytes) } else { Get-DirSizeBytes -Path $TargetDir }
$actualFreed = [Math]::Max(0L, $beforeBytes - $afterBytes)

Write-Host "[cargo:prune]$modeTag Removed files: $removedFiles, directories: $removedDirs"
if ($DryRun) {
    Write-Host "[cargo:prune] [DRY-RUN] Projected size after: $(Format-Bytes $afterBytes) (would free $(Format-Bytes $freedBytes))"
}
else {
    Write-Host "[cargo:prune] Size after: $(Format-Bytes $afterBytes) (freed $(Format-Bytes $actualFreed))"
}

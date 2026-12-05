# Hajimi Desktop v0.9.4 — Windows Multi-Arch (x64 + arm64) Release Builder (PowerShell)
param(
    [ValidateSet("auto", "x64", "arm64", "both")]
    [string]$TargetArch = "auto"
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RootDir "release-installer"
$WintunAssetsDir = Join-Path $RootDir "daemon/assets/windows"
$WintunDest = Join-Path $WintunAssetsDir "wintun.dll"
New-Item -ItemType Directory -Force -Path $DistDir, $WintunAssetsDir | Out-Null

function Ensure-WintunArchive {
    $ZipPath = Join-Path $env:TEMP "wintun-0.14.1.zip"
    $ExtDir = Join-Path $env:TEMP "wintun-0.14.1-ext"
    if (-not (Test-Path $ZipPath)) {
        Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $ZipPath
        $ExpectedSha = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
        $ActualSha = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLower()
        if ($ActualSha -ne $ExpectedSha) {
            throw "wintun-0.14.1.zip SHA256 mismatch: $ActualSha"
        }
    }
    if (-not (Test-Path (Join-Path $ExtDir "wintun/bin/amd64/wintun.dll"))) {
        Expand-Archive -Path $ZipPath -DestinationPath $ExtDir -Force
    }
    return $ExtDir
}

if (-not (Test-Path $WintunDest)) {
    $ExtDir = Ensure-WintunArchive
    Copy-Item (Join-Path $ExtDir "wintun/bin/amd64/wintun.dll") $WintunDest -Force
}

$BackupWintun = Join-Path $env:TEMP "hajimi-orig-x64-wintun.dll"
Copy-Item $WintunDest $BackupWintun -Force

function Build-WinVariant([string]$ArchLabel, [string]$RustTarget) {
    Write-Host "==> Building Windows $ArchLabel ($RustTarget)..." -ForegroundColor Cyan
    rustup target add $RustTarget

    if ($ArchLabel -eq "arm64") {
        $ExtDir = Ensure-WintunArchive
        Copy-Item (Join-Path $ExtDir "wintun/bin/arm64/wintun.dll") $WintunDest -Force
    } else {
        Copy-Item $BackupWintun $WintunDest -Force
    }

    Push-Location (Join-Path $RootDir "daemon")
    cargo build --release --workspace --target $RustTarget
    if ($LASTEXITCODE -ne 0) { throw "daemon build failed for $RustTarget" }
    Pop-Location

    $env:HAJIMI_WIN_DAEMON_EXE = (Resolve-Path (Join-Path $RootDir "daemon/target/$RustTarget/release/hajimi-daemon.exe")).Path
    Push-Location (Join-Path $RootDir "native-gui")
    cargo build --release --target $RustTarget --features embed-win-bundle
    if ($LASTEXITCODE -ne 0) { throw "native-gui build failed for $RustTarget" }
    Pop-Location

    $BundleDir = Join-Path $RootDir "release-bundle-$ArchLabel"
    New-Item -ItemType Directory -Force -Path $BundleDir | Out-Null
    Copy-Item (Join-Path $RootDir "native-gui/target/$RustTarget/release/Hajimi-Desktop.exe") (Join-Path $DistDir "Hajimi-Desktop-v0.9.4-Windows-$ArchLabel-Standalone.exe") -Force
    Copy-Item (Join-Path $RootDir "native-gui/target/$RustTarget/release/Hajimi-Desktop.exe") $BundleDir -Force
    Copy-Item (Join-Path $RootDir "daemon/target/$RustTarget/release/hajimi-daemon.exe") $BundleDir -Force
    Copy-Item $WintunDest $BundleDir -Force
    Copy-Item (Join-Path $RootDir "hajimi.example.conf") (Join-Path $BundleDir "hajimi.conf") -Force
    Compress-Archive -Path "$BundleDir/*" -DestinationPath (Join-Path $DistDir "Hajimi-Desktop-v0.9.4-Windows-$ArchLabel-Portable.zip") -Force
}

try {
    Push-Location (Join-Path $RootDir "core")
    cargo test --workspace --release
    if ($LASTEXITCODE -ne 0) { throw "core workspace tests failed" }
    Pop-Location

    if ($TargetArch -eq "both") {
        Build-WinVariant "x64" "x86_64-pc-windows-msvc"
        Build-WinVariant "arm64" "aarch64-pc-windows-msvc"
    } elseif ($TargetArch -eq "arm64" -or ($TargetArch -eq "auto" -and $env:PROCESSOR_ARCHITECTURE -eq "ARM64")) {
        Build-WinVariant "arm64" "aarch64-pc-windows-msvc"
    } else {
        Build-WinVariant "x64" "x86_64-pc-windows-msvc"
    }
} finally {
    if (Test-Path $BackupWintun) {
        Copy-Item $BackupWintun $WintunDest -Force
    }
}

Write-Host "==> Windows Release Deliverables:" -ForegroundColor Green
Get-ChildItem $DistDir | Format-Table Name, Length

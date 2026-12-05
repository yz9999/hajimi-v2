# Hajimi Desktop v0.9.4 — Windows Multi-Arch (x64 + arm64) Release Builder (PowerShell)
param(
    [ValidateSet("auto", "x64", "arm64", "both")]
    [string]$TargetArch = "auto"
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RootDir "release-installer"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$BackupWintun = Join-Path $env:TEMP "hajimi-orig-x64-wintun.dll"
Copy-Item (Join-Path $RootDir "daemon/assets/windows/wintun.dll") $BackupWintun -Force

function Build-WinVariant([string]$ArchLabel, [string]$RustTarget) {
    Write-Host "==> Building Windows $ArchLabel ($RustTarget)..." -ForegroundColor Cyan
    rustup target add $RustTarget

    if ($ArchLabel -eq "arm64") {
        $ZipPath = Join-Path $env:TEMP "wintun-0.14.1.zip"
        $ExtDir = Join-Path $env:TEMP "wintun-arm64-ext"
        if (-not (Test-Path $ZipPath)) {
            Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $ZipPath
        }
        Expand-Archive -Path $ZipPath -DestinationPath $ExtDir -Force
        Copy-Item (Join-Path $ExtDir "wintun/bin/arm64/wintun.dll") (Join-Path $RootDir "daemon/assets/windows/wintun.dll") -Force
    } else {
        Copy-Item $BackupWintun (Join-Path $RootDir "daemon/assets/windows/wintun.dll") -Force
    }

    Push-Location (Join-Path $RootDir "daemon")
    cargo build --release --workspace --target $RustTarget
    Pop-Location

    $env:HAJIMI_WIN_DAEMON_EXE = (Resolve-Path (Join-Path $RootDir "daemon/target/$RustTarget/release/hajimi-daemon.exe")).Path
    Push-Location (Join-Path $RootDir "native-gui")
    cargo build --release --target $RustTarget --features embed-win-bundle
    Pop-Location

    $BundleDir = Join-Path $RootDir "release-bundle-$ArchLabel"
    New-Item -ItemType Directory -Force -Path $BundleDir | Out-Null
    Copy-Item (Join-Path $RootDir "native-gui/target/$RustTarget/release/Hajimi-Desktop.exe") (Join-Path $DistDir "Hajimi-Desktop-v0.9.4-Windows-$ArchLabel-Standalone.exe") -Force
    Copy-Item (Join-Path $RootDir "native-gui/target/$RustTarget/release/Hajimi-Desktop.exe") $BundleDir -Force
    Copy-Item (Join-Path $RootDir "daemon/target/$RustTarget/release/hajimi-daemon.exe") $BundleDir -Force
    Copy-Item (Join-Path $RootDir "daemon/assets/windows/wintun.dll") $BundleDir -Force
    Copy-Item (Join-Path $RootDir "hajimi.example.conf") (Join-Path $BundleDir "hajimi.conf") -Force
    Compress-Archive -Path "$BundleDir/*" -DestinationPath (Join-Path $DistDir "Hajimi-Desktop-v0.9.4-Windows-$ArchLabel-Portable.zip") -Force
}

try {
    Push-Location (Join-Path $RootDir "core")
    cargo test --workspace --release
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
    Copy-Item $BackupWintun (Join-Path $RootDir "daemon/assets/windows/wintun.dll") -Force
}

Write-Host "==> Windows Release Deliverables:" -ForegroundColor Green
Get-ChildItem $DistDir | Format-Table Name, Length

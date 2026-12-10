# Hajimi Desktop — Windows release builder (x64 / arm64), local use.
# Usage: powershell -ExecutionPolicy Bypass -File scripts/build-windows-release.ps1 [-TargetArch auto|x64|arm64|both] [-SkipTests] [-Installer]
# Artifacts: ./release-installer
param(
    [ValidateSet("auto", "x64", "arm64", "both")]
    [string]$TargetArch = "auto",
    [switch]$SkipTests,
    [switch]$Installer
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

$WintunAsset = Join-Path $RootDir "daemon/assets/windows/wintun.dll"
$BackupWintun = Join-Path $env:TEMP "hajimi-orig-wintun.dll"
Copy-Item $WintunAsset $BackupWintun -Force

function Build-WinVariant([string]$ArchLabel, [string]$RustTarget, [string]$WintunArch) {
    Write-Host "==> Building Windows $ArchLabel ($RustTarget)..." -ForegroundColor Cyan
    rustup target add $RustTarget
    & (Join-Path $PSScriptRoot "ci/ensure-wintun.ps1") -Arch $WintunArch
    $Params = @{ ArchLabel = $ArchLabel; RustTarget = $RustTarget }
    if ($Installer) { $Params["BuildInstaller"] = $true }
    & (Join-Path $PSScriptRoot "ci/package-windows.ps1") @Params
}

try {
    if (-not $SkipTests) {
        cargo test --manifest-path core/Cargo.toml --workspace
        if ($LASTEXITCODE -ne 0) { throw "core tests failed" }
        cargo test --manifest-path daemon/Cargo.toml --workspace
        if ($LASTEXITCODE -ne 0) { throw "daemon tests failed" }
    }

    if ($TargetArch -eq "both") {
        Build-WinVariant "x64" "x86_64-pc-windows-msvc" "amd64"
        Build-WinVariant "arm64" "aarch64-pc-windows-msvc" "arm64"
    } elseif ($TargetArch -eq "arm64" -or ($TargetArch -eq "auto" -and $env:PROCESSOR_ARCHITECTURE -eq "ARM64")) {
        Build-WinVariant "arm64" "aarch64-pc-windows-msvc" "arm64"
    } else {
        Build-WinVariant "x64" "x86_64-pc-windows-msvc" "amd64"
    }
} finally {
    Copy-Item $BackupWintun $WintunAsset -Force
}

Write-Host "==> Windows release deliverables:" -ForegroundColor Green
Get-ChildItem (Join-Path $RootDir "release-installer") | Format-Table Name, Length

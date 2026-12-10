# Build & package Hajimi Desktop for Windows (Standalone exe + Portable zip + optional NSIS installer).
# Usage: ./scripts/ci/package-windows.ps1 -ArchLabel x64|arm64 [-Version 1.0.3] [-RustTarget <triple>] [-BuildInstaller]
# Prerequisite: ./scripts/ci/ensure-wintun.ps1 -Arch <amd64|arm64> has been run.
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("x64", "arm64")]
    [string]$ArchLabel,
    [string]$Version = "",
    [string]$RustTarget = "",
    [switch]$BuildInstaller
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $RootDir

if (-not $Version) {
    $Line = Select-String -Path "core/Cargo.toml" -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
    $Version = $Line.Matches[0].Groups[1].Value
}

function Invoke-Checked([scriptblock]$Block) {
    & $Block
    if ($LASTEXITCODE -ne 0) { throw "Command failed with exit code $LASTEXITCODE" }
}

$TargetArgs = @()
$TargetDir = "release"
if ($RustTarget) {
    $TargetArgs = @("--target", $RustTarget)
    $TargetDir = "$RustTarget/release"
}

Invoke-Checked { cargo build --manifest-path daemon/Cargo.toml --bin hajimi-daemon --release @TargetArgs }
$env:HAJIMI_WIN_DAEMON_EXE = (Resolve-Path "daemon/target/$TargetDir/hajimi-daemon.exe").Path
Invoke-Checked { cargo build --manifest-path native-gui/Cargo.toml --release --features embed-win-bundle @TargetArgs }

$Bundle = "release-bundle"
$Out = "release-installer"
Remove-Item -Recurse -Force $Bundle -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $Bundle, $Out | Out-Null

Copy-Item "native-gui/target/$TargetDir/Hajimi-Desktop.exe" "$Out/Hajimi-Desktop-v$Version-Windows-$ArchLabel-Standalone.exe"
Copy-Item "native-gui/target/$TargetDir/Hajimi-Desktop.exe" $Bundle
Copy-Item "daemon/target/$TargetDir/hajimi-daemon.exe" $Bundle
Copy-Item "daemon/assets/windows/wintun.dll" $Bundle
Copy-Item "hajimi.example.conf" "$Bundle/hajimi.conf"
foreach ($f in @("LICENSE", "THIRD_PARTY_NOTICES.txt")) {
    if (Test-Path $f) { Copy-Item $f $Bundle }
}
Compress-Archive -Path "$Bundle/*" -DestinationPath "$Out/Hajimi-Desktop-v$Version-Windows-$ArchLabel-Portable.zip" -Force

if ($BuildInstaller) {
    $Makensis = Get-Command makensis -ErrorAction SilentlyContinue
    if (-not $Makensis) {
        $Candidate = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
        if (Test-Path $Candidate) { $Makensis = Get-Item $Candidate }
    }
    if (-not $Makensis) {
        Invoke-Checked { choco install nsis -y --no-progress }
        $Makensis = Get-Item "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
    }
    $MakensisPath = if ($Makensis.Source) { $Makensis.Source } else { $Makensis.FullName }
    Push-Location scripts
    try {
        Invoke-Checked { & $MakensisPath "/DVERSION=$Version" "/DARCH=$ArchLabel" windows-installer.nsi }
    } finally {
        Pop-Location
    }
}

$Lines = Get-ChildItem $Out -File | Where-Object { $_.Name -notlike "SHA256SUMS*" } | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(); "$h  $($_.Name)"
}
$Lines | Set-Content -Encoding ascii "$Out/SHA256SUMS-windows-$ArchLabel.txt"
Get-ChildItem $Out | Format-Table Name, Length

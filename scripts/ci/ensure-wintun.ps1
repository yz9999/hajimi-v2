# Ensure daemon/assets/windows/wintun.dll is the official, SHA-256 pinned Wintun 0.14.1 build
# for the requested architecture. Downloads + verifies the official zip when needed.
# Usage: ./scripts/ci/ensure-wintun.ps1 -Arch amd64|arm64|x86|arm
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("amd64", "arm64", "x86", "arm")]
    [string]$Arch
)

$ErrorActionPreference = "Stop"

# Official https://www.wintun.net/builds/wintun-0.14.1.zip
$ZipSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
$DllSha256 = @{
    "amd64" = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
    "arm64" = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80"
    "x86"   = "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931"
    "arm"   = "daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9"
}

$RootDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$DestDir = Join-Path $RootDir "daemon\assets\windows"
$Dest = Join-Path $DestDir "wintun.dll"
New-Item -ItemType Directory -Force -Path $DestDir | Out-Null

function Get-Sha([string]$Path) { (Get-FileHash $Path -Algorithm SHA256).Hash.ToLower() }

if ((Test-Path $Dest) -and ((Get-Sha $Dest) -eq $DllSha256[$Arch])) {
    Write-Host "wintun.dll ($Arch) already present and verified."
    exit 0
}

$TempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$Zip = Join-Path $TempRoot "wintun-0.14.1.zip"
$Ext = Join-Path $TempRoot "wintun-0.14.1-extract"
if (-not (Test-Path $Zip) -or ((Get-Sha $Zip) -ne $ZipSha256)) {
    Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $Zip
}
$ActualZip = Get-Sha $Zip
if ($ActualZip -ne $ZipSha256) { throw "wintun-0.14.1.zip SHA256 mismatch: $ActualZip" }

Expand-Archive -Path $Zip -DestinationPath $Ext -Force
$Src = Join-Path $Ext "wintun\bin\$Arch\wintun.dll"
$ActualDll = Get-Sha $Src
if ($ActualDll -ne $DllSha256[$Arch]) { throw "wintun.dll ($Arch) SHA256 mismatch: $ActualDll" }
Copy-Item $Src $Dest -Force
Write-Host "wintun.dll ($Arch) installed and verified: $ActualDll"

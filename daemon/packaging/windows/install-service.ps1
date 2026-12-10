#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $false)]
    [string]$SourceBinaryPath = "$PSScriptRoot\hajimi-daemon.exe"
)

$ErrorActionPreference = "Stop"
$ServiceName = "HajimiPrivilegeService"
$DisplayName = "Hajimi Network & Wintun Privilege Service"
$ScExe = Join-Path $env:SystemRoot "System32\sc.exe"

$ResolvedSrc = (Resolve-Path -LiteralPath $SourceBinaryPath).Path
$ProtectedDir = Join-Path $env:ProgramFiles "Hajimi"
$ProtectedBin = Join-Path $ProtectedDir "hajimi-daemon.exe"

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    & $ScExe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

if (-not (Test-Path -LiteralPath $ProtectedDir)) {
    New-Item -ItemType Directory -Path $ProtectedDir -Force | Out-Null
}
if ($ResolvedSrc -ne $ProtectedBin) {
    Copy-Item -LiteralPath $ResolvedSrc -Destination $ProtectedBin -Force
    $SrcWintun = Join-Path (Split-Path -Parent $ResolvedSrc) "wintun.dll"
    if (Test-Path -LiteralPath $SrcWintun) {
        Copy-Item -LiteralPath $SrcWintun -Destination (Join-Path $ProtectedDir "wintun.dll") -Force
    }
}
if ($ProtectedBin.Contains('"')) {
    throw "Invalid quote character in service binary path: $ProtectedBin"
}

New-Service -Name $ServiceName `
    -BinaryPathName "`"$ProtectedBin`" --service" `
    -DisplayName $DisplayName `
    -Description "Manages Wintun L3 virtual adapter, split-tunnel routes, and WinINET system proxy for Hajimi Desktop." `
    -StartupType Automatic

& $ScExe failure $ServiceName reset= 86400 actions= restart/2000/restart/5000/none/0 | Out-Null
Start-Service -Name $ServiceName
Write-Host "[OK] $ServiceName installed at '$ProtectedBin' and running."

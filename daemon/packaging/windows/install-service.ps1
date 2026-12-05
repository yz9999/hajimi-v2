#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $false)]
    [string]$BinaryPath = "$PSScriptRoot\hajimi-daemon.exe"
)

$ErrorActionPreference = "Stop"
$ServiceName = "HajimiPrivilegeService"
$DisplayName = "Hajimi Network & Wintun Privilege Service"

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

New-Service -Name $ServiceName `
    -BinaryPathName "`"$BinaryPath`" --service" `
    -DisplayName $DisplayName `
    -Description "Manages Wintun L3 virtual adapter, split-tunnel routes, and WinINET system proxy for Hajimi Desktop." `
    -StartupType Automatic

sc.exe failure $ServiceName reset= 86400 actions= restart/2000/restart/5000/none/0 | Out-Null
Start-Service -Name $ServiceName
Write-Host "[OK] $ServiceName installed and running."

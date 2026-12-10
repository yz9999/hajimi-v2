#Requires -RunAsAdministrator
$ServiceName = "HajimiPrivilegeService"
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Write-Host "[OK] $ServiceName removed."
}

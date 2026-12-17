# Clear a stuck Component Based Servicing SessionsPending\Exclusive flag.
# Run locally as SYSTEM (PDQ Deploy) before retrying Install-NemesIISPatch.ps1.
# Does not install an update, reboot, stop IIS, or rewrite CBS ownership.
# Does not contain exploit code.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

Write-Output ("Computer : {0}" -f $env:COMPUTERNAME)
Write-Output ("Time     : {0:yyyy-MM-dd HH:mm:ss}" -f (Get-Date))

if ([Security.Principal.WindowsIdentity]::GetCurrent().Name -ne 'NT AUTHORITY\SYSTEM') {
    Write-Output 'EXCLUSIVE_STATUS NOT_SYSTEM — run as LOCAL SYSTEM on the target'
    exit 5
}

$sp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\SessionsPending'
if (-not (Test-Path -LiteralPath $sp)) {
    Write-Output 'EXCLUSIVE_STATUS ABSENT'
    exit 0
}

$item = Get-Item -LiteralPath $sp
if ($item.Property -notcontains 'Exclusive') {
    Write-Output 'EXCLUSIVE_STATUS ABSENT'
    exit 0
}

$before = [int](Get-ItemProperty -LiteralPath $sp -Name Exclusive).Exclusive
Write-Output ("EXCLUSIVE_BEFORE {0}" -f $before)
if ($before -eq 0) {
    Write-Output 'EXCLUSIVE_STATUS ALREADY_CLEAR'
    Write-Output 'This flag is not blocking the MSU. Do not retry the same package if the DLL rolls back after reboot; see docs/cbs-exclusive-flag.md.'
    exit 0
}

Set-ItemProperty -LiteralPath $sp -Name Exclusive -Value 0 -Type DWord
$now = [int](Get-ItemProperty -LiteralPath $sp -Name Exclusive).Exclusive
Write-Output ("EXCLUSIVE_AFTER {0}" -f $now)
if ($now -ne 0) {
    Write-Output 'EXCLUSIVE_STATUS STILL_SET'
    exit 1
}

Write-Output 'EXCLUSIVE_STATUS CLEARED'
Write-Output 'Next: rerun Install-NemesIISPatch.ps1 as LOCAL SYSTEM. Treat wusa exit 3010 as success, reboot, then confirm System.Web.dll stays at the patched file version for several minutes.'
exit 0

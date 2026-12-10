# Post-reboot confirmation for CVE-2026-142748.
# Run after the host is back. Ground truth is System.Web.dll, then IIS / W3SVC.
$ErrorActionPreference = 'Continue'
& (Join-Path $PSScriptRoot 'Invoke-NemesIISScan.ps1')
Write-Output ''
Write-Output '=== Post-reboot service check ==='
foreach ($name in @('W3SVC', 'WAS')) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Output ("{0,-12} {1}" -f $svc.Name, $svc.Status)
    } else {
        Write-Output ("{0,-12} not installed" -f $name)
    }
}
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
Write-Output ("LastBoot     {0:yyyy-MM-dd HH:mm:ss}" -f $boot)
Write-Output ("UptimeMin    {0}" -f [int]((Get-Date) - $boot).TotalMinutes)
Write-Output 'Application services (camera NVR, line-of-business IIS apps) can take a few minutes to accept clients even when W3SVC is Running.'
exit 0

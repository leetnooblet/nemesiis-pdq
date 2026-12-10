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
Write-Output ''
Write-Output '=== Patch compatibility overrides (TrustedSec) ==='
$override = 0
foreach ($hive in @(
    'HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext',
    'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\AppContext'
)) {
    $p = Get-ItemProperty -Path $hive -ErrorAction SilentlyContinue
    foreach ($n in @(
        'Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName',
        'Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck'
    )) {
        if ($p -and $null -ne $p.$n -and "$($p.$n)" -match '^(1|true)$') {
            Write-Output ("override {0}" -f $n.Split('.')[-1])
            $override++
        }
    }
}
Write-Output ("PATCH_OVERRIDE {0}" -f $(if ($override -gt 0) { 'true' } else { 'false' }))
Write-Output 'If true, a December 2026 filename/path protection may be switched off. See https://trustedsec.com/blog/nemesiis-detection-and-response'
Write-Output 'Also install the December Windows cumulative for IIS2Bleed (CVE-2026-145705). That is not this .NET KB.'
exit 0

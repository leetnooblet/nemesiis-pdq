# CVE-2026-142748 (NemesIIS) - read-only intrusion check
# Looks for Field Effect / public campaign artifacts. Does not exploit anything.
# Does not print request URIs or command lines (those can contain payloads).
$ErrorActionPreference = 'Continue'
$since = [datetime]'2026-12-08'

Write-Output '=== CVE-2026-142748 (NemesIIS) hunt ==='
Write-Output ("Computer : {0}" -f $env:COMPUTERNAME)
Write-Output ("Time     : {0:yyyy-MM-dd HH:mm:ss}" -f (Get-Date))
Write-Output ("Since    : {0:yyyy-MM-dd}" -f $since)
Write-Output 'Source   : Field Effect mass-exploitation advisory (disk IOCs, tasks, IIS markers)'
Write-Output ''

$hits = New-Object System.Collections.Generic.List[string]

Write-Output '=== 1. Disk artifacts ==='
$paths = @(
    'C:\ProgramData\winsvc.exe',
    'C:\Windows\Temp\svc.exe',
    'C:\Windows\Temp\p.ps1',
    'C:\Windows\Temp\s.b64',
    'C:\Windows\Temp\svchost.exe',
    'C:\Windows\Temp\gp.exe',
    'C:\Windows\Temp\KB.tmp',
    'C:\Windows\Temp\o',
    'C:\Windows\Temp\e',
    'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\WinComponent.lnk'
)
foreach ($p in $paths) {
    if (Test-Path -LiteralPath $p) {
        $i = Get-Item -LiteralPath $p
        Write-Output ("HIT  {0}  len={1}  mtime={2:s}" -f $p, $i.Length, $i.LastWriteTime)
        [void]$hits.Add("file:$p")
    } else {
        Write-Output ("miss {0}" -f $p)
    }
}
Get-ChildItem 'C:\Windows\Temp' -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -ge $since -and $_.Name -match '^(o_.*\.txt|nmx_.*\.txt|zz_probe\.txt)$' } |
    Select-Object -First 10 |
    ForEach-Object {
        Write-Output ("HIT  temp {0}  mtime={1:s}" -f $_.Name, $_.LastWriteTime)
        [void]$hits.Add("temp:$($_.Name)")
    }
Write-Output ''

Write-Output '=== 2. Persistence (tasks / Run) ==='
foreach ($t in @('WinComponent', 'WinUpdate', 'WinWatchdog')) {
    $q = schtasks.exe /Query /TN $t 2>&1 | Out-String
    if ($q -match 'ERROR|cannot find|does not exist') {
        Write-Output ("task miss {0}" -f $t)
    } else {
        Write-Output ("HIT  task {0}" -f $t)
        [void]$hits.Add("task:$t")
    }
}
$run = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue
if ($run -and $run.WinComponent) {
    Write-Output 'HIT  HKLM Run WinComponent'
    [void]$hits.Add('run:WinComponent')
} else {
    Write-Output 'run miss WinComponent'
}
Write-Output ''

Write-Output '=== 3. Web roots changed since 2026-12-08 ==='
$webRoots = @()
if (Test-Path 'C:\inetpub\wwwroot') { $webRoots += 'C:\inetpub\wwwroot' }
try {
    Import-Module WebAdministration -ErrorAction Stop
    Get-Website -ErrorAction SilentlyContinue | ForEach-Object {
        $phys = $_.physicalPath
        if ($phys) { $webRoots += [Environment]::ExpandEnvironmentVariables($phys) }
    }
} catch { }
$webRoots = $webRoots | Select-Object -Unique
$aspx = 0
foreach ($root in $webRoots) {
    if (-not (Test-Path -LiteralPath $root)) { continue }
    Get-ChildItem -LiteralPath $root -Recurse -Include *.aspx,*.ashx,*.asmx -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $since } |
        Select-Object -First 20 |
        ForEach-Object {
            $aspx++
            $flag = ''
            if ($_.Name -match '^w[0-9a-fA-F]{8}\.aspx$') { $flag = ' (w+8hex name)' }
            Write-Output ("aspx {0}  mtime={1:s}{2}" -f $_.FullName, $_.LastWriteTime, $flag)
            [void]$hits.Add("aspx:$($_.Name)")
        }
}
if ($aspx -eq 0) { Write-Output 'no aspx/ashx/asmx writes since 2026-12-08 in known roots' }
Write-Output ''

Write-Output '=== 4. IIS log campaign markers (no URIs printed) ==='
$logRoot = 'C:\inetpub\logs\LogFiles'
$probe = 0
$status = @{}
$clients = @{}
if (Test-Path $logRoot) {
    $logs = Get-ChildItem $logRoot -Recurse -Filter '*.log' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $since }
    Write-Output ("logFiles   {0}" -f @($logs).Count)
    $pat = 'NEMESIIS|ENDNMSS|X-Marker|zz_probe|ARTEX-P5|%E2%80%9D|%E2%80%9C'
    foreach ($log in $logs) {
        $found = Select-String -Path $log.FullName -Pattern $pat -ErrorAction SilentlyContinue
        foreach ($m in $found) {
            $probe++
            $code = '?'
            if ($m.Line -match '\s(1[0-9]{2}|2[0-9]{2}|3[0-9]{2}|4[0-9]{2}|5[0-9]{2})\s+\d+\s+\d+') {
                $code = $Matches[1]
            }
            if (-not $status.ContainsKey($code)) { $status[$code] = 0 }
            $status[$code]++
            $ips = [regex]::Matches($m.Line, '\d{1,3}(?:\.\d{1,3}){3}') | ForEach-Object Value
            $sip = $null
            if ($m.Line -match '^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(\d{1,3}(?:\.\d{1,3}){3})\s') {
                $sip = $Matches[1]
            }
            $cip = ($ips | Where-Object { $_ -ne $sip } | Select-Object -First 1)
            if ($cip) {
                if (-not $clients.ContainsKey($cip)) { $clients[$cip] = 0 }
                $clients[$cip]++
            }
        }
    }
    Write-Output ("probeHits  {0}" -f $probe)
    $status.GetEnumerator() | Sort-Object Name | ForEach-Object {
        Write-Output ("http {0}     {1}" -f $_.Key, $_.Value)
    }
    $clients.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 20 | ForEach-Object {
        Write-Output ("c-ip {0}  n={1}" -f $_.Key, $_.Value)
    }
    if ($probe -eq 0) { Write-Output 'no campaign markers in IIS logs since 2026-12-08' }
} else {
    Write-Output 'no C:\inetpub\logs\LogFiles (IIS logging may be elsewhere or disabled)'
}
Write-Output 'HTTP 400 on these markers is consistent with a patched host rejecting the probe.'
Write-Output 'HTTP 200 is not proof of RCE; Field Effect says codes do not decide success. Check endpoint telemetry.'
Write-Output ''

Write-Output '=== 5. Sysmon w3wp children (if present) ==='
$sys = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue
if ($sys) {
    $n = 0
    try {
        Get-WinEvent -FilterHashtable @{
            LogName   = 'Microsoft-Windows-Sysmon/Operational'
            Id        = 1
            StartTime = $since
        } -MaxEvents 20 -ErrorAction Stop | ForEach-Object {
            if ($_.Message -match 'w3wp' -and $_.Message -match 'cmd.exe|powershell|whoami|certutil') {
                $n++
                Write-Output ("sysmon {0:s} EventID=1 (w3wp child match; command line omitted)" -f $_.TimeCreated)
            }
        }
    } catch {
        Write-Output ("sysmon query failed: {0}" -f $_.Exception.Message)
    }
    if ($n -eq 0) { Write-Output 'sysmon present; no w3wp child matches in the first 20 Event ID 1 samples since 2026-12-08' }
    if ($n -gt 0) { [void]$hits.Add('sysmon:w3wp-child') }
} else {
    Write-Output 'sysmon log absent — cannot confirm or deny w3wp spawning cmd/powershell'
}
Write-Output ''

$result = 'CLEAN'
if ($hits.Count -gt 0) {
    $result = 'ARTIFACTS'
} elseif ($probe -gt 0) {
    $all400 = ($status.Keys.Count -eq 1 -and $status.ContainsKey('400'))
    $result = if ($all400) { 'PROBED_HTTP400' } else { 'PROBED' }
}

Write-Output '=== Summary ==='
Write-Output ("DISK_HITS     {0}" -f $hits.Count)
Write-Output ("IIS_PROBES    {0}" -f $probe)
Write-Output ("HUNT_RESULT   {0}" -f $result)
Write-Output 'CLEAN          = no listed files/tasks and no IIS campaign markers'
Write-Output 'PROBED_HTTP400 = scanners hit IIS; every counted response was 400; no listed artifacts'
Write-Output 'PROBED         = campaign markers in IIS logs; mixed or non-400 status; still no listed artifacts'
Write-Output 'ARTIFACTS      = a listed file, task, Run key, new aspx, or Sysmon w3wp-child match'
Write-Output 'Patching does not remove a web shell or winsvc.exe. Treat ARTIFACTS as incident response, not a patch job.'
Write-Output 'Done.'
exit 0

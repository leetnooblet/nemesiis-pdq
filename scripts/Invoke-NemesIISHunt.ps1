# CVE-2026-142748 (NemesIIS) - read-only intrusion check
# Field Effect disk IOCs + TrustedSec detection leads. Does not exploit anything.
# Does not print request URIs, command lines, or web.config bodies (payloads / secrets).
$ErrorActionPreference = 'Continue'
$since = [datetime]'2026-12-08'

Write-Output '=== CVE-2026-142748 (NemesIIS) hunt ==='
Write-Output ("Computer : {0}" -f $env:COMPUTERNAME)
Write-Output ("Time     : {0:yyyy-MM-dd HH:mm:ss}" -f (Get-Date))
Write-Output ("Since    : {0:yyyy-MM-dd}" -f $since)
Write-Output 'Source   : Field Effect; TrustedSec; InsomniSec (IIS2Bleed, machine keys, Huntress follow-on files)'
Write-Output ''

$hits = New-Object System.Collections.Generic.List[string]
$overrideHits = 0
$legacyHits = 0
$vbc = 0
$probe = 0
$httperr = 0
$status = @{}
$clients = @{}

function Get-NemesIISMarkerHits {
    param(
        [string[]]$Files,
        [string]$Pattern
    )
    $n = 0
    foreach ($log in $Files) {
        $found = Select-String -Path $log -Pattern $Pattern -ErrorAction SilentlyContinue
        foreach ($m in $found) {
            $n++
            $code = '?'
            if ($m.Line -match '\s(1[0-9]{2}|2[0-9]{2}|3[0-9]{2}|4[0-9]{2}|5[0-9]{2})\s+\d+\s+\d+') {
                $code = $Matches[1]
            }
            if (-not $script:status.ContainsKey($code)) { $script:status[$code] = 0 }
            $script:status[$code]++
            $ips = [regex]::Matches($m.Line, '\d{1,3}(?:\.\d{1,3}){3}') | ForEach-Object Value
            $sip = $null
            if ($m.Line -match '^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(\d{1,3}(?:\.\d{1,3}){3})\s') {
                $sip = $Matches[1]
            }
            $cip = ($ips | Where-Object { $_ -ne $sip } | Select-Object -First 1)
            if ($cip) {
                if (-not $script:clients.ContainsKey($cip)) { $script:clients[$cip] = 0 }
                $script:clients[$cip]++
            }
        }
    }
    return $n
}

Write-Output '=== 1. Disk artifacts ==='
$paths = @(
    'C:\ProgramData\winsvc.exe',
    'C:\Windows\Temp\svc.exe',
    'C:\Windows\Temp\p.ps1',
    'C:\Windows\Temp\s.b64',
    'C:\Windows\Temp\svchost.exe',
    'C:\Windows\Temp\gp.exe',
    'C:\Windows\Temp\KB.tmp',
    'C:\Windows\Temp\nm-helper.exe',
    'C:\Windows\Temp\install.ps1',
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
    Where-Object { $_.LastWriteTime -ge $since -and $_.Name -match '^(o_.*\.txt|nmx_.*\.txt|zz_probe\.txt|install\.ps1|nm-helper\.exe)$' } |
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
Write-Output 'TrustedSec: a clean web root does not close the case (in-process CLR load inside w3wp.exe).'
Write-Output ''

# Markers only. Do not print the matching line (URI / payload).
# Includes Field Effect campaign strings plus TrustedSec request-shape / scanner fingerprints.
$pat = 'NEMESIIS|ENDNMSS|X-Marker|X-Nemesiis|X-NemesIIS|zz_probe|ARTEX-P5|%E2%80%9D|%E2%80%9C|%EF%BC%82|%E2%80%A8|%E2%80%A9|%23ExternalSource|aspnet_webadmin|nemesiis-cve-2026-142748-poc|\(NemesIIS\)|exposure-check|NEMESIIS-RCE|NEMESIIS-END|\(X\(|\(S\('

Write-Output '=== 4. IIS log campaign markers (no URIs printed) ==='
$logRoot = 'C:\inetpub\logs\LogFiles'
if (Test-Path $logRoot) {
    $logs = @(Get-ChildItem $logRoot -Recurse -Filter '*.log' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $since })
    Write-Output ("logFiles   {0}" -f $logs.Count)
    $probe = Get-NemesIISMarkerHits -Files ($logs | ForEach-Object FullName) -Pattern $pat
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
Write-Output 'TrustedSec: 200 can occur without execution; 500 can follow a successful payload. Codes do not decide RCE.'
Write-Output 'Do not require WinSxS, cookieless tokens, or one fixed header. A known-page variant exists.'
Write-Output 'OffSeq/InsomniSec: many exploit-shaped requests never reach IIS W3C logs — they stop in HTTPERR.'
Write-Output ''

Write-Output '=== 5. HTTPERR (requests that died before the app) ==='
$errRoot = Join-Path $env:SystemRoot 'System32\LogFiles\HTTPERR'
if (Test-Path $errRoot) {
    $errLogs = @(Get-ChildItem $errRoot -Filter 'httperr*.log' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $since })
    Write-Output ("httperrFiles {0}" -f $errLogs.Count)
    $httperr = Get-NemesIISMarkerHits -Files ($errLogs | ForEach-Object FullName) -Pattern $pat
    Write-Output ("httperrHits  {0}" -f $httperr)
    if ($httperr -eq 0) { Write-Output 'no campaign markers in HTTPERR since 2026-12-08' }
} else {
    Write-Output 'no HTTPERR log directory'
}
Write-Output ''

Write-Output '=== 6. Temporary ASP.NET Files (count only) ==='
$tempAsp = @(
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files'),
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files'),
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files')
)
$tempCount = 0
$newest = $null
foreach ($d in $tempAsp) {
    if (-not (Test-Path -LiteralPath $d)) { continue }
    Get-ChildItem -LiteralPath $d -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $since } |
        Select-Object -First 500 |
        ForEach-Object {
            $tempCount++
            if (-not $newest -or $_.LastWriteTime -gt $newest) { $newest = $_.LastWriteTime }
        }
}
Write-Output ("tempAspNetFilesSince {0}  count={1}  newest={2}" -f $since.ToString('yyyy-MM-dd'), $tempCount, $(if ($newest) { $newest.ToString('s') } else { 'none' }))
Write-Output 'Legitimate runtime compilation also writes here. Correlate with w3wp->vbc and IIS markers; count>0 is not compromise.'
Write-Output ''

Write-Output '=== 7. Patch compatibility overrides ==='
$switchNames = @(
    'Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName',
    'Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck',
    'Switch.System.IO.UseLegacyPathHandling'
)
foreach ($hive in @(
    'HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext',
    'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\AppContext'
)) {
    $props = Get-ItemProperty -Path $hive -ErrorAction SilentlyContinue
    foreach ($n in $switchNames) {
        $short = $n.Split('.')[-1]
        $val = $null
        if ($props) { $val = $props.$n }
        if ($null -ne $val -and "$val" -ne '') {
            Write-Output ("override registry {0} {1}={2}" -f $hive, $short, $val)
            if ("$val" -match '^(1|true)$') {
                if ($n -match 'UseLegacyPathHandling') { $legacyHits++ } else { $overrideHits++ }
            }
        }
    }
}
$configFiles = @(
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\Config\web.config'),
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\Config\machine.config'),
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\Config\web.config'),
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\Config\machine.config')
)
foreach ($root in $webRoots) {
    $wc = Join-Path $root 'web.config'
    if (Test-Path -LiteralPath $wc) { $configFiles += $wc }
}
$configPat = 'DoNotSanitizeCodeDomPragmaFileName|UseLegacySuspiciousPhysicalPathCheck|UseLegacyPathHandling'
foreach ($f in ($configFiles | Select-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $f)) { continue }
    $matches = Select-String -LiteralPath $f -Pattern $configPat -ErrorAction SilentlyContinue | Select-Object -First 8
    foreach ($m in $matches) {
        $which = 'UseLegacySuspiciousPhysicalPathCheck'
        if ($m.Line -match 'DoNotSanitizeCodeDomPragmaFileName') { $which = 'DoNotSanitizeCodeDomPragmaFileName' }
        elseif ($m.Line -match 'UseLegacyPathHandling') { $which = 'UseLegacyPathHandling' }
        $enabled = [bool]($m.Line -match '(?i)(=\s*true|=true|"true"|value\s*=\s*"1")')
        Write-Output ("override config {0}  switch={1}  looksEnabled={2}" -f $f, $which, $enabled)
        if ($enabled) {
            if ($which -eq 'UseLegacyPathHandling') { $legacyHits++ } else { $overrideHits++ }
        }
    }
}
Write-Output ("PATCH_OVERRIDE {0}" -f $(if ($overrideHits -gt 0) { 'true' } else { 'false' }))
Write-Output ("LEGACY_PATH    {0}" -f $(if ($legacyHits -gt 0) { 'true' } else { 'false' }))
Write-Output 'PATCH_OVERRIDE true means a December 2026 protection may be switched off. Investigate; it is not by itself proof of RCE.'
Write-Output 'LEGACY_PATH true (UseLegacyPathHandling) is a pre-patch reachability factor / interim hardening check, not a bypass of the KB.'
Write-Output ''

Write-Output '=== 8. w3wp children (Sysmon, 4688, Prefetch, live) ==='
$w3wpSources = New-Object System.Collections.Generic.List[string]
$shellN = 0
$sys = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue
if ($sys) {
    [void]$w3wpSources.Add('SYSMON')
    $n = 0
    try {
        Get-WinEvent -FilterHashtable @{
            LogName   = 'Microsoft-Windows-Sysmon/Operational'
            Id        = 1
            StartTime = $since
        } -MaxEvents 80 -ErrorAction Stop | ForEach-Object {
            if ($_.Message -notmatch 'w3wp') { return }
            if ($_.Message -match 'vbc\.exe') {
                $vbc++
                Write-Output ("sysmon {0:s} EventID=1 (w3wp spawned vbc.exe; command line omitted)" -f $_.TimeCreated)
            }
            if ($_.Message -match 'cmd\.exe|powershell|pwsh|whoami|certutil|hostname|ipconfig|tasklist|netstat|net\.exe|route\.exe') {
                $n++
                $shellN++
                Write-Output ("sysmon {0:s} EventID=1 (w3wp child match; command line omitted)" -f $_.TimeCreated)
            }
        }
    } catch {
        Write-Output ("sysmon query failed: {0}" -f $_.Exception.Message)
    }
    Write-Output ("sysmon w3wp->vbc count={0} (compiler lead; Huntress often saw pairs; also happens after deploy/recycle/first-hit)" -f $vbc)
    if ($n -eq 0) { Write-Output 'sysmon present; no w3wp shell/recon children in the sampled Event ID 1 events since 2026-12-08' }
    if ($n -gt 0) { [void]$hits.Add('sysmon:w3wp-child') }
} else {
    Write-Output 'sysmon log absent (common). The hunter cannot see last-night process trees from Sysmon on this host.'
}

$xml4688 = @"
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">
      *[System[(EventID=4688) and TimeCreated[@SystemTime>='$($since.ToUniversalTime().ToString('o'))']]]
      and
      *[EventData[Data[@Name='ParentProcessName'][contains(., 'w3wp')]]]
    </Select>
  </Query>
</QueryList>
"@
try {
    $ev4688 = @(Get-WinEvent -FilterXml $xml4688 -MaxEvents 40 -ErrorAction Stop)
    [void]$w3wpSources.Add('EVENT4688')
    if ($ev4688.Count -eq 0) {
        Write-Output 'no Security 4688 events with parent w3wp since 2026-12-08'
    }
    foreach ($e in $ev4688) {
        $newName = '?'
        try {
            $xd = [xml]$e.ToXml()
            foreach ($d in $xd.Event.EventData.Data) {
                if ($d.Name -eq 'NewProcessName') {
                    $newName = try { [IO.Path]::GetFileName($d.'#text') } catch { '?' }
                }
            }
        } catch { }
        if ($newName -match '(?i)^vbc\.exe$') {
            $vbc++
            Write-Output ("4688 {0:s}  parent=w3wp  child=vbc.exe (compiler lead)" -f $e.TimeCreated)
        } elseif ($newName -match '(?i)^(cmd|powershell|pwsh|whoami|certutil|hostname|ipconfig|tasklist|netstat|net|route|cscript|wscript|mshta)\.exe$') {
            $shellN++
            [void]$hits.Add('4688:w3wp-child')
            Write-Output ("4688 {0:s}  parent=w3wp  child={1} (command line omitted)" -f $e.TimeCreated, $newName)
        } else {
            Write-Output ("4688 {0:s}  parent=w3wp  child={1}" -f $e.TimeCreated, $newName)
        }
    }
} catch {
    Write-Output ("4688 query failed: {0}" -f $_.Exception.Message)
    Write-Output 'If Audit Process Creation was off, last-night w3wp children are not in the Security log.'
}

$pfDir = Join-Path $env:SystemRoot 'Prefetch'
if (Test-Path -LiteralPath $pfDir) {
    $pf = @(Get-ChildItem -LiteralPath $pfDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $since -and $_.Name -match '^(VBC|CMD|POWERSHELL|PWSH|WHOAMI|CERTUTIL|HOSTNAME|IPCONFIG|TASKLIST|NETSTAT|NET|ROUTE)\.EXE-' })
    if ($pf.Count -gt 0) {
        [void]$w3wpSources.Add('PREFETCH')
        foreach ($f in $pf | Select-Object -First 15) {
            Write-Output ("prefetch {0}  mtime={1:s}  (no parent — not proof it was w3wp)" -f $f.Name, $f.LastWriteTime)
        }
    } else {
        Write-Output 'no matching Prefetch files since 2026-12-08 (often disabled on Server)'
    }
} else {
    Write-Output 'Prefetch directory absent'
}

try {
    $workers = @(Get-CimInstance Win32_Process -Filter "Name = 'w3wp.exe'" -ErrorAction Stop)
    $live = 0
    foreach ($w in $workers) {
        $kids = @(Get-CimInstance Win32_Process -Filter ("ParentProcessId = {0}" -f $w.ProcessId) -ErrorAction SilentlyContinue)
        foreach ($k in $kids) {
            $live++
            Write-Output ("live w3wp pid={0} child={1}  (now only; command line omitted)" -f $w.ProcessId, $k.Name)
            if ($k.Name -match '(?i)^(cmd|powershell|pwsh|whoami|certutil|hostname|ipconfig|tasklist|netstat|net|route)\.exe$') {
                $shellN++
                [void]$hits.Add('live:w3wp-child')
            }
        }
    }
    if ($workers.Count -eq 0) {
        Write-Output 'no w3wp.exe running right now'
    } elseif ($live -eq 0) {
        Write-Output 'w3wp running; no live children (last-night activity would not show here)'
    }
} catch {
    Write-Output ("live process query failed: {0}" -f $_.Exception.Message)
}

$w3wpCheck = if ($w3wpSources.Count -gt 0) { ($w3wpSources | Select-Object -Unique) -join ',' } else { 'NO_PROCESS_LOG' }
Write-Output ("W3WP_CHECK    {0}" -f $w3wpCheck)
Write-Output 'Need more detail on one PROBED host? Run scripts/Invoke-NemesIISW3wpCheck.ps1 (same checks, easier to read).'
Write-Output ''

$result = 'CLEAN'
if ($hits.Count -gt 0) {
    $result = 'ARTIFACTS'
} elseif (($probe + $httperr) -gt 0) {
    $all400 = ($status.Keys.Count -eq 1 -and $status.ContainsKey('400'))
    $result = if ($all400) { 'PROBED_HTTP400' } else { 'PROBED' }
}

Write-Output '=== Summary ==='
Write-Output ("DISK_HITS     {0}" -f $hits.Count)
Write-Output ("IIS_PROBES    {0}" -f $probe)
Write-Output ("HTTPERR_HITS  {0}" -f $httperr)
Write-Output ("W3WP_CHECK    {0}" -f $w3wpCheck)
Write-Output ("W3WP_VBC      {0}" -f $vbc)
Write-Output ("W3WP_SHELL    {0}" -f $shellN)
Write-Output ("PATCH_OVERRIDE {0}" -f $(if ($overrideHits -gt 0) { 'true' } else { 'false' }))
Write-Output ("LEGACY_PATH    {0}" -f $(if ($legacyHits -gt 0) { 'true' } else { 'false' }))
Write-Output ("HUNT_RESULT   {0}" -f $result)
Write-Output 'CLEAN          = no listed files/tasks and no IIS/HTTPERR campaign markers'
Write-Output 'PROBED_HTTP400 = scanners hit IIS/HTTPERR; every counted response was 400; no listed artifacts'
Write-Output 'PROBED         = campaign markers in IIS or HTTPERR; mixed or non-400 status; still no listed artifacts'
Write-Output 'ARTIFACTS      = a listed file, task, Run key, new aspx, or w3wp shell/recon child'
Write-Output 'w3wp->vbc and Temporary ASP.NET Files counts are leads, not ARTIFACTS by themselves.'
Write-Output 'W3WP_CHECK NO_PROCESS_LOG = no Sysmon and no 4688 parent data; you cannot prove or disprove last-night execution from a process tree.'
Write-Output 'PROBED + no disk IOCs + no shell child is the usual internet-facing scanned box. HTTP codes still do not prove RCE.'
Write-Output 'Patching does not remove a web shell, winsvc.exe, or in-process access. Treat ARTIFACTS as incident response, not a patch job.'
Write-Output 'Done.'
exit 0

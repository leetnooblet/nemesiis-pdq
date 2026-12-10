# CVE-2026-142748 (NemesIIS) - read-only w3wp child check
# For a host that already came back PROBED with no disk IOCs.
# Does not print command lines or request URIs.
$ErrorActionPreference = 'Continue'
$since = [datetime]'2026-12-08'
$shellPat = 'cmd\.exe|powershell|pwsh\.exe|whoami\.exe|certutil\.exe|hostname\.exe|ipconfig\.exe|tasklist\.exe|netstat\.exe|net\.exe|route\.exe|cscript\.exe|wscript\.exe|mshta\.exe'
$vbcN = 0
$shellN = 0
$src = New-Object System.Collections.Generic.List[string]

Write-Output '=== CVE-2026-142748 (NemesIIS) w3wp child check ==='
Write-Output ("Computer : {0}" -f $env:COMPUTERNAME)
Write-Output ("Time     : {0:yyyy-MM-dd HH:mm:ss}" -f (Get-Date))
Write-Output ("Since    : {0:yyyy-MM-dd}" -f $since)
Write-Output 'Looks for w3wp.exe starting vbc.exe (compiler lead) or a shell/recon binary.'
Write-Output 'Command lines omitted on purpose.'
Write-Output ''

function Get-FileNameOnly {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '?' }
    try { return [IO.Path]::GetFileName($Path) } catch { return $Path }
}

Write-Output '=== 1. Sysmon Event ID 1 ==='
$sys = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue
if ($sys) {
    [void]$src.Add('SYSMON')
    $n = 0
    try {
        Get-WinEvent -FilterHashtable @{
            LogName   = 'Microsoft-Windows-Sysmon/Operational'
            Id        = 1
            StartTime = $since
        } -MaxEvents 80 -ErrorAction Stop | ForEach-Object {
            if ($_.Message -notmatch 'w3wp') { return }
            if ($_.Message -match 'vbc\.exe') {
                $script:vbcN++
                Write-Output ("sysmon {0:s}  child=vbc.exe  (compiler lead; also happens after deploy/recycle/first-hit)" -f $_.TimeCreated)
            }
            if ($_.Message -match $shellPat) {
                $n++
                $script:shellN++
                Write-Output ("sysmon {0:s}  w3wp child matched shell/recon  (command line omitted)" -f $_.TimeCreated)
            }
        }
    } catch {
        Write-Output ("sysmon query failed: {0}" -f $_.Exception.Message)
    }
    if ($n -eq 0) { Write-Output 'sysmon present; no w3wp shell/recon children in the sampled Event ID 1 events' }
} else {
    Write-Output 'sysmon log absent (most servers do not have Sysmon). That is why the hunter could not answer this by itself.'
}
Write-Output ''

Write-Output '=== 2. Security Event 4688 (needs Audit Process Creation) ==='
$xml = @"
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
$ev4688 = $null
try {
    $ev4688 = @(Get-WinEvent -FilterXml $xml -MaxEvents 40 -ErrorAction Stop)
    [void]$src.Add('EVENT4688')
} catch {
    Write-Output ("4688 query failed: {0}" -f $_.Exception.Message)
    Write-Output 'Usual causes: process-creation auditing is off, or this OS has no ParentProcessName on 4688.'
}
if ($ev4688) {
    foreach ($e in $ev4688) {
        $newName = '?'
        try {
            $xd = [xml]$e.ToXml()
            foreach ($d in $xd.Event.EventData.Data) {
                if ($d.Name -eq 'NewProcessName') { $newName = Get-FileNameOnly $d.'#text' }
            }
        } catch { }
        $isVbc = $newName -match '(?i)^vbc\.exe$'
        $isShell = $newName -match '(?i)^(cmd|powershell|pwsh|whoami|certutil|hostname|ipconfig|tasklist|netstat|net|route|cscript|wscript|mshta)\.exe$'
        if ($isVbc) {
            $vbcN++
            Write-Output ("4688 {0:s}  parent=w3wp.exe  child=vbc.exe  (compiler lead)" -f $e.TimeCreated)
        } elseif ($isShell) {
            $shellN++
            Write-Output ("4688 {0:s}  parent=w3wp.exe  child={1}  (command line omitted)" -f $e.TimeCreated, $newName)
        } else {
            Write-Output ("4688 {0:s}  parent=w3wp.exe  child={1}" -f $e.TimeCreated, $newName)
        }
    }
} elseif ($null -eq $ev4688) {
    # query threw; already printed
} else {
    Write-Output 'no 4688 events with ParentProcessName containing w3wp since 2026-12-08'
    Write-Output 'If Audit Process Creation was off last night, this log will stay empty. You cannot reconstruct that window.'
}
Write-Output ''

Write-Output '=== 3. Prefetch (lead only; no parent process) ==='
$pfDir = Join-Path $env:SystemRoot 'Prefetch'
if (Test-Path -LiteralPath $pfDir) {
    $pf = @(Get-ChildItem -LiteralPath $pfDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $since -and $_.Name -match '^(VBC|CMD|POWERSHELL|PWSH|WHOAMI|CERTUTIL|HOSTNAME|IPCONFIG|TASKLIST|NETSTAT|NET|ROUTE|CSCRIPT|WSCRIPT|MSHTA)\.EXE-' })
    if ($pf.Count -eq 0) {
        Write-Output 'no matching Prefetch files since 2026-12-08 (Server SKUs often have Prefetch disabled)'
    } else {
        [void]$src.Add('PREFETCH')
        foreach ($f in $pf | Select-Object -First 20) {
            Write-Output ("prefetch {0}  mtime={1:s}  (no parent — not proof it was w3wp)" -f $f.Name, $f.LastWriteTime)
        }
    }
} else {
    Write-Output 'Prefetch directory absent'
}
Write-Output ''

Write-Output '=== 4. Live children of w3wp.exe (now only) ==='
$live = 0
try {
    $workers = @(Get-CimInstance Win32_Process -Filter "Name = 'w3wp.exe'" -ErrorAction Stop)
    Write-Output ("w3wpRunning {0}" -f $workers.Count)
    foreach ($w in $workers) {
        $kids = @(Get-CimInstance Win32_Process -Filter ("ParentProcessId = {0}" -f $w.ProcessId) -ErrorAction SilentlyContinue)
        foreach ($k in $kids) {
            $live++
            $nm = $k.Name
            Write-Output ("live parent=w3wp pid={0}  child={1} pid={2}  (command line omitted)" -f $w.ProcessId, $nm, $k.ProcessId)
            if ($nm -match '(?i)^vbc\.exe$') { $vbcN++ }
            if ($nm -match '(?i)^(cmd|powershell|pwsh|whoami|certutil|hostname|ipconfig|tasklist|netstat|net|route|cscript|wscript|mshta)\.exe$') { $shellN++ }
        }
    }
    if ($workers.Count -eq 0) { Write-Output 'no w3wp.exe running right now' }
    elseif ($live -eq 0) { Write-Output 'w3wp running; no live children (last-night activity would not show here)' }
} catch {
    Write-Output ("live process query failed: {0}" -f $_.Exception.Message)
}
Write-Output ''

$log = if ($src.Count -gt 0) { ($src | Select-Object -Unique) -join ',' } else { 'NO_PROCESS_LOG' }
$result = 'NO_SHELL_CHILD'
if ($shellN -gt 0) { $result = 'SHELL_CHILD' }
elseif ($vbcN -gt 0) { $result = 'VBC_LEAD' }

Write-Output '=== Summary ==='
Write-Output ("W3WP_SOURCES  {0}" -f $log)
Write-Output ("W3WP_VBC      {0}" -f $vbcN)
Write-Output ("W3WP_SHELL    {0}" -f $shellN)
Write-Output ("W3WP_RESULT   {0}" -f $result)
Write-Output 'NO_SHELL_CHILD = no cmd/powershell/whoami/hostname/ipconfig/tasklist/netstat/net/route under w3wp in the logs we could read'
Write-Output 'VBC_LEAD       = w3wp started vbc.exe (TrustedSec compiler lead; also happens after deploy/recycle/first-hit)'
Write-Output 'SHELL_CHILD    = w3wp started a shell or recon binary — treat as incident, not a patch leftover'
Write-Output 'NO_PROCESS_LOG = no Sysmon and no 4688 parent data. You cannot prove or disprove last night from process trees.'
Write-Output 'PROBED with no disk IOCs and NO_SHELL_CHILD is the usual internet-facing scanned box. HTTP codes still do not prove RCE.'
Write-Output 'Done.'
exit 0

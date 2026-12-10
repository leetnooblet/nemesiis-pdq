# CVE-2026-142748 (NemesIIS) - PDQ-friendly detection
# Read-only. Does not install updates. Does not exploit the vulnerability.
# Ground truth is System.Web.dll FileVersion, not Get-HotFix alone.
$ErrorActionPreference = 'Continue'

$kbIds = @(
    'KB5134786',
    'KB5137282',
    'KB5137284',
    'KB5137285',
    'KB5137286',
    'KB5137287',
    'KB5137288',
    'KB5137289',
    'KB5137290',
    'KB5137295',
    'KB5137297',
    'KB5137299',
    'KB5138063'
)

function Get-DottedVersion {
    param([string]$Text)
    if (-not $Text) { return $null }
    if ($Text -match '(\d+\.\d+\.\d+\.\d+)') {
        try { return [version]$Matches[1] } catch { return $null }
    }
    return $null
}

function Get-ReleaseName {
    param([int]$Release)
    switch ($Release) {
        { $_ -ge 533320 } { return '4.8.1' }
        { $_ -ge 528040 } { return '4.8' }
        { $_ -ge 461808 } { return '4.7.2' }
        { $_ -ge 461308 } { return '4.7.1' }
        { $_ -ge 460798 } { return '4.7' }
        { $_ -ge 394802 } { return '4.6.2' }
        { $_ -ge 394254 } { return '4.6.1' }
        { $_ -ge 393295 } { return '4.6' }
        default { return $null }
    }
}

function Get-OsProfile {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $caption = if ($os) { $os.Caption } else { '' }
    $build = 0
    if ($os -and $os.BuildNumber) { [void][int]::TryParse([string]$os.BuildNumber, [ref]$build) }
    $display = ''
    try {
        $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if ($cv.DisplayVersion) { $display = [string]$cv.DisplayVersion }
        elseif ($cv.ReleaseId) { $display = [string]$cv.ReleaseId }
        if (-not $build -and $cv.CurrentBuildNumber) { [void][int]::TryParse([string]$cv.CurrentBuildNumber, [ref]$build) }
    } catch { }

    $family = 'Other'
    $noFix = $false
    if ($caption -match '2012') { $family = 'Server 2012'; $noFix = $true }
    elseif ($caption -match '2025') { $family = 'Server 2025' }
    elseif ($caption -match '2022') { $family = 'Server 2022' }
    elseif ($caption -match '2019') { $family = 'Server 2019' }
    elseif ($caption -match '2016') { $family = 'Server 2016' }
    elseif ($caption -match 'Windows 11') {
        if ($display -match '26H2') { $family = 'Windows 11 26H2' }
        elseif ($display -match '26H1') { $family = 'Windows 11 26H1' }
        elseif ($display -match '25H2|24H2') { $family = 'Windows 11 24H2/25H2' }
        elseif ($display -match '23H2') { $family = 'Windows 11 23H2' }
        else { $family = 'Windows 11' }
    }
    elseif ($caption -match 'Windows 10') {
        if ($build -ge 19044) { $family = 'Windows 10 21H2/22H2' }
        elseif ($build -ge 17763) { $family = 'Windows 10 1809' }
        elseif ($build -ge 14393) { $family = 'Windows 10 1607' }
        else { $family = 'Windows 10' }
    }

    return @{
        Family  = $family
        Caption = $caption
        Build   = $build
        Display = $display
        NoFix   = $noFix
    }
}

function Get-ExpectedFix {
    param([string]$Family, [string[]]$NetVersions)
    $has35or47 = $false
    foreach ($v in $NetVersions) {
        if ($v -in @('3.5', '4.6.2', '4.7', '4.7.1', '4.7.2')) { $has35or47 = $true }
    }
    $has48 = $NetVersions -contains '4.8'
    $has481 = $NetVersions -contains '4.8.1'
    $kb = @()
    $min4x = $null
    $min35 = $null

    switch ($Family) {
        'Server 2025' {
            $kb = @('KB5137282'); $min4x = [version]'4.8.9366.0'; $min35 = [version]'2.0.50727.9192'
        }
        'Windows 11 24H2/25H2' {
            $kb = @('KB5137282'); $min4x = [version]'4.8.9366.0'; $min35 = [version]'2.0.50727.9192'
        }
        'Windows 11 26H2' {
            $kb = @('KB5137299'); $min4x = [version]'4.8.10011.0'
        }
        'Windows 11 26H1' {
            if ($has481) { $kb += 'KB5137297'; $min4x = [version]'4.8.9366.0' }
            if ($NetVersions -contains '3.5') { $kb += 'KB5138063'; $min35 = [version]'2.0.50727.9192' }
        }
        'Windows 11 23H2' {
            $kb = @('KB5137286'); $min4x = [version]'4.8.9366.0'; $min35 = [version]'2.0.50727.9192'
        }
        'Server 2022' {
            if ($has481) { $kb += 'KB5137284'; $min4x = [version]'4.8.9366.0' }
            elseif ($has48) { $kb += 'KB5137287'; $min4x = [version]'4.8.4813.0' }
            $min35 = [version]'2.0.50727.9192'
        }
        'Server 2019' {
            if ($has48) { $kb += 'KB5137289'; $min4x = [version]'4.8.4813.0' }
            if ($has35or47) { $kb += 'KB5137290'; if (-not $min4x) { $min4x = [version]'4.7.4152.0' } }
            $min35 = [version]'2.0.50727.9077'
        }
        'Windows 10 1809' {
            if ($has48) { $kb += 'KB5137289'; $min4x = [version]'4.8.4813.0' }
            if ($has35or47) { $kb += 'KB5137290'; if (-not $min4x) { $min4x = [version]'4.7.4152.0' } }
            $min35 = [version]'2.0.50727.9077'
        }
        'Server 2016' {
            if ($has48) { $kb += 'KB5137295'; $min4x = [version]'4.8.4813.0' }
            if ($has35or47) { $kb += 'KB5134786'; if (-not $min4x) { $min4x = [version]'4.7.4152.0' } }
            $min35 = [version]'2.0.50727.8990'
        }
        'Windows 10 1607' {
            if ($has48) { $kb += 'KB5137295'; $min4x = [version]'4.8.4813.0' }
            if ($has35or47) { $kb += 'KB5134786'; if (-not $min4x) { $min4x = [version]'4.7.4152.0' } }
            $min35 = [version]'2.0.50727.8990'
        }
        'Windows 10 21H2/22H2' {
            if ($has481) { $kb += 'KB5137285'; $min4x = [version]'4.8.9366.0' }
            elseif ($has48) { $kb += 'KB5137288'; $min4x = [version]'4.8.4813.0' }
            $min35 = [version]'2.0.50727.9192'
        }
    }

    return @{
        Kb     = @($kb | Select-Object -Unique)
        Min4x  = $min4x
        Min35  = $min35
    }
}

Write-Output '=== CVE-2026-142748 (NemesIIS) scan ==='
Write-Output ("Computer : {0}" -f $env:COMPUTERNAME)
Write-Output ("Time     : {0:yyyy-MM-dd HH:mm:ss}" -f (Get-Date))
$os = Get-OsProfile
Write-Output ("OS       : {0}" -f $os.Caption)
Write-Output ("OS family: {0}" -f $os.Family)
Write-Output ("Build    : {0}  DisplayVersion={1}" -f $os.Build, $os.Display)
Write-Output ''

Write-Output '=== 1. IIS / ASP.NET features ==='
$iisPresent = $false
$aspPresent = $false
try {
    Import-Module ServerManager -ErrorAction Stop
    Get-WindowsFeature Web-Server, Web-Asp-Net, Web-Asp-Net45 |
        Select-Object Name, DisplayName, Installed |
        Format-Table -AutoSize | Out-String | Write-Output
    $feat = Get-WindowsFeature Web-Server, Web-Asp-Net, Web-Asp-Net45
    if ($feat | Where-Object { $_.Name -eq 'Web-Server' -and $_.Installed }) { $iisPresent = $true }
    if ($feat | Where-Object { $_.Name -in @('Web-Asp-Net', 'Web-Asp-Net45') -and $_.Installed }) { $aspPresent = $true }
} catch {
    Write-Output 'Get-WindowsFeature not available. Checking optional features / IIS service.'
    foreach ($name in @('IIS-WebServerRole', 'IIS-ASPNET', 'IIS-ASPNET45')) {
        $opt = Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction SilentlyContinue
        if ($opt) {
            Write-Output ("{0,-22} {1}" -f $opt.FeatureName, $opt.State)
            if ($opt.FeatureName -eq 'IIS-WebServerRole' -and $opt.State -eq 'Enabled') { $iisPresent = $true }
            if ($opt.FeatureName -in @('IIS-ASPNET', 'IIS-ASPNET45') -and $opt.State -eq 'Enabled') { $aspPresent = $true }
        } else {
            Write-Output ("{0,-22} NotPresent" -f $name)
        }
    }
}
$w3svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
if ($w3svc) {
    Write-Output ("W3SVC                    {0}" -f $w3svc.Status)
    $iisPresent = $true
}
Write-Output ("IIS present              {0}" -f $iisPresent)
Write-Output ("ASP.NET present          {0}" -f $aspPresent)
Write-Output ''

Write-Output '=== 2. Installed .NET Framework version ==='
$installedNet = @()
$ndp35 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue
if ($ndp35 -and $ndp35.Install -eq 1) {
    Write-Output (".NET 3.5                 Version={0} SP={1}" -f $ndp35.Version, $ndp35.SP)
    $installedNet += '3.5'
} else {
    Write-Output '.NET 3.5                 Not installed'
}
$ndp4 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
if ($ndp4) {
    $releaseName = Get-ReleaseName -Release ([int]$ndp4.Release)
    Write-Output (".NET 4.x Full            Version={0} Release={1} Mapped={2}" -f $ndp4.Version, $ndp4.Release, $releaseName)
    if ($releaseName) { $installedNet += $releaseName }
} else {
    Write-Output '.NET 4.x Full            Not installed'
}
Write-Output ''

Write-Output '=== 3. System.Web.dll version (ground truth) ==='
$dlls = @(
    @{ Path = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"; Kind = '4x' },
    @{ Path = "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"; Kind = '4x' },
    @{ Path = "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"; Kind = '35' },
    @{ Path = "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll"; Kind = '35' }
)
$ver4x = $null
$ver35 = $null
$dllFound = $false
foreach ($entry in $dlls) {
    if (Test-Path $entry.Path) {
        $vi = (Get-Item $entry.Path).VersionInfo
        $parsed = Get-DottedVersion $vi.FileVersion
        Write-Output ("Path            {0}" -f $entry.Path)
        Write-Output ("FileVersion     {0}" -f $vi.FileVersion)
        Write-Output ("ProductVersion  {0}" -f $vi.ProductVersion)
        $dllFound = $true
        if ($entry.Kind -eq '4x' -and $parsed -and -not $ver4x) { $ver4x = $parsed }
        if ($entry.Kind -eq '35' -and $parsed -and -not $ver35) { $ver35 = $parsed }
    }
}
if (-not $dllFound) { Write-Output 'System.Web.dll not found.' }
Write-Output ''

$expected = Get-ExpectedFix -Family $os.Family -NetVersions $installedNet
Write-Output '=== 4. Expected fix ==='
Write-Output 'OS-offering KBs (KB5139772/5139773/5139776/5139806) are selectors, not the installed .NET fix.'
if ($os.NoFix) {
    Write-Output 'Microsoft listed no .NET Framework security update for Windows Server 2012 / 2012 R2 as of 2026-12-10.'
} elseif ($expected.Kb.Count -gt 0) {
    Write-Output ("Expected KB              {0}" -f ($expected.Kb -join ', '))
    if ($expected.Min4x) { Write-Output ("Min System.Web 4.x       {0}" -f $expected.Min4x) }
    if ($expected.Min35) { Write-Output ("Min System.Web 2.0       {0}" -f $expected.Min35) }
} else {
    Write-Output 'Expected KB              none mapped for this OS/.NET combination. Check the Microsoft Security Update Guide.'
}

$hotfixes = @()
try { $hotfixes = @(Get-HotFix -ErrorAction Stop) } catch { Write-Output ("Get-HotFix failed: {0}" -f $_.Exception.Message) }
$foundKbs = @()
foreach ($kb in $kbIds) {
    $match = $hotfixes | Where-Object { $_.HotFixID -eq $kb }
    if ($match) { $foundKbs += $kb }
}
if ($foundKbs.Count -gt 0) {
    Write-Output ("Get-HotFix listed        {0}" -f ($foundKbs -join ', '))
} else {
    Write-Output 'Get-HotFix listed        none of the December 2026 .NET KBs'
}
Write-Output 'Get-HotFix is supporting evidence only. A later cumulative can hide the December KB.'
Write-Output ''

$dllOk = $false
$dllChecked = $false
if ($expected.Min4x -and $ver4x) {
    $dllChecked = $true
    if ($ver4x -ge $expected.Min4x) { $dllOk = $true }
}
if ($expected.Min35 -and ($installedNet -contains '3.5') -and $ver35) {
    $dllChecked = $true
    if ($ver35 -lt $expected.Min35) { $dllOk = $false }
    elseif (-not $expected.Min4x) { $dllOk = ($ver35 -ge $expected.Min35) }
}

$result = 'UNKNOWN'
if ($os.NoFix) {
    $result = 'NO_FIX'
} elseif (-not $iisPresent -and -not $aspPresent) {
    $result = if ($dllOk) { 'PATCHED_NO_IIS' } else { 'NO_IIS' }
} elseif ($dllChecked -and $dllOk) {
    $result = 'PATCHED'
} elseif ($dllChecked -and -not $dllOk) {
    $result = 'VULNERABLE'
} elseif ($foundKbs.Count -gt 0) {
    $result = 'KB_PRESENT_REBOOT_OR_VERIFY'
} else {
    $result = 'VULNERABLE'
}

Write-Output '=== Summary ==='
Write-Output ("IIS_STATUS    {0}" -f ($(if ($iisPresent) { 'INSTALLED' } else { 'NOT INSTALLED' })))
Write-Output ("ASP_STATUS    {0}" -f ($(if ($aspPresent) { 'INSTALLED' } else { 'NOT INSTALLED' })))
Write-Output ("NET_STATUS    {0}" -f ($(if ($installedNet) { $installedNet -join ', ' } else { 'none' })))
Write-Output ("DLL_4X        {0}" -f ($(if ($ver4x) { $ver4x.ToString() } else { 'missing' })))
Write-Output ("DLL_35        {0}" -f ($(if ($ver35) { $ver35.ToString() } else { 'missing' })))
Write-Output ("SCAN_RESULT   {0}" -f $result)
Write-Output 'Done.'
exit 0

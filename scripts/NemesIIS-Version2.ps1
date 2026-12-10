# CVE-2026-142748 (NemesIIS) - Manual Detection and Investigation - Version 2
# Read-only. Does not install updates or exploit the vulnerability.
# This is the scan package that was actually run from PDQ Deploy.
$ErrorActionPreference = 'Continue'

$kbIds = @(
    'KB5134786',
    'KB5137295',
    'KB5137290',
    'KB5137289',
    'KB5137287',
    'KB5137284',
    'KB5137282'
)
$hotfixSince = [datetime]'2026-12-08'
$affectedNet = @('3.5','4.6.2','4.7','4.7.1','4.7.2','4.8','4.8.1')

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

function Get-OsFamily {
    $caption = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
    if (-not $caption) { return @{ Family = 'Unknown'; Caption = '' } }
    $family = 'Other'
    if ($caption -match '2016') { $family = 'Server 2016' }
    elseif ($caption -match '2019') { $family = 'Server 2019' }
    elseif ($caption -match '2022') { $family = 'Server 2022' }
    elseif ($caption -match '2025') { $family = 'Server 2025' }
    return @{ Family = $family; Caption = $caption }
}

function Get-ExpectedKbs {
    param([string]$Family, [string[]]$NetVersions)
    $expected = New-Object System.Collections.Generic.List[string]
    $has35or47 = $false
    foreach ($v in $NetVersions) {
        if ($v -eq '3.5' -or $v -eq '4.6.2' -or $v -eq '4.7' -or $v -eq '4.7.1' -or $v -eq '4.7.2') { $has35or47 = $true }
    }
    $has48 = $NetVersions -contains '4.8'
    $has481 = $NetVersions -contains '4.8.1'
    switch ($Family) {
        'Server 2016' {
            if ($has35or47) { [void]$expected.Add('KB5134786') }
            if ($has48) { [void]$expected.Add('KB5137295') }
        }
        'Server 2019' {
            if ($has35or47) { [void]$expected.Add('KB5137290') }
            if ($has48 -or ($NetVersions -contains '3.5')) { [void]$expected.Add('KB5137289') }
        }
        'Server 2022' {
            if ($has48 -or ($NetVersions -contains '3.5')) { [void]$expected.Add('KB5137287') }
            if ($has481 -or ($NetVersions -contains '3.5')) {
                [void]$expected.Add('KB5137282')
                [void]$expected.Add('KB5137284')
            }
        }
    }
    return $expected.ToArray() | Select-Object -Unique
}

Write-Output '=== CVE-2026-142748 (NemesIIS) Version 2 ==='
Write-Output ("Computer : {0}" -f $env:COMPUTERNAME)
Write-Output ("Time     : {0:yyyy-MM-dd HH:mm:ss}" -f (Get-Date))
$os = Get-OsFamily
Write-Output ("OS       : {0}" -f $os.Caption)
Write-Output ("OS family: {0}" -f $os.Family)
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
    if ($feat | Where-Object { $_.Name -in @('Web-Asp-Net','Web-Asp-Net45') -and $_.Installed }) { $aspPresent = $true }
} catch {
    Write-Output 'Get-WindowsFeature not available. Checking optional features / IIS service.'
    foreach ($name in @('IIS-WebServerRole','IIS-ASPNET','IIS-ASPNET45')) {
        $opt = Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction SilentlyContinue
        if ($opt) {
            Write-Output ("{0,-22} {1}" -f $opt.FeatureName, $opt.State)
            if ($opt.FeatureName -eq 'IIS-WebServerRole' -and $opt.State -eq 'Enabled') { $iisPresent = $true }
            if ($opt.FeatureName -in @('IIS-ASPNET','IIS-ASPNET45') -and $opt.State -eq 'Enabled') { $aspPresent = $true }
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
if ($iisPresent -or $aspPresent) {
    Write-Output 'PRIORITY: IIS/ASP.NET installed - investigate this host.'
} else {
    Write-Output 'IIS/ASP.NET not installed.'
}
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
$hit = $installedNet | Where-Object { $affectedNet -contains $_ }
if ($hit) {
    Write-Output ("Potentially affected     {0}" -f ($hit -join ', '))
} else {
    Write-Output 'Potentially affected     none of 3.5 / 4.6.2 / 4.7.x / 4.8 / 4.8.1'
}
Write-Output ''

Write-Output '=== 3. System.Web.dll version ==='
$dlls = @(
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"
)
$dllFound = $false
foreach ($path in $dlls) {
    if (Test-Path $path) {
        $vi = (Get-Item $path).VersionInfo
        Write-Output ("Path            {0}" -f $path)
        Write-Output ("FileVersion     {0}" -f $vi.FileVersion)
        Write-Output ("ProductVersion  {0}" -f $vi.ProductVersion)
        $dllFound = $true
    } else {
        Write-Output ("Not found: {0}" -f $path)
    }
}
if (-not $dllFound) { Write-Output 'System.Web.dll not found.' }
Write-Output 'Compare FileVersion against the applicable Microsoft security update.'
Write-Output ''

Write-Output '=== 4. Security updates ==='
Write-Output 'KB matrix (advisory):'
Write-Output '  Server 2016  3.5 / 4.6.2-4.7.2   KB5134786'
Write-Output '  Server 2016  4.8                 KB5137295'
Write-Output '  Server 2019  3.5 / 4.6.2-4.7.2   KB5137290'
Write-Output '  Server 2019  3.5 / 4.8           KB5137289'
Write-Output '  Server 2022  3.5 / 4.8           KB5137287'
Write-Output '  Server 2022  3.5 / 4.8.1         KB5137282 / KB5137284'
$expected = Get-ExpectedKbs -Family $os.Family -NetVersions $installedNet
if ($expected) {
    Write-Output ("Expected KB for this host: {0}" -f ($expected -join ', '))
} else {
    Write-Output 'Expected KB for this host: none mapped (check all listed KBs).'
}

$hotfixes = @()
try { $hotfixes = @(Get-HotFix -ErrorAction Stop) } catch { Write-Output ("Get-HotFix failed: {0}" -f $_.Exception.Message) }

Write-Output ("Hotfixes installed on or after {0:yyyy-MM-dd}:" -f $hotfixSince)
$recent = $hotfixes | Where-Object { $_.InstalledOn -and ($_.InstalledOn -ge $hotfixSince) } | Sort-Object InstalledOn -Descending
if ($recent) {
    $recent | Select-Object -First 20 HotFixID, InstalledOn, Description | Format-Table -AutoSize | Out-String | Write-Output
} else {
    Write-Output 'None.'
}

Write-Output 'Listed .NET security KBs:'
$foundKbs = @()
foreach ($kb in $kbIds) {
    $match = $hotfixes | Where-Object { $_.HotFixID -eq $kb }
    if ($match) {
        $when = $match | Select-Object -ExpandProperty InstalledOn -ErrorAction SilentlyContinue
        Write-Output ("  PRESENT  {0}  InstalledOn={1}" -f $kb, $when)
        $foundKbs += $kb
    } else {
        Write-Output ("  MISSING  {0}" -f $kb)
    }
}

Write-Output ''
Write-Output '=== Summary ==='
if ($foundKbs.Count -gt 0) {
    Write-Output ("KB_STATUS     PATCHED ({0})" -f ($foundKbs -join ', '))
} else {
    Write-Output 'KB_STATUS     NOT PATCHED (none of the listed KBs present)'
}
if ($expected) {
    $missingExpected = $expected | Where-Object { $foundKbs -notcontains $_ }
    if ($missingExpected) {
        Write-Output ("KB_EXPECTED   MISSING {0}" -f ($missingExpected -join ', '))
    } else {
        Write-Output ("KB_EXPECTED   PRESENT {0}" -f ($expected -join ', '))
    }
}
if ($iisPresent -or $aspPresent) {
    Write-Output 'IIS_STATUS    INSTALLED - prioritize this host'
} else {
    Write-Output 'IIS_STATUS    NOT INSTALLED'
}
Write-Output ("NET_STATUS    {0}" -f ($(if ($hit) { $hit -join ', ' } else { 'none of the affected versions' })))
Write-Output 'Done.'
exit 0

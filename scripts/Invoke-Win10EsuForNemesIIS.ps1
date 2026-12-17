# Windows 10 22H2 path for CVE-2026-142748 when IIS has to stay running.
# The .NET update rolls back until the current ESU year is licensed. This script
# reports that gap, activates a volume-license MAK you already own, and only
# then installs the NemesIIS MSU. It does not stop W3SVC and it does not
# contain a license bypass. Do not commit the MAK file.
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Test', 'Activate', 'Install')]
    [string]$Action = 'Test',

    [ValidateRange(1, 3)]
    [int]$Year = 0,

    [string]$MakFile,

    [string]$MsuPath
)

$ErrorActionPreference = 'Stop'

$ActivationIds = @{
    1 = 'f520e45e-7413-4a34-a497-d2765967d094'
    2 = '1043add5-23b1-4afb-9a0f-64343c8f3f8d'
    3 = '83d49986-add3-41d7-ba33-87c7bfb5c0fb'
}

function Write-Status([string]$Name, [string]$Value) {
    Write-Output ("{0,-14} {1}" -f $Name, $Value)
}

function Get-EsuYear([datetime]$Now) {
    if ($Now -lt [datetime]'2026-10-14') { return 1 }
    if ($Now -le [datetime]'2027-10-12') { return 2 }
    if ($Now -le [datetime]'2028-10-10') { return 3 }
    return 0
}

function Get-IisState {
    $out = & "$env:windir\System32\sc.exe" query W3SVC 2>&1 | Out-String
    if ($LASTEXITCODE -eq 1060 -or $out -match '1060') { return 'NOT_INSTALLED' }
    if ($out -match 'RUNNING') { return 'RUNNING' }
    if ($out -match 'STOPPED') { return 'STOPPED' }
    return 'UNKNOWN'
}

function Get-EsuProduct([int]$EsuYear, [string]$ActivationId) {
    $products = @(Get-CimInstance -ClassName SoftwareLicensingProduct -ErrorAction SilentlyContinue)
    $byId = @($products | Where-Object { $_.ID -eq $ActivationId })
    if ($byId.Count -gt 0) { return $byId[0] }
    $byName = @($products | Where-Object {
        $_.Name -match ("Client-ESU-Year{0}\b" -f $EsuYear) -and $_.Name -notmatch 'IoT'
    })
    if ($byName.Count -eq 0) { return $null }
    $licensed = @($byName | Where-Object { $_.LicenseStatus -eq 1 })
    if ($licensed.Count -gt 0) { return $licensed[0] }
    return $byName[0]
}

function Get-ReadyState {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int]$cv.CurrentBuild
    $ubr = [int]$cv.UBR
    $release = 0
    $ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    if (Test-Path -LiteralPath $ndp) {
        $release = [int](Get-ItemProperty -LiteralPath $ndp).Release
    }
    $dllPath = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
    $dll = 'ABSENT'
    $dllVersion = $null
    if (Test-Path -LiteralPath $dllPath) {
        $info = (Get-Item -LiteralPath $dllPath).VersionInfo
        $dllVersion = [version]('{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
        $dll = $dllVersion.ToString()
    }
    $esuYear = $Year
    if ($esuYear -eq 0) { $esuYear = Get-EsuYear (Get-Date) }
    $product = $null
    $licensed = $false
    if ($esuYear -ge 1) {
        $product = Get-EsuProduct -EsuYear $esuYear -ActivationId $ActivationIds[$esuYear]
        $licensed = ($null -ne $product -and [int]$product.LicenseStatus -eq 1)
    }
    $baseline = ($build -in 19044, 19045 -and $ubr -ge 6456)
    $prep = $null -ne (Get-HotFix -Id KB5072653 -ErrorAction SilentlyContinue)
    $target = $null
    $kb = $null
    if ($release -ge 533320) {
        $target = [version]'4.8.9366.0'
        $kb = 'KB5137285'
    }
    elseif ($release -ge 528040) {
        $target = [version]'4.8.4813.0'
        $kb = 'KB5137288'
    }
    $patched = ($null -ne $dllVersion -and $null -ne $target -and $dllVersion -ge $target)
    $next = 'UNSUPPORTED'
    if ($build -notin 19044, 19045) { $next = 'NOT_WIN10_ESU' }
    elseif ($esuYear -eq 0) { $next = 'ESU_PROGRAM_ENDED' }
    elseif (-not $baseline) { $next = 'INSTALL_KB5066791' }
    elseif (-not $prep) { $next = 'INSTALL_KB5072653' }
    elseif (-not $licensed) { $next = ("ACTIVATE_ESU_YEAR{0}" -f $esuYear) }
    elseif (-not $kb) { $next = 'DOTNET_RELEASE_UNKNOWN' }
    elseif (-not $patched) { $next = ("INSTALL_{0}" -f $kb) }
    else { $next = 'PATCHED' }

    [pscustomobject]@{
        ProductName = [string]$cv.ProductName
        Build       = $build
        Ubr         = $ubr
        Iis         = Get-IisState
        Release     = $release
        Dll         = $dll
        EsuYear     = $esuYear
        Licensed    = $licensed
        Baseline    = $baseline
        Prep        = $prep
        Package     = $kb
        TargetDll   = $(if ($target) { $target.ToString() } else { 'UNKNOWN' })
        Next        = $next
    }
}

$state = Get-ReadyState
Write-Status 'Computer' $env:COMPUTERNAME
Write-Status 'Time' (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Write-Status 'OS' ("{0} {1}.{2}" -f $state.ProductName, $state.Build, $state.Ubr)
Write-Status 'IIS' $state.Iis
Write-Status 'DOTNET' $state.Release
Write-Status 'DLL64' $state.Dll
Write-Status 'ESU_YEAR' $state.EsuYear
Write-Status 'BASELINE' $(if ($state.Baseline) { 'OK' } else { 'NEED_KB5066791' })
Write-Status 'PREP' $(if ($state.Prep) { 'OK' } else { 'NEED_KB5072653' })
Write-Status 'ESU_LICENSE' $(if ($state.Licensed) { 'LICENSED' } else { 'UNLICENSED' })
Write-Status 'PACKAGE' ("{0} -> {1}" -f $state.Package, $state.TargetDll)
Write-Status 'NEXT_STEP' $state.Next

if ($Action -eq 'Test') { exit 0 }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Status 'RESULT' 'NEED_ADMIN'
    exit 5
}

if ($Action -eq 'Activate') {
    if ($state.Next -eq 'NOT_WIN10_ESU' -or $state.Next -eq 'ESU_PROGRAM_ENDED') {
        Write-Status 'RESULT' $state.Next
        exit 2
    }
    if ($state.Next -eq 'INSTALL_KB5066791' -or $state.Next -eq 'INSTALL_KB5072653') {
        Write-Status 'RESULT' $state.Next
        exit 2
    }
    if ($state.Licensed) {
        Write-Status 'RESULT' 'ALREADY_LICENSED'
        exit 0
    }
    if (-not $MakFile -or -not (Test-Path -LiteralPath $MakFile -PathType Leaf)) {
        Write-Status 'RESULT' 'MAK_FILE_MISSING'
        exit 2
    }
    $mak = ((Get-Content -LiteralPath $MakFile -Raw).Trim() -replace '\s', '')
    if ($mak -notmatch '^[A-Za-z0-9]{5}(-[A-Za-z0-9]{5}){4}$') {
        $mak = $null
        Write-Status 'RESULT' 'MAK_FILE_INVALID'
        exit 2
    }
    $service = Get-CimInstance -ClassName SoftwareLicensingService
    $installed = Invoke-CimMethod -InputObject $service -MethodName InstallProductKey -Arguments @{ ProductKey = $mak }
    $mak = $null
    $installCode = [int]$installed.ReturnValue
    Write-Status 'KEY_RESULT' $installCode
    if ($installCode -ne 0) {
        Write-Status 'RESULT' 'KEY_REJECTED'
        exit $installCode
    }
    Invoke-CimMethod -InputObject $service -MethodName RefreshLicenseStatus | Out-Null
    $product = Get-EsuProduct -EsuYear $state.EsuYear -ActivationId $ActivationIds[$state.EsuYear]
    if (-not $product) {
        Write-Status 'RESULT' 'ESU_PRODUCT_NOT_FOUND'
        exit 2
    }
    $activated = Invoke-CimMethod -InputObject $product -MethodName Activate
    $activateCode = [int]$activated.ReturnValue
    Write-Status 'ACTIVATE_RESULT' $activateCode
    Invoke-CimMethod -InputObject $service -MethodName RefreshLicenseStatus | Out-Null
    $check = Get-EsuProduct -EsuYear $state.EsuYear -ActivationId $ActivationIds[$state.EsuYear]
    if ($null -eq $check -or [int]$check.LicenseStatus -ne 1) {
        Write-Status 'RESULT' 'STILL_UNLICENSED'
        exit $(if ($activateCode -ne 0) { $activateCode } else { 1 })
    }
    Write-Status 'ESU_LICENSE' 'LICENSED'
    Write-Status 'RESULT' 'ACTIVATED'
    Write-Status 'NEXT_STEP' ("INSTALL_{0}" -f $state.Package)
    exit 0
}

if ($state.Next -eq 'PATCHED') {
    Write-Status 'RESULT' 'PATCHED'
    exit 0
}
if ($state.Next -ne ("INSTALL_{0}" -f $state.Package)) {
    Write-Status 'RESULT' ("BLOCKED_{0}" -f $state.Next)
    exit 50
}
if (-not $MsuPath) {
    Write-Status 'RESULT' 'MSU_PATH_MISSING'
    exit 2
}
& (Join-Path $PSScriptRoot 'Install-NemesIISPatch.ps1') -MsuPath $MsuPath
exit $LASTEXITCODE

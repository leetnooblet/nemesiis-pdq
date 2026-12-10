# Install a Microsoft Update Catalog .NET Framework MSU for CVE-2026-142748.
# Run locally as SYSTEM (PDQ Deploy). Do not reboot here; use a PDQ reboot step.
# Does not contain exploit code.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$MsuPath,

    [Parameter(Mandatory = $false)]
    [string]$SearchDirectory
)

$ErrorActionPreference = 'Stop'

function Resolve-Msu {
    param([string]$Path, [string]$Directory)
    if ($Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            throw "MSU not found: $Path"
        }
        return (Get-Item -LiteralPath $Path)
    }
    $roots = @()
    if ($Directory) { $roots += $Directory }
    if ($PSScriptRoot) { $roots += $PSScriptRoot; $roots += (Join-Path $PSScriptRoot 'updates') }
    $roots += (Join-Path (Get-Location).Path 'updates')
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $hits = @(Get-ChildItem -LiteralPath $root -Filter '*.msu' -File -ErrorAction SilentlyContinue)
        if ($hits.Count -eq 1) { return $hits[0] }
        if ($hits.Count -gt 1) {
            throw ("Multiple MSU files in {0}. Pass -MsuPath. Found: {1}" -f $root, ($hits.Name -join ', '))
        }
    }
    throw 'No .msu found. Download the matching KB from the Microsoft Update Catalog and pass -MsuPath.'
}

$msu = Resolve-Msu -Path $MsuPath -Directory $SearchDirectory
Write-Output ("Computer : {0}" -f $env:COMPUTERNAME)
Write-Output ("Time     : {0:yyyy-MM-dd HH:mm:ss}" -f (Get-Date))
Write-Output ("MSU      : {0}" -f $msu.FullName)
Write-Output ("Size     : {0}" -f $msu.Length)

$wusa = Join-Path $env:SystemRoot 'System32\wusa.exe'
if (-not (Test-Path -LiteralPath $wusa)) { throw "wusa.exe missing: $wusa" }

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $wusa
$psi.Arguments = "`"$($msu.FullName)`" /quiet /norestart"
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$proc = [Diagnostics.Process]::Start($psi)
$proc.WaitForExit()
$code = $proc.ExitCode

# 0        installed, no reboot claimed
# 3010     installed, reboot required (treat as success in PDQ)
# 2359302  already installed
# 5        access denied (typical when wusa is launched remotely under a filtered admin token)
Write-Output ("WUSA_EXIT   {0}" -f $code)
switch ($code) {
    0       { Write-Output 'WUSA_STATUS INSTALLED (no reboot claimed — still reboot IIS hosts)' }
    3010    { Write-Output 'WUSA_STATUS INSTALLED_REBOOT_REQUIRED' }
    2359302 { Write-Output 'WUSA_STATUS ALREADY_INSTALLED' }
    5       { Write-Output 'WUSA_STATUS ACCESS_DENIED — run the package as LOCAL SYSTEM on the target, not via remote WMI as an interactive admin' }
    default { Write-Output 'WUSA_STATUS FAILED' }
}

if ($code -in 0, 3010, 2359302) { exit 0 }
exit $code

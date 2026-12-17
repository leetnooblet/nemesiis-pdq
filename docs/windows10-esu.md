# Windows 10, when IIS has to stay up

Stopping `W3SVC` removes the NemesIIS exposure. Use that when the site can be down. This page is for a Windows 10 host that has to keep serving ASP.NET, so the December 2026 .NET update has to stay installed.

On Windows 10 version 22H2 after 14 October 2025, KB5137285 (.NET 4.8.1) and KB5137288 (.NET 4.8) install and then roll back. Servicing logs the failure as `ExtendedSecurityUpdatesAI.dll` error **0x80072efd**, and `Package_for_DotNetRollup_481` (file version 10.0.9366.1) stays staged. `SessionsPending\Exclusive` is already 0 on these hosts. [cbs-exclusive-flag.md](cbs-exclusive-flag.md) does not apply.

Microsoft's requirement is a licensed [Windows 10 Extended Security Updates](https://learn.microsoft.com/en-us/windows/whats-new/enable-extended-security-updates) year. There is no supported way to make the package stay without that license. This repo does not include a bypass.

## Order

Run `scripts/Invoke-Win10EsuForNemesIIS.ps1` as administrator. The default action is `Test`. It does not change the host and does not stop IIS. `NEXT_STEP` is one of:

```text
INSTALL_KB5066791
INSTALL_KB5072653
ACTIVATE_ESU_YEAR1
ACTIVATE_ESU_YEAR2
ACTIVATE_ESU_YEAR3
INSTALL_KB5137285
INSTALL_KB5137288
PATCHED
NOT_WIN10_ESU
ESU_PROGRAM_ENDED
DOTNET_RELEASE_UNKNOWN
```

1. **Baseline.** Windows 10 21H2 or 22H2 at build **19044.6456 / 19045.6456** or later. That is KB5066791, the last cumulative that installs without ESU, or any later cumulative. Reboot.
2. **Licensing preparation.** Install [KB5072653](https://support.microsoft.com/en-us/servicing/os/windows/docs/2025/11/kb5072653-extended-security-updates-esu-licensing-preparation-package-for-windows-10) after the baseline. Windows restarts on its own at the end of that package. IIS comes back only if its start type is still automatic.
3. **Activate the year that covers today.** Year 1 ended 13 October 2026. Year 2 runs through 12 October 2027. Year 3 runs through 10 October 2028. A Year 1 license does not let a December 2026 .NET update stay. Commercial activation IDs, from Microsoft's enablement article:

   | Year | Activation ID |
   | --- | --- |
   | 1 | `f520e45e-7413-4a34-a497-d2765967d094` |
   | 2 | `1043add5-23b1-4afb-9a0f-64343c8f3f8d` |
   | 3 | `83d49986-add3-41d7-ba33-87c7bfb5c0fb` |

4. **Install the .NET package** only after `ESU_LICENSE LICENSED`. .NET 4.8.1 (release 533320 and later) needs KB5137285 and `System.Web.dll` **4.8.9366.0**. .NET 4.8 needs KB5137288 and **4.8.4813.0**. Exit **3010** is success.
5. **Reboot once**, leave the `W3SVC` start type alone, and confirm the file version is still the patched build several minutes later. A rollback looks like a second reboot and the old file version.

Long Term Servicing releases are outside this ESU program. Use the Server 2016 / 2019 package for that build instead.

## Activate without putting the key in the logs

The MAK comes from the Microsoft 365 admin center: Billing, Your Products, Volume licensing, the contract, View product keys. The account needs the Product Key Reader or VL Administrator role.

Put the key alone in a local file, for example `C:\Windows\Temp\esu-mak.txt`. Do not put that file in git, and do not pass the key on a PDQ command line. PDQ stores the command line in its output.

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File Invoke-Win10EsuForNemesIIS.ps1 -Action Activate -MakFile C:\Windows\Temp\esu-mak.txt
```

The script installs the key through the licensing service and activates the year selected from the date (override with `-Year 2`). It prints `KEY_RESULT` and `ACTIVATE_RESULT` as numbers. It never prints the key. Delete the file after `RESULT ACTIVATED`. If the year is already licensed, the script stops and does not consume another activation.

A host that cannot reach the activation servers uses phone activation or VAMT, documented on the same Microsoft page. The device still needs a real key.

Consumer enrollment is a different wizard: [Windows 10 Consumer ESU](https://www.microsoft.com/windows/extended-security-updates). This script does not log into a Microsoft account.

## Install the NemesIIS package

After the next test prints `INSTALL_KB5137285` or `INSTALL_KB5137288`:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File Invoke-Win10EsuForNemesIIS.ps1 -Action Install -MsuPath C:\Path\windows10.0-kb5137285-x64-ndp481.msu
```

`Install` refuses while the year is unlicensed (`RESULT BLOCKED_...`, exit 50) so the package is not given a chance to roll the machine back. It then calls `Install-NemesIISPatch.ps1` and does not reboot and does not change IIS.

## While the license is still being purchased

Microsoft's remediation for CVE-2026-142748 is the .NET update plus a restart. A WAF in front of the site can block known request shapes in the meantime and is not a substitute. Use the vendor's published rule, such as [Azure WAF mitigations for NemesIIS](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359). Do not paste exploit URIs into this repo or into a ticket.

Moving the host to Windows 11 or to a Windows Server version that is still in support avoids the Windows 10 ESU check entirely. The Server 2019 failure mode, when it happens, is the Exclusive flag, not this license check.

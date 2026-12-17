# Lessons from deploying this with PDQ

Operational notes from a real PDQ Deploy / Inventory pass in December 2026. No environment identifiers.

## Detection

1. **`System.Web.dll` FileVersion is the verdict.** `Get-HotFix` can miss the December KB after a later cumulative, and PDQ Inventory `HotFixes` / `WindowsFeatures` tables are often months stale. We also saw `Get-HotFix` list KB5137285 while the DLL was still the pre-patch build, and the patched DLL appear after reboot then revert until a later forced reboot. Re-run `Invoke-NemesIISScan.ps1` and believe the file version.
2. **IIS without ASP.NET** is lower priority than IIS + ASP.NET, but still inventory it. The bug is in the ASP.NET runtime compilation pipeline on .NET Framework, not in IIS alone.
3. **Client SKUs matter.** Windows 10 21H2/22H2 with .NET 4.8.1 is **KB5137285** (`4.8.9366.0`). `NemesIIS-Version2.ps1` only mapped Server 2016/2019/2022, so Win10 IIS boxes did not get an expected KB. A later scan (`Invoke-NemesIISScan.ps1`) added KB5137285.
4. **Windows Server 2012 / 2012 R2** had no Microsoft .NET Framework security update listed as of 2026-12-10. Collection those hosts as `NO_FIX` and isolate or retire them. Do not pretend an MSU exists.
5. **Selector KBs are not the fix.** `KB5139773` (Windows 10 22H2 offering), `KB5139776` (Server 2022 offering), and similar rows only choose which .NET MSU to install. `Get-HotFix` should show the .NET article (`KB5137285`, `KB5137287`, …).

## Install

6. **`wusa` exit 3010 is success.** Set PDQ success codes to 0 and 3010. Exit 2359302 is already installed.
7. **Run as SYSTEM on the target.** `wusa` launched remotely under an interactive administrator hits UAC filtering and returns **5**. PDQ Deploy’s local SYSTEM step works. A scheduled task as SYSTEM also works. A remote WMI process as the logged-on admin does not.
8. **Do not reboot inside `wusa`.** Use `/norestart` and a PDQ reboot step so you control the window and can copy the MSU off `%SystemRoot%\Temp` afterward.
9. **One MSU per package.** Windows 10 22H2 4.8.1 and Server 2022 4.8 are different files. A wrong MSU either no-ops or fails.

## After reboot

10. **The host looks down while IIS / the app is still binding.** `sc.exe query W3SVC` can show Running while clients still fail for a couple of minutes. Camera NVR and similar appliances re-establish hundreds of TCP sessions (often port 7001) after boot. Wait, then confirm `SCAN_RESULT PATCHED` and that the application port is listening.
11. **RDP and management agents** should be confirmed independently of IIS. Enabling RDP is a separate change; do not mix it into the MSU package unless you intend that.
12. **Leave intentionally offline hosts offline.** A ping-failed collection is not a deploy target.

## Inventory hygiene

13. Trigger a new PDQ Inventory scan after reboot or the next collection will still show last year’s features.
14. Keep the `.msu` on the PDQ library share, not in git. Catalog filenames look like `windows10.0-kb5137285-x64-ndp481.msu`.
15. **Patch and hunt are separate.** A host can be patched and still have been scanned (IIS logs full of `NEMESIIS` markers, all HTTP 400). Run `Invoke-NemesIISHunt.ps1`. Listed files/tasks mean incident response; HTTP 400-only probes on a patched box do not.
16. **Do not paste exploit URIs into tickets or git.** Count markers and status codes. Field Effect: response codes do not prove RCE; `w3wp.exe` child processes do. TrustedSec: a **200** can come back without execution, a **500** can follow a successful payload. Keep request, compilation, and execution as separate conclusions.
17. **First host hunt is `w3wp.exe` starting `vbc.exe`.** That is closer to the vulnerable operation than waiting for `cmd.exe`. It also happens after a deploy, pool recycle, or first hit of a new page — treat it as a lead, not automatic compromise. In-process CLR load can run with **no** web shell and **no** command interpreter; a clean `wwwroot` does not close the case. See [TrustedSec](https://trustedsec.com/blog/nemesiis-detection-and-response).
18. **Do not run public NemesIIS scanners against production.** Several of them execute injected VB to “confirm” the bug. Patch state is `System.Web.dll` FileVersion after reboot.
19. **Compatibility overrides can turn protections off** after the KB is installed: `DoNotSanitizeCodeDomPragmaFileName` and `UseLegacySuspiciousPhysicalPathCheck` (registry AppContext or `web.config`). The hunt script prints `PATCH_OVERRIDE true` when they look enabled.
20. **Also read HTTPERR.** Requests rejected before the application may never appear in `C:\inetpub\logs\LogFiles`. OffSeq: in their tests, 12 of 19 exploit-shaped attempts showed up **only** there.
21. **Install the December Windows CU as well.** NemesIIS is the .NET KB. IIS2Bleed (CVE-2026-145705) is HTTP.sys and can leak machine keys; it is in the OS cumulative. [InsomniSec 10 Dec update](https://insomnisec.com/posts/2026-12-10-nemesiis-update-mass-exploitation-offseq-check-cve-2026-142748_insomnisec_v3/).
22. **Stolen machine keys survive the .NET patch.** Rotate them only after confirmed execution, not after `PROBED` alone.
23. **Huntress discovery under `w3wp`:** `whoami`, `hostname`, `ipconfig`, `tasklist`, `netstat`, `net user`, `route print`. Compiler lead is often **two** `vbc.exe` launches per request.
24. **`Switch.System.IO.UseLegacyPathHandling=true`** (or an app targeting below 4.6.2 / no `targetFramework`) is why a default site is easy to hit. That is not the same as the TrustedSec patch-kill switches. Hunt prints `LEGACY_PATH`.
25. **Do not raise IIS URL / request length limits** unless you have a documented need. Lab write-ups say widening them increases exposure.
26. **Server 2016:** KB5134786 for 4.6.2–4.7.2 is the OS cumulative itself. .NET 4.8 still needs KB5137295.
27. **OffSeq nemesiis-check has no exploit.** Verify SHA-256 before running (hashes are in the InsomniSec 10 Dec post for commit `bffb494`). Do not treat `LIKELY_EXPOSED` as unpatched.
28. **0x800f082f is `SessionsPending\Exclusive`, not a bad MSU.** When the HRESULT is `CBS_E_EXCLUSIVE_WOULD_MERGE` and `Exclusive` is any non-zero DWORD (field values include 1, 3, and 4), set that one value to 0 as SYSTEM and rerun the install. See [cbs-exclusive-flag.md](cbs-exclusive-flag.md). Do not rewrite ownership of the Component Based Servicing key to do it.
29. **`Exclusive` already 0 is not this bug.** A Windows 10 host that takes KB5137285 and then reverts `System.Web.dll` a few minutes after reboot is an Extended Security Updates entitlement failure (`ExtendedSecurityUpdatesAI.dll`, `0x80072efd`). Stopping IIS contains it when the site can be down. When IIS has to stay up, license the current ESU year first. See [windows10-esu.md](windows10-esu.md).
30. **Do not install a missing OS cumulative to unblock the .NET package.** Superseding a staged rollup, clearing `ExecuteState`, and moving `PendingRenames` aside still returned 0x800f082f. `Exclusive = 0` was the change that let KB5137290 stay at `System.Web.dll` 4.7.4152.0 after reboot. Confirm the file version again several minutes later.

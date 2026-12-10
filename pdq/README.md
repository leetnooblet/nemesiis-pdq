# PDQ Deploy and Inventory packages

**If you have not used PDQ much, start at [how-to-run.md](how-to-run.md)** (New Package → PowerShell → paste → Deploy Once → Output).

These packages assume **PDQ Deploy** and **PDQ Inventory** on a Windows console. They do not ship Microsoft `.msu` files. Download those from the [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/).

## 1. Inventory scan (find hosts)

Create a PDQ Inventory **PowerShell scanner** (or a Deploy package whose only job is to collect output):

| Field | Value |
| --- | --- |
| Name | NemesIIS Scan (Version 2) |
| Type | PowerShell |
| Script | `scripts/NemesIIS-Version2.ps1` (what we deployed) or `scripts/Invoke-NemesIISScan.ps1` (adds Win10 / KB5137285) |
| Timeout | 120 seconds (180 for the hunt scanner) |
| Run as | Local System |

Create a collection (or Deploy target list) from the last line of output:

| Collection | Filter |
| --- | --- |
| IIS + unpatched | Output contains `SCAN_RESULT   VULNERABLE` and `IIS_STATUS    INSTALLED` |
| Patched | Output contains `SCAN_RESULT   PATCHED` |
| No Microsoft fix | Output contains `SCAN_RESULT   NO_FIX` |
| No IIS | Output contains `SCAN_RESULT   NO_IIS` |

Do **not** trust PDQ Inventory `WindowsFeatures` or `HotFixes` tables that have not been scanned since the December 2026 updates. Those tables lag. Re-scan with this script.

Offline hosts stay in a separate collection. Leave them offline until you intend to patch them.

## 1b. Intrusion hunt (read-only)

Second Inventory scanner, Local System, timeout **180** seconds:

| Field | Value |
| --- | --- |
| Name | NemesIIS Hunt |
| Script | `scripts/Invoke-NemesIISHunt.ps1` |

| Collection | Filter |
| --- | --- |
| Artifacts | Output contains `HUNT_RESULT   ARTIFACTS` |
| Probed | Output contains `HUNT_RESULT   PROBED` |
| Probed, all 400 | Output contains `HUNT_RESULT   PROBED_HTTP400` |

Do not print or store full IIS request lines in tickets. The script already omits URIs.

## 1c. w3wp child check (one PROBED host)

If hunt is `PROBED` with no disk IOCs, Deploy Once `scripts/Invoke-NemesIISW3wpCheck.ps1` (Local System, 120 seconds) on that computer only.

| Output | Meaning |
| --- | --- |
| `W3WP_RESULT   NO_SHELL_CHILD` | No shell/recon child of `w3wp` in the logs we could read |
| `W3WP_RESULT   VBC_LEAD` | Compiler lead; also happens after deploy/recycle/first-hit |
| `W3WP_RESULT   SHELL_CHILD` | Incident, not a patch leftover |
| `W3WP_SOURCES  NO_PROCESS_LOG` | No Sysmon and no 4688 parent data — you cannot reconstruct last night |

## 2. Deploy the matching MSU

One PDQ Deploy package **per OS / .NET combination**. Do not put every MSU in one package.

Example: Windows 10 21H2/22H2 with .NET Framework 4.8.1

1. Download `windows10.0-kb5137285-x64-ndp481.msu` from the catalog search for [KB5137285](https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137285).
2. Package type: **Install**.
3. Step 1 — **File Copy** (optional) or attach the MSU as a package file.
4. Step 2 — **PowerShell**:

```powershell
& ".\scripts\Install-NemesIISPatch.ps1" -MsuPath ".\windows10.0-kb5137285-x64-ndp481.msu"
```

5. Success codes: **0** and **3010**. `wusa` returns **3010** when the update installed and a reboot is required. Treat that as success.
6. Conditions: skip if `SCAN_RESULT   PATCHED` already (or run the scan first as a nested package).
7. Run as: **Deploy User (SYSTEM)**.
8. **Do not** use a remote WMI / PsExec “run wusa on that host as my admin account” step. That hits UAC filtering and `wusa` exits **5**.

Repeat with the KB that matches the OS and .NET version. See the matrix in the root README.

Server 2022 + .NET 4.8 uses **KB5137287**, not KB5137285.

## 3. Reboot as its own step

Add a **Reboot** step after `wusa`, or a second package.

- Microsoft marks the reboot as conditional. IIS worker processes keep the old `System.Web.dll` in memory until they recycle. Reboot the host.
- For appliances (NVR, kiosk, line-of-business IIS), schedule the reboot and watch the application service after it returns. `W3SVC` Running is not the same as clients being happy. Wait a few minutes.
- Offline Steps in PDQ Deploy are useful when the host will be down for several minutes.

## 4. Verify after reboot

Nested package or a follow-up Deploy:

```powershell
& ".\scripts\Confirm-NemesIISPatched.ps1"
```

Pass only when output contains `SCAN_RESULT   PATCHED` (or `PATCHED_NO_IIS` if you patched a non-IIS box anyway).

Compare:

| OS / .NET | Minimum `System.Web.dll` FileVersion |
| --- | --- |
| Windows 10 21H2/22H2, .NET 4.8.1 | `4.8.9366.0` |
| Windows Server 2022, .NET 4.8 | `4.8.4813.0` |

`Get-HotFix` listing the KB is extra evidence, not the pass/fail.

## 5. Suggested Deploy tree

```text
NemesIIS
  01 Scan (Inventory or Deploy, collect SCAN_RESULT)
  02 Patch Win10 22H2 NDP 4.8.1 (KB5137285 + reboot)
  03 Patch Server 2022 NDP 4.8 (KB5137287 + reboot)
  04 Patch Server 2019 NDP 4.8 (KB5137289 + reboot)
  05 Patch Server 2019 NDP 4.7.2 (KB5137290 + reboot)
  99 Confirm (scan after reboot)
```

Keep 02–05 as separate packages so the wrong MSU never lands on the wrong SKU.

## 6. What not to do

- Do not publish or attach exploit PoCs in the package.
- Do not treat Windows Update “OS offering” KBs (`KB5139773`, `KB5139776`, `KB5139772`, `KB5139806`) as the installed fix.
- Do not skip reboot because `wusa` returned 0.
- Do not mass-reboot camera / NVR hosts without an owner watching the application come back.

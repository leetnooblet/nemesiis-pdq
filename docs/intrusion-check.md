# Confirm patch vs check for intrusion

Two different questions. Run both.

## 1. Is the host patched?

Use `scripts/Invoke-NemesIISScan.ps1` or `scripts/Confirm-NemesIISPatched.ps1` after reboot.

Ground truth is **`System.Web.dll` FileVersion**, not `Get-HotFix`. We have seen the KB listed while the DLL was still the old build, and we have seen the DLL show the patched build for a few minutes and then revert until a real reboot finished.

Pass only when the version matches the matrix in the root README (for example `4.8.9366.0` on Windows 10 22H2 / .NET 4.8.1, `4.8.4813.0` on Server 2022 / .NET 4.8).

## 2. Was it probed or compromised?

Mass exploitation started 9 December 2026. Field Effect’s public write-up is the IOC source:

[Mass exploitation of NemesIIS (CVE-2026-142748)](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748)

Deploy `scripts/Invoke-NemesIISHunt.ps1` as a **read-only** PDQ Inventory scanner or Deploy package (Local System). It does not print request URIs or process command lines.

| `HUNT_RESULT` | Meaning | What to do |
| --- | --- | --- |
| `CLEAN` | No listed files/tasks and no IIS campaign markers | Keep the patch current |
| `PROBED_HTTP400` | Scanners hit IIS; every counted hit was HTTP 400; no listed artifacts | Typical on a **patched** internet-facing box. Still rotate nothing unless you have other evidence |
| `PROBED` | Markers in logs, mixed status codes, no listed artifacts | Pull endpoint telemetry (`w3wp.exe` spawning `cmd` / PowerShell). HTTP codes do **not** prove RCE |
| `ARTIFACTS` | `winsvc.exe`, Temp payloads, WinComponent/WinUpdate/WinWatchdog, new `.aspx`, or Sysmon `w3wp` child | Incident: isolate, preserve logs, do not treat patching as cleanup |

The hunt looks for campaign leftovers only (web shells named `w` + 8 hex, `C:\Windows\Temp\svc.exe` / `p.ps1` / `s.b64` / `svchost.exe`, `C:\ProgramData\winsvc.exe`, those three scheduled tasks). Absence of those files is **not** proof nobody ran an in-memory command. Sysmon is the way to see `w3wp` children; if the Sysmon log is missing, the script says so.

## What this script will not do

- It will not send exploit requests.
- It will not print the probe URI (those strings are payloads).
- It will not rotate ASP.NET machine keys (do that only after confirmed exploitation, after the patch and reboot).
- It will not decide internet exposure; if IIS logs show public `c-ip` values on port 80/443, the site is reachable from somewhere outside the host.

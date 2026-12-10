# Confirm patch vs check for intrusion

Two different questions. Run both.

## 1. Is the host patched?

Use `scripts/Invoke-NemesIISScan.ps1` or `scripts/Confirm-NemesIISPatched.ps1` after reboot.

Ground truth is **`System.Web.dll` FileVersion**, not `Get-HotFix`. We have seen the KB listed while the DLL was still the old build, and we have seen the DLL show the patched build for a few minutes and then revert until a real reboot finished.

Pass only when the version matches the matrix in the root README (for example `4.8.9366.0` on Windows 10 22H2 / .NET 4.8.1, `4.8.4813.0` on Server 2022 / .NET 4.8).

## 2. Was it probed or compromised?

Mass exploitation started late 8 December 2026 (UTC). Use the public write-ups:

- [Field Effect — mass exploitation IOCs](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748) (disk files, WinComponent tasks, campaign log markers)
- [TrustedSec — NemesIIS: CVE-2026-142748, Detection, and Response](https://trustedsec.com/blog/nemesiis-detection-and-response) (Justin Elze, 10 Dec 2026: `w3wp.exe` → `vbc.exe` as the compiler lead, in-process execution with no web shell, extra request-shape markers, HTTPERR, Temporary ASP.NET Files, patch compatibility overrides)
- [InsomniSec — 9 Dec 2026](https://insomnisec.com/posts/2026-12-09-nemesiis-iis-aspnet-cve-2026-142748_insomnisec_v7/) and [10 Dec 2026 update](https://insomnisec.com/posts/2026-12-10-nemesiis-update-mass-exploitation-offseq-check-cve-2026-142748_insomnisec_v3/) (CISA KEV, machine-key theft, IIS2Bleed, Huntress follow-on files, OffSeq)

Deploy `scripts/Invoke-NemesIISHunt.ps1` as a **read-only** PDQ Inventory scanner or Deploy package (Local System). It does not print request URIs or process command lines.

Do **not** run public NemesIIS scanners or PoCs against production to “confirm” the bug. TrustedSec’s own scanner is **active execution** (it runs injected VB). Patch state comes from `System.Web.dll` FileVersion after reboot, not from a scanner result.

| `HUNT_RESULT` | Meaning | What to do |
| --- | --- | --- |
| `CLEAN` | No listed files/tasks and no IIS campaign markers | Keep the patch current |
| `PROBED_HTTP400` | Scanners hit IIS; every counted hit was HTTP 400; no listed artifacts | Typical on a **patched** internet-facing box. Still rotate nothing unless you have other evidence |
| `PROBED` | Markers in logs, mixed status codes, no listed artifacts | **Not proof of RCE.** Run `scripts/Invoke-NemesIISW3wpCheck.ps1` on that one host. HTTP codes do **not** prove execution |
| `ARTIFACTS` | `winsvc.exe`, Temp payloads, WinComponent/WinUpdate/WinWatchdog, new `.aspx`, or Sysmon `w3wp` child | Incident: isolate, preserve logs, do not treat patching as cleanup |

The hunt looks for campaign leftovers (web shells named `w` + 8 hex, `C:\Windows\Temp\svc.exe` / `p.ps1` / `s.b64` / `svchost.exe`, `C:\ProgramData\winsvc.exe`, those three scheduled tasks) **and** TrustedSec leads:

| Extra signal | How the script reports it |
| --- | --- |
| `w3wp.exe` starts `vbc.exe` | `W3WP_VBC` count. Lead only (also happens after deploy, recycle, first hit). Not `ARTIFACTS` by itself |
| `w3wp.exe` starts `cmd` / PowerShell / `whoami` / `hostname` / `ipconfig` / `tasklist` / `netstat` / `net` / `route` / `certutil` | `ARTIFACTS` (`sysmon:w3wp-child` or `4688:w3wp-child`) |
| `nm-helper.exe`, `install.ps1` in Temp (Huntress miner/loader) | `ARTIFACTS` |
| `UseLegacyPathHandling=true` | `LEGACY_PATH true` (reachability / hardening, not a KB bypass) |
| Encoded Unicode quotes/line-separators, `aspnet_webadmin`, cookieless `(X(`, `NEMESIIS-RCE`, PoC User-Agents | Counted in IIS logs **and** HTTPERR. No URI printed. Do not require WinSxS or a cookieless token on every hit |
| New files under Temporary ASP.NET Files since 2026-12-08 | Count + newest mtime only (legitimate compilation writes here too) |
| Patch compatibility overrides | `PATCH_OVERRIDE true` if `DoNotSanitizeCodeDomPragmaFileName` or `UseLegacySuspiciousPhysicalPathCheck` looks enabled |

Absence of dropped files is **not** proof nobody ran an in-memory command. TrustedSec reproduced a CLR load inside `w3wp.exe` with no shell child and no web shell.

## 3. How to check w3wp markers (easy)

`PROBED` only means campaign-shaped requests showed up in IIS/HTTPERR. The next question is whether the IIS worker (`w3wp.exe`) started a compiler or a shell.

Paste `scripts/Invoke-NemesIISW3wpCheck.ps1` into PDQ Deploy Once on **that one server** (Local System, timeout 120). Read the last lines:

| Line | Meaning |
| --- | --- |
| `W3WP_RESULT   NO_SHELL_CHILD` | No cmd/PowerShell/whoami/certutil/hostname under `w3wp` in the logs we could read |
| `W3WP_RESULT   VBC_LEAD` | `w3wp` started `vbc.exe`. Worth a look; also happens after a deploy, pool recycle, or first hit of a new page |
| `W3WP_RESULT   SHELL_CHILD` | `w3wp` started a shell or recon binary. Treat as incident response |
| `W3WP_SOURCES  NO_PROCESS_LOG` | No Sysmon **and** no Security 4688 parent data. You **cannot** reconstruct last night |

What it uses, in order:

1. **Sysmon** Event ID 1 — best, often not installed.
2. **Security Event 4688** — only if Audit Process Creation was already on (plus a parent-process field). If it was off last night, this stays empty.
3. **Prefetch** — `vbc.exe` / `cmd.exe` timestamps only. No parent, so not proof it was IIS. Often disabled on Server.
4. **Live children** — what `w3wp` has open **right now**. Last night will not appear here after the process exited.

Click-through in Event Viewer if you prefer not to run a script:

- `Applications and Services Logs → Microsoft → Windows → Sysmon → Operational`, Event ID 1, parent image `w3wp.exe`
- `Windows Logs → Security`, Event ID 4688, Creator/Parent process name contains `w3wp`

Do not paste process command lines into tickets. Those can contain payloads.

A 200 does not prove execution. A 500 can follow a successful payload. Keep “request reached IIS”, “compilation happened”, and “code ran” as three separate conclusions.

## What this script will not do

- It will not send exploit requests or run a “confirm execution” scanner.
- It will not print the probe URI (those strings are payloads).
- It will not dump Temporary ASP.NET Files or `web.config` bodies.
- It will not rotate ASP.NET machine keys. CrowdStrike and Rapid7 have seen keys stolen after NemesIIS. Rotate **only** after confirmed execution (`ARTIFACTS` / `SHELL_CHILD`), then patch and reboot. Do **not** rotate on `PROBED` or `PROBED_HTTP400` alone.
- It will not install the December Windows cumulative (IIS2Bleed / CVE-2026-145705). That is a separate OS update from the .NET NemesIIS KB.
- It will not decide internet exposure; if IIS logs show public `c-ip` values on port 80/443, the site is reachable from somewhere outside the host.

## 4. If you find ARTIFACTS or SHELL_CHILD

InsomniSec / Huntress order of operations:

1. Isolate **before** a further reboot if you still need volatile evidence.
2. Preserve IIS W3C logs, HTTPERR, and `C:\Windows\Temp\o_*.txt`.
3. Regenerate machine keys for every affected app (and any app that shares those keys).
4. Rotate app-pool identities, DB strings, and cloud creds stored on the box.
5. Rebuild from known-good if you see GodPotato (`gp.exe`), a RAT, Cobalt Strike, or anything beyond discovery commands.

`PROBED` / `PROBED_HTTP400` with no disk IOCs and `NO_SHELL_CHILD` is still the usual scanned internet-facing box. Do not rebuild or rotate keys on that alone.

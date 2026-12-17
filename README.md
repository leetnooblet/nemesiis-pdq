# NemesIIS (CVE-2026-142748) PDQ remediation

PDQ Inventory scan and PDQ Deploy install steps for the December 8, 2026 .NET Framework security updates that fix **CVE-2026-142748** (NemesIIS).

This is a defensive playbook. It does **not** include exploit code, payloads, or proof-of-concept requests.

Official product table: [December 2026 cumulative update — .NET Framework](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update)

MSRC entry: [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)

## What this is

Unauthenticated remote code execution in the **ASP.NET runtime compilation** pipeline on **.NET Framework** hosted by IIS. .NET 5+ and ASP.NET Core are not affected. As of 10 Dec 2026 Microsoft lists it **Exploited: Yes** and it is in CISA KEV. A default IIS+ASP.NET site is enough. Products that sit on the same pipeline include Exchange (OWA/ECP, often SYSTEM), SharePoint, RD Web Access, WSUS, Citrix StoreFront, and other vendor ASP.NET apps — they take the **.NET Framework** update, not a separate product patch.

Confirm a host with the **file version of `System.Web.dll`**, then reboot so `w3wp.exe` loads the new binary.

Also install the December 8 **Windows** cumulative update. That is a different CVE: **IIS2Bleed (CVE-2026-145705)** in HTTP.sys. It can leak `web.config` / machine keys. NemesIIS is the .NET KB; IIS2Bleed is the OS KB. You want both.

## What you need

- PDQ Deploy (and PDQ Inventory if you want collections)
- The matching `.msu` from the [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/)
- A reboot window for every IIS host you patch

Do not commit `.msu` files to git.

## Scripts

| File | What it is |
| --- | --- |
| [`scripts/NemesIIS-Version2.ps1`](scripts/NemesIIS-Version2.ps1) | **The scan we actually ran from PDQ.** IIS/ASP.NET, .NET release, `System.Web.dll`, expected Server 2016/2019/2022 KBs, `KB_STATUS` / `IIS_STATUS` summary. |
| [`scripts/Invoke-NemesIISScan.ps1`](scripts/Invoke-NemesIISScan.ps1) | Follow-on scan. Adds Windows 10 21H2/22H2 (**KB5137285**), client SKUs, and a `SCAN_RESULT` line based on file version. Use this if you also have Win10 IIS boxes. |
| [`scripts/Install-NemesIISPatch.ps1`](scripts/Install-NemesIISPatch.ps1) | `wusa /quiet /norestart`. Treat exit **3010** as success. |
| [`scripts/Clear-CbsExclusiveFlag.ps1`](scripts/Clear-CbsExclusiveFlag.ps1) | If install returns **0x800f082f**, set `SessionsPending\Exclusive` to 0. Does not install or reboot. |
| [`scripts/Invoke-Win10EsuForNemesIIS.ps1`](scripts/Invoke-Win10EsuForNemesIIS.ps1) | Windows 10 hosts that must keep IIS running. Tests ESU readiness, activates a MAK you supply from a file, and refuses KB5137285 until that year is licensed. |
| [`scripts/Confirm-NemesIISPatched.ps1`](scripts/Confirm-NemesIISPatched.ps1) | Post-reboot scan plus W3SVC/WAS. |
| [`scripts/Invoke-NemesIISHunt.ps1`](scripts/Invoke-NemesIISHunt.ps1) | **Read-only intrusion check.** Field Effect disk IOCs plus TrustedSec leads (`w3wp`→`vbc`, HTTPERR, Temporary ASP.NET Files counts, patch-override switches). No URIs printed. |
| [`scripts/Invoke-NemesIISW3wpCheck.ps1`](scripts/Invoke-NemesIISW3wpCheck.ps1) | **Follow-up on one `PROBED` host.** Sysmon, Security 4688, Prefetch, live `w3wp` children. No command lines printed. |

Version 2 does **not** map Windows 10. That is how Win10 22H2 / .NET 4.8.1 hosts (KB5137285, `System.Web.dll` 4.8.9366.0) were missed until a later pass.

## Quick path

1. Copy `scripts/NemesIIS-Version2.ps1` into a PDQ Deploy (or Inventory scanner) package if you want the exact scan we used. Prefer `Invoke-NemesIISScan.ps1` if you have Windows 10 IIS.
2. Target IIS hosts that are `KB_STATUS NOT PATCHED` (Version 2) or `SCAN_RESULT   VULNERABLE` (follow-on scan).
3. Download the MSU for that OS + .NET combination.
4. Deploy `scripts/Install-NemesIISPatch.ps1 -MsuPath <file.msu>` as **LOCAL SYSTEM**. Treat `wusa` exit **3010** as success. If servicing returns **0x800f082f** and `SessionsPending\Exclusive` is not 0, run [`scripts/Clear-CbsExclusiveFlag.ps1`](scripts/Clear-CbsExclusiveFlag.ps1) as LOCAL SYSTEM and retry the install. See [docs/cbs-exclusive-flag.md](docs/cbs-exclusive-flag.md). That flag does not fix a package that installs and then rolls back.
5. Reboot.
6. Run `scripts/Confirm-NemesIISPatched.ps1`. Pass only on `SCAN_RESULT   PATCHED` and the expected `System.Web.dll` version.
7. Run `scripts/Invoke-NemesIISHunt.ps1` on internet-facing IIS (and any host that was vulnerable before the reboot). Patching does not remove a web shell.
8. If hunt returns `PROBED` with no disk IOCs, run `scripts/Invoke-NemesIISW3wpCheck.ps1` on that one host. That is the easy `w3wp` child check.

**New to PDQ?** Click-through: [pdq/how-to-run.md](pdq/how-to-run.md) (paste a script into Deploy, Deploy Once, read Output).

Package field notes: [pdq/README.md](pdq/README.md)

What bit us in production: [docs/lessons-learned.md](docs/lessons-learned.md)

Windows 10 hosts that cannot simply stop IIS: [docs/windows10-esu.md](docs/windows10-esu.md)

## KB and file-version matrix

Use the **.NET Framework** KB, not the Windows “offering” KB (`KB5139772`, `KB5139773`, `KB5139776`, `KB5139806`).

| Windows | .NET Framework | Update | Min `System.Web.dll` (4.x) |
| --- | --- | --- | --- |
| Windows 11 26H2 | 3.5 / 4.8.1 | KB5137299 | 4.8.10011.0 |
| Windows 11 26H1 | 3.5 | KB5138063 | (2.0.50727.9192) |
| Windows 11 26H1 | 4.8.1 | KB5137297 | 4.8.9366.0 |
| Windows 11 24H2 / 25H2, Server 2025 | 3.5 / 4.8.1 | KB5137282 | 4.8.9366.0 |
| Windows 11 23H2 | 3.5 / 4.8.1 | KB5137286 | 4.8.9366.0 |
| Server 2022 | 3.5 / 4.8.1 | KB5137284 | 4.8.9366.0 |
| Server 2022 | 3.5 / 4.8 | KB5137287 | 4.8.4813.0 |
| Windows 10 21H2 / 22H2 | 3.5 / 4.8.1 | KB5137285 | 4.8.9366.0 |
| Windows 10 21H2 / 22H2 | 3.5 / 4.8 | KB5137288 | 4.8.4813.0 |
| Server 2019, Windows 10 1809 | 3.5 / 4.8 | KB5137289 | 4.8.4813.0 |
| Server 2019, Windows 10 1809 | 3.5 / 4.6.2–4.7.2 | KB5137290 | 4.7.4152.0 |
| Server 2016, Windows 10 1607 | 4.8 | KB5137295 | 4.8.4813.0 |
| Server 2016, Windows 10 1607 | 3.5 / 4.6.2–4.7.2 | KB5134786 | 4.7.4152.0 |

.NET Framework 3.5 uses `Framework64\v2.0.50727\System.Web.dll`. Fixed 2.0 builds: `2.0.50727.9192` (21H2 and later, Server 2022/2025), `2.0.50727.9077` (1809 / Server 2019), `2.0.50727.8990` (1607 / Server 2016).

On **Windows Server 2016**, KB5134786 (.NET 4.6.2–4.7.2) ships **inside** the monthly OS cumulative. .NET 4.8 on that SKU still needs **KB5137295**.

**Windows Server 2012 and 2012 R2:** Microsoft had not listed a .NET Framework security update as of 2026-12-10. Inventory those hosts; do not invent a KB. Take them off the internet.

Catalog example (Windows 10 22H2, .NET 4.8.1): `windows10.0-kb5137285-x64-ndp481.msu`

## Scan output

The last summary line is machine-readable for PDQ filters:

```text
SCAN_RESULT   VULNERABLE
SCAN_RESULT   PATCHED
SCAN_RESULT   PATCHED_NO_IIS
SCAN_RESULT   NO_IIS
SCAN_RESULT   NO_FIX
SCAN_RESULT   KB_PRESENT_REBOOT_OR_VERIFY
SCAN_RESULT   UNKNOWN
```

Hunt script:

```text
HUNT_RESULT   CLEAN
HUNT_RESULT   PROBED_HTTP400
HUNT_RESULT   PROBED
HUNT_RESULT   ARTIFACTS
PATCH_OVERRIDE true
LEGACY_PATH    true
```

How to read those: [docs/intrusion-check.md](docs/intrusion-check.md)

## Safety

- No exploit samples.
- No organization names, hostnames, addresses, or accounts in this repo.
- `.gitignore` excludes `.msu` / `.dll` / secrets.
- Always reboot IIS after install. A patched file on disk with an old `w3wp.exe` is still exposed.

## Acknowledgments

Thank you to **Logan Steese** and **Strike Team** for the documents that made this PDQ scan, patch, and verify sequence possible.

Thank you to **Justin Elze** and **TrustedSec** for the [detection and response write-up](https://trustedsec.com/blog/nemesiis-detection-and-response) used in the hunt script (compiler lead, in-process execution, request-shape markers, patch compatibility overrides).

## Related work

- [InsomniSec — 9 Dec 2026 advisory](https://insomnisec.com/posts/2026-12-09-nemesiis-iis-aspnet-cve-2026-142748_insomnisec_v7/) (what is affected, KB table, Huntress discovery commands).
- [InsomniSec — 10 Dec 2026 update](https://insomnisec.com/posts/2026-12-10-nemesiis-update-mass-exploitation-offseq-check-cve-2026-142748_insomnisec_v3/) (mass exploitation, machine-key theft, IIS2Bleed, OffSeq hashes).
- [TrustedSec — NemesIIS: CVE-2026-142748, Detection, and Response](https://trustedsec.com/blog/nemesiis-detection-and-response) (Justin Elze, 10 Dec 2026). Their public scanner is **active execution**; do not run it on production. Use the host checks here for patch state.
- [Field Effect — mass exploitation of NemesIIS](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748) (campaign disk IOCs and tasks).
- [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check) has **no exploit requests**. Verify file hashes before you run it (InsomniSec lists SHA-256 for commit `bffb494`). `nemesiis_exposure.py` is an authorized external fingerprint only — it cannot see patch level. This repo is the PDQ Deploy/Inventory packaging and the install/reboot/verify sequence.

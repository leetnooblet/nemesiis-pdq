# How to run these scripts in PDQ

You do not need to know PowerShell. You paste a script into a package, pick computers, and read the output.

PDQ is two programs:

| Program | Use it for |
| --- | --- |
| **PDQ Deploy** | Run a script or installer **right now** and see what each computer printed. Start here. |
| **PDQ Inventory** | Save those answers on each computer and build **collections** (lists) like “IIS and unpatched”. Optional later. |

Clone or download this repo onto the PDQ console (the machine where Deploy/Inventory are installed). The `.ps1` files live in `scripts\`. Do not copy `.msu` files into git; download those from Microsoft.

---

## Path A — PDQ Deploy (easiest)

This is enough to scan, hunt, patch, and confirm. It is also how we ran Version 2 in production.

### A1. Make a package that only runs a script

1. Open **PDQ Deploy**.
2. **File → New Package** (or the New Package button).
3. Name it, for example `NemesIIS - Scan`.
4. Click **New Step → PowerShell**.
5. Open `scripts\Invoke-NemesIISScan.ps1` (or `NemesIIS-Version2.ps1`, or `Invoke-NemesIISHunt.ps1`) in Notepad.
6. Select all, copy, paste into the step’s script box.
7. Open the step **Options** (or **Details**) and set:

   | Setting | Value |
   | --- | --- |
   | Success codes | `0` (scan and hunt always exit 0) |
   | Timeout | `120` seconds (use `180` for the hunt script, `600` for the install package) |
   | Run As | **Deploy User** (this should be local SYSTEM on the target, which is the PDQ default) |

8. Save the package.

**Do not** type `powershell.exe ...` around the script. The PowerShell step already is PowerShell.

### A2. Run it once

1. Right-click the package → **Deploy Once**.
2. Add computers by name, or pick an Inventory collection.
3. Deploy.
4. When it finishes, double-click the deployment, then a computer, then **Output**.

You want the last lines of output. Examples:

```text
SCAN_RESULT   VULNERABLE
SCAN_RESULT   PATCHED
HUNT_RESULT   PROBED_HTTP400
HUNT_RESULT   ARTIFACTS
```

If the computer is offline, PDQ will fail that target. Leave it; do not reboot it to make the deploy succeed.

If hunt output is `HUNT_RESULT   PROBED` and you saw no file/task hits: that is **not** proof of compromise. Make another package from `scripts\Invoke-NemesIISW3wpCheck.ps1`, Deploy Once on **that one computer**, and read `W3WP_RESULT`. Details: [docs/intrusion-check.md](../docs/intrusion-check.md#3-how-to-check-w3wp-markers-easy).

### A3. Install the .NET update (separate package)

One package **per** Windows + .NET combination. Example: Windows 10 22H2 with .NET 4.8.1 = **KB5137285**.

1. Download the `.msu` from the [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/) (search `KB5137285`).
2. New Package, name `NemesIIS - Patch Win10 22H2 4.8.1`.
3. **New Step → PowerShell**.
4. Paste `scripts\Install-NemesIISPatch.ps1`.
5. On that same step, attach two extra files (PDQ calls this **Additional Files** / include files — they land in the working folder on the target):

   - `Install-NemesIISPatch.ps1` (if you did not paste it, attach it and run `-File` instead)
   - `windows10.0-kb5137285-x64-ndp481.msu`

   If you **pasted** the script, you only need to attach the `.msu`. Change the last line of the pasted script, or add this as the whole step instead of pasting the function file:

   ```powershell
   # Attach the .msu to this step as an extra file, then:
   $msu = Join-Path $PWD 'windows10.0-kb5137285-x64-ndp481.msu'
   $wusa = Join-Path $env:SystemRoot 'System32\wusa.exe'
   $p = Start-Process -FilePath $wusa -ArgumentList "`"$msu`" /quiet /norestart" -Wait -PassThru
   Write-Output ("WUSA_EXIT {0}" -f $p.ExitCode)
   if ($p.ExitCode -in 0, 3010, 2359302) { exit 0 }
   exit $p.ExitCode
   ```

6. Success codes: **`0,3010`**. `wusa` returns **3010** when the update installed and a reboot is required. If you leave 3010 as a failure, PDQ will look like the patch failed when it worked.
7. **New Step → Reboot** after the PowerShell step (or a second package). IIS will keep the old `System.Web.dll` in memory until the box reboots.
8. Deploy Once to the computers that scanned as vulnerable.

Server 2022 with .NET 4.8 uses **KB5137287**, not KB5137285. Make another package for that MSU.

### A4. Confirm after reboot

Duplicate the scan package (A1), paste `scripts\Confirm-NemesIISPatched.ps1` instead, deploy after the computers are back. Pass only if output has `SCAN_RESULT   PATCHED` and the FileVersion from the README matrix (`4.8.9366.0` or `4.8.4813.0`, etc.).

`Get-HotFix` listing the KB is not enough.

### A5. Hunt (intrusion leftovers)

Same as A1, paste `scripts\Invoke-NemesIISHunt.ps1`. Read `HUNT_RESULT`. See [docs/intrusion-check.md](../docs/intrusion-check.md).

---

## Path B — PDQ Inventory scanner (lists that stay)

Use this when you want a collection that updates every scan, not a one-off deploy.

1. Open **PDQ Inventory**.
2. In the left tree, **Scan Profiles** (or **File → Scan Profiles**).
3. **New Scan Profile**, name `NemesIIS Scan`.
4. **Add Scanner → PowerShell**.
5. Paste `Invoke-NemesIISScan.ps1` (or Version 2).
6. Timeout **120** seconds. Run as **Local System**.
7. Save.
8. Select computers (or All Computers) → **Scan** → choose `NemesIIS Scan`.
9. Open a computer → look at that scanner’s output (same `SCAN_RESULT` lines).

### Collections

**New Collection** → Filters. Match **scanner output** / PowerShell output **contains**:

| Collection name | Contains |
| --- | --- |
| NemesIIS - IIS unpatched | `SCAN_RESULT   VULNERABLE` |
| NemesIIS - patched | `SCAN_RESULT   PATCHED` |
| NemesIIS - hunt artifacts | `HUNT_RESULT   ARTIFACTS` |
| NemesIIS - probed HTTP 400 | `HUNT_RESULT   PROBED_HTTP400` |

You can deploy the patch package **to a collection** from Deploy (Targets → Collection).

Do not trust Inventory’s built-in **Windows Features** or **Hot Fixes** tables unless you scanned them today. They lag.

---

## Which script goes in which package

| Goal | Script | Product |
| --- | --- | --- |
| Find IIS / .NET / DLL version | `NemesIIS-Version2.ps1` or `Invoke-NemesIISScan.ps1` | Deploy A1 or Inventory B |
| Install the MSU | `Install-NemesIISPatch.ps1` + `.msu` | Deploy A3 only |
| Prove the reboot took | `Confirm-NemesIISPatched.ps1` | Deploy A4 |
| Look for web shells / campaign leftovers | `Invoke-NemesIISHunt.ps1` | Deploy A5 or Inventory |

---

## Common mistakes

| What you see | Cause |
| --- | --- |
| Deploy failed, exit **3010** | Add `3010` to success codes |
| `wusa` exit **5** | Not running as SYSTEM on the target (UAC). Use Deploy User / Local System, not a remote “run as me” step |
| KB shows in Get-HotFix, DLL still old | Reboot did not finish. Scan FileVersion again |
| Inventory still says old features | You are looking at a stale built-in scanner. Run the PowerShell scan profile |
| Computer failed ping | Leave it offline until you mean to patch it |

Field notes and KB matrix: [README.md](README.md) in this folder, and the [root README](../README.md).

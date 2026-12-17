# Install fails with 0x800f082f

Use this when the matching NemesIIS `.msu` is the right package for the OS and .NET release, `wusa` is running as LOCAL SYSTEM, and servicing still refuses the package with **0x800f082f** (`CBS_E_EXCLUSIVE_WOULD_MERGE`).

CBS log line:

```text
Exec: Cannot finalize session because an exclusive session is pending. [HRESULT = 0x800f082f - CBS_E_EXCLUSIVE_WOULD_MERGE]
```

`DISM /Online /Add-Package` of the same cabinet returns immediately with “No operation was performed” and the same HRESULT. `Get-HotFix` does not show the KB. `System.Web.dll` stays on the old file version. Do not reboot for this failure. A reboot does not clear the flag.

## Check

```text
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\SessionsPending
    Exclusive    REG_DWORD
```

Any non-zero value means an exclusive servicing session is still marked pending. Published cases use **1**. Offline-image repairs have also seen **3**. A live Server 2019 install that would not take KB5137290 had **4**. Zero means this procedure does not apply.

Read it with [`scripts/Clear-CbsExclusiveFlag.ps1`](../scripts/Clear-CbsExclusiveFlag.ps1). The script prints `EXCLUSIVE_BEFORE` and one of:

```text
EXCLUSIVE_STATUS ALREADY_CLEAR
EXCLUSIVE_STATUS CLEARED
EXCLUSIVE_STATUS ABSENT
EXCLUSIVE_STATUS NOT_SYSTEM
EXCLUSIVE_STATUS STILL_SET
```

## Fix

1. Run `scripts/Clear-CbsExclusiveFlag.ps1` as **LOCAL SYSTEM** on the target. It writes `Exclusive` to `0` and nothing else.
2. Run `scripts/Install-NemesIISPatch.ps1 -MsuPath <matching.msu>` as LOCAL SYSTEM. Exit **3010** is success. Exit **2359302** means the package is already installed.
3. Reboot only after 3010.
4. Confirm `System.Web.dll` FileVersion (both `Framework64` and `Framework` when both exist) is the patched build from the matrix in the README. Check again several minutes after boot. A file that is new for a minute and then returns to the old build did not stick.

Do not take ownership of the Component Based Servicing key, and do not replace its ACL. A protected non-inheriting DACL on the parent strips the child keys (including `PackageIndex`) and servicing gets worse. On a host where SYSTEM can already set the DWORD, that one value is the change.

## What this does not fix

`Exclusive` already **0**, and the DLL still rolls back a few minutes after reboot, is a different failure. Clearing a flag that is already clear will not make that package stay. On Windows 10 after its servicing end date, KB5137285 can install and then revert when the host is not entitled to Extended Security Updates. Stopping IIS is enough when the site can be down. When IIS has to stay up, follow [windows10-esu.md](windows10-esu.md). Do not keep reinstalling the same MSU while that year is unlicensed.

These also returned 0x800f082f and are not the fix:

- Repairing empty child ACLs under Component Based Servicing. Do that only if `RegOpenKeyEx` on `PackageIndex` fails, and use an inheritable SYSTEM / Administrators / TrustedInstaller DACL. It was not enough by itself.
- Marking a staged cumulative whose cabinet is missing as superseded, then rebooting. Leave a missing OS cumulative uninstalled. The .NET package can install once `Exclusive` is 0.
- Clearing `ExecuteState`, deleting completed `SessionsPending` children, or moving `WinSxS\Temp\PendingRenames` aside. Put any renamed payload back. Do not delete `PendingDeletes`, `InFlight`, or `COMPONENTS` deployment keys.
- Editing `C:\Windows\servicing\Sessions\Sessions.xml`.

`wusa` exit **5** is access denied (filtered admin token), not this HRESULT. Run the package as LOCAL SYSTEM. Do not reboot for exit 5.

Microsoft’s note on the flag: [Windows Update fails when SessionsPending\Exclusive is set](https://jpwinsup.github.io/blog/2024/07/23/WindowsUpdate/QU/Exclusiveflag/). Their Server 2019 steps also rewrite ownership of the whole servicing key. Skip that ownership rewrite. Set the DWORD only.

# Changelog

All notable changes to this repository are documented here. Entries are grouped by date where commit history allows, otherwise by theme.

## 2026-12-31

### Mac/OS - Get Battery Health.sh

- **New script.** Mac version of the Windows script below, for macOS 15 to 27 on Apple silicon and Intel. Writes the same kind of value to the same `batteryStatus` field (override with `NINJA_FIELD_NAME`), and prints computer, battery and UPS details.
- **Uses Apple's own figures** (Maximum Capacity and Condition, as in System Settings) from `system_profiler`. If macOS recommends battery service, the rating is Replace whatever the percentage.
- **macOS 27** moved the battery values in `ioreg` into a nested entry. The mAh figures and the fallback percentage read both the old and new layouts.
- **Tested** with simulated command output in Bash 3.2 and 5 on Linux: both `ioreg` layouts, Intel, service recommended, no battery, UPS, virtual machine and failures. Not yet run on a real Mac or from NinjaOne.

### Windows/OS/Reporting - Get Battery Health.ps1

- **New script.** Compares each built-in battery's capacity now with its design capacity and rates it Good (80% or more), Fair (60-79%) or Replace (below 60%). Writes a short status such as `Good - 87% (212 cycles)` to the `batteryStatus` text field (override with `NINJA_FIELD_NAME`), and prints computer, battery and charge details.
- **Any brand.** Reads Windows' own battery report (`powercfg`), falling back to WMI on Windows 7 or when the report lists no batteries.
- **No battery is not a failure** (exit 0). The value says when the device is a laptop (battery removed, disconnected or dead), a virtual machine, or has a UPS attached. A UPS is never rated.
- **Tested** in Windows PowerShell 5.1 (64- and 32-bit) and PowerShell 7 on a Dell Latitude 5540, and with simulated data for multiple batteries, missing capacity, a UPS, a virtual machine and failures. Not yet run from NinjaOne, on PowerShell 2.0, on other brands, or with a real UPS.

## 2026-12-29

### Microsoft 365/Reporting - Get Account Status by Email Address.ps1

- **New script.** Checks email addresses against a tenant through Microsoft Graph (read-only) and reports account (active, deleted, not found), sign-in (enabled, blocked) and license (yes, free only, expired, no), on screen and as a CSV in `C:\Temp`. Addresses can be typed, pasted, passed with `-Email` or read from a CSV. With no list (Enter at the prompt, or `-All`) it reports every account.
- **Matching** is by sign-in name, primary email or any alias. An address whose domain is not in the tenant is flagged, in case of a sign-in to the wrong tenant. Each run signs in fresh, so a session left open for another customer is not reused.
- **Mailbox types** (`-MailboxType`, or answer yes at the prompt) come from Exchange Online with a second sign-in. Shared, room and equipment mailboxes are then OK when blocked and unlicensed, and a shared mailbox with sign-in enabled is flagged. The lookup runs in a second PowerShell process, since the Graph and Exchange modules can conflict, and is rejected if it reached a different tenant.
- **Tested** in Windows PowerShell 5.1 and PowerShell 7 against a simulated tenant with made-up accounts. Not yet run against a real tenant.

### Windows/Applications - Install 1Password Browser Extension.ps1

- **Added to the library**, adapted from a script believed to be by Jeff Pelletier (not confirmed; no published copy found). Force-installs and pins 1Password in Chrome, Edge, Brave and Firefox through each browser's machine-wide `ExtensionSettings` policy.
- **Brought up to CONTRIBUTING:** help block, Administrator check, exit codes, and PowerShell 2.0 support (it used .NET 4's `IsNullOrWhiteSpace` and the JSON cmdlets).
- **Changed:** an existing `ExtensionSettings` value that is not valid JSON is now left alone and reported (exit 1). The original overwrote it, losing other extensions' settings. An existing REG_MULTI_SZ value keeps its type, and one browser failing no longer stops the others.
- **Tested** together with the removal script in Windows PowerShell 5.1 (64- and 32-bit) and PowerShell 7, and with the PowerShell 2.0 JSON fallback forced under 5.1, against a test registry key. Not yet run against real browsers, from NinjaOne, or on PowerShell 2.0.

### Windows/Applications - Remove 1Password Browser Extension.ps1

- **New script.** Undoes a registry-based deployment of the 1Password extension in Chrome, Edge, Brave and Firefox: force-install and allow lists, `ExtensionSettings` (subkeys or a JSON value), `3rdparty` settings and non-policy `Extensions` keys, in HKLM and signed-in users' hives. Entries for other extensions are kept. The extension IDs match `Mac/MDM Custom Payloads/1Password Extension.plist`.
- **Extension files.** Chrome, Edge and Brave uninstall a force-installed extension themselves once the policy is gone; profiles that still hold it are listed. Firefox does not, so its add-on file is deleted from every profile (exit 2 if Firefox is running: run again once it is closed).
- **Not touched:** the 1Password desktop app and policies that disable the browsers' own password managers. Warns if local Group Policy or Firefox's `policies.json` would bring the extension back.
- **Tested** in Windows PowerShell 5.1 (64- and 32-bit) and PowerShell 7 against a test registry key and a made-up user profile. Not yet run against real browser policies, from NinjaOne, or on PowerShell 2.0 (only its JSON fallback was tested, under 5.1).

## 2026-12-22

### IT Glue - Format Import Template.py: line breaks in fields, and validation fixed

- **Validation never finished.** It called `_check_incomplete_rows`, which did not exist, so every run stopped after the required-column check with a "Data structure error", and the later checks (line breaks, special characters, duplicates, URLs, emails, dates, trailing commas and more) never ran or offered fixes. The method is added: it warns about rows where only the organization is filled in.
- **Line breaks inside fields can now be flattened.** An export's multi-line fields (such as password notes) are valid quoted CSV, but they can break IT Glue imports. The fix step asks what to put in place of each line break, and of any blank lines with it: ` | ` (default), `<br>`, a space, or keep the line breaks (quoted, with blank lines removed and `\n` line endings to match the rows). The line-break warning now gives the file lines the row spans, since one row then covers several lines in a text editor (row numbers match Excel).
- **Windows line endings.** A blank line inside a field is `\r\n\r\n`, which the double-line-feed check and fix (`\n\n`, `\r\r`) never matched. Both now normalize line endings first.
- **Trailing commas.** The check read the file line by line, so a multi-line field was counted as several rows with wrong comma counts. It now uses the CSV parser. Trailing commas also crashed validation (duplicate-row check) and the fix step (the extra values have no column name); both now drop those values. A row with data past the last column is an error, and the fixed file says when it dropped such values.
- **Tested** with Python 3.11 on generated files, including the multi-line password row that prompted this, with Windows line endings: each separator option, keeping line breaks, trailing commas, and a row with an extra value.
- **Export-only columns can be removed.** A password export re-imported as-is was rejected with nothing imported. Its columns `one_time_password`, `archived` and `shareable` are not in the password import template, `id` must be set to Ignore (IT Glue's docs), and `resource_id` only embeds a password together with `resource_type` and refers to records in the exporting account. These are now flagged for password files (`resource_id` only when there is no `resource_type` column), alongside the existing `id`, `created_at`, `updated_at`, `resource_url` and `organization_id`, and the fix step asks whether to remove them (default yes). The next steps printed after a fix now say to set unwanted columns to Ignore and to turn on Allow partial import, so one bad row doesn't reject the whole file and IT Glue reports which rows failed.
- **The window stays open.** When the script runs in a console window (e.g. double-clicked), it waits for Enter before exiting, and an unexpected error prints its traceback before that prompt instead of closing the window.
- **Tested** on a made-up file in the password export layout: removing and keeping the export-only columns, with `<br>` line breaks. The exit prompt only appears in an interactive console and was not tested here.
- **Windows line endings (the actual cause).** IT Glue's password import rejects a file whose rows end with LF only, saying "nothing was imported" and giving no reason, even for a single valid row. An IT Glue export's `passwords.csv` uses LF. Converting it to CRLF (Notepad++ Edit > EOL Conversion > Windows) let the full 113-row export import with no other edits. This is why the same data imported after IT Glue support opened and saved it in Excel. The fixed file is now written with CRLF row endings (line breaks kept inside a field stay `\n`, as Excel writes them), and validation reports LF-only files as an error.
- **BOM is a warning now.** Files saved by Excel with a UTF-8 BOM imported into IT Glue, so a BOM is no longer reported as a certain failure. The fixed file still leaves it out.
- **Tested** on made-up LF and CRLF files: the LF file is flagged and its fixed copy has CRLF row endings, and the CRLF file passes.
- **Double BOM.** A file starting with two BOMs (e.g. after being converted more than once) kept the second one in its first header: that column wasn't recognized (e.g. `organization` reported missing), and the fixed file was written with a BOM despite "UTF-8 BOM removed" (the verify step then warned "BOM still present"). Extra BOMs are now stripped from the headers when reading. Tested with one and two BOMs: neither fixed file has a BOM.
- **Header and exit codes (CONTRIBUTING).** Added the missing header docstring (SYNOPSIS, DESCRIPTION, INPUT, OUTPUT, EXIT CODES, REQUIREMENTS, EXAMPLES, SOURCES), including what errors and warnings it reports and the lessons from the password import above. The script now exits 0 when no file has errors and 1 when one does, when there is no file to check, or when it fails (it always exited 0). Tested: a clean file exits 0, an LF-only file and a missing file exit 1.

## 2026-12-21

### Windows/CVE Mitigations - IIS audit split back into patch status and compromise check

After review, patch status and intrusion scanning are separate scripts again. Defender blocks the compromise check (ApexToolkit.A false positive), and an EDR that reacts to Defender detections (e.g. Huntress) could isolate servers, so a script that trips Defender must not be the fleet-wide patch audit. `Audit IIS December 2026 Vulnerabilities.ps1` is removed.

- **`Audit IIS December 2026 Patches.ps1`** (fleet-wide): IIS version and patch status only, with the Microsoft-checked patch tables, hotpatch handling, policy KB list, failed installs, restart pending and IISBleed surface. Fields `iisPatchStatus` and `iisInstalled`. Variables: `IIS_AUDIT_HISTORY`, `IIS_AUDIT_FORCE`, `IIS_AUDIT_EXTRA_KBS`, `IIS_PATCH_FIELD`, `IIS_VERSION_FIELD`, `IIS_DETAIL_FIELD`. Exit 0 patched / not applicable, 2 action needed, 1 failed. Holds no exploit strings or compromise checks (its help says to keep it that way). Runs in about a minute. Fixed: `IIS_AUDIT_EXTRA_KBS` was read but never added to the policy list in the consolidated script.
- **`Detect CVE-2026-142748 NemesIIS.ps1`** (per server, on purpose): the compromise checks only, renumbered 1-9 (IIS logs ... secrets and machineKey age), with the `C:\Temp\Audit\<computer>-<timestamp>` folder and zip. Field `nemesiisStatus`. Variables: `IIS_AUDIT_LOGS`, `IIS_AUDIT_KEYS`, `IIS_AUDIT_LOGS_ONLY`, `IIS_AUDIT_FORCE`, `IIS_AUDIT_START`, `IIS_AUDIT_LOG_PATH`, `IIS_AUDIT_OUTPUT`, `IIS_AUDIT_IOC_IPS`, `IIS_IOC_FIELD`, `IIS_DETAIL_FIELD` (the `NEMESIIS_*` names still work). Exit 0 clean, 2 alerts, 1 failed, as before. Its help now has an EDR / Huntress section: tell the SOC or use an agreed window, test on one server, and do not schedule it fleet-wide. Machine key age is compared with the start time (the patch release), since this script no longer knows when the patch was installed.
- **Tested:** both parse (PowerShell 5.1), ASCII only, and every called function is defined in each. The patch audit ran under Defender without being blocked, in Windows PowerShell 5.1 64- and 32-bit and PowerShell 7, on the no-IIS and `-Force` paths. The compromise check could not be run here (Defender blocks it, even with its checks stubbed out); its check sections are unchanged and its results folder / zip helpers were tested separately, but its new main block is reviewed only. Run it on one server first.

### Windows/CVE Mitigations - Audit IIS December 2026 Vulnerabilities (consolidated script)

**Split again the same day (above).** One script for the IIS follow-up audit: patch status and signs of compromise for NemesIIS (CVE-2026-142748), CVE-2026-105519 and IISBleed (CVE-2026-145705). Replaces `Detect CVE-2026-142748 NemesIIS.ps1` (renamed into it, history kept) and the same-day `Audit IIS December 2026 Patches.ps1` (removed), and includes the IIS detection from `Get IIS Version.ps1` (which stays for fleet-wide inventory). Read-only.

- **Sections:** 1 IIS version (same values as `Get IIS Version.ps1`; no IIS = `Not applicable`, exit 0); 2 patch status; 3-10 the former Detect checks (IIS logs, ASP.NET events, w3wp.exe children, compiled output, web roots, IOC files, persistence, network); 11 secrets to rotate plus the auto-generated machineKey creation dates (from the IIS machine key audit, registry only).
- **Fields:** `iisPatchStatus` (patch verdict), `nemesiisStatus` (compromise verdict, same field as before), `iisInstalled` (IIS version), and an optional detail field. Each field name is a script variable; `none` skips it.
- **Feature switches (script variables):** `IIS_AUDIT_PATCHES`, `IIS_AUDIT_IOC`, `IIS_AUDIT_LOGS`, `IIS_AUDIT_KEYS`, `IIS_AUDIT_HISTORY` (checkboxes, default on), `IIS_AUDIT_LOGS_ONLY`, `IIS_AUDIT_FORCE` (default off). Inputs: `IIS_AUDIT_START`, `IIS_AUDIT_LOG_PATH`, `IIS_AUDIT_OUTPUT`, `IIS_AUDIT_IOC_IPS`, `IIS_AUDIT_EXTRA_KBS`. The old `NEMESIIS_*` names still work.
- **Exit codes:** 0 patched and clean, 2 patch action needed, 3 compromise indicators, 1 script failed.
- **Results folder and zip:** each run writes to `C:\Temp\Audit\<computer>-<yyyyMMdd-HHmmss>` (was `%ProgramData%\IIS Audit\<timestamp>`; `IIS_AUDIT_OUTPUT` sets the parent folder) and zips it to `C:\Temp\Audit\<computer>-<yyyyMMdd-HHmmss>.zip` for copying to a reviewer's computer. The folder holds `findings.csv`, `iis-log-hits.csv`, `webroot-changes.csv` (all three every run, header only when empty, so none is left over from an earlier run) and `audit-log.txt` (the console output). Zip with `Compress-Archive`, falling back to the .NET 4.5 `ZipFile` class and then the Windows shell (PowerShell 2.0); a zip failure is a warning, not a failed audit. Folders the script creates are restricted to SYSTEM and Administrators when it runs elevated, since a folder under `C:\` is otherwise writable by every signed-in user; an existing folder keeps its permissions. Reviewing on the server needs an elevated session. Tested in a harness: all three zip methods, the header-only CSVs and the restricted permissions, in PowerShell 5.1 (64- and 32-bit) and 7.
- **Patch tables checked against Microsoft:** Microsoft's December 2026 security update data (MSRC CVRF `2026-Dec`, read 2026-12-21), the KB articles and the KB file lists. All KBs in the earlier tables were confirmed. Changes:
    - Fixed OS builds added for every row, including the out-of-band ones (2025 34034, 2022 6019, Win10 7943, Win11 10251, 26H1 3782) and IISBleed on 2019 (9623) and Win10 (7940).
    - Hotpatch builds are lower than the normal update's (2025: 33917 / 33922; Win11: 10185 / 10187), so they are matched exactly. A plain `>=` would have read the 2025 Dec 8 update (34029) as fixing CVE-2026-105519 if the hotpatch build were the threshold, and a hotpatched server as unpatched if the normal build were.
    - The out-of-band updates include the Dec 8 cumulative, so they count for IISBleed too.
    - Server 2016 / Windows 10 1607 is not listed as affected by IISBleed (was `REVIEW`, now n/a). Server 2008 R2 / 2012 / 2012 R2 have no update for any of the three (`NO FIX`).
    - .NET 3.5 fixed build per OS: 8990 (2016), 9077 (2019), 9192 (2022 and later). On Server 2016 the .NET 3.5 and 4.6.2-4.7.2 fix is in the OS cumulative (KB5134786 / KB5143581).
    - .NET KB per OS and line added for the messages (2016 4.8 KB5137295; 2019 KB5137289/KB5137290, package KB5139772; 2022 KB5137287/KB5137284, package KB5139776; Win10 KB5137288/KB5137285; 2025 and Win11 24H2/25H2 KB5137282; 26H2 KB5137299; 26H1 KB5137297).
    - Policy list typos: `KB513464` is KB5133464; `KB1539776` is KB5139776 (Server 2022 .NET package), now in the list.
    - Disabling HTTP/2 is not a Microsoft workaround for IISBleed (Microsoft lists none); the message now says it is a third-party stopgap.
- **Defender:** the consolidated script is blocked as `HackTool:PowerShell/ApexToolkit.A` (threat ID 2147749462), like the Detect script, so the patch audit now needs the same allow / restore procedure (in the script help). A test copy with the payload strings and compromise checks removed was still blocked.
- **Tested:** parse check (PowerShell 5.1), ASCII only; the patch tables and decisions in a harness on 17 OS / revision / hotpatch cases and 7 .NET versions, all as expected. The full script could not be run here: Defender blocks it and this session cannot set the allow (not elevated). Run it on one server with the Defender procedure before scheduling it.

### Windows/CVE Mitigations - Audit IIS December 2026 Patches (new script)

Fleet audit of the December 2026 IIS fixes, for the follow-up to the emergency patching: NemesIIS (CVE-2026-142748, .NET Framework), CVE-2026-105519 (IIS access-restriction bypass) and IISBleed (CVE-2026-145705, HTTP.sys). Read-only. Consolidates the in-house assessment script, the Zeroed.Tech machine key audit and the KB policy list into one NinjaOne-ready script. It does not look for compromise; that stays in `Detect CVE-2026-142748 NemesIIS.ps1`.

- **Verdict:** `UNPATCHED`, `REVIEW`, `RESTART NEEDED` or `PATCHED`, written to the `iisPatchStatus` text field, e.g. `UNPATCHED: .NET ok, IIS-OOB MISSING, HTTP.sys MISSING (h2 reachable) | install failed KB5143581 [2026-12-21]`. Servers without IIS get `Not applicable (no IIS)`. Exit 0 = patched / not applicable, 2 = needs action, 1 = script failed.
- **Checks:** System.Web.dll file version against the fixed build for the installed .NET line; the OS-keyed out-of-band and HTTP.sys KBs, or an OS revision at or above the fixed one (so a superseding cumulative still counts); which policy KBs are installed; failed install attempts from the Windows Update history; restart pending and workers started before a fix; HTTP/2 and HTTP/3 leak surface; auto-generated machineKey creation dates (information only, never changes the verdict).
- **Script variables:** `IIS_AUDIT_KEYS` (machineKey audit, default on), `IIS_AUDIT_HISTORY` (Windows Update history, default on), `IIS_AUDIT_FORCE` (run without IIS), `IIS_AUDIT_EXTRA_KBS`, `IIS_AUDIT_START`, `NINJA_FIELD_NAME` (default `iisPatchStatus`, `none` skips), `NINJA_DETAIL_FIELD_NAME` (full per-check detail, off by default).
- **Changes from the source scripts:**
    - Runs on PowerShell 2.0 to 7 and in 32-bit PowerShell (no `Get-CimInstance`-only calls, `[ordered]`, `ConvertTo-Json`, or the IISAdministration / WebAdministration modules); no HTML report, no console-only output.
    - The .NET 4.8 line on Windows 11 26H2 uses the 4.8.10011.0 fixed build from the Detect script; the assessment script would have read an unpatched 4.8.10000 as patched.
    - "Patch loaded" compares worker start times to the fix install time. The assessment script compared the loaded module's file version, which Windows reads from the file on disk, so it can show the new version for a worker still running the old code.
    - The machine key audit reads the registry only. The original mounted user profile hives (`reg load`), and its separate Reset script deletes keys; deleting keys is a change that logs users out and breaks farms, so it was not converted for RMM.
    - The assessment script's per-app `targetFramework` mitigation scoring is not carried over: a mitigated-but-unpatched server is reported as unpatched.
- **Gaps in the KB tables (from the source scripts, not verified against Microsoft):** no IISBleed KB is mapped for Server 2016, and nothing is mapped for Server 2008 R2 / 2012 / 2012 R2 (those report `REVIEW`; 2012 / 2012 R2 report `.NET NO FIX`). OS revisions are known for only some KBs; where none is known, an update that superseded the December KB shows as missing. In the policy list, `KB513464` was read as `KB5133464`; `KB1539776` could not be resolved and is left out (add it with `IIS_AUDIT_EXTRA_KBS`).
- **Replaced the same day** by `Audit IIS December 2026 Vulnerabilities.ps1` (above).
- **Tested:** Windows PowerShell 5.1 (64-bit and 32-bit) and PowerShell 7 on Windows 11 26H2 with `-Force` (patched path), a simulated unpatched Server 2022 (UNPATCHED, exit 2), the no-IIS path, every script variable, and a parse check. Not yet tested: a real IIS server, Windows 7/8 and PowerShell 2.0, a failed-install entry in the update history, and the NinjaOne field writes.

## 2026-12-17

### Windows/OS/Security - Remotely Lock Computer (new script)

Updated from the community "Remotely Lock Computer" script (Anthony Simone, 1.4.1), keeping its name as it appears in NinjaOne. The original failed on Windows 11 with "You must supply a value for GuestAccountPassword": it took both passwords as parameters, which also put them in the activity log. It also needed the LocalAccounts cmdlets, which Windows 7/8 and 32-bit PowerShell do not have.

- **Passwords:** generated by the script (cryptographic RNG, default 20 characters, all four character classes) and saved to the device Secure fields `lockoutGuestPassword` and `lockoutAccountsPassword` before anything changes. If a field cannot be written, the script stops without changing the computer. Passwords are never printed, and are removed from any NinjaOne error text. No password input is needed.
- **Steps:** save the passwords; create or reset the recovery account (default `GuestUser`, in Users); reset and disable every other local account; set `CachedLogonsCount` to 0; sign out desktop sessions; with the `Delete Profiles` checkbox, wait for profiles to unload and delete them; forced restart 30 seconds after the script exits, so NinjaOne gets the output. A failed step is reported and the rest still run.
- **Other fixes over the original:**
    - LocalAccounts cmdlets when present, ADSI (WinNT) otherwise, so it runs on PowerShell 2.0 to 7 and in 32-bit PowerShell. Fields are written with `Ninja-Property-Set`, falling back to `ninjarmm-cli.exe`.
    - Cached domain logons are turned off. The original deleted profiles to block cached logons, which does not remove the cached credentials.
    - Profiles are deleted after sign-out; the original deleted them while the signed-in user's profile was still loaded, so it was skipped.
    - The recovery account is not disabled afterwards, a second run resets it instead of failing, and the Users group is found by SID (non-English Windows).
- **Delete Profiles (checkbox, off by default):** the original always deleted profiles. Without the checkbox, profiles and files stay; the computer is still locked, since the accounts are disabled and cached logons are off.
- **Script variables (all optional):** Delete Profiles, Guest Account Name, Password Length (14-64), Guest Password Field, Accounts Password Field, Report Only.
- **`-ReportOnly`:** lists every change without making one, writes no field, and needs no Administrator.
- **Not covered:** Entra ID and Microsoft account sign-ins (disable them in Entra ID), BitLocker.
- **Same day:** first committed as `Run Remote Lockout.ps1` with the passwords as script variables; renamed to match NinjaOne, and the passwords are now generated and stored in custom fields. Then deleting profiles was made optional.
- **Tested:** report-only runs in Windows PowerShell 5.1 64-bit (LocalAccounts cmdlets) and 32-bit (ADSI), and PowerShell 7, on Windows 11 25H2, including invalid settings and Delete Profiles on and off (parameter and checkbox value). Password generator (2,000 passwords) and field write error handling (missing field, error output, password redacted) tested with a stand-in `Ninja-Property-Set`. Not yet tested: a real lockout and real field writes, Windows 7/8 and PowerShell 2.0.
## 2026-12-11

### Windows/CVE Mitigations - Detect CVE-2026-142748 NemesIIS (new script)

Read-only triage of an IIS server for NemesIIS (CVE-2026-142748), the unauthenticated ASP.NET RCE patched 2026-12-08. It changes nothing on the server, so evidence is preserved. It writes a verdict to the `nemesiisStatus` text field (override with `NINJA_FIELD_NAME`) and CSV files to `%ProgramData%\NemesIIS Triage\<timestamp>`. Exit 0 = no alerts, 2 = alerts (NinjaOne shows a failure so the device gets attention), 1 = script failed.

- **IIS log scan:** every W3C line since `-StartTime` (default 2026-12-08 00:00 UTC) is matched against the payload markers, including the Unicode quotes and line separators. A 200 or 500 response to a payload is an Alert ("possible execution"). 404 (wrong WinSxS folder), 400 (rejected) and user-agent-only recon are counted but not flagged. The scan also reports the WinSxS build that drew 200/500, `w<8 hex>.aspx` web shell names, Cobalt Strike `/Swagger/Display|Define/ver2/` paths and published IOC IPs (`-ExtraIocIps` adds more).
- **Logs only:** `-LogsOnly -LogPath <folder>` scans copied logs on a workstation without Administrator. This is the IIS log scanner on its own.
- **Host checks:**
    - Patch status: `System.Web.dll` file version against the published fixed builds. Server 2012/2012 R2 is reported as having no fix. Also .NET updates in the Windows Update history and restarts since the start time.
    - ASP.NET 1309/1310 events that mention WinSxS or the payload.
    - Children of `w3wp.exe` from Sysmon and Security 4688, `whoami.exe` runs, and current `w3wp.exe` children.
    - Temporary ASP.NET Files that reference WinSxS.
    - Script, binary and config files changed in IIS web roots, with a content check for web shell code.
    - Published artifact files.
    - New services, accounts, group members and scheduled tasks, plus Run keys.
    - Outbound connections from `w3wp.exe` and processes running from temp folders.
    - An inventory of explicit machineKeys and connection-string passwords to rotate.
- **Not automated, on purpose:** isolating the server, rotating keys and credentials, and blocking IPs.
- **Open question:** no source states which file the published fixed builds describe. `System.Web.dll` is an unverified lead; confirm against the MSRC advisory.
- **Known issue: Microsoft Defender blocks the script** through AMSI as `HackTool:PowerShell/ApexToolkit.A` (threat ID 2147749462), because it contains the exploit's payload strings. This is a false positive, to be reported to Microsoft. Until Defender stops flagging it, the script will not run where Defender is active, and NinjaOne may still report Success. Do not deploy it until this is resolved.
- **Run procedure for Defender (in the help block):**
    1. Check the threat-ID override list is empty.
    2. `Set-MpPreference ... -ThreatIDDefaultAction_Actions Allow` for 2147749462.
    3. Run the script with `powershell.exe -ExecutionPolicy Bypass -File`, which applies to that process only.
    4. Set the ID back to `Quarantine`.
    5. Confirm the action is 2.
    
    Defender itself stays on. `Remove-MpPreference` is not used: on a Windows 11 test machine it failed with error 0x57 given the ID alone, and with the action as well it printed no error but left the allow in place. `Set-MpPreference` to Quarantine restored it. Adding the allow (`Add-MpPreference`) and the Quarantine restore were tested on that machine; `Set-MpPreference ... Allow` was not.
- **Fix (same day): `Get-Help` showed no help.** A help line began with ".NET 3.5)", which PowerShell reads as an unknown help keyword, so it discarded the whole comment-based help block. Reworded, and the NOTES now warn against it. Help content confirmed through the parser (synopsis, description, 5 parameters, 3 examples).
- **Tested:**
    - Log scan run in Windows PowerShell 5.1 against two production IIS logs (282,261 requests). It found the same 7 possible-execution requests as the manual review, plus 2 Unicode-only requests the manual review missed.
    - Parses in Windows PowerShell 5.1 (64- and 32-bit) and PowerShell 7.
    - Not yet tested: host checks (need Administrator on an IIS server), and PowerShell 2.0.

## 2026-12-09

### CONTRIBUTING - Backwards compatibility is now required for Mac scripts too

Mac shell scripts must run on every macOS version still under management, using only what Apple ships, without changing behavior on newer Macs. Applies to new and modified scripts going forward; existing scripts were not audited.

- New "Backwards Compatibility (macOS shell scripts)" section. `/bin/bash` is 3.2 and the tools are BSD on every macOS version, so it lists Bash 4+ features with 3.2 alternatives (including the pre-4.4 `set -u` empty-array failure) and GNU habits with BSD equivalents.
- New scripts use `#!/bin/bash`, not `#!/usr/bin/env bash`, so a Mac with Homebrew Bash can't hide Bash 4 usage during testing.
- Tools only newer macOS ships, with versions checked against man page history and release write-ups: `plutil -extract ... raw` (12+), `readlink -f` (12.3+), `realpath` (13+, one source), `jq` (15+). `python3` is a Command Line Tools stub and must not be called.
- Testing: `/bin/bash -n` and a `/bin/bash` run on a Mac, optionally the `bash:3.2` Docker image for syntax, then a NinjaOne run on the oldest managed macOS.

### CONTRIBUTING - Backwards compatibility is now required for Windows scripts

Windows PowerShell scripts must run on the oldest Windows in the fleet with its default PowerShell, currently Server 2008 R2 / PowerShell 2.0, without changing behavior on newer systems (modern method first, fallback only when it's missing). Applies to new and modified scripts going forward; existing scripts were not audited.

- New "Backwards Compatibility (Windows PowerShell)" section: default PowerShell per OS, a table of PowerShell 3.0+ / .NET 4 features and their 2.0 alternatives, `$null` / empty-collection rules, 32-bit PowerShell, and testing steps.
- **`#Requires` is no longer allowed**, replacing the old "Required Script Structure" item that recommended `#Requires -RunAsAdministrator`. PowerShell 3.0 cannot parse it and PowerShell 2.0 reads `#requires` comments as statements; either way the script never runs and NinjaOne still reports Success. Use the runtime Administrator check shown in the section.
- Reference implementation: Get IIS Version (below), which now reports on every system in the fleet.

### Windows/OS/Reporting - Get IIS Version (new script)

Audits which servers have IIS, for a NinjaOne report. Writes the result to the `iisInstalled` text field (override with `NINJA_FIELD_NAME`). Runs in NinjaOne as "Get IIS Version".

- **Role/feature:** `Get-WindowsFeature Web-Server` on Server, falling back to `Get-WindowsOptionalFeature IIS-WebServerRole` and then `dism.exe`, so Windows 10/11 and Server without ServerManager are covered.
- **Software:** the W3SVC service, the version from `HKLM\SOFTWARE\Microsoft\InetStp`, and IIS Express (uninstall entries, `iisexpress.exe` under Program Files, running process).
- **Field value:** version plus grade, e.g. `IIS 10.0 [Active]`, `IIS 10.0 [Installed]`, `IIS 10.0 [Leftover]` (role removed but W3SVC remains), `IIS 10.0 Express [Installed]`, or `Not installed`. Sites with state and bindings (from `appcmd`, falling back to `applicationHost.config`) go to the activity log only.
- **Not used as evidence:** `C:\inetpub`, which the April 2025 Windows updates (CVE-2025-21204) create on every device.
- Reads the 64-bit registry and System32 when run from 32-bit PowerShell. Exit 0 / 1, `Failed audit` written to the field on error.
- **Fix (same day): did not run on Windows Server 2012.** Server 2012 ships PowerShell 3.0, which cannot parse `#Requires -RunAsAdministrator` (added in 4.0), so the script stopped on line 1 and NinjaOne still reported Success with the field unwritten. Replaced with a runtime Administrator check (SYSTEM passes). Also fixed IIS Express path checks throwing on 32-bit Windows, where `ProgramW6432` and `ProgramFiles(x86)` are unset.
- **Fix (same day): did not run on Windows Server 2008 R2.** Its PowerShell 2.0 reads a one-line comment starting with `#requires` as a real Requires statement, and the comment explaining the previous fix did exactly that. Made the script PowerShell 2.0 compatible throughout, with each fallback used only when the newer method is missing, so Server 2016+ behaves as before: `Get-WmiObject` when `Get-CimInstance` is absent, `Microsoft.Win32.Registry` with `Wow6432Node` when registry views (.NET 4) are absent, `[IO.File]::ReadAllText` and `New-Object PSObject` instead of `Get-Content -Raw` and `[PSCustomObject]`, explicit `Import-Module ServerManager`, the 2008 R2 `Installed` property when `InstallState` is absent, and `ninjarmm-cli.exe set` when `Ninja-Property-Set` is absent. Bitness is now detected from pointer size and the Sysnative alias instead of `PROCESSOR_ARCHITEW6432`, which a 64-bit process can inherit from a 32-bit parent.
- **Fix: failed on PowerShell 2.0 when no IIS services exist** ("Index operation failed; the array index evaluated to null"). The empty service query result became `$null`, and PowerShell 2.0 runs a `foreach` once over `$null`. The result is now always an array and empty items are skipped. Confirmed from the 2008 R2 run that the role check (`Server role Web-Server: Not installed`) works on PowerShell 2.0.
- **Fix:** an IIS server with no sites logged "Could not read the IIS site list"; an empty site list is now returned as empty, not `$null`.
- Fallback paths tested in Windows PowerShell 5.1 (64- and 32-bit) and PowerShell 7 by forcing them on: registry fallback matches registry views, `Get-WmiObject` query, 2008 R2 and 2012+ `Get-WindowsFeature` object shapes, zero / one / two sites. Confirmed from NinjaOne: runs successfully on Windows Server 2008 R2 (PowerShell 2.0) after the `foreach` fix.
- Tested: unelevated on a Windows 11 device without IIS in Windows PowerShell 5.1 (64- and 32-bit) and PowerShell 7, reporting `Not installed`; site parsing and IIS Express name matching checked against sample `appcmd` output and `applicationHost.config`. Not yet run on a server with IIS.

## 2026-11-20

### Windows/Applications - Disable Edge Copilot Page Context (new script)

Stops Edge's side-pane Copilot from reading page content, for customers worried about Copilot seeing their other open tabs. Started from a technician's two-line registry fix (`EdgeEntraCopilotPageContext` = 0), checked against Microsoft Learn's Edge policy reference.

- **Confirmed:** `EdgeEntraCopilotPageContext` (REG_DWORD, `HKLM\SOFTWARE\Policies\Microsoft\Edge`, Edge 130+) is the right policy for Copilot with enterprise data protection, including Microsoft 365 Copilot Chat. Unset, Copilot can read page content by default outside the EU.
- **Added `CopilotPageContext` = 0 as well.** Microsoft documents it as a separate policy for Copilot without enterprise data protection (Edge 124+, Entra profiles). The original fix did not cover it.
- **Not written:** `CopilotCDPPageContext`, obsolete and ignored after Edge 132.
- **Limits, stated in the script help:** neither policy applies to personal Microsoft account profiles; neither hides Copilot or the sidebar (that is `Microsoft365CopilotChatIconEnabled` / `HubsSidebarEnabled`); Microsoft's docs do not say whether Copilot Mode tab features follow these policies, so confirm on a test device.
- Idempotent, verifies each value by reading it back, `-Revert` / `REVERT` deletes both values. Exit 0 / 1.
- Tested: set, re-run, and revert against a throwaway registry key, then set and revert on a real Windows 11 device in Windows PowerShell 5.1. Run from NinjaOne, `edge://policy` showed both policies as false, Mandatory, Status OK. With the policies applied, asking Edge Copilot to "Read the open tab" on a Google News page returned "couldn't retrieve any tab content". Not yet compared against the same prompt with the policies reverted, and Copilot Mode was not tested.

## 2026-11-17

### Mac/OS - Set Admin Password (new script, not yet run on a real Mac)

Rotates a local admin account's password on macOS using the old and new passwords from NinjaOne org custom fields, without breaking the account's Secure Token or the FileVault unlock screen.

- **Why a new script instead of Set User Password:** that script uses `sysadminctl -resetPasswordFor` without token credentials. On a Secure Token account a reset changes only the login password; the FileVault unlock screen keeps the old password, the token can stop working and the login keychain no longer opens. Apple DTS (developer forums thread 772011) and macOSLAPS both state the old password must be known to change a Secure Token account safely.
- **Never resets.** If the new password already works it only verifies (safe to run org-wide and re-run). If neither password works it stops and changes nothing.
- **Change:** `sysadminctl -adminUser <user> -adminPassword <old> -resetPasswordFor <user> -newPassword <new>` (the account authorizes with its own token), falling back to `dscl . -passwd <user> <old> <new>`. Success is checked with `dscl -authonly`, not the exit code, because sysadminctl often exits 0 on failure.
- **Verify:** Secure Token still ENABLED. For APFS crypto users, `diskutil apfs changePassphrase` confirms the new password unlocks the Data volume, and moves the unlock password from old to new if it was left behind. Preboot is refreshed when FileVault is on.
- **Login keychain:** changed from old to new with `security set-keychain-password` as the account; if it opens with neither password it is moved aside as a `.bak` so the next login creates a fresh one.
- **Fields:** `clientAdminName`, `clientAdminPwOld`, `clientAdminPw` by default; each can be renamed with `USERNAME_FIELD`, `OLD_PASSWORD_FIELD`, `NEW_PASSWORD_FIELD`. `ADMIN_USERNAME` / `ADMIN_OLD_PASSWORD` / `ADMIN_NEW_PASSWORD` allow running outside NinjaOne.
- Tested: every path (normal change, re-run, neither password works, FileVault left on the old password, sysadminctl failure with dscl fallback, keychain on an unknown password) against stubbed macOS commands, with passwords containing spaces, `$` and quotes. Not yet run on a real Mac; pilot on one FileVault Mac before org-wide use.

## 2026-11-09

### Windows/OS/Security and Mac/Security - Detect Competing RMM: grade each finding, label Take Control correctly on Macs

A device flagged for N-able N-central had nothing installed. The only evidence was a leftover `C:\Program Files (x86)\N-able Technologies` folder, but the `competingRmm` field reported it the same as a running agent.

- **Each product is now graded, and the grade is written to the field.**
  - **Active:** a matching service or process is running.
  - **Installed:** nothing is running, but there's an uninstall entry or stopped service (Windows), or an app bundle or launchd job (Mac).
  - **Leftover:** only files, folders or pkg receipts remain. macOS keeps receipts after an app is deleted.
  - Field format: `N-able N-central [Leftover], TeamViewer [Active]`. Previously it was a plain product list, and anything short of a running process counted as `Installed`.
- **`-FailOnDetect` / `--fail-on-detect` now ignore leftovers.** Exit 2 only when a competing RMM is Active or Installed.
- **Mac: N-able Take Control was reported as the N-central agent.** Its app is named "MSP Anywhere Agent N-central", which matched the N-able RMM keywords. The catalog has a new optional fifth column, `Exclude`. The N-able RMM entry now excludes Take Control names (`msp anywhere`, `take control`, `beanywhere`, `basup`), and Take Control now matches `msp anywhere`. Windows already kept the two apart.
- Tested: the Windows matching loop against stubbed evidence reproducing the flagged device (N-central and Take Control graded Leftover, GoTo Opener Installed); the Mac matching helpers against the app and launchd names seen on N-able Macs. Not yet run on a real device.

## 2026-10-30

### Microsoft 365/Security and Compliance - Configure Email Threat Protection (new script, not yet run against a real tenant)

Onboarding tool for customer spam, phishing and malware filtering. It works with Exchange Online Protection alone or with Defender for Office 365 (Business Premium includes Plan 1), detected from the cmdlets the tenant offers (`-DefenderLicense` overrides). **By default it only audits and changes nothing.** The audit lists every change `-Apply` would make, with the exact command.

- **Baseline:** the Standard or Strict (`-Level`) values from Microsoft Learn's [Recommendations for Microsoft 365 security settings](https://learn.microsoft.com/en-us/defender-office-365/recommended-settings-for-eop-and-office365) (updated 2026-08-10). Secondary sources: the CISA SCuBA Exchange Online and Security Suite baselines (March 2026) and CIS Microsoft 365 Foundations v6.0.1. Every finding names its source and links to it in the HTML report. The CIS v7.0.0 text (May 2026) was not available to check against.
- **Never loosens a setting.** A value already stricter than the target passes and is not changed: a lower bulk threshold, Quarantine where Standard says Junk, or a more aggressive phishing threshold. The comparison is by type (higher is stricter, lower is stricter, action strength, or quarantine-policy equivalents), not by exact match.
- **What -Apply changes:**
  - The default anti-spam, anti-malware, anti-phishing, outbound spam and connection filter policies. Custom policies are reported, and changed only with `-IncludeCustomPolicies`. Microsoft-managed preset policies are never touched.
  - With Defender, a "Baseline Safe Links" policy at the lowest priority for all accepted domains. Built-in protection's Safe Links does not rewrite URLs, allows click-through and skips internal mail.
  - With Defender: Safe Attachments for SharePoint/OneDrive/Teams, Teams ZAP, and impersonation protection for `-ProtectedUsers` / `-ProtectedDomains` (existing entries kept).
  - The Outlook external sender tag.
  - DKIM: enabled where the CNAMEs are published. Otherwise keys are created and the CNAMEs to publish are printed.
  - `Enable-OrganizationCustomization` in dehydrated tenants.
  - `-EnablePresetPolicy` turns on an existing Standard/Strict preset for all accepted domains.
- **Why default policies and not presets:** Microsoft says the Standard/Strict preset policies can only be created by turning them on once in the Defender portal, and their impersonation lists are portal-only. So the script applies the same values to the default policies, which works in every tenant. It reports preset state and order of precedence for each area. Default policies that a preset fully covers are marked "not reached" and are not compared.
- **Reported, never removed:** allowed sender domains and senders in anti-spam policies, the connection filter IP allow list, SCL -1 mail flow rules (High when they match on sender domain only, which can be spoofed), Safe Links/Attachments skip headers, rules copying mail outside the organization, and Tenant Allow/Block List allows. Entries that duplicate the phishing simulation override (Advanced delivery) are flagged as redundant. Our own Phinsec/Defendify scripts create several of these on purpose.
- **Forwarding:** automatic external forwarding is set Off (CISA MS.EXO.1.1v2) unless a mailbox forwards externally. Those mailboxes are listed and the change is held back unless `-ForceForwardingOff` is given. A custom outbound policy that allows forwarding is treated as a deliberate exception.
- **Mail routing and authentication (DNS, Windows only):** classifies MX per domain (Microsoft, including the new `mx.microsoft` format, a recognized third-party filter such as AppRiver, Proofpoint or Mimecast, or none). It flags a missing Enhanced Filtering for Connectors when a filter sits in front, and leftover partner connectors when it does not. SPF is checked for count, `-all`, the Microsoft include, and DNS lookups including nested includes. DMARC is checked for policy, pct and rua, plus the onmicrosoft.com domain. Domains no mailbox uses as a primary address get parked-domain advice instead of DKIM.
- **Output:** console summary by area, `Findings.csv`, `Changes.csv`, `Report.html`, and a JSON snapshot of every policy before any change, for documentation and rollback. Runs against your own tenant or customers via GDAP (`-DelegatedOrganization`, one or more).
- Tested in PowerShell 7 and 5.1 against stubbed Exchange Online and DNS:
  - A messy Defender tenant: dehydrated, allow lists, SCL -1 rules, external forward, AppRiver MX without Enhanced Filtering, mixed SPF/DKIM/DMARC, a stricter custom policy, and one failing change.
  - A clean EOP-only tenant with the Standard preset covering everyone.
  - Standard and Strict, with and without `-IncludeCustomPolicies` and `-EnablePresetPolicy`.
- **Still to confirm against a real tenant:** Defender detection by cmdlet availability, preset rule scoping as the portal stores it, `RecommendedPolicyType` values, and the Report Submission and Tenant Allow/Block List property names.
- Found while testing: the home-tenant run did nothing at all, because assigning `@($null)` from an `if` unrolls to `$null` and the tenant loop ran zero times. Fixed.

### Windows/OS/Security and Mac/Security - Detect Competing RMM (new scripts)

Finds other MSPs' management agents and remote access tools on a device, because a NinjaOne agent cannot be installed by more than one MSP and a leftover agent is the usual reason an onboarding fails or a device is still managed by someone else. Read-only; changes nothing.

- **Catalog of about 40 RMM platforms and 30 remote access tools**, built from vendor knowledge and the [LOLRMM](https://lolrmm.io) catalog (358 entries). RMM: ConnectWise Automate and RMM (Continuum), Datto RMM, Kaseya VSA, N-able N-central and RMM, Atera, Syncro, SuperOps, Pulseway, Level, Action1, ManageEngine, Tactical RMM, Addigy (Mac), KACE, Itarian and others. Remote access: ScreenConnect, AnyDesk, TeamViewer, Splashtop, LogMeIn/GoTo, RustDesk, Zoho Assist, BeyondTrust, Take Control, MeshCentral, SimpleHelp, VNC, NoMachine and others.
- **Two tiers.** `RMM` is a conflict to resolve; `Remote access` is a review item, since a client's own TeamViewer is often legitimate. Each product is `Active` (service or process running) or `Installed` (files, uninstall entry or stopped service only). The result goes to the NinjaOne field `competingRmm` as a plain comma separated list of product names, or `None detected`; the Active/Installed state and the RMM/Remote split are in the console output only.
- **Evidence.** Windows: uninstall keys (both views and loaded user hives), services, processes, install paths, and per-user folders under every profile for portable installs. Mac: app bundles, launchd jobs for the system and every user, pkg receipts, processes and install folders.
- **NinjaOne itself is informational**, because the script normally runs from it. `-PreOnboarding` / `--pre-onboarding` (env `PRE_ONBOARDING`) treats a NinjaOne agent as another MSP's, for scanning a device that is not under your instance yet.
- **`-Ignore` / `--ignore` (env `IGNORE_PRODUCTS`)** skips tools the company uses itself. `-FailOnDetect` / `--fail-on-detect` exits 2 when a competing RMM is found, for use as a NinjaOne condition.
- Tested on Windows 11 under PowerShell 7 and 5.1 against a real machine plus planted fake agent folders; the Mac script against a fake filesystem with stubbed `ps` and `pkgutil`. **Not yet run on a real Mac, and the Mac launchd labels and install folders for several vendors are matched on keywords rather than confirmed paths.** Validate against lab installs of the products that matter most.
- Found while testing: a `^Senso` pattern matched Windows' own `SensorService`, which would have reported Senso.cloud on every machine. Tightened to the product's real names.

## 2026-11-23

### Mac/Security - Get Secure Token Users (new script)

Prints the short name of every local user that holds a Secure Token, one per line, with nothing else on stdout (notes go to stderr), so `token_user=$(./"Get Secure Token Users.sh")` works. It replaces the `dscl ... | sysadminctl -secureTokenStatus` one-liner, whose output names the account's full name ("System Administrator") instead of its short name and lists the DISABLED accounts too. Checks admin group members plus every UID 500+ account, skipping root and `_` service accounts. Exits 1 when no user has a token.

- **One NinjaOne field, `secureTokenUsers`** (Text; override with `SECURE_TOKEN_FIELD`, or set it empty to skip). Each account is tagged `token` and/or `unlock`, e.g. `rtt_admin (token, unlock); bob (unlock)`. `unlock` means the account is an APFS cryptographic user (`diskutil apfs listUsers /`), i.e. its password can unlock the FileVault disk, whether or not it holds a token. The field is still published when no account has a token. Volume ownership is deliberately not reported: it cannot be read reliably from the command line.
- Tested with stubbed `dscl`/`sysadminctl`/`diskutil`/`ninjarmm-cli` only (no Mac available), covering a token holder plus an unlock-only account, no token holder, and variable capture. **Still to confirm on a real Mac**, notably the `diskutil apfs listUsers /` output format.

## 2026-10-29

### Misc - Audit Password Strength (new script)

Offline password audit (Python 3, standard library only, no network calls). Input is a hidden interactive prompt, piped lines, a plain list (one per line), or a CSV/TSV with the password column picked by `--column` (name or index; auto-detected when the header looks like "password").

- **Standards, current as of October 2026:** NIST SP 800-63B-4 (password-only >= 15, with MFA >= 8, whole password not on a blocklist of common/breached/dictionary/context words; NFC normalized, code points counted); CIS Password Policy Guide (14 / 8); PCI DSS v4.0.1 8.3.6 (>= 12, letters and digits); OWASP ASVS 5.0 V6.2 L2 (>= 8, common/context/breached). Legacy Windows complexity is reported for information only, since NIST and ASVS now prohibit composition rules. A "BEST" column adds no weakness findings and >= 65 estimated bits on top of NIST password-only.
- **Strength estimate:** pattern-aware like zxcvbn (dictionary words, leetspeak, keyboard walks, sequences, repeats, years and dates), with a rating and an estimated offline crack time on a fast hash.
- **Findings:** exact blocklist hits, common words with trivial changes (`P@ssw0rd123!`, `Summer2026!`), context words (from `--user-column` and `--context`), all-pattern passwords, and passwords reused within the list.
- **Blocklists:** a small built-in list is always used. `--wordlist` streams any size of plaintext list, and `--hibp` reads an offline HIBP Pwned Passwords SHA-1 download (single sorted file via binary search, or the split prefix directory).
- Passwords and matched fragments are masked unless `--show-passwords` is given. `--output` writes CSV or JSON. Exit code 0 when all pass `--standard` (default `nist`), 2 when any fail, 1 on error.
- Tested against sample lists, CSVs, piped input, both HIBP layouts and the error paths. The interactive prompt was not run here because there was no terminal to test it in.

## 2026-10-20

### Windows/Applications - Uninstall OneDrive (fixes from the first NinjaOne dry runs)

- **Entra ID users' `Microsoft.OneDriveSync` package was never removed.** `Get-AppxPackage -User` rejects Entra ID SIDs (`S-1-12-1-*`) with "No valid SID could be determined", so on a cloud-only device the per-user package query failed outright. The package is now found by listing it for all users and filtering `PackageUserInformation` on the SID (confirmed elevated that the SID filter matches the right user). Entra ID users' packages are then removed by a new all-users removal (`Remove-AppxPackage -AllUsers`) in the machine-wide step, which also catches packages left by deleted profiles. Like the rest of that step, it is held back when a profile is skipped for Known Folder Move.
- **With a per-machine install, a user with no OneDrive account was reported as "OneDrive not installed"** even though the removal then ran for them. Each profile now reports `per-machine install`, plus `no OneDrive account signed in` when there is none, and the Windows sign-in state is worded as such.
- **Known Folder Move check widened for per-machine installs.** It previously applied only to users with a OneDrive account configured. A per-machine install can run for any profile, so the check now covers every profile on such a machine.

## 2026-10-19

### Microsoft 365/Security and Compliance - Audit ConnectWise SkyKick IOCs (new script, not yet run against a real tenant)

Read-only audit for the ConnectWise Cloud Backup (formerly SkyKick) vendor credential compromise in the [Huntress advisory](https://www.huntress.com/blog/vendor-credential-enables-unauthorized-access). It runs against one tenant, a list of tenants, or every GDAP customer (`-AllCustomers`), and **changes nothing**: it requests read scopes only, and its one POST is the read-only `directoryObjects/getByIds`.

- **Checks:** the seven published ConnectWise app IDs, plus any other service principal owned by the vendor tenant `3f9cd7a0-...` or named SkyKick/ConnectWise (older tenants show "SkyKick Cloud Manager"); directory roles those apps hold (active, and PIM-eligible where P2 allows), and every other service principal holding a privileged role; secrets and certificates added to **any** app registration or enterprise app since `-Since` (default 2026-10-13), with 2028 expiry flagged to match the actor; role, credential and consent events in the Entra audit log performed by an app, from an IOC IP or with an IOC user agent; service principal sign-ins to the ConnectWise apps and any sign-in from the IOC IPs; Conditional Access exclusions for the apps.
- **Every finding says where to go:** a portal path, a deep link opened in the right tenant (`portal.azure.com/#@<tenant>/...` so GDAP works), and the action to take. App findings say to **disable, not delete**, per Huntress. Results go to the console, `Findings.csv` and `Report.html`.
- **Correlation:** a new credential that the audit log shows was added by an app is raised to Critical. Service principal-level secrets are not shown in the portal, so those findings give the Graph Explorer query and the removal command instead (the script does not run it).
- **No Entra ID P1/P2:** sign-in logs cannot be read through Graph, so this is reported as a manual check instead of failing. Each check runs on its own, so a missing permission or license only skips that check.
- Tested in PowerShell 7.4 and 5.1 against a stubbed Graph covering a compromised tenant (self-assigned Global Administrator, secrets added by an app, actor-IP sign-ins, a password-spray user, a CA exclusion), a tenant without P1, and a tenant that refuses sign-in. **Still to confirm against a real tenant:** the beta service principal sign-in filter and the portal deep-link formats.
- **Fixed after the first real-tenant run:** Graph rejects `$filter` on `appOwnerOrganizationId` (`Request_UnsupportedQuery`), which failed the vendor-app check and left the later checks without the ConnectWise app list. Apps are now listed once and matched locally on app ID, owner tenant or name (which also catches names that only *contain* SkyKick/ConnectWise). Long queries now show a live page counter, since the sign-in check looked hung. The default `-MaxSignInPages` is now 10, down from 40. Findings are saved to the CSV after each tenant.
- **Third-party app inventory added.** Since the full enterprise app list is already fetched, every non-Microsoft app is now listed in `Apps.csv` and its own section of the HTML report, separate from the IOC findings so they stay readable. For each app it shows publisher (verified or not), enabled state, application permissions, admin-consented delegated scopes, user consent count and last sign-in. It flags high-risk permissions (including ones users granted themselves, the consent-phishing pattern), apps unused for 90+ days and unverified publishers. Permissions come from one `appRoleAssignedTo` call per resource API (Graph, Exchange Online, SharePoint, legacy Azure AD Graph, EOP) plus one `oauth2PermissionGrants` call, not one call per app. Last sign-in needs Entra ID P1 and shows as unknown without it. Apps owned by Microsoft's two first-party tenants are excluded, so a few Microsoft apps published from other tenants may still appear.
- **First full real-tenant run (P1 tenant, 561 enterprise apps) completed.** It produced two false-positive Highs: "Update service principal" events by Microsoft's own SharePoint Online service on its SPFx helper apps. Fixed: "Update service principal/application" now counts as a credential change only when its modified properties include `KeyDescription`, `KeyCredentials`, `PasswordCredentials` or `FederatedIdentityCredentials`. Actions by Microsoft first-party service principals, whose audit entries carry no appId, are skipped unless they used an IOC user agent. Vendor app permission findings now list only the high-risk permissions, because a 102-permission line flooded the console. Delegated permissions use the same API labels as application permissions.
- **Expected apps.** Phin Security (phishing simulation: allowlisting and message injection) and NinjaOne SaaS Backup are now recognized as legitimate. They're matched on their publisher tenant ID, which is the same in every customer. NinjaOne's per-tenant "Backup Application XXXX" apps must match **both** the name pattern and a NinjaOne URL, so a look-alike name alone does not count. An expected app's privileged role drops to Info only if it's a role that vendor needs (Exchange Administrator for Phin); any other role is still flagged. In the inventory, expected apps lose the high-risk and unverified-publisher highlighting but keep "Unused 90+ days", and stale ones get their own short console list. Credential, audit-log and sign-in findings are never suppressed, because Huntress saw the actor add secrets to a trusted vendor's app.
- **IOC checklist and verdict per tenant.** In a real run the result of the attacker-IP sign-in search was easy to miss: it was a single Info line, or on a tenant without Entra ID P1 a Review line among many. Each tenant now ends with a checklist that has one row per indicator: actor-IP sign-ins, ConnectWise app sign-ins, app-made role and credential changes, new secrets, roles held by ConnectWise apps, enabled ConnectWise apps and CA exclusions. Each row gets a status of **Found**, **Clear**, **Action needed**, **Review**, **Not checked** (with the licensing reason), **Partial** (logs older than the tenant's 7- or 30-day retention) or **Failed**. An overall verdict sits on top that never reads as clear when checks are missing. The checklist is printed last for each tenant, heads each tenant's section of the HTML, is saved to `Checklist.csv`, and the run ends with a one-line verdict per tenant. Tenants that cannot be signed in to are shown as NOT AUDITED. The no-P1 finding now includes Microsoft's own error text.
- Found while testing: on PowerShell 5.1 a single matching finding has no `.Count`, so the checklist read one Critical as zero. Fixed by wrapping each lookup in `@()`.

### Mac/Applications - Uninstall OneDrive (new script, not yet run on a real Mac)

The macOS counterpart of the Windows script above, for the same client. **Tested in a Mac-shaped Linux sandbox with the macOS commands stubbed (33 checks), not yet on real hardware - first lab run is via NinjaOne.**

- Stops every process running from `/Applications/OneDrive.app` (matched on executable path, so extensions and the updater are included and nothing else is), unloads and removes the OneDrive launch daemons and agents (only booting out ones that are actually loaded), deletes the app, forgets its pkg receipts, and removes per-user caches, logs and support files.
- **Blocks a reinstalled standalone OneDrive from syncing** with Microsoft's documented machine-wide plist, `/Library/Preferences/com.microsoft.OneDrive.plist`: `DisablePersonalSync`, an `AllowTenantList` whose only entry is a tenant that cannot exist, and `KFMBlockOptIn`. Written through `defaults export`/`import` so cfprefsd stays coherent and other keys in the domain are kept. Any existing allow or block list is replaced, since a real tenant left in an allow list would keep syncing.
- **User files are never deleted.** `~/Library/CloudStorage/OneDrive-*` is the user's synced data on a Mac, not a cache - the most widely used community uninstaller deletes it. Every delete here goes through an allowlist of OneDrive program locations that refuses CloudStorage, containers and anything else.
- **Containers, Group Containers and the Keychain are deliberately left alone.** Sonoma and Sequoia protect them with an "access data from other apps" prompt that a root script can trigger in front of the signed-in user, and nothing in them runs once the app is gone.
- **Folder Backup is all-or-nothing on a Mac.** The app is shared by every account, so it cannot be removed for some users and kept for others: if any user has Desktop or Documents moved into OneDrive, nothing is changed and the script exits 1. `--include-folder-backup-users` overrides.
- Office for Mac installs without the `com.microsoft.office InstallOneDrive = false` profile are reported, since that key only works through MDM.

**Still to confirm on a real Mac:**
1. That Folder Backup is detectable as `~/Desktop`/`~/Documents` symlinks into OneDrive. Microsoft does not document the mechanism, and the data-safety check depends on it.
2. That the RMM agent can delete the app under App Management.
3. That `ps -o comm=` reports full executable paths.
4. That the standalone app honors the `/Library/Preferences` plist for the block keys.

### Windows/Applications - Uninstall OneDrive (new script)

Removes the OneDrive sync app from every profile on a machine and keeps it from coming back, for a client that wants OneDrive gone fleet-wide. Runs as SYSTEM from NinjaOne with no prompts, no Explorer restart and no reboot.

- **Every reinstall route is covered.** Per-user installs (removed directly from SYSTEM, whether or not the user is signed in, with offline hives loaded as needed), per-machine `/allusers` installs, the `OneDriveSetup /thfirstsetup` Run value in the Default user hive that installs OneDrive for every new profile (present on the test machine), self-update and reporting tasks (including an orphaned one for a profile that no longer exists), and the `Microsoft.OneDriveSync` package. The policy `DisableFileSyncNGSC = 1` ("Prevent the usage of OneDrive for file storage") is what makes the removal stick: if a feature update or an Office install or repair puts OneDrive back, it does not run.
- **OneDrive's own uninstaller is not used for per-user installs.** Run as SYSTEM it only uninstalls for SYSTEM. The first version ran it as each signed-in user through a one-shot scheduled task, and in testing it showed the user a prompt and waited on it. The script now removes what that uninstaller would have unregistered by itself: the COM classes and protocol handlers in the user's hive that point into the program folder (72 on the test machine), plus the overlay icon handlers, navigation pane entries and sync roots.
- **User files are never deleted.** Only OneDrive's program folders are removed. The delete routine refuses any other path, and refuses a tree that contains a junction or symlink, because `Remove-Item -Recurse` on 5.1 can follow one. Verified: the test user's OneDrive folder held 5,938 items before and after.
- **Known Folder Move users are skipped by default.** Removing OneDrive from a user whose Desktop and Documents are redirected into it would leave those folders showing only the files that were stored locally. Such profiles are reported, the policy and per-machine removal are held back on that machine, and the script exits 1. `-IncludeKnownFolderMoveUsers` overrides this. Detection reads shell folder paths unexpanded and expands them against the user's own profile, not SYSTEM's.
- **Locked files go at the next natural restart.** Explorer can keep the shell extension DLL loaded, so those files are queued with `MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)`. This has to be called through a C# wrapper: from PowerShell, `$null` reaches a .NET string parameter as `""`, and `MoveFileEx` then fails with `ERROR_PATH_NOT_FOUND`. That silently queued nothing in the first test run.
- A Microsoft 365 Apps install that does not exclude OneDrive is reported, not changed. The fix belongs in the Office Deployment Tool config (`<ExcludeApp ID="OneDrive" />`).
- `-DryRun` surveys and reports without changing anything, for finding Known Folder Move users across the fleet first. All three switches are available as NinjaOne checkbox variables.
- Tested on Windows 11 (26300) against a real signed-in per-user install, twice: once against the original install and once after a silent reinstall from the Windows-shipped `OneDriveSetup.exe`. A third run confirmed the script is safe to repeat: it only queued the files left locked by the first run and exited 0.

## 2026-08-25

### RMM - Reinstall NinjaRMM Agent (architecture change, v3.0.0)

Closed the known limitation recorded earlier today: the removal ran inline in the NinjaOne script host, which is the process the agent teardown can kill, so a kill partway through `Uninstall-NinjaMSI` left the cleanup unfinished and the install task then installed over a half-cleaned machine. **Nothing destructive now runs in the process NinjaOne launched.**

**Two phases.** The script re-invokes a copy of itself under a `-Phase` switch rather than carrying a duplicated helper in a here-string - the 2.x helper had already drifted from its parent once (its agent-detection pattern), and one copy of each function is the fix for that class of bug.

- `PREPARE` (NinjaOne-side, non-destructive): validate the URL and token, preflight, survey the incumbent and **record its product codes**, download and validate the MSI, copy the script and config to the state directory, register the transfer task, start it, exit.
- `TRANSFER` (the task, as SYSTEM, outside the agent's process tree): remove the incumbent within a budget, install, verify the service actually appears, and unregister the task only on verified success.

**One task, not two - and the reasoning matters more than the choice.** Two independently retrying tasks can interleave, and a removal retry firing after a successful install would delete the *brand-new* agent, because name-based cleanup cannot tell two NinjaRMMAgent instances apart. Running both phases in one process makes the ordering structural instead of something flags have to coordinate. The one advantage two tasks would have had - the install still proceeding while removal hangs - is kept by other means: the removal phase carries a deadline (`-MaxRemovalMinutes`, default 20) checked at each cleanup stage, and `msiexec /x` is now bounded rather than waited on indefinitely.

**What makes retrying safe.** `PREPARE` records the incumbent's MSI product codes in `transfer.json`. The transfer phase matches on those codes, not on the name, so it can distinguish the agent it is supposed to remove from one it just installed. Removal is skipped entirely once the recorded incumbent is gone, and never runs at all after an install has been attempted - the flag for that is written *before* `msiexec /i`, because the dangerous window is precisely the one where msiexec succeeded but the process died before it could verify. If the config is missing or unreadable the transfer refuses to run rather than guessing, since without the product codes removal cannot be done safely.

- Verified with a 13-case end-to-end matrix against a sandboxed copy (only the two destructive functions and the Scheduled Task cmdlets stubbed; all of the real phase logic, config handling and flag logic runs). Includes the case that matters most - *new agent registered, old one gone, both flags set* - which correctly installs and does not remove. Also verified: retry with the old agent still present does remove again; a removal that **throws** and a removal that **exhausts its budget** both still reach the install; a failed install exits 1 and leaves the task registered; a completed transfer unregisters and does nothing.
- Verified the removal decision separately as a pure function across all 10 combinations of (incumbent present, codes recorded, removal done, install attempted), and the product-code matching across 8 registry shapes including a non-agent Ninja product and an entry with an unparseable code.
- Verified the chain for real: `PREPARE` staged the script and config, then the staged copy was run exactly as the task runs it (`-Phase Transfer`, same command line) and completed through to unregistering itself.
- Verified the registered task's settings are the ones that matter: `battery=False stopOnBattery=False startWhenAvailable=True`, two triggers, SYSTEM at highest run level, and an execution limit sized to the removal budget plus 30 minutes.

**Found while testing: `Start-Process -PassThru` without `-Wait` never populates `ExitCode`.** The first attempt at bounding the uninstall used `Start-Process -PassThru` plus `WaitForExit($ms)`; on 5.1 that returns `True` for a process that has clearly exited and hands back an empty `ExitCode`, even after `Refresh()`. That would have silently discarded the msiexec result - including `1605`, which means the product was already gone. Rewritten to use `System.Diagnostics.Process` directly, which is the only way to get both a timeout and a real exit code. Confirmed against exits 0, 1605 and 3010, against a process that outlasts its bound, and with a quoted-path argument line matching the real `/L*V` argument.

**Token support (opt-in; per-organization URLs remain the default).** A generic installer plus `-InstallerToken` now works, passed to msiexec as `TOKENID`, or as `CLIENTUID` plus `HOST` when `-HostURL` names a FedRAMP instance. Tokens may also arrive as the Ninja script variables `token` or `installerToken`. Validation is deliberately looser than upstream's, which hard-fails when the URL has no GUID path segment: that heuristic cannot be trusted for every per-organization URL NinjaOne generates, and failing closed on it would break the primary path. So only the genuinely contradictory combinations are fatal - a malformed token, or a FedRAMP host with no ClientUID - while a suspicious URL shape is a warning. Verified across 7 combinations. The token is redacted from the msiexec line in the log.

**Other changes:**

- The state directory is now ACLed to SYSTEM and Administrators with inheritance disabled, because `transfer.json` can hold an installer token and `ProgramData` is world-readable by default. Verified: the resulting DACL is exactly those two principals, `AreAccessRulesProtected` is true, and a non-elevated read is denied.
- Separate logs per phase (`transfer.log`, `transfer-task.log`) so the two runs are not interleaved in one file.
- The task now starts immediately as well as carrying its triggers, so the transfer begins in seconds rather than after a fixed delay. `-InstallDelayMinutes` (default lowered 5 -> 2) now only governs the fallback trigger.
- `-MaxRemovalWaitMinutes` renamed to `-MaxRemovalMinutes`, keeping the old name as a parameter alias so 2.x invocations still bind.
- The 2.x task name `NinjaRMM-NewAgentInstall` is unregistered during `PREPARE`, so a machine caught part-way through a 2.x transfer cannot end up with two tasks racing.
- URL, token and host values are trimmed of whitespace and stray quotes, which is how they routinely arrive from a pasted Ninja script variable.
- `PREPARE` aborts if `$PSCommandPath` is empty, since the task would otherwise have nothing to run.

**Also fixed in the Ninja Remote cleanup (both phases of this work):** the per-user profile sweep matched only `S-1-5-21-*`, so on an Entra-joined (cloud-only) device it matched zero real profiles. See the entry above.

### RMM - Reinstall NinjaRMM Agent (v2.0.1)

Reviewed our script line-by-line against NinjaOne's current official removal script (`NinjaOneAgentRemoval.ps1`, from *Custom Script: NinjaOne Agent Removal (Microsoft Windows)*, updated 5 months ago) and the parent *Agent Removal Guide*. Two changes came out of it, plus several confirmations that our existing choices were right.

- **Ninja Remote per-user cleanup missed every Entra ID account.** Both NinjaOne's script and ours enumerated user profiles with `Where-Object { $_.SID -like 'S-1-5-21-*' }`. That pattern covers local and on-premises AD accounts, but Microsoft Entra ID accounts on an Entra-joined (cloud-only) device get SIDs of the form `S-1-12-1-*` - so on a cloud-only fleet the sweep matched **zero** real profiles and left every user's Ninja Remote `Run` entry and `Software\NinjaRMM LLC` key in place. Widened to match both families, and the profile count is now logged so a zero is visible instead of silent. Verified against a synthetic profile set: 3 real profiles matched (1 on-prem/local + 2 Entra), and all four service accounts (`S-1-5-18/19/20`, `S-1-5-80-*`) still excluded.
- **Moved the orphaned-installer-key report from last to first.** The check for Windows Installer product keys with no `ProductName` - NinjaOne's one documented cause of a subsequent install refusing to proceed - now runs during the survey, before anything is modified, rather than as the final action before exit. In NinjaOne's script it is the last line in the file, which makes it the line least likely to ever run: tearing down the agent can kill the script's own process tree partway through, taking the most actionable output in the script with it. The result is unchanged either way, since every key the script deletes has a `ProductName` by definition. It now also appears under `-DryRun`, where surveying a machine without touching it is the entire point. Verified read-only against the live registry: 69 keys scanned, the single `ProductName`-less key was exactly the known Windows common component that the hardcoded exclusion covers - no false positive - and the function emits nothing to the success pipeline.

**Confirmed against the vendor's own documentation** (recorded because these were previously inferred, and two of them are places where NinjaOne's script contradicts NinjaOne's guide):

- The guide states the console-delete path - deleting the device or organization from the NinjaOne interface, which triggers a silent uninstall that works even with Uninstall Prevention active - is "the recommended method of uninstallation," and that the manual and script routes are for "cases where the agent has not checked in or the installation is corrupt." This is already documented in the script's `.NOTES` as the option to ask the incumbent MSP for.
- The guide requires that "the NinjaRMMAgent service is running on the device" *before* `-disableUninstallPrevention` is called. NinjaOne's own script does not check this; ours starts the service first.
- The guide warns "there may be multiple folders for the NinjaOne install directory found in Program Files (x86). Remove all relevant folders," and names the layout `<OrganizationName-Version>`. NinjaOne's script resolves exactly one install location. Ours discovers every directory containing `NinjaRMMAgent.exe`, which is also why matching folder *names* against `Ninja` was the wrong approach.
- The guide calls out `Unblock-File` and mark-of-the-web as a reason a downloaded script fails to run; our downloader already unblocks the MSI after a successful transfer.

**Read the actual origin document** - *Reinstall or Migrate NinjaOne Agent* by Mark Giordano (Product Manager, NinjaOne) in the Dojo's Community Scripting section, which is what this repo's script descends from. It settles a question that was answered incorrectly yesterday.

- **The premise that upstream dropped the scheduled task was correct.** Yesterday's entry called it "inverted"; that conclusion was drawn from NinjaOne's removal-only KB script instead of from the origin post, which had not been read. The post's own changelog reads: *"Updated - Post updated for Windows to include tokenization for mass migration. Also removed reliance on scheduled task. Removal will start within a minute of script completion, followed immediately by the reinstall"* (script header dated `12/30/2025`). Both scheduled-task versions still exist further down the comment thread, and they are recognisably the ancestor of the version in this repo.
- **Why it was dropped - and it was not because a better mechanism was found.** Three separate commenters reported the exact symptom that started this work: *"I'm having an issue with the re-install process kicking off, Its working on some systems and not on others"*, *"same here, reinstall is not kicking off"*, *"same here the reinstall is not kicking off."* Asked directly for the fix, the author replied *"I do not, as this is not something I've come across during testing"* and suggested checking execution policy. Nobody in the thread diagnosed it, and the task was removed in the next revision.
- **The undiagnosed cause is almost certainly the one found here independently.** Both upstream task versions register with `New-ScheduledTask -Action $action -Trigger $trigger` and **no `-Settings` argument at all**, so the task inherits the Task Scheduler defaults. Confirmed on this machine: `DisallowStartIfOnBatteries = True`, `StopIfGoingOnBatteries = True`, `StartWhenAvailable = False`. A desktop installs; a laptop on battery never does, and a trigger missed because the device was asleep is skipped permanently rather than run late - which is precisely "working on some systems and not on others." (Read from `New-ScheduledTaskSettingsSet` with no parameters; registering a throwaway task to read back the service-applied values needed elevation this shell did not have.) Our task sets all three explicitly, so **the task approach is kept**: it is the only variant that survives a reboot and retries, and the reported failure was a settings bug, not a flaw in the mechanism.
- **What upstream does instead is still worth knowing.** It writes the removal-plus-install code to `%windir%\temp\NinjaOneAgentReinstall.ps1`, launches it with a detached `Start-Process powershell.exe` (no `-Wait`), logs the child PID, and then `exit 0`s immediately; the child opens with `Start-Sleep 30`. The parent is therefore already gone before the agent teardown, so there is no live process tree left to kill - which is how it gets removal starting inside a minute instead of five. It buys that speed by giving up every retry: if the child is killed, crashes, or the device reboots during the window, nothing ever tries again.
- **Known limitation this exposes in our script, not yet fixed.** Our *install* is protected by the task, but our *removal* still runs inline in the NinjaOne script host - the process the agent teardown can kill. If that happens partway through `Uninstall-NinjaMSI`, everything after it (service and process cleanup, directories, the registry sweep, Ninja Remote, the per-user hives) is skipped, and the install task then takes its "agent gone, no completion signal" branch and installs over a partially-cleaned machine. Upstream's current design does not have this exposure; ours does. The fix is to move the removal into the same out-of-process context as the install - the NinjaOne-side script would preflight, download, validate, write the helper, register the task, launch it detached, and exit - which combines upstream's immediacy with the task's reboot survival and retry. **Closed the same day in 3.0.0** - see the entry above.

**Other corroborations from the origin document:**

- A commenter reported the script failing on several devices until *"I had to write a fixed folder instead of a dynamic one for the temp."* Upstream uses `$env:temp` / `$env:windir\temp`; ours already uses a fixed `C:\ProgramData\RTT\NinjaAgentTransfer\`.
- Upstream's downloader is `New-FileDownload`: a bare `(New-Object System.Net.WebClient).DownloadFile()` whose only validation is `Test-Path` on the destination - it returns `$true` for a truncated file, an HTML block page, or a zero-byte stub. That is the line that prompted this whole review, and it confirms the validation ladder was the right place to spend effort.
- Upstream sets TLS by **assignment**, `[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]'Tls12,Tls13'`, which throws on frameworks where the `Tls13` member does not exist and discards whatever was already enabled. Ours raises the existing set additively with numeric literals.
- Upstream supports the **generic installer plus a token** (`TOKENID=`, or `CLIENTUID=` and `HOST=` for FedRAMP), read from a script variable or an `installerToken` custom field, so one automation can migrate many organizations without generating a per-org URL. Ours requires a per-organization installer URL. Worth considering if a future transfer covers enough organizations to make per-org URLs the bottleneck.

**Additional defects found in the vendor script and absent from ours** (no action needed, listed for the next reviewer):

- `$ErrorActionPreference = "SilentlyContinue"` set globally near the top, so a run in which nothing at all was removed logs identically to a clean one. Ours is `Stop` until removal begins, then `Continue`.
- `msiexec /x ... /quiet` with no `/norestart` and no captured exit code, so a package that requests a restart reboots the endpoint unannounced. Ours passes `/norestart` and logs and range-checks the exit code.
- `if (!([System.Environment]::Is64BitOperatingSystem))` selects the registry view from **OS** bitness where **process** bitness is what matters; in a 32-bit host on 64-bit Windows `HKLM:\SOFTWARE\WOW6432Node\...` redirects to `WOW6432Node\WOW6432Node\...` and matches nothing. Ours reads both views explicitly via `OpenBaseKey`.
- `Get-WMIObject` for the service-path fallback does not exist in PowerShell 6+.
- The only `Exit` in the file is the `-Verb RunAs` elevation relaunch, which cannot prompt non-interactively and whose child output is not captured - so under an RMM the parent would exit reporting success with nothing done. There is no exit code and no verification that removal succeeded.
- `Remove-Item $NRPrintDriverPath -Force` without `-Recurse` prompts on a non-empty directory, which is an error under a non-interactive host.
- The public copy of the article on `ninjaone.com/docs` renders the script with **every backslash stripped** (`HKLM:SOFTWAREWOW6432Node...`, `.Replace('/', '')`). The article says to paste the on-page script; combined with the global `SilentlyContinue`, the pasted version resolves nothing and fails quietly. The `.ps1` attachment behind the portal login is intact - diffing it against the public page showed the two are identical apart from the missing backslashes and trailing whitespace.

## 2026-08-24

### RMM - Reinstall NinjaRMM Agent (major hardening, v2.0.0)

Investigated why the transfer succeeded on some endpoints but left others with **no agent at all**. Root-caused several distinct failure modes - each verified empirically on a real machine rather than assumed - and rewrote the script around them.

**Why the install silently never happened (the reported symptom):**

- **The scheduled task never fired on laptops.** `New-ScheduledTaskSettingsSet` defaults to `DisallowStartIfOnBatteries = True` and `StopIfGoingOnBatteries = True`, and the task inherited both - so a laptop on battery simply skipped the install. `StartWhenAvailable` also defaults to `False`, so a trigger missed because the device was off, asleep, or rebooting at the appointed minute was skipped permanently rather than run late. Now sets `-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable`, adds an `AtStartup` trigger to cover a reboot during removal, and adds a 15-minute repetition across a 4-hour window so a transient failure self-heals. Verified by registering the task and reading the settings back.
- **The fixed 5-minute delay could race the cleanup.** Cleanup can exceed five minutes (30s + 10s sleeps, 2s per service, a hive load per user profile). If the task fired mid-cleanup, the *name-based* cleanup would delete the **brand-new** agent's service, directory, and registry keys - it had no way to tell the two instances apart. The install task now waits for an explicit `removal.done` signal, proceeds early once the incumbent agent has actually gone (covering the case where the parent script is killed by the agent teardown), and installs anyway on timeout rather than leaving the device bare. The delay is no longer load-bearing.
- **Nothing verified that the install worked.** The script exited `0` immediately after registering the task, so NinjaOne reported success unconditionally - and with the old agent already gone, nothing could report back. The install task now polls for the `NinjaRMMAgent` service, retries on failure, and only unregisters itself once the agent is confirmed present.

**Removal bugs that left a half-removed agent, which then blocks a fresh install:**

- **`$UninstallString.Split('X')[1]` was case-sensitive.** `/X{GUID}` worked, but a lowercase `/x{GUID}` yielded a 1-element array so `[1]` was `$null` - skipping the MSI uninstall entirely while still running the destructive file/service/registry cleanup, leaving the MSI product registration intact. That is the worst possible state to install over. Replaced with a GUID regex, verified against upper-case, lower-case, and path-containing-`X` forms.
- **Only the first of multiple agent registrations was uninstalled.** A real endpoint carried **two** `NinjaRMMAgent` uninstall entries with different product codes; `(...).UninstallString` returned an array and member enumeration silently kept only the first. A stray Windows Installer product record is NinjaOne's one documented cause of a reinstall refusing to proceed. All agent registrations are now uninstalled individually.
- **The 32-bit code path could never match anything** - it built the uninstall path without a trailing `\*`, so `Get-ItemProperty` read the parent key's own values (verified: 0 matches, versus 37 with the wildcard).
- **A 32-bit PowerShell host cannot see the native registry view** through the PS provider at all, so a natively-registered agent was invisible. Both views are now read explicitly via `OpenBaseKey`. This matters because the NinjaOne agent is itself a 32-bit application, so a Ninja-launched script can plausibly run 32-bit.
- **`pnputil` silently no-opped in a 32-bit host** - `System32` is redirected to `SysWOW64`, where `pnputil.exe` does not exist, so Ninja Remote's display driver was never removed. Now resolved through `Sysnative` when running 32-bit on 64-bit Windows.
- **Driver removal was locale-dependent.** It parsed `pnputil` output by the English field labels `Published Name` / `Provider Name`, which are translated on non-English Windows. It now matches the driver block on the `.inf` filename and takes the published name positionally, splits on `':'` with a limit of 2 so values containing a colon survive, and deletes each match individually instead of passing an array to `pnputil`.
- **The install-folder sweep was both too broad and too narrow.** Matching directory names against `Ninja` would have deleted a `NinjaDesktop` folder belonging to a separate product, while missing agent folders named after the customer's org and site (the agent installs to a path built from those names). Folders are now identified by *containing* `NinjaRMMAgent.exe`, discovered via fixed-depth wildcards rather than `-Recurse` so it costs about 4 seconds instead of scanning all of Program Files at the moment the machine is between agents.
- Scoped the MSI uninstall and the Windows Installer registry cleanup to the **agent** rather than anything matching `Ninja`. Other Ninja-branded products (an observed endpoint had `NinjaRMM Desktop Companion x64` in the native view) are now reported and left alone - deleting another product's installer records while leaving it installed would strand it, unable to be serviced or uninstalled.

**Download hardening.** The reported "corrupt download" problem is real, but narrower than assumed: `Invoke-WebRequest -OutFile` does *not* mangle binaries (that bug was `Invoke-RestMethod`). What does happen is that Windows PowerShell 5.1 carries an unfixed bug ([PowerShell#17931](https://github.com/PowerShell/PowerShell/issues/17931)) where a mid-transfer connection loss leaves a **partial file on disk and returns exit code 0 with no exception** - so on 5.1 the absence of an error is not evidence of a complete download. Fixed in PS 7; 5.1 is security-fix-only and will not receive it.

- Added a four-transport fallback chain with deliberately complementary failure modes: `curl.exe` (absent on Server 2016 and older; ignores the Windows proxy, so the WinINET proxy is now read and passed via `-x`; best stall detection via `--speed-limit`/`--speed-time`) then `HttpWebRequest` streaming copy, Chocolatey-style (honours the WinINET proxy; inspects `Content-Type` before writing a byte) then BITS (works fine under SYSTEM - `LocalSystem` is always considered logged on - but its defaults of a 600-second retry interval and a **14-day** retry timeout make a transient error look like a hang, so `-RetryTimeout` is capped) then `Invoke-WebRequest -UseBasicParsing` as a last resort. `--retry-all-errors` is probed rather than assumed, since it needs curl 7.71+ and Windows 10 1803 shipped 7.55.
- **Replaced the validation entirely, after measuring the old checks against deliberately damaged MSIs.** Magic bytes are a false negative for *every* truncation (the OLE header sits at offset 0 and survives any tail loss), and `WindowsInstaller.OpenDatabase` opened both a 99.9%-truncated file and a byte-flipped one, because the MSI tables sit at the front of the compound file while the bulk CAB payload is at the end - a file that opens cleanly as a database can still fail during `msiexec` extraction. The new ladder is: size floor, then `Content-Length` agreement (the check that directly defeats the 5.1 bug), then the OLE header, then **compound-file sector alignment** (a self-contained truncation detector needing neither network nor signature: an MSI is always a whole number of sectors, and an arbitrary cut almost never is), then **Authenticode** (the only check that caught all five damage cases, and it works on per-organization installers because the vendor signs the finished file - something no fixed published hash could do). `HashMismatch` is fatal; `NotSigned` and `UnknownError` only warn, since a revocation-check failure on a restricted network is not evidence of damage. Confirmed the live installer is signed by `CN=NinjaOne LLC`.
- On an OLE-header mismatch the first 512 bytes are logged as text. Proxy and web-filter block pages are commonly served as HTML with HTTP 200 and almost always name the vendor, which turns an unactionable "install failed" into "allowlist this URL". Content types are blacklisted (`text/*`) rather than allowlisted, because the NinjaOne CDN serves the non-standard `binary/octet-stream`.
- TLS is now raised additively with numeric literals (`-bor 3072 -bor 768`). The previous `[Net.SecurityProtocolType]::Tls12` assignment throws outright on .NET 4.0, where the enum member does not exist, and - worse - *replaced* the whole set on modern machines, disabling TLS 1.3.
- Confirmed the installer is roughly 59 MB (not 5-15 MB) and that `app.ninjarmm.com` issues a **307 redirect to `resources.ninjarmm.com`**, so proxy and AV allowlists need both hostnames; a partial allowlist blocking only the second hop is a plausible block-page cause. `Accept-Ranges: bytes` is honoured, so resume works.

**A bug introduced during this rewrite, recorded because the failure mode is instructive.** `Write-Log` used `Write-Output`, which writes to the *success pipeline* - so calling it from inside a value-returning function prepended every log line to that return value. `Test-InstallerFile` was handing its caller `@('log line', ..., $false)`: a non-empty array, which PowerShell evaluates as `$true`. That turned `if (-not (Test-InstallerFile ...))` into a no-op and **silently disabled the entire validation gate**. Caught when a `-DryRun` against the live endpoint reported success in five seconds with no validation output at all. Switched to `Write-Host` (still captured by NinjaOne, but off the pipeline) and suppressed a stray `$null` emitted by a COM `Execute()` call. Every boolean-returning function is now asserted to return a single clean `Boolean`.

**Other robustness and diagnosability changes:**

- Dropped `#Requires -RunAsAdministrator`: it is a PowerShell 4.0 feature and causes a confusing *parse-time* failure on PowerShell 3.0. Replaced with a runtime elevation check plus an explicit PowerShell 3.0 minimum, so an unsupported host gets a clear message instead of a syntax error.
- The script now refuses to start if the `ScheduledTasks` module is unavailable, rather than removing the agent and only then discovering it has no way to install the replacement.
- `$ErrorActionPreference` is `Stop` through preflight, download, and task registration - nothing is destroyed yet, so failing fast is safe - and is relaxed to `Continue` only once removal begins and best-effort cleanup becomes correct.
- Durable logging to `C:\ProgramData\RTT\NinjaAgentTransfer\`, replacing `Start-Transcript` in `%windir%\Temp`. It survives the agent teardown and is deliberately not cleaned up on failure. Preflight now records the PowerShell version, OS, process bitness, and identity - the variables that determine which failure modes apply. The MSI and the install helper live there too, and the helper is written as a readable `.ps1` rather than an opaque `-EncodedCommand`.
- The install task re-checks the MSI immediately before running it, since AV can quarantine a file *after* the download reported success.
- Added `-DryRun`, to validate the URL and survey a machine without changing anything, plus `-InstallDelayMinutes`, `-MaxRemovalWaitMinutes`, and `-RetryWindowHours`.
- Kept the scheduled-task approach. NinjaOne's own GPO deployment tooling deploys via a scheduled task gated on service absence, and our git history shows the task was *added* here (`bf7a5cc`) and the inline install *removed* (`75baeec`) for the same reason. Also documented NinjaOne's preferred alternative in `.NOTES`: having the incumbent MSP delete the device from their console triggers a silent uninstall that works even with Uninstall Prevention ON. **Correction, 2026-08-25:** this entry originally claimed the premise that NinjaOne had moved away from scheduled tasks was "inverted." That was wrong - it was based on NinjaOne's removal-only KB script rather than on the actual origin document, which had not been read. The upstream community script this repo's version descends from did remove its scheduled task, on 2025-12-30. See the 2026-08-25 entry for the real history and why the task is still the right call here.
- Updated `RMM/README.md`, which still referenced the long-renamed `$RTTInstallerURL`.

## 2026-08-19

### HOWTO.md (new section - troubleshooting NinjaOne custom field writes)
- Added a "Troubleshooting NinjaOne Custom Field Writes" section after real-world testing showed a script finding the CLI and printing the right value but still not updating the field. That specific case turned out to be the stale `.app`-path bug fixed in `Get FileVault Status.sh`/`Get FileVault Key.sh` above, but the section documents the full set of causes so future cases can be diagnosed faster.
- Covers: running as root/SYSTEM being required (ninjarmm-cli/Ninja-Property-Set live in protected locations), field write permissions needing to be Read/Write for Automations, exact (case-sensitive) field name matching, read-only field types (Attachment, Device/Organization drop-downs), and the risk of scripts that suppress stderr from Ninja CLI calls hiding the real error.
- References NinjaOne's official CLI documentation.

### Windows/OS/Security - Get BitLocker Status (new script)
- Adds `Get BitLocker Status.ps1` to report the system drive's BitLocker encryption state and publish it to the `diskEncryptionStatus` Ninja custom field as `BitLocker <VolumeStatus>` (e.g. `BitLocker FullyEncrypted`, `BitLocker FullyDecrypted`), using `Get-BitLockerVolume`.
- Complements the existing `Get BitLocker Key.ps1`, which publishes the recovery key to a separate `diskEncryptionKey` field.
- Confirmed working via a live NinjaOne test run.
- Updated `Windows/README.md` script index.

### Mac/Security - Get FileVault Key (fix - wrong ninjarmm-cli path)
- Fixed `ninjarmm-cli` being invoked at `/Applications/NinjaRMMAgent.app/Contents/MacOS/ninjarmm-cli`, which does not exist on the Mac agent - confirmed failing in production (`No such file or directory`). Switched to the correct path (`/Applications/NinjaRMMAgent/programdata/ninjarmm-cli`) used by every other Mac script in the repo.
- The custom field write now skips quietly with a console warning if the CLI still can't be found, instead of the script erroring out.
- `ninja_set` now surfaces the actual `ninjarmm-cli` error on failure instead of swallowing stderr, so a bad field write is visible in the console output rather than looking identical to success.

### Mac/Security - Get FileVault Status (update - publish to Ninja custom field)
- `Get FileVault Status.sh` now publishes the FileVault status (e.g. `FileVault is On`) to the `diskEncryptionStatus` Ninja custom field via `ninjarmm-cli`, in addition to printing it to stdout as before.
- Uses the correct CLI path (`/Applications/NinjaRMMAgent/programdata/ninjarmm-cli`), matching every other Mac script in the repo, and warns instead of failing if the CLI isn't found.
- Warns when not running as root (writes require root/SYSTEM) and prints the CLI's actual error message on a failed write instead of failing silently.
- Confirmed working via a live NinjaOne "Run as System" test.
- Updated `Mac/README.md` script index.

## 2026-07-08

### Windows/OS/Maintenance - Check for WSUS Settings and remove (new script)
- Adds `Check for WSUS Settings and remove.ps1` to detect WSUS registry settings (`HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate`), identify whether they're managed via Group Policy, and optionally remove them via a new `-RemoveWSUSSettings` switch (Ninja checkbox `removeWsusSettings`).
- GPO detection checks both domain SYSVOL and the local Group Policy folders on every device (previously servers only checked SYSVOL), so a true Local Group Policy Object is correctly identified instead of being reported as an unattributed "orphaned" registry setting.
- GPO detection also scans Group Policy Preferences `Registry.xml` files, not just Administrative Templates `Registry.pol` - some GPOs (e.g. SBS-era "Update Services Common Settings" policies) push WSUS values via Preferences.
- Fixed a bug where a GPO deliberately pushing blank/nullified `WUServer`/`WUStatusServer` values (a common way to overwrite a stale tattooed address) caused GPO detection to be skipped entirely, since it was mistaken for "nothing configured."
- Adds `Get-AppliedGPOs` (via `gpresult`) to cross-check the source when it can't be traced back to a specific GPO from the Registry.pol/xml scan; only entries whose name matches WSUS/Update/Patch are written to the custom field to stay under NinjaOne's ~200 character field limit, with the full list logged to console.
- After a successful removal, restarts `wuauserv`/`UsoSvc` so the Windows Update Agent drops any endpoint it already had cached in memory - without this, a patch scan run immediately after removal could still fail trying to reach the now-deleted server even though the registry was already clean.
- The custom field reports the end result of the run (post-removal state), while the console output shows the full before/after detail; a `Script Version` line is printed first so it's easy to confirm which revision actually ran on a given endpoint.
- Updated `Windows/README.md` script index.

## 2026-07-06

### Windows/Applications - Install WireGuard (update - per-user access, config delivery, registry fix)
- Added `-TargetUser` parameter (and `targetUser` Ninja script variable) to grant WireGuard tunnel management to one specific user instead of every user on the machine. When set, existing `Authenticated Users`/`Users` group membership on Network Configuration Operators is removed first so access is actually restricted to that user.
- `wireguardConfig` is now read via `Ninja-Property-Get` in addition to the `$env:wireguardConfig` script-variable override, so the organization custom field works without a separate script-variable mapping in the automation.
- Tunnel config delivery switched from `wireguard.exe /installtunnel` to the file-drop method: writes to a temp file first (avoids WireGuard's FileSystemWatcher reacting to a 0-byte file mid-write), copies it into `Data\Configurations\wg0.conf`, then waits up to 15s for the WireGuard Manager service to detect, encrypt (`wg0.conf.dpapi`), and import it.
- Fixed `LimitedOperatorUI` registry key being written to `WOW6432Node` instead of the native 64-bit hive when the host process is 32-bit (common for RMM agents) - now uses the `Microsoft.Win32.RegistryKey` API with an explicit `Registry64` view, with a readback verification step.
- Added `Test-UserExists`/`Show-LocalUsersList` to validate `-TargetUser` up front and fail fast with the local user list printed for troubleshooting if the name doesn't resolve.
- Updated `.NOTES` and `.PARAMETER` comment-based help to document the new parameter, custom-field auto-read, and new config path.

### Windows/Applications - Uninstall ScreenConnect (new script)
- Added `Uninstall ScreenConnect.ps1` to silently remove all installed ScreenConnect (ConnectWise Control) Client instances via NinjaRMM, targeting PowerShell 5.1+ (no `wmic`, no PS7-only cmdlets).
- Handles multiple simultaneous instances (each ScreenConnect Client install has its own "thumbprint" in its display name, e.g. "ScreenConnect Client (8f53c95c9d2e1234)") by enumerating the Uninstall registry (native + WOW6432Node) and looping per instance.
- Per instance: stops the matching service and sets it to Disabled, kills any running ScreenConnect processes, extracts the MSI product code from the UninstallString via regex, then runs `msiexec /x {guid} /qn /norestart` - no dialogs and no reboot, since end users may be actively on the machine.
- Sweeps for and removes leftover services, install directories (Program Files, Program Files (x86), ProgramData), and registry entries the MSI uninstaller leaves behind, then re-verifies and exits 1 if anything is still present so failures surface in Ninja rather than silently reporting success.
- Updated `Windows/README.md` script index.

## 2026-06-05

### RMM - Reinstall NinjaRMM Agent (improvement - MSI installer validation)
- Added robust multi-step verification of the downloaded NinjaOne MSI installer before beginning uninstallation.
- Verifies file existence, minimum size (>= 1KB), OLE Compound Document signature (D0 CF 11 E0 A1 B1 1A E1), and structural integrity via the Windows Installer (WindowsInstaller.Installer) COM object's OpenDatabase method.
- Aborts execution and preserves the existing agent if the downloaded file is corrupt, empty, or an HTML error page.

---

## 2026-06-04

### RMM - Reinstall NinjaRMM Agent (improvement - download before uninstall + NJCliPSh cleanup)
- MSI is now downloaded at the top of the script, before the agent is touched. If the URL is unreachable or the download fails the script exits 1 immediately with no changes made to the machine. Previously a bad URL would orphan the device - agent removed, new agent never installed.
- `Register-InstallTask` simplified: removed the download logic from the task's embedded script. The task now just runs `msiexec /i <local path>` against the already-downloaded file, with no network dependency at fire time.
- Added cleanup of `$env:ProgramFiles\WindowsPowerShell\Modules\NJCliPSh` - the NinjaOne PowerShell module installed alongside the agent that was not previously removed.

### RMM - Reinstall NinjaRMM Agent (fix - PS5.1 service path fallback)
- Fixed install location fallback that used `Get-Service` and `BinaryPathName`; `BinaryPathName` is not a property of `ServiceController` in PowerShell 5.1/.NET Framework - it was added in PS7/.NET 5
- Replaced with `Get-CimInstance Win32_Service` and its `PathName` property, which works on PS3+ through PS7
- This fallback only fires when Ninja's main registry key is absent (partial/failed prior uninstall), but the path lookup was silently returning null in those cases

### RMM - Reinstall NinjaRMM Agent (refactor - install architecture)
- Removed the inline install path; the Scheduled Task is now the sole install path
- Previously the script tried to unregister the task and run `msiexec` directly if it survived the uninstall; this introduced a race condition - if cleanup took longer than 5 minutes the task could fire while the script was still running, resulting in a double install
- The task now handles the install in all cases; the script's job ends after cleanup
- Added self-unregistration to the task's script block so it removes itself from Task Scheduler after running
- Added a cancel/cleanup note to the `.NOTES` section explaining how to abort the install task before it fires

### RMM - Reinstall NinjaRMM Agent (fix - SYSTEM account URL access)
- Fixed 80070005 Access Denied when the scheduled task safety net tried to run `msiexec /i <URL>` as SYSTEM
- Root cause: the SYSTEM account uses WinHTTP, which does not inherit user-context proxy or authentication settings; passing a URL directly to msiexec as SYSTEM fails without a proxy configured for WinHTTP
- Fix: both the scheduled task action and the inline install path now download the MSI to `%windir%\Temp\NinjaAgentInstall.msi` via .NET `WebClient` (with TLS 1.2 forced) and then run `msiexec /i` against the local file path

---

## 2026-06-03

### RMM - Reinstall NinjaRMM Agent (fix - live test)
- Fixed crash in orphaned installer key check: inner `try/catch` with `-ErrorAction Stop` on `Get-ItemPropertyValue` was letting the terminating error escape to the outer handler in PowerShell 5.1; switched to `-ErrorAction SilentlyContinue` + null check and used `PSChildName` instead of `Name` for the GUID exclusion filter; wrapped the entire check in its own `try/catch` so any future failure here is a non-fatal warning
- Added Scheduled Task safety net: the Ninja scripting engine runs inside the Ninja process tree; when the MSI uninstaller removes the agent it terminates the script process before the install step can run; the script now registers a one-time SYSTEM-level Scheduled Task (fires T+5 min) before starting the uninstall; if the script survives it unregisters the task and runs `msiexec /i` directly for exit code checking; if killed the task fires as a fallback

### RMM - Reinstall NinjaRMM Agent (update)
- Rewrote to coding standards: added `#Requires -RunAsAdministrator`, comment-based help, `param()` block, `Write-Log` function with timestamps and severity levels, `try/catch` with explicit `exit 0`/`exit 1`, and `$ProgressPreference = 'SilentlyContinue'`
- Added `$RTTInstallerURL` configuration variable near the top of the script for direct execution without any additional setup - the partner MSP fills in the URL and deploys as-is
- Added Ninja script variable support: create a String variable named `installerUrl` in NinjaOne; its value is passed as `$env:installerUrl` and takes highest precedence
- Installer URL precedence: Ninja script variable > `-InstallerURL` parameter > `$RTTInstallerURL` hardcoded value
- Removed `Read-Host` prompt - script fails fast with exit 1 if no URL is available, which is correct for SYSTEM-level RMM execution
- Removed manual UAC re-launch block (replaced by `#Requires -RunAsAdministrator`)
- Removed global `$ErrorActionPreference = 'SilentlyContinue'`; scoped `-ErrorAction SilentlyContinue` to individual calls that are expected to fail on clean machines
- Moved `Remove-NRRegistryItems` function definition before first use
- Wrapped transcript in the main `try/catch` so it is always stopped on both success and failure paths
- Updated `RMM/README.md` script index

---

## 2026-05-22

### Windows - Configure Auto Logoff (fix)
- Fixed `autoLogoffInactiveUsers` checkbox not triggering task removal when unchecked
- Root cause: `Get-NinjaProperty` returns checkbox values as string `"0"`/`"1"`, not boolean. The removal condition only tested for `$false` and `"false"`, missing the `"0"` case
- Added `$v -eq '0'` to the removal condition

---

## 2026-05-20

### Windows - Configure Auto Logoff (new)
- Added `Configure Auto Logoff.ps1` to `Windows/OS/Security/`
- Registers a scheduled task (`RTT - Shared Device Auto Logoff`) using Windows Task Scheduler's built-in `IdleTrigger`; logs off the physical console session via `logoff console` after a configurable idle timeout
- Reads idle timeout from the `minutesToAutoLogoff` NinjaOne org-level integer custom field via `Get-NinjaProperty`; falls back to the `idleLogoffMinutes` script variable (legacy env var) and then the `-IdleMinutes` parameter default of 10
- Reads `autoLogoffInactiveUsers` NinjaOne device-level checkbox field; unchecked (`false`) forces task removal; null (never touched) is ignored so the org setting applies
- Setting `minutesToAutoLogoff` to 0 or passing `-IdleMinutes 0` removes the task
- Runs as SYSTEM; `cmd.exe` wrapper suppresses errors when no session is present so Task Scheduler does not report failure at the login screen
- `DisallowStartIfOnBatteries=false` and `StopIfGoingOnBatteries=false` ensure the task fires on laptops running on battery
- Idempotent: re-running updates the timeout by removing and re-registering the task
- Updated `Windows/README.md` script index

---

## 2026-05-15

### Windows - Install WireGuard (new)
- Added `Install WireGuard.ps1` to `Windows/Applications/`
- Installs WireGuard via winget (`WireGuard.WireGuard --scope machine`); falls back to downloading the latest architecture-appropriate MSI from https://download.wireguard.com/windows-client/ (parsed from the directory listing), with a secondary fallback to `wireguard-installer.exe`
- Sets `HKLM\Software\WireGuard\LimitedOperatorUI = 1` so members of "Network Configuration Operators" can manage tunnels without local admin rights
- Adds the built-in **Users** group itself (not its members) to "Network Configuration Operators" so all present and future users on the machine can manage WireGuard tunnels
- Optionally reads a WireGuard tunnel config from the `wireguardConfig` Ninja organization custom field (multi-line text, inherited at the device level), writes it to `C:\ProgramData\WireGuard\wg0.conf` with ACLs restricted to SYSTEM and Administrators, and registers it as a managed tunnel service via `wireguard /installtunnel`
- Updated `Windows/README.md` script index

---

## 2026-05-13

### Mac - Detect Antivirus (update - 524c7de)
- Added Avira detection (`/Applications/Avira Security.app`, `/Applications/Avira Antivirus Pro.app`, `/Library/Application Support/Avira`; processes: `Avira.ServiceHost`, `avira_daemon`, `AviraDaemon`)

### Windows - Detect Antivirus (update - dc3e918)
- Added five products to the service-based detection tier: Avira (`AntivirService`, `Avira.ServiceHost`), Comodo Internet Security (`cmdagent`, `CmdVirth`), Panda Dome (`PSANToManager`, `NanoServiceMain`), Emsisoft (`a2service`), 360 Total Security (`ZhuDongFangYu`)
- Updated `.NOTES` block to list the new products

### Windows - Detect Antivirus (fix - 14b3fe5)
- Fixed script producing no output (FAILURE) on Windows Server 2019 Standard
- Root cause: `Write-Log` used `Write-Error` for Error-level messages; with `$ErrorActionPreference = 'Stop'` set globally, calling `Write-Error` inside the outer `catch` block threw a second terminating exception that escaped unhandled, killing the script with zero output
- Fix: replaced `Write-Error` with `[Console]::Error.WriteLine` - writes to stderr without triggering PowerShell's error-action machinery

### Windows - Detect Antivirus (new)
- Added `Detect Antivirus.ps1` to `Windows/OS/Security/`
- Tier 1: queries `root\SecurityCenter2` WMI (Windows Security Center) on workstations; decodes the packed `productState` field to determine active vs. inactive registration; skips built-in Windows Defender entries
- Tier 2: service-based detection for 19 known AV/EDR products using `Get-Service`; runs on Windows Server (no WSC) and as a fallback on workstations when WSC returns no active products
- Tier 3: Windows Defender fallback via `Get-MpComputerStatus` (available on both client and server); reports real-time protection state, `AMRunningMode` (Normal/Passive/EDR Block Mode), and signature version/date; detects Passive mode as a signal that an unrecognised primary AV is present
- Writes the result to a NinjaOne custom device field (default `installedAntivirus`) via `Set-NinjaProperty`; field name overridable via `NINJA_FIELD_NAME` env var
- Updated `Windows/README.md` script index

### Mac - Detect Antivirus (new)
- Added `Detect Antivirus.sh` to `Mac/Security/`
- Scans for known third-party AV/EDR products (BitDefender, Sophos, CrowdStrike, SentinelOne, Microsoft Defender, Malwarebytes, ESET, Webroot, Norton/Symantec, McAfee, Trend Micro, Avast, AVG, Kaspersky, Huntress, Cortex XDR, Carbon Black, Cylance, Trellix, WithSecure) by combining application bundle / library path checks with a single `ps` snapshot to confirm the main daemon is running
- A product is flagged "Active" only when both install footprint and process are present; install-only matches are recorded but not reported as the active AV
- Falls back to Apple XProtect when no third-party AV is active, reporting XProtect data version and last-update date from `XProtect.meta.plist`, plus presence of XProtect Remediator
- Writes the result to a NinjaOne custom device field (default `installedAntivirus`, overridable via `NINJA_FIELD_NAME` env var) using `/Applications/NinjaRMMAgent/programdata/ninjarmm-cli`
- Requires root; logs a structured summary to stdout for Ninja activity capture
- Updated `Mac/README.md` script index

---

## 2026-05-08

### Windows - Enable and Start Service (new)
- Added `Enable and Start Service.ps1` to `Windows/OS/Maintenance/`
- For each named service: sets startup type to Automatic if Disabled, starts if stopped, restarts if already Running
- Accepts `Name` (comma-separated or array), `Attempts`, and `WaitTimeInSecs` parameters with matching NinjaRMM env var overrides
- Retry loop polls the service status after each start attempt and re-tries `Start-Service` up to the configured attempt count before reporting failure
- Supports both service `Name` and `DisplayName` for lookup
- Updated `Windows/README.md` script index

---

## 2026-04-24

### Google - Audit Google Groups (fixes and tree view)
- **Fixed Cloud Identity label parsing.** GAM emits one boolean column per label (`labels.cloudidentity.googleapis.com/groups.security`, `labels.cloudidentity.googleapis.com/groups.discussion_forum`) holding `True` when applied, not a single serialized `labels` column. The previous regex match returned `Unknown` for every group; now `Type` (`Security` / `Email` / `Both` / `Unknown`) is correctly assigned across the tenant
- **Pared `Summary.txt` down to statistics only.** Sections now cover group type counts, membership totals broken out by role and member type, and risk flag tallies. Per-group risk drill-downs and external-member listings moved into the new `GroupTree.txt`
- **Added `GroupTree.txt`.** A visual companion to `GroupMembers.csv`: every group rendered as a heading (`[S]` / `[E]` / `[B]` / `[?]` type tag, name, email, description), risk flags rendered inline (`!! NO OWNERS | PUBLIC POST`), then every member listed beneath sorted OWNER -> MANAGER -> MEMBER. External members marked with `*`, nested members annotated with `(nested via parent-group@domain)`. Mirrors the `FolderTree.txt` pattern from the Drive audit script
- Updated `Google/README.md` script index and CHANGELOG to reflect the four-output structure (`GroupMembers.csv`, `Groups.csv`, `GroupTree.txt`, `Summary.txt`)

### Google - Audit Google Groups (update)
- Reworked output focus from counts to specific names and addresses, per vCIO request for "Group Name, email and Members"
- `GroupMembers.csv` is now the primary export: columns are `GroupName`, `GroupEmail`, `GroupType`, `MemberName` (display name), `MemberEmail`, `Role`, `MemberType`, `Status`, `Internal`, `External`, `NestedVia`
  - `MemberName` populated by adding `name` to the `gam print group-members fields` list
  - `NestedVia` populated from GAM's `subGroupEmail` column when `-ExpandNestedGroups` is used, identifying the direct-member group through which a transitively included user comes
  - `GroupName` and `GroupType` denormalized onto every row so the CSV stands alone without requiring a join to `Groups.csv`
- `Groups.csv` now includes `OwnerEmails`, `ManagerEmails`, and `ExternalMemberEmails` columns with semicolon-delimited address lists alongside the existing count columns
- `Summary.txt` external-members section now drills down to list specific external member emails under each affected group (with display name, role, and NestedVia when applicable), not just group names
- Added `Add-ExternalMemberSection` helper that produces the detailed per-group/per-member breakdown in `Summary.txt`
- Updated `Add-RiskSection` to display group display name + email rather than just the email address
- Added `Google/README.md` Future Enhancements section documenting six ideas for later: external-domain frequency table, permission impact for security groups, diff/change detection, nesting depth report, mail-flow risk overlay, owner-less stale group cleanup

### Google - Audit Google Groups (new)
- Added `Audit Google Groups.ps1` for tenant-wide Google Workspace group security audits
- Reuses the workspace-selection, transcript logging, internal-domain-list, and `Invoke-GamStream` heartbeat patterns from `Audit Shared Drive Folder.ps1`
- Inventories every group in three GAM calls:
  - `gam print groups` for email, name, description, member counts
  - `gam print cigroups labels` to classify each group as **Security**, **Email** (discussion forum / distribution), or **Both** based on Cloud Identity labels (`cloudidentity.googleapis.com/groups.security` and `cloudidentity.googleapis.com/groups.discussion_forum`)
  - `gam print groups settings` for access-control fields (`whoCanJoin`, `whoCanPostMessage`, `whoCanViewMembership`, `allowExternalMembers`, `archiveOnly`, `messageModerationLevel`); skippable via `-SkipSettings`
  - `gam print group-members` (optionally `recursive` via `-ExpandNestedGroups`) for membership rows
- Computes per-group internal vs external member counts using the configured comma-separated internal domain list (alias domains supported)
- Emits eight risk flag columns: `Risk_NoOwners`, `Risk_HasExternalMembers`, `Risk_ExternalOwners`, `Risk_PublicJoin`, `Risk_PublicPost`, `Risk_ExternalsAllowed`, `Risk_SecurityWithExternal`, `Risk_HasNestedGroups`
- Outputs three files: `Groups.csv` (one row per group), `GroupMembers.csv` (one row per (group, member) with internal/external classification), and `Summary.txt` (human-readable risk highlights with up to 50 examples per category)
- Updated `Google/README.md` script index

---

## 2026-04-18

### Google - Audit Shared Drive Folder
- **Major reliability rework** for very large Drive trees that previously appeared to hang for hours
- Replaced the single buffered `gam print diskusage` + `gam print filelist` walks (which held the full result set in memory and produced no output until completion) with a streaming, checkpointed, per-subtree architecture:
  - **Step 1**: enumerate the audited folder's immediate children with one fast API call to build a work list
  - **Step 2**: walk each child subtree independently with `gam print filelist`, streaming each row to a per-subtree CSV in `_subtrees/` as it arrives; print a heartbeat every 30 seconds with rows-written and rows-per-minute
  - **Step 2.5**: merge per-subtree CSVs into the unified `FileDetails.csv`, deduplicating by file ID
  - **Step 2.6**: derive `FolderDetails.csv` locally in PowerShell from the file list (eliminates the second slow API walk that the prior version's diskusage step performed)
- Added `audit.state.json` checkpoint file written after every subtree completes; tracks per-subtree status (pending / in-progress / done / failed)
- Added `-Resume` and `-Restart` switches; when neither is supplied and a state file is detected, the script prompts interactively (Yes / No / Quit) so re-running against the same OutputDir never silently destroys data
- An interrupted run (Ctrl+C, reboot, network drop) leaves a `.partial` file behind so the partially-streamed subtree can be re-walked on resume without confusion
- Console output during long walks now shows per-subtree progress (`[5/120] FolderName`, ID, row count, heartbeat) instead of going silent for hours
- Verified Google Drive API limits: 12,000 queries/60s/user (no daily cap); GAM walks one folder per API call, so wall-clock time scales with folder count, not file count

---

## 2026-04-17

### Google - Audit Shared Drive Folder
- Added early detection for resource key-protected Google Drive folders (pre-September 2021 link-shared items)
- GAM7 does not send the `X-Goog-Drive-Resource-Keys` HTTP header required by the Drive API v3 for these folders, causing all API calls to return 404 Not Found
- When a resource key is detected, the script prompts for the folder owner's email, verifies access, and switches the impersonation target so the audit can proceed without re-running
- Clarified the user email prompt to indicate GAM will impersonate the supplied account
- Affects both folder ID (option 2) and Shared Drive ID (option 3) input paths

---

## 2026-04-13

### Repository — Design spec and engineering principles
- Added "Verify, never assume" and "Prefer platform APIs" to Engineering Principles in `.github/copilot-instructions.md`
- Added verified Graph Authentication section documenting interactive browser auth as the recommended flow for technician scripts, with source references to Microsoft Learn
- Corrected Required Modules table: `Microsoft.Graph` → `Microsoft.Graph.Authentication` (only module needed for REST calls via `Invoke-MgGraphRequest`)
- Added Version Control and Changelog section requiring per-script commits and changelog entries
- Updated Definition of Done to include per-script commits and changelog updates

### Microsoft 365 — Get Mailbox Usage (Reporting)
- **Rewrote to v3.0** — replaced per-user Graph SDK enumeration with four bulk report APIs (`getOffice365ActiveUserDetail`, `getMailboxUsageDetail`, `getOneDriveUsageAccountDetail`, `userRegistrationDetails`), reducing from thousands of API calls to four
- Now requires only `Microsoft.Graph.Authentication` (previously loaded all 38 `Microsoft.Graph` submodules, ~1.5 GB)
- Switched from device code auth to interactive browser auth
- Replaced `exit` with `throw` for fatal errors; removed dot-source guard
- Added `$ErrorActionPreference = 'Stop'` and proper `try/catch` structure

### Microsoft 365 — Get MFA Status Report (Security and Compliance)
- Replaced `Install-Module Microsoft.Graph` (all 38 submodules) with targeted installs of only `Microsoft.Graph.Authentication`, `Microsoft.Graph.Users`, and `Microsoft.Graph.Identity.SignIns`
- Switched from `-UseDeviceAuthentication` to interactive browser auth
- Replaced all `exit` calls with `throw`
- Removed redundant `if ($PSVersionTable...)` version check (already handled by `#Requires -Version 7`)
- Added comment-based help block (`.SYNOPSIS`, `.DESCRIPTION`, `.NOTES`)
- Added `$ErrorActionPreference = 'Stop'`

### Microsoft 365 — Get Immutable ID (Entra ID)
- Replaced `Install-Module Microsoft.Graph` (all 38 submodules) with `Install-Module Microsoft.Graph.Users` (only module needed)
- Switched from `-UseDeviceAuthentication` to interactive browser auth
- Replaced all `exit` calls with `throw`; removed trailing `exit 0`
- Updated help block to reflect corrected module and auth method

### Microsoft 365 — Get Message Trace (Exchange Online)
- Fixed module detection: replaced fragile `Get-InstalledModule` (throws if not installed) with `Get-Module -ListAvailable`
- Added `-Force -Scope CurrentUser -AllowClobber` to `Install-Module` for non-interactive install
- Removed `Set-ExecutionPolicy RemoteSigned` (unnecessary, fails without elevation)
- Removed redundant version check; replaced `exit` with `throw`
- Added comment-based help block

### Microsoft 365 — Get Mailbox Rules and Forwards (Exchange Online)
- Removed pinned `-RequiredVersion 1.0.1` on ExchangeOnlineManagement (years outdated)
- Fixed module detection: replaced fragile `Get-InstalledModule` with `Get-Module -ListAvailable`
- Removed `Set-ExecutionPolicy RemoteSigned`
- Removed redundant version check; replaced `exit` with `throw`
- Added comment-based help block

### Microsoft 365 — Import AppRiver Users (Exchange Online)
- Fixed module detection: replaced `Get-Module` (without `-ListAvailable`, only checks loaded modules) with `Get-Module -ListAvailable`
- Added `-Force -Scope CurrentUser -AllowClobber` to `Install-Module`
- Added `-ErrorAction Stop` to `Import-Module`
- Removed `Set-ExecutionPolicy RemoteSigned`
- Removed redundant version check and `exit`
- Added comment-based help block

### Microsoft 365 — Download Message Trace Reports (Exchange Online)
- Fixed module detection: replaced `Get-InstalledModule` with `Get-Module -ListAvailable`
- Removed `Set-ExecutionPolicy RemoteSigned`
- Replaced `exit` calls with `throw` and `return`
- Removed redundant version check
- Added comment-based help block

### Microsoft 365 — Fix Message Trace Encoding (Exchange Online)
- Replaced all `exit 1` calls with `throw`
- Removed redundant version check
- Added comment-based help block

### Microsoft 365 — Create Contacts from CSV (Exchange Online)
- Replaced `exit` calls with `throw`
- Removed redundant version check
- Added comment-based help block

### Microsoft 365 — Add Users to Distribution List (Exchange Online)
- Replaced `exit` calls with `throw`
- Removed redundant version check
- Added comment-based help block

### Microsoft 365 — Configure AppRiver Inbound Limit (Exchange Online)
- Replaced all `exit 1` calls with `throw`
- Removed redundant version check
- Added comment-based help block

### Microsoft 365 — Configure AppRiver Bypass Filtering (Exchange Online)
- Replaced `exit 1` with `throw`
- Removed redundant version check
- Added comment-based help block

### Microsoft 365 — Configure Phinsec Phishing Simulation (Security and Compliance)
- Replaced all `exit 1` calls with `throw`
- Removed redundant version check
- Added comment-based help block

### Microsoft 365 — Configure Defendify Phishing Simulation (Security and Compliance)
- Replaced `exit 1` with `throw`
- Fixed broken module version check: `Get-Module` (without `-ListAvailable`) always returned null; replaced with proper `Get-Module -ListAvailable` pattern
- Removed unnecessary `Find-Module` / `Update-Module` version comparison logic
- Added `-Scope CurrentUser -AllowClobber -ErrorAction Stop` to `Install-Module`
- Removed redundant version check
- Added comment-based help block

### Google — Initialize GAM
- Replaced all `exit 1` calls with `throw`; replaced `exit 0` with `return` or natural script end
- No other changes needed (already had proper help block and no M365 module concerns)

### Google — Audit Shared Drive Folder
- Replaced all `exit 1` calls with `throw`; replaced `exit 0` with natural script end
- No other changes needed (already had proper help block)

---

## [Unreleased] — 2026-03-31

### Repository restructure and documentation
- Renamed ~100 scripts to the `Action Product.ext` naming convention
- Renamed `Office 365/` folder to `Microsoft 365/`
- Reorganized `Windows/` into subfolders: `Applications/`, `CVE Mitigations/`, `OS/Maintenance/`, `OS/Migration/`, `OS/Networking/`, `OS/Reporting/`, `OS/Security/`, `OS/User Management/`
- Reorganized `Mac/` into subfolders: `Applications/`, `OS/`, `Security/`
- Reorganized `Linux/` into subfolders: `Agents/`, `Tools/`
- Reorganized `Microsoft 365/` into subfolders: `Entra ID/`, `Exchange Online/`, `Reporting/`, `Security and Compliance/`
- Removed duplicate and superseded scripts (7 files deleted)
- Replaced all EOL `MSOnline` and `AzureAD` cmdlets with `Microsoft.Graph` equivalents across M365 scripts
- Added `HOWTO.md` — guide for finding, downloading, and running scripts
- Added `SECURITY.md` — credential policy and responsible disclosure
- Added `CONTRIBUTING.md` — naming convention, script structure standards, no-secrets checklist, submission process
- Rewrote root `README.md`; added script index tables to all folder READMEs
- Updated `.github/copilot-instructions.md` with naming schema, folder structure, and README maintenance rules

---

## 2026-03-04

### Mac — Install Huntress Agent
- Synced `Install Huntress Agent.sh` from Huntress' GitHub repository (3/4/2026)
- Added reinstall support and network extension auto-install
- Retained NinjaOne RMM custom field support from prior version (`c70a2d7`, `607c817`)

---

## 2026-03

### Mac — Detect MDM Enrollment
- New script: detects MDM enrollment across Mosyle, NinjaOne MDM, Apple Business Essentials, and other platforms (`6fabff6`)
- Improved Apple Business Essentials detection logic (`ad8894e`)

### Windows — Get Windows License Info
- New script: reports Windows activation status and license key details (`a0fb1e6`)

### Windows — Set Windows License Key
- Switched from `.exe` to `.vbs` invocation for broader system compatibility (`5fe6373`)
- Initial version added (`598d8d5`)

### Datto — Uninstall Datto Endpoint Backup
- New script: silently uninstalls the Datto Endpoint Backup for PCs agent (`3c6991a`)

---

## 2026-02

### Microsoft 365 — Authentication overhaul (all scripts)
- Required PowerShell 7 across all M365 scripts with a clear error and download link if running on 5.1 (`b22b3ab`)
- Fixed auth: replaced `-Device` flag (PS7-only) with `-DisableWAM` for PowerShell 5.1 compatibility (`47210b5`)
- Fixed WAM window handle error: switched to device code flow across all M365 scripts (`c696690`)
- Fixed module install failure on machines with outdated `PowerShellGet` (`fc4bda5`)

### Microsoft 365 — Get MFA Status Report
- Retooled from EOL `MSOnline` cmdlets to `Microsoft.Graph`; significantly expanded output (`91854c0`)

### Microsoft 365 — Configure AppRiver Inbound Limit
- Added user prompt for additional IPs and automatic conversion to `/32` subnets (`ac554fe`)
- Fixed module install reliability (`fc4bda5`)

### Microsoft 365 — Download Message Trace Reports / Fix Message Trace Encoding
- Improved M365 output parsing and CSV encoding handling (`07b5961`)

---

## 2025 and earlier

### Microsoft 365 — Exchange Online
- Added `Add Users to Distribution List` script (`b649bfc`)
- Added `Create Contacts from CSV` script (`ac48afb`)
- Added `Get Message Trace` script (`f0402d7`)
- Added `Download Message Trace Reports` and `Fix Message Trace Encoding` scripts (`c0d2d54`, `d656706`)
- Updated `Get Mailbox Rules and Forwards` to include console output in addition to CSV (`292ffee`)
- Added `Get Mailbox Usage` script — iterated through multiple versions (`2dd713c`, `954fb2a`, `c7b1bd1`, `0516e3b`, `d8a2adc`)
- Added `Import AppRiver Users` script; converted from deprecated component to EXO (`bc31cda`)
- Added `Configure AppRiver Bypass Filtering` script (`2b69cc8`, `3de7cf4`)
- Added `Configure AppRiver Inbound Limit` script (`dc6d59d`)
- Added `Configure Defendify Phishing Simulation` script
- Added `Configure Phinsec Phishing Simulation` script — iterated through multiple versions (`1973ca6`, `46d03b0`, `66e4ab9`, `62ab64c`)
- Added `Get Immutable ID` script

### Windows — Applications
- Added `Repair Microsoft Defender` script (`9bca5bb`)
- Added `Install ConnectSecure Agent` script (`d1fb311`, `992ece4`)
- Added `Remove Unwanted UWP Apps` script — expanded UWP list to include preinstalled Office apps (`221e78f`)
- Added `Get Application Version` script; updated for NinjaOne custom field output (`3faa957`, `7a6d89d`)
- Added `Install AnyDesk` and `Uninstall AnyDesk` scripts (`8d6f7b3`)
- Added `Install Dropbox` and `Uninstall Dropbox` scripts (`7b93d1f`)
- Added `Install AnyConnect` script (`08b4cb7`)
- Added `Install Splashtop SOS` script (`7f1838d`)
- Added `Remove Dell OEM Software` script (`87e17b0`)
- Added `Uninstall Sophos Endpoint` script (`9da8337`)
- Added `Uninstall Webroot` script (`de45195`)

### Windows — OS
- Added `Enable BitLocker` script (`300c880`)
- Added `Get BitLocker Key` script; secured key from stdout (`726585f`, `e8e818c`)
- Added `Get Share Permissions` script (`fc1a8ec`)
- Added `Get Files by Type` script (`0138f68`)
- Added `Audit RMM Group Policies` script (`eea6efe`)
- Added `Promote User to Local Admin` script (`5109d19`, `c048319`)
- Added `Audit Local Admin Users` script — added NinjaOne output (`0a546bd`)
- Added `Disable Offline Files`, `Sync Time to NTP`, `Cleanup Old Windows Versions` scripts (`b3ce1aa`)
- Added `Cleanup Intune MSI Cache` script (`afdcf31`)
- Added `Schedule Check Disk`, disk management, and scan/repair scripts (`fd659cb`)
- Added `Cleanup Driver Cache` and `Cleanup Old Drivers` scripts (`17d5f84`)
- Added `Rebuild Windows Search Index` script
- Added `Rebuild WMI Repository` script

### Mac
- Added `Install BitDefender GravityZone` script (`00ec129`, `9bbd3fa`)
- Added `Install ConnectSecure Agent` script (`d1fb311`)
- Added `Create Admin User` script (`3bd155f`, `9c9a665`)
- Added `Create Desktop Shortcut` script (`ef3197e`)
- Added `Get FileVault Status` and `Get FileVault Key` scripts
- Added `Audit Admin Users` script (`381cb90`)

### Linux
- Added `Install ConnectSecure Agent` script — added agent/curl pre-checks (`0ef5ee2`, `9410a90`, `7f01f8b`)
- Added `Get GeoIP Location` script (`b8d950c`)
- Added `Ping IP Addresses` script (`b3ce1aa`)
- Added `Scan MX Records` script (`37d3c0b`)
- Added `Scan VPN Connections` script (`f8930dc`)
- Added `Download File List` script
- Expanded `Linux/README.md` command reference (`4dfa860` and others)

### RMM
- Added `Set Organization UDF from Hostname` script (`b3ce1aa`)
- Added `Reinstall NinjaRMM Agent` script

### Datto
- Added `SaaS Protection Bulk Seat Change` (Python) script — initial draft (`a1784ab`)

### IT Glue
- Added `Format Import Template` Python script (`895d0d0`)
- Added `Download IT Glue Export` script

### Misc
- Added `Generate Huntress Site Key` Python script — moved from `_Customer/` to `Misc/` (`e3d7a8d`, `7b2f545`, `b4f1691`)

### Repository maintenance
- Added `.github/copilot-instructions.md` with AI agent framework (`ebb3d5a`)
- Expanded `.gitignore` to cover common OS and IDE files (`fb694ba`, `b8e3c61`)

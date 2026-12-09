# Contributing to RTT Scripts

Thank you for contributing. This document covers everything you need to know before submitting a new script or modifying an existing one.

---

## Before You Start

Read [HOWTO.md](HOWTO.md) if you haven't already — it covers how scripts in this library are discovered and used by technicians, which will inform how you write and document your contribution.

---

## Naming Convention

All scripts follow the **`Action Product.ext`** pattern — a single approved verb followed by the thing being acted on, in Title Case.

**Format:** `<Verb> <Target or Product>.<ext>`

**Approved verbs:** Add, Audit, Cleanup, Configure, Create, Delete, Detect, Disable, Download, Enable, Enroll, Fix, Generate, Get, Import, Install, Migrate, Mitigate, PreStage, Promote, Rebuild, Remove, Repair, Run, Scan, Schedule, Set, Start, Sync, Uninstall

**Examples:**
```
Install ConnectSecure Agent.ps1      ✅
Get Mailbox Rules and Forwards.ps1   ✅
Cleanup Windows Update Cache.ps1     ✅
Mitigate CVE-2022-30190 Follina.ps1  ✅
```

**Anti-patterns:**
```
App - SomeApp Install.ps1            ❌  Category prefix
NinjaRMM_Removal_and_ReInstall.ps1   ❌  Underscores, multiple verbs
WS_SomeScript.ps1                    ❌  Customer initials prefix
```

Use official product casing (`BitLocker`, `FortiClient`, `NinjaRMM`) and uppercase acronyms (`SMB`, `CVE`, `UWP`).

---

## Required Script Structure

Every script must include the following, in order:

1. **Comment-based help block** with at minimum `.SYNOPSIS`, `.DESCRIPTION`, and `.EXAMPLE` (PowerShell) or equivalent header comment (Bash/Python)
2. **`param()` block** — even if empty, to support future parameterization
3. **Execution preferences** — `$ProgressPreference = "SilentlyContinue"` and similar for RMM scripts
4. **Runtime Administrator check** (if the script needs it) — never a `#Requires` statement; see [Backwards Compatibility](#backwards-compatibility-windows-powershell)
5. **NinjaOne environment variable overrides** — map `$env:VARNAME` to parameters where applicable
6. **Module/dependency checks** — detect and install before use; never let a missing import kill the script
7. **Main logic** wrapped in `try/catch`
8. **Explicit exit codes** — `exit 0` on success, `exit 1` (or non-zero) on failure

---

## Backwards Compatibility (Windows PowerShell)

Windows scripts must run on the **oldest Windows in the fleet with its default PowerShell**, without anyone upgrading PowerShell first. Today that is **Windows Server 2008 R2 with PowerShell 2.0** (.NET 3.5).

| OS | Default PowerShell |
|---|---|
| Windows Server 2008 R2 / Windows 7 | 2.0 |
| Windows Server 2012 / Windows 8 | 3.0 |
| Windows Server 2012 R2 / Windows 8.1 | 4.0 |
| Windows Server 2016+ / Windows 10/11 | 5.1 |

**Newer systems must keep working exactly as they would without the old-system support.** Use the modern method first and fall back only when it is missing. Check whether a command exists (`Get-Command X -ErrorAction SilentlyContinue`) rather than checking the PowerShell version.

Reference implementation: [Get IIS Version.ps1](Windows/OS/Reporting/Get%20IIS%20Version.ps1), confirmed from NinjaOne on Server 2008 R2, 2012 and newer.

### Never use `#Requires`

PowerShell 3.0 cannot parse `#Requires -RunAsAdministrator`, and PowerShell 2.0 treats **any one-line comment starting with `#requires`** as a real statement. In both cases the script never runs, and **NinjaOne still reports Success**. Don't write it anywhere in a `.ps1`, not even in a comment. Check for Administrator at runtime instead (SYSTEM passes):

```powershell
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    [Console]::Error.WriteLine('This script must run as Administrator or SYSTEM.')
    exit 1
}
```

### Not available in PowerShell 2.0 — use instead

| Avoid (or fall back from) | PowerShell 2.0 alternative |
|---|---|
| `Get-CimInstance` | `Get-WmiObject` |
| `[PSCustomObject]@{...}` | `New-Object PSObject -Property @{...}` |
| `[ordered]@{...}` | Build output in a fixed order, or `New-Object System.Collections.Specialized.OrderedDictionary` |
| `Get-Content -Raw` | `[IO.File]::ReadAllText($path)` |
| `ConvertTo-Json` / `ConvertFrom-Json` | Fall back to plain text output, or check `Get-Command` first |
| `Invoke-WebRequest` / `Invoke-RestMethod` | `New-Object Net.WebClient` |
| Module auto-loading | `Import-Module <Name>` explicitly (e.g. `ServerManager` for `Get-WindowsFeature`) |
| `Get-WindowsOptionalFeature` (Windows 8 / 2012+) | `dism.exe /English /Online /Get-FeatureInfo` |
| `[Environment]::Is64BitProcess` / `Is64BitOperatingSystem` (.NET 4) | `[IntPtr]::Size -eq 8`; 32-bit on 64-bit = `[IntPtr]::Size -eq 4` and `Test-Path "$env:windir\Sysnative"` |
| `[Microsoft.Win32.RegistryKey]::OpenBaseKey` / `RegistryView` (.NET 4) | `[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey()` with an explicit `Wow6432Node` path |
| `Ninja-Property-Set` | Fall back to `& "$env:ProgramData\NinjaRMMAgent\ninjarmm-cli.exe" set <field> <value>` |
| `-in` / `-notin`, `$PSItem`, `Where-Object Name -eq 'x'` (PS 3.0) | `-contains` / `-notcontains`, `$_`, `Where-Object { $_.Name -eq 'x' }` |
| `.ForEach()` / `.Where()` methods (PS 4.0) | `ForEach-Object` / `Where-Object` |
| `::new()`, `class`, `using`, ternary `? :`, `??`, `?.`, `&&` / `||` | `New-Object`, functions, `if/else` |

Don't use `PROCESSOR_ARCHITEW6432` to detect a 32-bit process: a 64-bit process can inherit it from a 32-bit parent.

### `$null` and empty collections

PowerShell 2.0 runs a `foreach` loop **once over `$null`**, and `.Count` on `$null` or a single object is `$null`, not 0 or 1. An empty result assigned straight from an `if` statement or a function call becomes `$null`.

- Wrap collections in `@()`: `$items = @(Get-WmiObject ...)`, `$list = @(if ($a) { ... } else { ... })`.
- Filter pipelines that may receive `$null`: `$xml.root.item | Where-Object { $_ } | ForEach-Object { ... }`.
- Return a possibly-empty array from a function with a leading comma: `return ,$array`.

### 32-bit PowerShell

Assume a script can run as 32-bit PowerShell on 64-bit Windows. Reach the real System32 through `"$env:windir\Sysnative"` when `[IntPtr]::Size -eq 4`, and read 64-bit registry keys explicitly.

### Testing

The PowerShell 2.0 engine is no longer included in Windows 11, so it can't be tested locally:

1. Run the script in 64-bit **and** 32-bit Windows PowerShell 5.1 (`%windir%\Sysnative\...` and `%windir%\SysWOW64\...`) and in PowerShell 7.
2. Run it from NinjaOne on a Server 2008 R2 or 2012 device before wide deployment. **Read the output, not just the result**: a script that fails to parse still shows Success.

---

## Backwards Compatibility (macOS shell scripts)

Mac scripts must run on **every macOS version still under management**, with only what Apple ships. Newer Macs must keep working exactly as they would otherwise: use the newer tool first and fall back only when it is missing.

Two things are the same on every macOS version, old or new:

- **`/bin/bash` is Bash 3.2** (Apple never upgraded it for licensing reasons). A newer Bash from Homebrew is not on managed Macs.
- **The command-line tools are BSD, not GNU.** `sed`, `grep`, `date`, `stat`, `find`, `xargs`, `cut` and friends take different flags than on Linux.

### Shebang

Use **`#!/bin/bash`** (or `#!/bin/zsh` for a Zsh script). Avoid `#!/usr/bin/env bash`: it runs whichever Bash comes first on `PATH`, so a test on a Mac with Homebrew Bash 5 can pass while the same script fails under NinjaOne on a client Mac.

### Not available in Bash 3.2 — use instead

| Avoid (Bash 4+) | Bash 3.2 alternative |
|---|---|
| `declare -A` (associative arrays) | Parallel indexed arrays, `case` lookups, or `key=value` lines searched with `grep` |
| `mapfile` / `readarray` | `while IFS= read -r line; do arr+=("$line"); done < <(command)` |
| `${var,,}` / `${var^^}` | `$(printf '%s' "$var" \| tr '[:upper:]' '[:lower:]')` |
| `&>>` / `\|&` | `>> file 2>&1` / `2>&1 \|` |
| `declare -n` (namerefs), `${arr[-1]}` (Bash 4.3) | `eval` with care, `${arr[${#arr[@]}-1]}` |
| `[[ -v var ]]` (Bash 4.2) | `[[ -n "${var+set}" ]]` |
| `$EPOCHSECONDS` (Bash 5), `printf '%(...)T'` (Bash 4.2) | `date +%s`, `date '+...'` |
| `**` globstar, `{1..10..2}` step, `;&` / `;;&` | `find`, `seq` or a `while` loop, separate `case` branches |
| `wait -n` (Bash 4.3), `coproc` | `wait <pid>`, background jobs with temp files |

**`set -u` and empty arrays:** before Bash 4.4, `"${arr[@]}"` on an empty array fails with "unbound variable". Use `${arr[@]+"${arr[@]}"}`, or check `${#arr[@]}` first.

### BSD tools — use portable forms

| GNU / Linux habit | macOS (all versions) |
|---|---|
| `sed -i 's/a/b/' file` | `sed -i '' 's/a/b/' file` (or write to a temp file and `mv`) |
| `sed 's/a\+/b/'` | `sed -E 's/a+/b/'` |
| `grep -P` | `grep -E` (no PCRE on macOS) |
| `date -d '...'` | `date -j -f '<format>' '<value>' '+<out>'` |
| `stat -c %s file` | `stat -f %z file` |
| `readlink -f` (macOS 12.3+), `realpath` (macOS 13+) | `cd "$(dirname "$f")" && pwd -P` |
| `base64 -d` (older macOS uses `-D`) | `base64 --decode` |
| `timeout 10 cmd` | Not shipped — background the command and `kill` it after a `sleep` |

### Don't depend on tools that only newer macOS ships

- **`jq`** ships only with macOS 15 Sequoia and later. Check `command -v jq` first and fall back to `osascript -l JavaScript` (`JSON.parse` in JavaScript for Automation), which works on every supported macOS. Pass the JSON in through a file or environment variable, not by pasting it into the script text.
- **`python3`** is not part of macOS. `/usr/bin/python3` is a stub that tries to install the Command Line Tools, which hangs or fails under NinjaOne. Python 2 was removed in macOS 12.3. Don't call either from a Mac script.
- **`plutil -extract <key> raw`** only works on macOS 12 Monterey and later. Use `/usr/libexec/PlistBuddy -c 'Print :<key>'` or `defaults read`, which work everywhere.
- For any other tool or flag, check with `command -v <tool>` (or test the flag) and fall back rather than assuming.

### Testing

1. Syntax-check with Bash 3.2 on a Mac: `/bin/bash -n "script.sh"`, then run it with `/bin/bash`. Don't test with a Homebrew Bash.
2. Without a Mac, the `bash:3.2` Docker image (`docker run --rm -v "$PWD:/s" bash:3.2 bash /s/script.sh`) catches Bash 4 syntax, but it has GNU-style BusyBox tools, not BSD, so it can't confirm `sed` / `date` / `stat` behavior.
3. Run it from NinjaOne on the oldest macOS device you manage before wide deployment, and **read the output, not just the result**.

---

## No-Secrets Checklist

Before submitting, verify:

- [ ] No passwords, API keys, or tokens in the script body or comments
- [ ] No hardcoded tenant IDs, customer names, or domain names
- [ ] No hardcoded UNC paths or IP addresses that are customer-specific
- [ ] No credentials embedded in connection strings or URLs
- [ ] All runtime values come from parameters or `$env:` variables

If any of these are present, remove them and parameterize before submitting. See [SECURITY.md](SECURITY.md) for the full policy.

---

## RMM Compatibility

Scripts deployed via NinjaOne run at **SYSTEM level** with no interactive session. They must:

- Never use `Read-Host` or any dialog that requires user input
- Suppress progress bars: `$ProgressPreference = "SilentlyContinue"`
- Support configuration via `$env:VARIABLE_NAME` (NinjaOne script variables / custom fields)
- Exit with `exit 0` / `exit 1` so Ninja can report success or failure
- Run on every Windows version in the fleet, back to Server 2008 R2 / PowerShell 2.0 — see [Backwards Compatibility (Windows)](#backwards-compatibility-windows-powershell)
- On Macs, run under `/bin/bash` 3.2 with BSD tools on every managed macOS version — see [Backwards Compatibility (macOS)](#backwards-compatibility-macos-shell-scripts)

---

## Microsoft 365 Scripts

- Use **`ExchangeOnlineManagement` v3+** and **`Microsoft.Graph`** only
- Never use `MSOnline`, `AzureAD`, `Connect-MsolService`, `Connect-AzureAD` — these modules are end of life
- If modifying an existing script that uses EOL cmdlets, replace them before submitting

Common replacements:

| EOL | Current |
|---|---|
| `Get-MsolUser` | `Get-MgUser` |
| `Set-MsolUser` | `Update-MgUser` |
| `Get-AzureADUser` | `Get-MgUser` |
| `Set-MsolUserLicense` | `Set-MgUserLicense` |

---

## Where to Put Your Script

Use the folder structure below. If your script doesn't fit neatly, ask before creating a new folder.

| Folder | What belongs here |
|---|---|
| `Windows/Applications/` | Install, uninstall, configure, or repair a Windows application |
| `Windows/CVE Mitigations/` | Vulnerability detection or mitigation |
| `Windows/OS/Maintenance/` | DISM, disk cleanup, index rebuild, hotfixes, licensing |
| `Windows/OS/Migration/` | Entra ID prestage, Intune enrollment, profile migration |
| `Windows/OS/Networking/` | Drive mapping, WakeOnLAN, NTP sync, offline files |
| `Windows/OS/Reporting/` | Inventory, audit, and diagnostic reporting |
| `Windows/OS/Security/` | BitLocker, UAC, SMB settings, credential caching, admin audits |
| `Windows/OS/User Management/` | Profile cleanup, user creation, admin promotion, passwords |
| `Mac/Applications/` | macOS agent or application install/uninstall |
| `Mac/OS/` | macOS configuration and user management |
| `Mac/Security/` | macOS security tooling and CVE detection |
| `Linux/Agents/` | Linux agent installs |
| `Linux/Tools/` | Linux diagnostic and utility scripts |
| `Microsoft 365/Exchange Online/` | Mailbox, rules, contacts, distribution lists |
| `Microsoft 365/Entra ID/` | Entra ID / Azure AD identity management |
| `Microsoft 365/Reporting/` | M365 usage and compliance reporting |
| `Microsoft 365/Security and Compliance/` | Phishing simulation, MFA reporting |
| `RMM/` | NinjaOne agent management and configuration |
| `Datto/` | Datto SaaS Protection and Endpoint Backup tooling |
| `IT Glue/` | IT Glue export and import utilities |
| `Misc/` | Standalone utilities that don't belong to a specific platform |

---

## Submitting

1. Add your script to the appropriate folder.
2. Confirm the filename follows the `Action Product.ext` convention.
3. Complete the no-secrets checklist above.
4. **Update the folder `README.md` script index.** This is required — not optional. Add a row for any new script, remove the row for any deleted script, and update the name and description for any renamed script. The index must match the actual files in the folder at all times.
5. Add an entry to [CHANGELOG.md](CHANGELOG.md) under `[Unreleased]` describing what was added, changed, or removed.
6. Open a pull request with a brief description of what the script does and why it was needed.

Questions? Reach out in the team Slack or open a draft PR to discuss before you finalize.

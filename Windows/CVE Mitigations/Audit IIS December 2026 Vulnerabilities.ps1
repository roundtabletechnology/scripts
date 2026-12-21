<#
.SYNOPSIS
    One audit of an IIS server for the December 2026 IIS vulnerabilities: is it
    patched, and is there any sign it was compromised. NemesIIS (CVE-2026-142748),
    CVE-2026-105519 and IISBleed (CVE-2026-145705).

.DESCRIPTION
    HOW TO RUN IT: Microsoft Defender blocks this script
    ----------------------------------------------------
    Defender scans PowerShell scripts as they load (AMSI) and blocks this one
    as HackTool:PowerShell/ApexToolkit.A, threat ID 2147749462. The error is
    "This script contains malicious content and has been blocked by your
    antivirus software". It is a false positive: the script is read-only and
    contains the NemesIIS payload strings it searches for. The whole script is
    blocked, including the patch audit, and nothing in it runs. (In testing, a
    copy with the payload strings and the compromise checks removed was still
    blocked, so the detection is not only on those strings.)

    Until Microsoft fixes the detection, allow that one threat ID for the run
    and set it back to Quarantine straight after. Do NOT turn off real-time
    protection or Defender: the server may be compromised, and everything
    else Defender blocks must stay blocked while you investigate.

    In an elevated PowerShell on the server, from the folder with the script:

      0. Check the threat-ID override list. Set-MpPreference in steps 1 and
         3 REPLACES this whole list, so continue only if it is empty or
         holds only 2147749462:
           Get-MpPreference | Select-Object ThreatIDDefaultAction_Ids, ThreatIDDefaultAction_Actions
         If other IDs are listed, someone set them on purpose: stop, and add
         the allow in the Defender management console instead.

      1. Allow this one detection:
           Set-MpPreference -ThreatIDDefaultAction_Ids 2147749462 -ThreatIDDefaultAction_Actions Allow

      2. Run the script. -ExecutionPolicy Bypass applies to this one
         PowerShell process only; the server's execution policy is not
         changed:
           powershell.exe -ExecutionPolicy Bypass -File ".\Audit IIS December 2026 Vulnerabilities.ps1"

      3. Set the detection back to Quarantine, even if the run failed:
           Set-MpPreference -ThreatIDDefaultAction_Ids 2147749462 -ThreatIDDefaultAction_Actions Quarantine

      4. Confirm it, in the same elevated session (a non-elevated session
         can show the list as empty when it is not). Actions must show 2
         (Quarantine), not 6 (Allow):
           Get-MpPreference | Select-Object ThreatIDDefaultAction_Ids, ThreatIDDefaultAction_Actions

    Notes:
      - Why not Remove-MpPreference: on a Windows 11 test machine,
        Remove-MpPreference -ThreatIDDefaultAction_Ids failed with error 0x57
        given the ID alone, and with the action as well it printed no error
        but left the allow in place. Setting the action to Quarantine is the
        restore that worked. The Quarantine override stays afterwards, which
        is how Defender treats a hacking tool anyway.
      - Keep the window between steps 1 and 3 short. While the allow is in
        place, anything else Defender classes as ApexToolkit.A is not blocked
        on that server.
      - Still blocked after step 1? Microsoft may have changed the threat ID.
        Find the current one, then use it in steps 1, 3 and 4:
           Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending |
               Select-Object -First 3 ThreatID, InitialDetectionTime, Resources
      - If Defender is managed by Intune or Defender for Endpoint, local
        Set-MpPreference changes may be ignored or overwritten. Add the
        allow in the management console instead, and remove it there after.
      - Skip steps 0, 1, 3 and 4 when Defender is not the active antivirus: on
        Server 2008 R2 / 2012 / 2012 R2 without Defender for Endpoint, or
        with Defender in passive mode under another product. Another
        antivirus may flag the script too.
      - NinjaOne already runs scripts with the execution policy bypassed, so
        there step 2 is just the script. Steps 1 and 3 must be separate
        runs before and after it. This script cannot do them itself,
        because Defender blocks it before any of it runs.

    WHAT IT CHECKS
    --------------
    NemesIIS is an unauthenticated remote code execution flaw in IIS with classic
    ASP.NET on .NET Framework (patched 2026-12-08, CISA KEV 2026-12-09). A crafted
    request path injects VB.NET into a built-in default.aspx under
    C:\Windows\WinSxS\*aspnet_webadmin*, which ASP.NET then compiles and runs.
    CVE-2026-105519 is an IIS access-restriction bypass fixed by an out-of-band
    update. IISBleed (CVE-2026-145705) is an HTTP.sys HTTP/2 over-read that can
    leak the ASP.NET machineKey from memory.

    The script is READ-ONLY: it changes nothing on the server, so it does not
    disturb evidence. Each part can be turned off (see NOTES).

      1. IIS             Role / feature, W3SVC, version and IIS Express, in the
                         same format as "Get IIS Version.ps1" (field iisInstalled).
                         A device without IIS reports "Not applicable" and stops,
                         so the script can be scheduled against every server.
      2. Patch status    NemesIIS: System.Web.dll file version (the GAC copy
                         ASP.NET loads) against the fixed build for the installed
                         .NET line; .NET 3.5 counts only when an app pool runs v2.0.
                         CVE-2026-105519 and IISBleed: this OS's KB (or hotpatch
                         KB), or an OS revision at or above the fixed one, so a
                         later cumulative also counts. Which policy-list KBs are
                         installed, failed install attempts, restart pending,
                         workers started before a fix, and the IISBleed surface
                         (HTTP/2 or HTTP/3 enabled with an HTTPS binding).
      3. IIS logs        Every W3C log line since the start time is matched
                         against NemesIIS payload markers. A 200 or 500 response
                         to a payload is reported as possible code execution; 404
                         (wrong WinSxS folder) and 400 (rejected) are not.
                         Also: web shell names (w<8 hex>.aspx), Cobalt Strike
                         check-in paths, and published IOC addresses.
      4. ASP.NET events  Application log events 1309/1310 from ASP.NET that
                         mention WinSxS, aspnet_webadmin or payload markers.
      5. Processes       Children of w3wp.exe from Sysmon (event 1) and Security
                         4688 (Server 2016+ records the parent), whoami.exe runs,
                         and live w3wp.exe child processes.
      6. Compiled output "Temporary ASP.NET Files" written since the start time
                         that reference WinSxS / aspnet_webadmin / payloads.
      7. Web roots       Script, binary and config files created or changed since
                         the start time in every IIS physical path, with a
                         content check for web shell code.
      8. IOC files       Published artifact names in temp folders, ProgramData
                         and web roots (winsvc.exe, svchost.exe_*.b64, ...).
      9. Persistence     New services (7045), new local accounts (4720), group
                         additions (4732), scheduled tasks created or changed,
                         and Run / RunOnce entries.
     10. Network         Outbound connections from w3wp.exe and processes running
                         from Temp / ProgramData / AppData / Users\Public.
     11. Secrets         web.config files with an explicit machineKey or a
                         password in a connection string, and the creation date
                         of every auto-generated ASP.NET machine key: a key older
                         than the patch may have leaked through IISBleed. Reported,
                         never changed.

    Not automated, on purpose: isolating the server, rotating keys and
    credentials, and blocking IP addresses. Those change the server and are
    decided by a person. Firewall / proxy logs live off the host.

    Findings are graded:
      Alert  Needs action now (possible execution, web shell, IOC, not patched).
      Warn   Review (changed files, new tasks/services, outbound connections).
      Info   Context (restarts, updates, rotation inventory).

    Every finding is printed and saved in a folder for this run,
    C:\Temp\Audit\<computer>-<yyyyMMdd-HHmmss>: findings.csv, iis-log-hits.csv,
    webroot-changes.csv (all three every run, header only when empty) and
    audit-log.txt (the console output). The folder is then zipped to
    C:\Temp\Audit\<computer>-<yyyyMMdd-HHmmss>.zip to copy to a reviewer's
    computer. Folders the script creates are restricted to Administrators and
    SYSTEM (when run elevated), so other users cannot read or change the results.

    Two verdicts are written to NinjaOne fields:
      Patch       UNPATCHED / REVIEW / RESTART NEEDED / PATCHED, e.g.
                  UNPATCHED: .NET ok, IIS-OOB MISSING, HTTP.sys MISSING (h2 reachable) | install failed KB5143581 [2026-12-21]
      Compromise  INDICATORS (n), ... / No compromise indicators [date]

    -LogsOnly scans IIS logs only and does not need Administrator. Use it with
    -LogPath on a workstation to review logs copied off a server.

.PARAMETER StartTime
    Start of the window to check, ISO 8601. Default 2026-12-08T00:00:00Z (the
    patch release; the first in-the-wild probes were seen 2026-12-08 23:22 UTC).

.PARAMETER LogPath
    Folder (searched recursively for *.log) or single IIS log file to scan instead
    of the server's configured IIS log folders. Every line from StartTime on is
    scanned, whatever the file's date.

.PARAMETER OutputPath
    Parent folder for the results. Each run writes to a new subfolder named
    <computer>-<yyyyMMdd-HHmmss> and a zip of it, so nothing is overwritten.
    Default C:\Temp\Audit.

.PARAMETER ExtraIocIps
    Comma-separated extra IP addresses to flag in the IIS logs, for example the
    source addresses from an earlier review.

.PARAMETER ExtraKbs
    Comma-separated KB numbers to add to the policy KB list.

.PARAMETER LogsOnly
    Scan IIS logs only; skip everything else. Does not need Administrator.

.PARAMETER Force
    Run the checks even when IIS is not found (for testing on a workstation).

.NOTES
    Designed for NinjaOne RMM deployment at SYSTEM level. Also runs directly with
    Administrator rights. Consolidates the former "Detect CVE-2026-142748
    NemesIIS.ps1", the IIS patch assessment script, the IIS machine key audit and
    the IIS detection from "Get IIS Version.ps1".

    Compatible with Windows PowerShell 2.0 through 5.1 and PowerShell 7 (Server
    2008 R2 and later). Keep it that way when editing: no Requires statement of
    any kind (not even in a comment), no Get-CimInstance / [PSCustomObject] /
    Get-Content -Raw / .NET 4 APIs without a fallback, wrap collections in @(),
    and keep the script ASCII (PowerShell 2.0 reads a BOM-less file as ANSI;
    Unicode characters in regexes are written as \uXXXX). In this help block,
    never start a line with a dot followed by a word (e.g. a dot-NET version):
    PowerShell reads it as an unknown help keyword and discards the whole help.

    The KB numbers, fixed OS revisions and fixed file versions are in the patch
    tables near the top of the script, with their sources (Microsoft's December
    2026 security update data, checked 2026-12-21). Edit them there. Windows
    Server 2008 R2, 2012 and 2012 R2 have no fix for any of the three and report
    UNPATCHED (NO FIX); Server 2016 is not affected by IISBleed.

    Process attribution needs Sysmon or "Audit Process Creation" (4688) already
    enabled; parent process names in 4688 need Server 2016 or later.

    Environment Variables (NinjaOne script variables). Checkboxes arrive as the
    text "true" or "false". Create the default-on ones with a default of
    checked: an unset checkbox is sent as "false".
      Feature switches:
      IIS_AUDIT_PATCHES     - (checkbox, default on)  Patch status (section 2).
      IIS_AUDIT_IOC         - (checkbox, default on)  Compromise checks (sections 3-11).
      IIS_AUDIT_LOGS        - (checkbox, default on)  IIS log scan (section 3), the
                              slowest part on a busy server.
      IIS_AUDIT_KEYS        - (checkbox, default on)  machineKey age (section 11).
      IIS_AUDIT_HISTORY     - (checkbox, default on)  Windows Update history (failed
                              installs, install times).
      IIS_AUDIT_LOGS_ONLY   - (checkbox, default off) Same as -LogsOnly.
      IIS_AUDIT_FORCE       - (checkbox, default off) Same as -Force.
      Inputs:
      IIS_AUDIT_START       - (text, optional) Overrides -StartTime.
      IIS_AUDIT_LOG_PATH    - (text, optional) Overrides -LogPath.
      IIS_AUDIT_OUTPUT      - (text, default C:\Temp\Audit) Overrides -OutputPath.
      IIS_AUDIT_IOC_IPS     - (text, optional) Overrides -ExtraIocIps.
      IIS_AUDIT_EXTRA_KBS   - (text, optional) Overrides -ExtraKbs.
      Fields ("none" skips a write; an empty variable may arrive unset, which
      means the default):
      IIS_PATCH_FIELD       - (text, default "iisPatchStatus") Text field, patch verdict.
      IIS_IOC_FIELD         - (text, default "nemesiisStatus") Text field, compromise verdict.
      IIS_VERSION_FIELD     - (text, default "iisInstalled") Text field, IIS version,
                              same values as "Get IIS Version.ps1".
      IIS_DETAIL_FIELD      - (text, default "none") Multi-line field for the full log.
    The old NEMESIIS_START / NEMESIIS_LOG_PATH / NEMESIIS_OUTPUT / NEMESIIS_IOC_IPS /
    NEMESIIS_LOGS_ONLY names are still read when the new ones are not set.

    Exit codes: 0 = completed: patched (or not applicable), no compromise indicators,
                1 = the script failed, or was not run as Administrator / SYSTEM,
                2 = completed: patch action needed (UNPATCHED, REVIEW or RESTART
                    NEEDED), no compromise indicators,
                3 = completed with compromise indicators (Alert findings outside
                    the patch check), whatever the patch status.
                NinjaOne shows 1-3 as a failure so the device gets attention.

.EXAMPLE
    .\Audit IIS December 2026 Vulnerabilities.ps1
    Full audit of this server from 2026-12-08 00:00 UTC.

.EXAMPLE
    .\Audit IIS December 2026 Vulnerabilities.ps1 -LogsOnly -LogPath 'D:\Case\IIS logs'
    Scan copied IIS logs on a workstation.

.EXAMPLE
    .\Audit IIS December 2026 Vulnerabilities.ps1 -StartTime 2026-12-01T00:00:00Z -ExtraIocIps '203.0.113.5,198.51.100.7'
#>

param(
    [string]$StartTime,
    [string]$LogPath,
    [string]$OutputPath,
    [string]$ExtraIocIps,
    [string]$ExtraKbs,
    [switch]$LogsOnly,
    [switch]$Force
)

$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------
# Configuration (NinjaOne environment variables override parameters)
# ------------------------------------------------------------------------------
function Get-EnvSetting {
    param([string[]]$Names)
    foreach ($n in $Names) {
        $v = [Environment]::GetEnvironmentVariable($n)
        if ($null -ne $v -and "$v".Trim() -ne '') { return "$v".Trim() }
    }
    return $null
}
function Test-EnvOn {
    param([string]$Name, [bool]$Default)
    $v = Get-EnvSetting @($Name)
    if ($null -eq $v) { return $Default }
    return ($v -eq 'true' -or $v -eq '1' -or $v -eq 'yes')
}

$v = Get-EnvSetting @('IIS_AUDIT_START', 'NEMESIIS_START');       if ($v) { $StartTime = $v }
$v = Get-EnvSetting @('IIS_AUDIT_LOG_PATH', 'NEMESIIS_LOG_PATH'); if ($v) { $LogPath = $v }
$v = Get-EnvSetting @('IIS_AUDIT_OUTPUT', 'NEMESIIS_OUTPUT');     if ($v) { $OutputPath = $v }
$v = Get-EnvSetting @('IIS_AUDIT_IOC_IPS', 'NEMESIIS_IOC_IPS');   if ($v) { $ExtraIocIps = $v }
$v = Get-EnvSetting @('IIS_AUDIT_EXTRA_KBS');                     if ($v) { $ExtraKbs = $v }
if ((Get-EnvSetting @('IIS_AUDIT_LOGS_ONLY', 'NEMESIIS_LOGS_ONLY')) -eq 'true') { $LogsOnly = [switch]$true }
if ((Get-EnvSetting @('IIS_AUDIT_FORCE')) -eq 'true') { $Force = [switch]$true }
if (-not $StartTime) { $StartTime = '2026-12-08T00:00:00Z' }

$DoPatches = Test-EnvOn 'IIS_AUDIT_PATCHES' $true
$DoIoc     = Test-EnvOn 'IIS_AUDIT_IOC'     $true
$DoLogs    = Test-EnvOn 'IIS_AUDIT_LOGS'    $true
$DoKeys    = Test-EnvOn 'IIS_AUDIT_KEYS'    $true
$DoHistory = Test-EnvOn 'IIS_AUDIT_HISTORY' $true
if ($LogsOnly) { $DoPatches = $false; $DoIoc = $true; $DoLogs = $true }

function Get-FieldName {
    param([string]$Name, [string]$Default)
    $v = Get-EnvSetting @($Name)
    if ($null -eq $v) { $v = $Default }
    if ($v -eq 'none') { return '' }
    return $v
}
$PatchField   = Get-FieldName 'IIS_PATCH_FIELD'   'iisPatchStatus'
$IocField     = Get-FieldName 'IIS_IOC_FIELD'     'nemesiisStatus'
$VersionField = Get-FieldName 'IIS_VERSION_FIELD' 'iisInstalled'
$DetailField  = Get-FieldName 'IIS_DETAIL_FIELD'  'none'

# ------------------------------------------------------------------------------
# Patch tables (edit here)
#
# Source: Microsoft's December 2026 security update data (MSRC CVRF document
# https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec, read 2026-12-21), the KB
# articles (support.microsoft.com/help/<KB>) for the OS builds, and the KB file
# information lists for the System.Web.dll versions.
#   CVE-2026-145705 IISBleed: December 8 cumulative updates. Server 2016 / Windows
#     10 1607, 2012, 2012 R2 and 2008 R2 are not listed as affected.
#   CVE-2026-105519: December 10 out-of-band cumulative updates. They include the
#     December 8 cumulative, so they fix IISBleed too, but not the .NET fix.
#   CVE-2026-142748 NemesIIS: December 8 .NET Framework updates (on Server 2016 the
#     3.5 and 4.6.2-4.7.2 fix is in the OS cumulative instead).
#   2012, 2012 R2 and 2008 R2 have no update for any of the three.
# ------------------------------------------------------------------------------

# Early-approval KB list from the patch policy, for the "installed" report. The
# policy list's "KB513464" is KB5133464 and "KB1539776" is KB5139776 (the Server
# 2022 .NET 3.5/4.8/4.8.1 package).
$PolicyKbs = @('KB5134635', 'KB5133464', 'KB5134640', 'KB5143580', 'KB5143581', 'KB5143582',
               'KB5143584', 'KB5143588', 'KB5137289', 'KB5137284', 'KB5137295', 'KB5137282',
               'KB5137297', 'KB5137299', 'KB5137287', 'KB5139772', 'KB5139776')

# Per-OS fixes for CVE-2026-105519 (Oob*) and CVE-2026-145705 (Http*).
#   *Kbs     KBs that contain the fix (full update and hotpatch). Either one counts.
#   *Ubr     First OS revision (UBR) of the normal update with the fix; any later
#            cumulative also has it, so a revision at or above this counts.
#   *HotUbrs Revisions of the hotpatch updates with the fix. Hotpatch revisions are
#            LOWER than the normal update's, so they are matched exactly, not >=.
function Get-OsPatchMap {
    param([int]$Build, [bool]$IsServer, [string]$Caption)
    $m = @{ Product = $Caption; Legacy = $false
            OobKbs = @(); OobUbr = 0; OobHotUbrs = @()
            HttpKbs = @(); HttpUbr = 0; HttpHotUbrs = @(); HttpAffected = $true }
    if ($Build -lt 14393) {
        $m.Legacy = $true; $m.HttpAffected = $false              # 2008 R2 / 2012 / 2012 R2: no update
    } elseif ($Build -eq 14393) {
        $m.Product = $(if ($IsServer) { 'Windows Server 2016' } else { 'Windows 10 1607' })
        $m.OobKbs = @('KB5143581'); $m.OobUbr = 9784
        $m.HttpAffected = $false                                  # not listed as affected
    } elseif ($Build -eq 17763) {
        $m.Product = $(if ($IsServer) { 'Windows Server 2019' } else { 'Windows 10 1809' })
        $m.OobKbs = @('KB5143582'); $m.OobUbr = 9625
        $m.HttpKbs = @('KB5134640', 'KB5143582'); $m.HttpUbr = 9623
    } elseif ($Build -ge 19041 -and $Build -le 19045 -and -not $IsServer) {
        $m.Product = 'Windows 10 21H2/22H2'
        $m.OobKbs = @('KB5143583'); $m.OobUbr = 7943
        $m.HttpKbs = @('KB5134642', 'KB5143583'); $m.HttpUbr = 7940
    } elseif ($Build -eq 20348) {
        $m.Product = 'Windows Server 2022'
        $m.OobKbs = @('KB5143584'); $m.OobUbr = 6019
        $m.HttpKbs = @('KB5133464', 'KB5143584'); $m.HttpUbr = 6016
    } elseif ($Build -eq 26100 -and $IsServer) {
        $m.Product = 'Windows Server 2025'
        $m.OobKbs = @('KB5143580', 'KB5143588'); $m.OobUbr = 34034; $m.OobHotUbrs = @(33922)
        $m.HttpKbs = @('KB5134635', 'KB5134633', 'KB5143580', 'KB5143588'); $m.HttpUbr = 34029; $m.HttpHotUbrs = @(33917, 33922)
    } elseif (($Build -eq 26100 -or $Build -eq 26200 -or $Build -eq 26300) -and -not $IsServer) {
        $m.Product = 'Windows 11 24H2/25H2/26H2'
        $m.OobKbs = @('KB5143579', 'KB5143587'); $m.OobUbr = 10251; $m.OobHotUbrs = @(10187)
        $m.HttpKbs = @('KB5135566', 'KB5135659', 'KB5143579', 'KB5143587'); $m.HttpUbr = 10248; $m.HttpHotUbrs = @(10185, 10187)
    } elseif ($Build -eq 28000 -and -not $IsServer) {
        $m.Product = 'Windows 11 26H1'
        $m.OobKbs = @('KB5143578'); $m.OobUbr = 3782
        $m.HttpKbs = @('KB5135564', 'KB5143578'); $m.HttpUbr = 3779
    }
    return $m
}

# NemesIIS: fixed System.Web.dll build for a .NET 4.x file version, and the KB for
# this OS (for the message only; the file version decides). Fixed = $null: no fix.
function Get-NetFix {
    param([Version]$V, [int]$Build, [bool]$IsServer)
    $kb = ''
    if ($V.Major -eq 4 -and $V.Minor -eq 8 -and $V.Build -ge 10000) {
        return @{ Line = '4.8.1 (Windows 11 26H2)'; Fixed = (New-Object Version(4, 8, 10011, 0)); Kb = 'KB5137299' }
    }
    if ($V.Major -eq 4 -and $V.Minor -eq 8 -and $V.Build -ge 9000) {
        if ($Build -eq 20348) { $kb = 'KB5137284 (or package KB5139776)' }
        elseif ($Build -ge 19041 -and $Build -le 19045) { $kb = 'KB5137285' }
        elseif ($Build -eq 28000) { $kb = 'KB5137297' }
        elseif ($Build -eq 26100 -or $Build -eq 26200) { $kb = 'KB5137282' }
        return @{ Line = '4.8.1'; Fixed = (New-Object Version(4, 8, 9366, 0)); Kb = $kb }
    }
    if ($V.Major -eq 4 -and $V.Minor -eq 8) {
        if ($Build -eq 14393) { $kb = 'KB5137295' }
        elseif ($Build -eq 17763) { $kb = 'KB5137289 (or package KB5139772)' }
        elseif ($Build -eq 20348) { $kb = 'KB5137287 (or package KB5139776)' }
        elseif ($Build -ge 19041 -and $Build -le 19045) { $kb = 'KB5137288' }
        return @{ Line = '4.8'; Fixed = (New-Object Version(4, 8, 4813, 0)); Kb = $kb }
    }
    # 4.6.2 - 4.7.2 (System.Web 4.7.x; 4.6.x is an unpatched 4.6.2 or older .NET).
    if ($V.Major -eq 4 -and ($V.Minor -eq 7 -or $V.Minor -eq 6)) {
        if ($Build -eq 14393) { $kb = 'the OS cumulative KB5134786 or KB5143581' }
        elseif ($Build -eq 17763) { $kb = 'KB5137290 (or package KB5139772)' }
        return @{ Line = '4.6.2-4.7.2'; Fixed = (New-Object Version(4, 7, 4152, 0)); Kb = $kb }
    }
    return @{ Line = "$V"; Fixed = $null; Kb = '' }   # .NET 4.0 - 4.5.2: no fix
}

# NemesIIS, .NET 3.5 (CLR 2.0) System.Web.dll fixed build for this OS ($null = no fix).
function Get-Net35Fix {
    param([int]$Build)
    if ($Build -eq 14393) { return New-Object Version(2, 0, 50727, 8990) }   # in the OS cumulative KB5134786
    if ($Build -eq 17763) { return New-Object Version(2, 0, 50727, 9077) }
    if ($Build -ge 19041) { return New-Object Version(2, 0, 50727, 9192) }
    return $null
}

# ------------------------------------------------------------------------------
# Compromise indicators
# ------------------------------------------------------------------------------

# Published IOC addresses (Field Effect, updates 4-7). Addresses rotate between
# operators; the payload patterns below matter more than this list.
$PublishedIocIps = @('23.166.88.6', '38.114.120.119', '45.248.9.172', '45.86.68.64',
                     '149.104.111.71', '179.43.175.22', '129.226.91.205')

# NemesIIS payload markers in cs-uri-stem / cs-uri-query / User-Agent. IIS logs
# spaces as '+'. \u201C \u201D \uFF02 are the smuggled quotes, \u2028 the line
# separator.
$ExploitPattern = 'HttpContext|#If[+ ]P=|X-Marker|X-VulTriggered|NEMESIIS|ENDNMSS|ARTEX-P5|/\.\.\./|aspnet_webadmin|winsxs|\(X\(|[\u201C\u201D\uFF02\u2028]|%E2%80%9[CD]|%EF%BC%82|%E2%80%A[89]'
$WebShellStemPattern = '/w[0-9a-f]{8}\.aspx$'
$C2StemPattern = '/swagger/(display|define)/ver2'
# Web shell code in a changed .aspx/.ashx/... file
$WebShellCodePattern = 'FromBase64String|Process\.Start|ProcessStartInfo|WScript\.Shell|cmd\.exe|Assembly\.Load|Request\.(Form|QueryString|Params|Item)?\s*[\[\(]\s*"p"|eval\s*\('
# Payload / WinSxS markers in compiled output and ASP.NET events
$CompiledMarkerPattern = 'winsxs|aspnet_webadmin|NEMESIIS|#If P=0|X-Marker|WScript\.Shell'
# Command paths an attacker uses from a temp or shared folder
$SuspiciousPathPattern = '\\Temp\\|\\ProgramData\\[^\\]+\.(exe|dll|ps1|bat|vbs|js)|\\Users\\Public\\|\\AppData\\|-enc|-EncodedCommand|FromBase64|mshta|wscript|cscript|\.b64|winsvc'
# w3wp.exe children that point to hands-on-keyboard activity
$SuspiciousChildren = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe',
    'whoami.exe', 'certutil.exe', 'net.exe', 'net1.exe', 'rundll32.exe', 'regsvr32.exe',
    'mshta.exe', 'bitsadmin.exe', 'curl.exe', 'hostname.exe', 'systeminfo.exe',
    'ipconfig.exe', 'tasklist.exe', 'nltest.exe', 'reg.exe', 'sc.exe', 'schtasks.exe',
    'quser.exe', 'query.exe', 'wmic.exe', 'msbuild.exe', 'installutil.exe')
# Normal ASP.NET compilation children
$CompilerChildren = @('vbc.exe', 'csc.exe', 'cvtres.exe', 'conhost.exe')

# ------------------------------------------------------------------------------
# Logging and findings
# ------------------------------------------------------------------------------
$DetailLines = New-Object System.Collections.ArrayList

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('Info', 'Success', 'Warn', 'Error', 'Alert')]
        [string]$Level = 'Info'
    )
    $prefix = switch ($Level) {
        'Info'    { '[INFO]   ' }
        'Success' { '[OK]     ' }
        'Warn'    { '[WARN]   ' }
        'Alert'   { '[ALERT]  ' }
        'Error'   { '[ERROR]  ' }
    }
    [void]$DetailLines.Add("$prefix $Message")
    if ($Level -eq 'Error') {
        [Console]::Error.WriteLine("$prefix $Message")
    } else {
        Write-Host "$prefix $Message"
    }
}

function Write-Section {
    param([string]$Title)
    Write-Host ''
    Write-Host '------------------------------------------------------------'
    Write-Host $Title
    Write-Host '------------------------------------------------------------'
    [void]$DetailLines.Add('')
    [void]$DetailLines.Add("--- $Title")
}

$Findings = New-Object System.Collections.ArrayList

# Record a finding and print it. Severity: Alert, Warn, Info.
function Add-Finding {
    param(
        [string]$Severity,
        [string]$Check,
        [string]$Detail,
        [string]$Evidence = '',
        [switch]$Quiet
    )
    $f = New-Object PSObject -Property @{
        Severity = $Severity; Check = $Check; Detail = $Detail; Evidence = $Evidence
    }
    [void]$Findings.Add($f)
    if (-not $Quiet) {
        $line = $Detail
        if ($Evidence) { $line = "$Detail | $Evidence" }
        Write-Log $line $Severity
    }
}

function Limit-Text {
    param([string]$Text, [int]$Max = 300)
    if ($null -eq $Text) { return '' }
    # Payloads smuggle U+2028/U+2029 line separators; keep each finding on one line.
    $Text = $Text -replace '[\u2028\u2029\r\n\t]', ' '
    if ($Text.Length -le $Max) { return $Text }
    return $Text.Substring(0, $Max) + '...'
}

# ------------------------------------------------------------------------------
# Administrator check at runtime (SYSTEM counts as Administrator); see NOTES.
# ------------------------------------------------------------------------------
if (-not $LogsOnly) {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Log 'This script must run as Administrator or SYSTEM (or use -LogsOnly to scan logs only).' 'Error'
        exit 1
    }
}

# ------------------------------------------------------------------------------
# Platform
# ------------------------------------------------------------------------------

# A 32-bit process has 4-byte pointers, and the Sysnative alias exists only for
# 32-bit processes on 64-bit Windows. (Not [Environment]::Is64Bit*, which needs
# .NET 4, and not PROCESSOR_ARCHITEW6432, which a 64-bit process can inherit.)
$Is32On64  = ([IntPtr]::Size -eq 4) -and (Test-Path -LiteralPath (Join-Path $env:windir 'Sysnative'))
$Is64BitOS = $Is32On64 -or ([IntPtr]::Size -eq 8)
$System32  = if ($Is32On64) { Join-Path $env:windir 'Sysnative' } else { Join-Path $env:windir 'System32' }
$HasRegistryViews = $null -ne [Microsoft.Win32.RegistryKey].GetMethod('OpenBaseKey')
$HasGetWinEvent   = $null -ne (Get-Command 'Get-WinEvent' -ErrorAction SilentlyContinue)

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

# Open a registry subkey read-only under HKLM or HKU, in the 64-bit view by
# default or the 32-bit view with -Wow64. Returns $null if it does not exist.
function Open-RegKey {
    param(
        [ValidateSet('LocalMachine', 'Users')]
        [string]$Hive = 'LocalMachine',
        [string]$SubKey,
        [switch]$Wow64
    )
    if ($HasRegistryViews) {
        $view = if ($Wow64) { 'Registry32' } else { 'Registry64' }
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $view)
        return $base.OpenSubKey($SubKey)
    }
    # PowerShell 2.0: no registry views; use the Wow6432Node path for 32-bit.
    if ($Wow64) {
        if (-not $Is64BitOS) { return $null }
        $SubKey = $SubKey -replace '(^|\\)SOFTWARE\\', '$1SOFTWARE\Wow6432Node\'
    }
    $base = if ($Hive -eq 'Users') { [Microsoft.Win32.Registry]::Users } else { [Microsoft.Win32.Registry]::LocalMachine }
    return $base.OpenSubKey($SubKey)
}

# All values of an HKLM key as a hashtable, or $null if the key does not exist.
function Get-HklmValues {
    param([string]$SubKey, [switch]$Wow64)
    $key = Open-RegKey -SubKey $SubKey -Wow64:$Wow64
    if (-not $key) { return $null }
    try {
        $values = @{}
        foreach ($name in $key.GetValueNames()) { $values[$name] = $key.GetValue($name) }
        return $values
    } finally { $key.Close() }
}

# Names of the subkeys of an HKLM key (empty if the key does not exist).
function Get-HklmSubKeyNames {
    param([string]$SubKey, [switch]$Wow64)
    $key = Open-RegKey -SubKey $SubKey -Wow64:$Wow64
    if (-not $key) { return }
    try { return $key.GetSubKeyNames() } finally { $key.Close() }
}

# WMI rows: Get-CimInstance where present, Get-WmiObject otherwise (PowerShell 2.0).
function Get-WmiData {
    param([string]$Class, [string]$Filter)
    if (Get-Command 'Get-CimInstance' -ErrorAction SilentlyContinue) {
        if ($Filter) { return @(Get-CimInstance -ClassName $Class -Filter $Filter) }
        return @(Get-CimInstance -ClassName $Class)
    }
    if ($Filter) { return @(Get-WmiObject -Class $Class -Filter $Filter) }
    return @(Get-WmiObject -Class $Class)
}

# Events from a log since a time. -XPath overrides -Ids. Returns an array (empty
# when there are no events or the log does not exist).
function Get-EventsSince {
    param(
        [string]$LogName,
        [int[]]$Ids,
        [datetime]$Since,
        [string]$XPath,
        [int]$Max = 0
    )
    if (-not $HasGetWinEvent) { return ,@() }
    try {
        $args2 = @{ ErrorAction = 'Stop' }
        if ($Max -gt 0) { $args2['MaxEvents'] = $Max }
        if ($XPath) {
            $events = @(Get-WinEvent -LogName $LogName -FilterXPath $XPath @args2)
        } else {
            $filter = @{ LogName = $LogName; StartTime = $Since }
            if ($Ids) { $filter['Id'] = $Ids }
            $events = @(Get-WinEvent -FilterHashtable $filter @args2)
        }
        return ,$events
    } catch {
        $msg = "$($_.Exception.Message)"
        if ($msg -match 'No events were found|There is not an event log|could not be found|does not exist') { return ,@() }
        Write-Log "Could not read the $LogName log: $msg" 'Warn'
        return ,@()
    }
}

# XPath time filter for events at or after $startUtc.
function Get-XPathTime {
    return "TimeCreated[@SystemTime>='$($startUtc.ToString('yyyy-MM-ddTHH:mm:ss.000Z'))']"
}

function Get-EventProperty {
    param($Evt, [int]$Index)
    if ($Evt.Properties -and $Evt.Properties.Count -gt $Index) { return "$($Evt.Properties[$Index].Value)" }
    return ''
}

function Test-PrivateIp {
    param([string]$Ip)
    return ($Ip -match '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|::1$|::$|fe80:|fc|fd)')
}

# Read a text file that may be large, in use, or UTF-8/UTF-16 with a BOM.
function Read-TextFile {
    param([string]$Path)
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try {
        $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)
        try { return $sr.ReadToEnd() } finally { $sr.Close() }
    } finally { $fs.Close() }
}

function Get-FileVersion4 {
    param([string]$Path)
    $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    return New-Object Version($v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
}

# Write a NinjaOne custom field. Ninja-Property-Set where available, else the
# agent's CLI (covers PowerShell 2.0). Returns $false if neither is present.
function Set-NinjaField {
    param([string]$Name, [string]$Value)
    if (Get-Command 'Ninja-Property-Set' -ErrorAction SilentlyContinue) {
        Ninja-Property-Set $Name $Value
        return $true
    }
    $cli = Join-Path $env:ProgramData 'NinjaRMMAgent\ninjarmm-cli.exe'
    if (Test-Path -LiteralPath $cli) {
        $out = & $cli set $Name $Value 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw "ninjarmm-cli.exe exited with code $LASTEXITCODE. $($out.Trim())" }
        return $true
    }
    return $false
}

function Write-NinjaResult {
    param([string]$Name, [string]$Value, [string]$What)
    if (-not $Name) { return }
    try {
        if (Set-NinjaField -Name $Name -Value $Value) {
            Write-Log "Wrote $What to Ninja field '$Name'." 'Success'
        } else {
            Write-Log "NinjaOne agent not found (no Ninja-Property-Set or ninjarmm-cli.exe) - skipping '$Name'." 'Warn'
        }
    } catch {
        Write-Log "Could not write to Ninja field '$Name': $($_.Exception.Message)" 'Warn'
    }
}

# ------------------------------------------------------------------------------
# Output folder, CSV files and zip
# ------------------------------------------------------------------------------

# Restrict a folder the script created to SYSTEM and Administrators (by SID, so it
# works on non-English Windows). Inherited by everything written into it.
function Protect-AuditFolder {
    param([string]$Path)
    try {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
            $id = New-Object Security.Principal.SecurityIdentifier($sid)
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        }
        Set-Acl -Path $Path -AclObject $acl -ErrorAction Stop
    } catch {
        Write-Log "Could not restrict access to ${Path}: $($_.Exception.Message)" 'Warn'
    }
}

# Create a folder (and missing parents). Restrict it when this script created it
# and runs elevated; an existing folder keeps its permissions.
function New-AuditFolder {
    param([string]$Path, [bool]$Restrict)
    if (Test-Path -LiteralPath $Path) { return }
    [void](New-Item -ItemType Directory -Path $Path -Force)
    if ($Restrict) { Protect-AuditFolder $Path }
}

# Write rows to a CSV. With no rows, write just the header, so every run leaves
# the same files and none is left over from an earlier run.
function Export-AuditCsv {
    param($Rows, [string[]]$Columns, [string]$Path)
    $Rows = @($Rows | Where-Object { $_ })
    if ($Rows.Count -gt 0) {
        $Rows | Select-Object $Columns | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
    } else {
        [IO.File]::WriteAllText($Path, '"' + ($Columns -join '","') + '"' + "`r`n", (New-Object Text.UTF8Encoding($true)))
    }
}

# Zip the files of a folder. Compress-Archive (PowerShell 5+), else the .NET 4.5
# ZipFile class (PowerShell 3/4), else the Windows shell (PowerShell 2.0; not on
# Server Core). Returns the method used; throws if none worked.
function Compress-AuditFolder {
    param([string]$Folder, [string]$ZipPath)
    if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
    if (Get-Command 'Compress-Archive' -ErrorAction SilentlyContinue) {
        Compress-Archive -Path (Join-Path $Folder '*') -DestinationPath $ZipPath -ErrorAction Stop
        return 'Compress-Archive'
    }
    $zipType = $null
    try { Add-Type -AssemblyName 'System.IO.Compression.FileSystem' -ErrorAction Stop; $zipType = [type]'System.IO.Compression.ZipFile' } catch { }
    if ($zipType) {
        $zipType::CreateFromDirectory($Folder, $ZipPath)
        return '.NET ZipFile'
    }
    # Windows shell: start from an empty zip, copy one file at a time (CopyHere
    # returns before the copy ends) and wait for each to appear.
    $files = @(Get-ChildItem -LiteralPath $Folder | Where-Object { -not $_.PSIsContainer })
    [IO.File]::WriteAllBytes($ZipPath, [byte[]](@(80, 75, 5, 6) + @(0) * 18))
    $shell = New-Object -ComObject 'Shell.Application'
    $zip = $shell.NameSpace($ZipPath)
    if (-not $zip) { throw 'the Windows shell cannot open zip files here' }
    $n = 0
    foreach ($f in $files) {
        $n++
        $zip.CopyHere($f.FullName, 4 + 16 + 1024)    # no progress UI, yes to all, no error UI
        $deadline = (Get-Date).AddSeconds(60)
        while ($zip.Items().Count -lt $n -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
    }
    if ($zip.Items().Count -lt $files.Count) { throw "the Windows shell zipped $($zip.Items().Count) of $($files.Count) files" }
    return 'Windows shell'
}

# ------------------------------------------------------------------------------
# IIS configuration: presence, version, physical paths, log folders, app pools
# ------------------------------------------------------------------------------
$AppHostConfig = Join-Path $System32 'inetsrv\config\applicationHost.config'
$AppCmd = Join-Path $System32 'inetsrv\appcmd.exe'

function Get-AppHostXml {
    if (-not (Test-Path -LiteralPath $AppHostConfig)) { return $null }
    try { return [xml](Read-TextFile $AppHostConfig) } catch {
        Write-Log "Could not read applicationHost.config: $($_.Exception.Message)" 'Warn'
        return $null
    }
}

function Expand-IisPath {
    param([string]$Path)
    if (-not $Path) { return $null }
    $p = [Environment]::ExpandEnvironmentVariables($Path)
    # A 32-bit process reading System32 paths from IIS config needs Sysnative.
    if ($Is32On64) { $p = $p -replace '(?i)^([a-z]:\\windows)\\system32\\', "`$1\Sysnative\" }
    return $p
}

# Is the IIS web server role / feature installed? (From "Get IIS Version.ps1".)
# Returns @{ Installed = $true/$false/$null; Source = '...' }. $null = unknown.
function Get-IisRoleState {
    if (-not (Get-Command 'Get-WindowsFeature' -ErrorAction SilentlyContinue)) {
        try { Import-Module ServerManager -ErrorAction Stop } catch { }
    }
    if (Get-Command 'Get-WindowsFeature' -ErrorAction SilentlyContinue) {
        try {
            $feature = Get-WindowsFeature -Name 'Web-Server' -ErrorAction Stop
            if ($feature) {
                if ($null -ne $feature.InstallState) {
                    $state = "$($feature.InstallState)"
                    $installed = ($state -eq 'Installed')
                } else {
                    $installed = [bool]$feature.Installed
                    $state = if ($installed) { 'Installed' } else { 'Not installed' }
                }
                return @{ Installed = $installed; Source = "Server role Web-Server: $state" }
            }
        } catch { Write-Log "Get-WindowsFeature failed: $($_.Exception.Message)" 'Warn' }
    }
    if (Get-Command 'Get-WindowsOptionalFeature' -ErrorAction SilentlyContinue) {
        try {
            $feature = Get-WindowsOptionalFeature -Online -FeatureName 'IIS-WebServerRole' -ErrorAction Stop
            if ($feature) {
                return @{ Installed = ("$($feature.State)" -eq 'Enabled'); Source = "Optional feature IIS-WebServerRole: $($feature.State)" }
            }
        } catch { Write-Log "Get-WindowsOptionalFeature failed: $($_.Exception.Message)" 'Warn' }
    }
    $dism = Join-Path $System32 'dism.exe'
    if (Test-Path -LiteralPath $dism) {
        try {
            $out = & $dism /English /Online /Get-FeatureInfo /FeatureName:IIS-WebServerRole 2>&1 | Out-String
            if ($out -match 'State\s*:\s*(\S+)') {
                return @{ Installed = ($Matches[1] -eq 'Enabled'); Source = "dism IIS-WebServerRole: $($Matches[1])" }
            }
        } catch { Write-Log "dism.exe failed: $($_.Exception.Message)" 'Warn' }
    }
    return @{ Installed = $null; Source = 'Role state unknown (no feature query worked)' }
}

# IIS Express installs from the uninstall registry (64- and 32-bit views).
function Get-IisExpressInstalls {
    $uninstall = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    $found = @{}
    foreach ($wow64 in @($false, $true)) {
        foreach ($sub in @(Get-HklmSubKeyNames -SubKey $uninstall -Wow64:$wow64)) {
            if (-not $sub) { continue }
            $values = Get-HklmValues -SubKey "$uninstall\$sub" -Wow64:$wow64
            if (-not $values) { continue }
            $name = "$($values['DisplayName'])"
            if ($name -match '^IIS (\d+(\.\d+)? )?Express$') { $found[$name] = $true }
        }
    }
    return @($found.Keys | Sort-Object)
}

# IIS presence and the iisInstalled value, in the format of "Get IIS Version.ps1":
# "IIS 10.0 [Active]", "IIS 7.5 [Installed]", "IIS 10.0 [Leftover]",
# "IIS 10.0 Express [Installed]", joined with "; ", or "Not installed".
function Get-IisInventory {
    $role = Get-IisRoleState
    Write-Log $role.Source
    $services = @{}
    foreach ($svc in @(Get-WmiData 'Win32_Service' "Name='W3SVC' OR Name='FTPSVC' OR Name='WAS'")) {
        if (-not $svc) { continue }
        $services[$svc.Name] = $svc
        Write-Log "Service $($svc.Name): $($svc.State) ($($svc.StartMode))"
    }
    $w3svc = $services['W3SVC']
    $inetStp = Get-HklmValues -SubKey 'SOFTWARE\Microsoft\InetStp'
    $label = 'IIS'
    if ($inetStp -and $null -ne $inetStp['MajorVersion']) { $label = "IIS $($inetStp['MajorVersion']).$([int]$inetStp['MinorVersion'])" }

    $grade = $null
    if ($w3svc -and $w3svc.State -eq 'Running') { $grade = 'Active' }
    elseif ($role.Installed -eq $true -or ($null -eq $role.Installed -and $w3svc)) { $grade = 'Installed' }
    elseif ($role.Installed -eq $false -and $w3svc) { $grade = 'Leftover' }

    $parts = @()
    if ($grade) { $parts += "$label [$grade]" }

    $expressNames = @(Get-IisExpressInstalls)
    $expressExe = @(@($env:ProgramW6432, ${env:ProgramFiles(x86)}, $env:ProgramFiles) |
        Where-Object { $_ } | Select-Object -Unique |
        ForEach-Object { Join-Path $_ 'IIS Express\iisexpress.exe' } |
        Where-Object { Test-Path -LiteralPath $_ })
    $expressRunning = @(Get-Process -Name 'iisexpress' -ErrorAction SilentlyContinue).Count -gt 0
    if ($expressNames.Count -gt 0 -or $expressExe.Count -gt 0 -or $expressRunning) {
        $expressLabel = if ($expressNames.Count -gt 0) { $expressNames -join ' / ' } else { 'IIS Express' }
        $parts += "$expressLabel [$(if ($expressRunning) { 'Active' } else { 'Installed' })]"
    }

    $value = if ($parts.Count -gt 0) { $parts -join '; ' } else { 'Not installed' }
    # Audit only a real IIS web server (W3SVC); IIS Express and a leftover service are not.
    $present = ($grade -eq 'Active' -or $grade -eq 'Installed')
    return @{ Present = $present; Value = $value }
}

# Physical paths of every virtual directory, plus the default web root.
function Get-IisPhysicalPaths {
    $paths = @{}
    if (Test-Path -LiteralPath $AppCmd) {
        try {
            $out = @(& $AppCmd list vdir /text:physicalPath 2>$null)
            if ($LASTEXITCODE -eq 0) {
                foreach ($line in $out) { if ("$line".Trim()) { $paths[(Expand-IisPath "$line".Trim())] = $true } }
            }
        } catch { Write-Log "appcmd list vdir failed: $($_.Exception.Message)" 'Warn' }
    }
    if ($paths.Count -eq 0) {
        $xml = Get-AppHostXml
        if ($xml) {
            $xml.configuration.'system.applicationHost'.sites.site | Where-Object { $_ } | ForEach-Object {
                $_.application | Where-Object { $_ } | ForEach-Object {
                    $_.virtualDirectory | Where-Object { $_ } | ForEach-Object { $paths[(Expand-IisPath $_.physicalPath)] = $true }
                }
            }
        }
    }
    $paths[(Join-Path $env:SystemDrive 'inetpub\wwwroot')] = $true

    # Drop nested paths (a child vdir inside a parent root is swept with it).
    $all = @($paths.Keys | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object)
    $roots = @()
    foreach ($p in $all) {
        $nested = $false
        foreach ($r in $roots) { if ($p.StartsWith($r.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $nested = $true; break } }
        if (-not $nested) { $roots += $p }
    }
    return ,$roots
}

# IIS log folders from applicationHost.config (site defaults and per site).
function Get-IisLogFolders {
    $dirs = @{}
    $xml = Get-AppHostXml
    if ($xml) {
        $sites = $xml.configuration.'system.applicationHost'.sites
        if ($sites.siteDefaults.logFile.directory) { $dirs[(Expand-IisPath $sites.siteDefaults.logFile.directory)] = $true }
        $sites.site | Where-Object { $_ } | ForEach-Object {
            if ($_.logFile -and $_.logFile.directory) { $dirs[(Expand-IisPath $_.logFile.directory)] = $true }
        }
    }
    $dirs[(Join-Path $env:SystemDrive 'inetpub\logs\LogFiles')] = $true
    return ,@($dirs.Keys | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
}

# App pools with their .NET runtime version ('v4.0', 'v2.0', or '' = no managed code).
function Get-IisAppPools {
    $pools = @()
    if (Test-Path -LiteralPath $AppCmd) {
        try {
            $raw = & $AppCmd list apppool /xml 2>$null | Out-String
            if ($LASTEXITCODE -eq 0 -and $raw.Trim()) {
                $xml = [xml]$raw
                $pools = @($xml.appcmd.APPPOOL | Where-Object { $_ } | ForEach-Object {
                    New-Object PSObject -Property @{ Name = $_.'APPPOOL.NAME'; Runtime = "$($_.RuntimeVersion)"; State = "$($_.state)" }
                })
                return ,$pools
            }
        } catch { Write-Log "appcmd list apppool failed: $($_.Exception.Message)" 'Warn' }
    }
    $xml = Get-AppHostXml
    if ($xml) {
        $ap = $xml.configuration.'system.applicationHost'.applicationPools
        $default = 'v4.0'
        if ($ap.applicationPoolDefaults -and $null -ne $ap.applicationPoolDefaults.managedRuntimeVersion) { $default = "$($ap.applicationPoolDefaults.managedRuntimeVersion)" }
        $pools = @($ap.add | Where-Object { $_ } | ForEach-Object {
            $rt = if ($null -ne $_.managedRuntimeVersion) { "$($_.managedRuntimeVersion)" } else { $default }
            New-Object PSObject -Property @{ Name = $_.name; Runtime = $rt; State = '' }
        })
    }
    return ,$pools
}

# Is any site bound to HTTPS? $true / $false, or $null when the bindings cannot be read.
function Test-IisHttpsBinding {
    if (Test-Path -LiteralPath $AppCmd) {
        try {
            $out = @(& $AppCmd list site /text:bindings 2>$null)
            if ($LASTEXITCODE -eq 0) { return (@($out | Where-Object { "$_" -match '(?i)https/' }).Count -gt 0) }
        } catch { }
    }
    $xml = Get-AppHostXml
    if ($xml) {
        $b = @($xml.configuration.'system.applicationHost'.sites.site | Where-Object { $_ } | ForEach-Object { $_.bindings.binding } | Where-Object { $_ -and $_.protocol -eq 'https' })
        return ($b.Count -gt 0)
    }
    return $null
}

# ==============================================================================
# Checks
# ==============================================================================

# ------------------------------------------------------------------------------
# 2. Patch status
# ------------------------------------------------------------------------------
$Installed = @{}      # KB -> @{ Date = datetime or $null; Source = '...' }
$FailedTries = @{}    # KB -> @{ Date; Title }  (not installed, an attempt failed)

function Read-Updates {
    try {
        foreach ($h in @(Get-HotFix -ErrorAction Stop)) {
            $kb = "$($h.HotFixID)".ToUpper()
            if ($kb -notmatch '^KB\d+$') { continue }
            $d = $null
            try { if ($h.InstalledOn) { $d = [datetime]$h.InstalledOn } } catch { }
            $Installed[$kb] = @{ Date = $d; Source = 'Get-HotFix' }
        }
    } catch { Write-Log "Get-HotFix failed: $($_.Exception.Message)" 'Warn' }

    if (-not $DoHistory) { Write-Log 'Windows Update history skipped (IIS_AUDIT_HISTORY off).'; return }
    try {
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $searcher = $session.CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -le 0) { return }
        $failed = @{}
        foreach ($e in @($searcher.QueryHistory(0, [Math]::Min($count, 400)))) {
            if (-not $e -or [int]$e.Operation -ne 1) { continue }     # 1 = install (not uninstall)
            $date = $e.Date.ToLocalTime()
            foreach ($m in [regex]::Matches("$($e.Title)", 'KB\d{6,8}')) {
                $kb = $m.Value.ToUpper()
                $rc = [int]$e.ResultCode
                if ($rc -eq 2 -or $rc -eq 3) {
                    if (-not $Installed.ContainsKey($kb) -or -not $Installed[$kb].Date -or $Installed[$kb].Date -lt $date) {
                        $Installed[$kb] = @{ Date = $date; Source = 'Update history' }
                    }
                } elseif ($rc -eq 4 -or $rc -eq 5) {
                    if (-not $failed.ContainsKey($kb) -or $failed[$kb].Date -lt $date) { $failed[$kb] = @{ Date = $date; Title = "$($e.Title)" } }
                }
            }
        }
        foreach ($kb in $failed.Keys) { if (-not $Installed.ContainsKey($kb)) { $FailedTries[$kb] = $failed[$kb] } }
    } catch { Write-Log "Could not read the Windows Update history: $($_.Exception.Message)" 'Warn' }
}

# OS-level fix: one of the KBs installed, the OS revision at or above the normal
# update's, or exactly a fixed hotpatch revision.
function Test-OsFix {
    param([string[]]$Kbs, [int]$FixedUbr, [int[]]$HotUbrs, $CurrentUbr, [bool]$Affected, [bool]$Legacy)
    if ($Legacy) { return @{ State = 'NoFix'; By = 'no update exists for this OS (out of support); migrate' } }
    if (-not $Affected) { return @{ State = 'NotAffected'; By = 'this OS is not listed as affected' } }
    $Kbs = @($Kbs | Where-Object { $_ })
    if ($Kbs.Count -eq 0) { return @{ State = 'Review'; By = 'this OS build is not in the patch table' } }
    foreach ($k in $Kbs) { if ($Installed.ContainsKey($k)) { return @{ State = 'Patched'; By = "$k installed" } } }
    if ($null -ne $CurrentUbr) {
        if ($FixedUbr -gt 0 -and [int]$CurrentUbr -ge $FixedUbr) { return @{ State = 'Patched'; By = "OS revision $CurrentUbr >= fixed $FixedUbr" } }
        if (@($HotUbrs) -contains [int]$CurrentUbr) { return @{ State = 'Patched'; By = "OS revision $CurrentUbr is a fixed hotpatch build" } }
    }
    return @{ State = 'Unpatched'; By = "none of $($Kbs -join ', ') installed; OS revision $CurrentUbr < fixed $FixedUbr" }
}

$StateRank = @{ 'NotInstalled' = 0; 'NotAffected' = 0; 'Patched' = 1; 'Review' = 2; 'Unpatched' = 3; 'NoFix' = 4 }
function Merge-State {
    param([string]$Current, [string]$New)
    if ($StateRank[$New] -gt $StateRank[$Current]) { return $New }
    return $Current
}

# Runs the patch audit; returns @{ Overall = 'PATCHED'|...; Text = field value }.
function Invoke-PatchCheck {
    Write-Section '2. Patch status'
    $today = (Get-Date).ToString('yyyy-MM-dd')

    $os = (Get-WmiData 'Win32_OperatingSystem')[0]
    $cv = Get-HklmValues -SubKey 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = 0
    if ($cv) { if ($cv['CurrentBuildNumber']) { $build = [int]$cv['CurrentBuildNumber'] } elseif ($cv['CurrentBuild']) { $build = [int]$cv['CurrentBuild'] } }
    $ubr = if ($cv -and $null -ne $cv['UBR']) { [int]$cv['UBR'] } else { $null }
    $isServer = ([int]$os.ProductType -ne 1)
    $lastBoot = $null
    if ($os.LastBootUpTime -is [datetime]) { $lastBoot = $os.LastBootUpTime }
    elseif ($os.LastBootUpTime) { $lastBoot = [Management.ManagementDateTimeConverter]::ToDateTime("$($os.LastBootUpTime)") }
    $map = Get-OsPatchMap -Build $build -IsServer $isServer -Caption "$($os.Caption)".Trim()
    Write-Log "OS: $($os.Caption) $($os.Version) build $build$(if ($null -ne $ubr) { ".$ubr" }) | patch table: $($map.Product)"
    if ($lastBoot) { Write-Log "Last boot: $($lastBoot.ToString('yyyy-MM-dd HH:mm'))" }

    Read-Updates
    Write-Log "Updates found: $($Installed.Count) (Get-HotFix$(if ($DoHistory) { ' + update history' }))"

    # --- NemesIIS: .NET Framework System.Web.dll
    Write-Log 'CVE-2026-142748 NemesIIS (.NET Framework):'
    $netState = 'NotInstalled'
    $netKb = ''
    $pools = @(Get-IisAppPools)
    $uses2 = @($pools | Where-Object { $_.Runtime -eq 'v2.0' })
    if ($pools.Count -gt 0) {
        Write-Log "App pools: $(($pools | ForEach-Object { "$($_.Name) [$(if ($_.Runtime) { $_.Runtime } else { 'no managed code' })]" }) -join ', ')"
    }
    foreach ($bits in @('64', '32')) {
        $dll = Join-Path $env:windir "Microsoft.NET\assembly\GAC_$bits\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll"
        if (-not (Test-Path -LiteralPath $dll)) { continue }
        $v = Get-FileVersion4 $dll
        $fix = Get-NetFix -V $v -Build $build -IsServer $isServer
        if ($fix.Kb) { $netKb = $fix.Kb }
        if ($null -eq $fix.Fixed) {
            Add-Finding 'Alert' 'Patch' "NemesIIS: $bits-bit System.Web.dll $v is a .NET line with no fix (older than 4.6.2). Upgrade .NET Framework." $dll
            $netState = Merge-State $netState 'NoFix'
        } elseif ($v -lt $fix.Fixed) {
            Add-Finding 'Alert' 'Patch' "NemesIIS: $bits-bit System.Web.dll $v is below the fixed build $($fix.Fixed) for .NET $($fix.Line)." $dll
            $netState = Merge-State $netState 'Unpatched'
        } else {
            Add-Finding 'Info' 'Patch' "NemesIIS: $bits-bit System.Web.dll $v is at or above the fixed build $($fix.Fixed) for .NET $($fix.Line)." $dll
            $netState = Merge-State $netState 'Patched'
        }
    }
    # .NET 3.5 (CLR 2.0) matters only when an app pool runs v2.0.
    $fix35 = Get-Net35Fix -Build $build
    foreach ($bits in @('64', '32')) {
        $dll = Join-Path $env:windir "assembly\GAC_$bits\System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll"
        if (-not (Test-Path -LiteralPath $dll)) { continue }
        $v = Get-FileVersion4 $dll
        $used = ($uses2.Count -gt 0)
        $note = if ($used) { "used by app pool(s) $(($uses2 | ForEach-Object { $_.Name }) -join ', ')" } else { 'no app pool runs v2.0' }
        if ($null -eq $fix35) {
            Add-Finding $(if ($used) { 'Alert' } else { 'Info' }) 'Patch' "NemesIIS: .NET 3.5 $bits-bit System.Web.dll $v has no fix on this OS; $note." $dll
            if ($used) { $netState = Merge-State $netState 'NoFix' }
        } elseif ($v -lt $fix35) {
            Add-Finding $(if ($used) { 'Alert' } else { 'Info' }) 'Patch' "NemesIIS: .NET 3.5 $bits-bit System.Web.dll $v is below the fixed build $fix35; $note." $dll
            if ($used) { $netState = Merge-State $netState 'Unpatched' }
        } else {
            Add-Finding 'Info' 'Patch' "NemesIIS: .NET 3.5 $bits-bit System.Web.dll $v is at or above the fixed build $fix35; $note." $dll
            if ($used) { $netState = Merge-State $netState 'Patched' }
        }
    }
    if ($map.Legacy -and $netState -ne 'NotInstalled') {
        Add-Finding 'Alert' 'Patch' "NemesIIS: Microsoft publishes no fix for $($os.Caption). Migrate the sites to a supported Windows Server." $os.Caption
        $netState = Merge-State $netState 'NoFix'
    }
    if ($netState -eq 'NotInstalled') { Write-Log 'NemesIIS: no ASP.NET Framework (System.Web.dll) installed; not applicable.' }
    if ($netState -eq 'Unpatched' -or $netState -eq 'NoFix') {
        Write-Log "Install the December .NET Framework update$(if ($netKb) { " ($netKb)" }) for this OS, then recycle the app pools."
    }

    # --- CVE-2026-105519 (out-of-band IIS fix)
    $oob = Test-OsFix -Kbs $map.OobKbs -FixedUbr $map.OobUbr -HotUbrs $map.OobHotUbrs -CurrentUbr $ubr -Affected $true -Legacy $map.Legacy
    Add-Finding $(if ($oob.State -eq 'Patched') { 'Info' } elseif ($oob.State -eq 'Unpatched') { 'Alert' } else { 'Warn' }) 'Patch' "CVE-2026-105519 (IIS out-of-band): $($oob.State) - $($oob.By)"

    # --- CVE-2026-145705 IISBleed (HTTP.sys)
    $http = Test-OsFix -Kbs $map.HttpKbs -FixedUbr $map.HttpUbr -HotUbrs $map.HttpHotUbrs -CurrentUbr $ubr -Affected $map.HttpAffected -Legacy $false
    $httpParams = Get-HklmValues -SubKey 'SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $h2 = $true; $h3 = $false
    if ($httpParams) {
        if ($null -ne $httpParams['EnableHttp2Tls'] -and [int]$httpParams['EnableHttp2Tls'] -eq 0) { $h2 = $false }
        if ($null -ne $httpParams['EnableHttp3'] -and [int]$httpParams['EnableHttp3'] -eq 1) { $h3 = $true }
    }
    if ($build -lt 14393) { $h2 = $false }          # HTTP/2 needs Server 2016 / Windows 10 or later
    $https = Test-IisHttpsBinding
    $surface = (($h2 -or $h3) -and ($https -ne $false))
    $surfaceText = "HTTP/2 over TLS $(if ($h2) { 'on' } else { 'off' }), HTTP/3 $(if ($h3) { 'on' } else { 'off' }), HTTPS binding $(if ($null -eq $https) { 'unknown' } elseif ($https) { 'yes' } else { 'no' })"
    Add-Finding $(if ($http.State -eq 'Patched') { 'Info' } elseif ($http.State -eq 'Unpatched') { 'Alert' } else { 'Warn' }) 'Patch' "CVE-2026-145705 IISBleed (HTTP.sys): $($http.State) - $($http.By). Leak surface $(if ($surface) { 'REACHABLE' } else { 'not reachable' }) ($surfaceText)"
    if ($http.State -eq 'Unpatched' -and $surface) {
        Write-Log 'Microsoft lists no workaround: install the update. Disabling HTTP/2 and HTTP/3 in HTTP.sys is a third-party stopgap that breaks HTTP/2-only clients (gRPC). Rotate machineKeys after patching.'
    }

    # --- Policy KBs and failed installs
    $netKbIds = @([regex]::Matches("$netKb", 'KB\d+') | ForEach-Object { $_.Value })
    $relevant = @(@($PolicyKbs) + @($map.OobKbs) + @($map.HttpKbs) + $netKbIds | Where-Object { $_ } | Select-Object -Unique)
    $have = @($relevant | Where-Object { $Installed.ContainsKey($_) } | Sort-Object)
    Add-Finding 'Info' 'Patch' "Relevant KBs installed ($($have.Count)): $(if ($have.Count) { $have -join ', ' } else { 'none' })"
    $failedRel = @($relevant | Where-Object { $FailedTries.ContainsKey($_) } | Sort-Object)
    foreach ($kb in $failedRel) {
        Add-Finding 'Alert' 'Patch' "Install FAILED $($FailedTries[$kb].Date.ToString('yyyy-MM-dd HH:mm')) local and not installed since: $kb" $FailedTries[$kb].Title
    }

    # --- Restart pending / not loaded yet
    $restartReasons = @()
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $restartReasons += 'CBS RebootPending' }
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $restartReasons += 'WU RebootRequired' }
    $restartNeeded = $restartReasons.Count -gt 0
    if ($restartNeeded) { Add-Finding 'Warn' 'Patch' "Restart pending: $($restartReasons -join ', ')" }

    # A fix installed after the last boot while a worker started before it is not
    # loaded in that worker. Hotpatch KBs apply in memory and are left out.
    $hot = @('KB5143588', 'KB5134633', 'KB5143587', 'KB5135659')
    $times = @($relevant | Where-Object { $Installed.ContainsKey($_) -and ($hot -notcontains $_) -and $Installed[$_].Date } | ForEach-Object { $Installed[$_].Date })
    $lastFix = $null
    if ($times.Count -gt 0) { $lastFix = ($times | Sort-Object | Select-Object -Last 1) }
    $recycleNeeded = $false
    if ($lastFix -and $lastBoot -and $lastFix -gt $lastBoot) {
        $old = @(Get-Process -Name 'w3wp' -ErrorAction SilentlyContinue | Where-Object { try { $_.StartTime -lt $lastFix } catch { $false } })
        if ($old.Count -gt 0) {
            $recycleNeeded = $true
            Add-Finding 'Warn' 'Patch' "A fix was installed $($lastFix.ToString('yyyy-MM-dd HH:mm')) after the last boot; $($old.Count) w3wp.exe worker(s) started before it. Recycle the app pools or restart."
        }
    }
    $script:KeyBaseline = if ($lastFix) { $lastFix } else { $startLocal }

    # Restarts since the start time (a patch install usually restarts IIS or the server).
    foreach ($e in (Get-EventsSince -LogName 'System' -Ids @(1074, 6005, 6006, 6008) -Since $startLocal)) {
        $what = switch ($e.Id) { 1074 { 'Shutdown/restart requested' } 6005 { 'Event log started (boot)' } 6006 { 'Event log stopped (shutdown)' } 6008 { 'Unexpected shutdown' } }
        $first = (("$($e.Message)" -split "`n")[0]).Trim()
        Add-Finding 'Info' 'Restarts' "$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) local: $what" (Limit-Text $first 200) -Quiet
    }

    # --- Verdict
    $word = @{ 'Patched' = 'ok'; 'Unpatched' = 'MISSING'; 'Review' = 'review'; 'NoFix' = 'NO FIX'; 'NotInstalled' = 'n/a'; 'NotAffected' = 'n/a' }
    $parts = @(".NET $($word[$netState])", "IIS-OOB $($word[$oob.State])",
               "HTTP.sys $($word[$http.State])$(if ($http.State -eq 'Unpatched' -and $surface) { ' (h2 reachable)' })")
    $worst = 'Patched'
    foreach ($s in @($netState, $oob.State, $http.State)) { if ($StateRank[$s] -gt $StateRank[$worst]) { $worst = $s } }
    $overall = 'PATCHED'
    if ($worst -eq 'Unpatched' -or $worst -eq 'NoFix') { $overall = 'UNPATCHED' }
    elseif ($worst -eq 'Review') { $overall = 'REVIEW' }
    elseif ($restartNeeded -or $recycleNeeded) { $overall = 'RESTART NEEDED' }

    $tail = @()
    if ($failedRel.Count -gt 0) { $tail += "install failed $($failedRel -join ',')" }
    if ($restartNeeded) { $tail += 'restart pending' } elseif ($recycleNeeded) { $tail += 'recycle app pools' }
    $text = if ($overall -eq 'PATCHED') { "PATCHED ($($parts -join ', '))" } else { "${overall}: $($parts -join ', ')" }
    if ($tail.Count -gt 0) { $text += " | $($tail -join '; ')" }
    $text += " [$today]"
    if ($text.Length -gt 200) { $text = $text.Substring(0, 197) + '...' }
    Write-Log "Patch verdict: $text" $(if ($overall -eq 'PATCHED') { 'Success' } else { 'Warn' })
    return @{ Overall = $overall; Text = $text }
}

# ------------------------------------------------------------------------------
# 3. IIS logs
# ------------------------------------------------------------------------------
$LogHits = New-Object System.Collections.ArrayList

function Get-PayloadType {
    param([string]$Text)
    if ($Text -match 'WScript\.Shell') { return 'Command (WScript.Shell)' }
    if ($Text -match 'Process\.Start|ProcessStartInfo') { return 'Command (Process.Start)' }
    if ($Text -match 'whoami|cmd(\.exe)?[+ /]') { return 'Command' }
    if ($Text -match 'NEMESIIS-R|MachineName') { return 'Echo / fingerprint' }
    if ($Text -match 'X-Marker|X-VulTriggered') { return 'Marker header probe' }
    if ($Text -match 'preflight') { return 'Recon' }
    return 'Other'
}

function Invoke-LogScan {
    Write-Section '3. IIS logs'

    $files = @()
    if ($LogPath) {
        if (Test-Path -LiteralPath $LogPath -PathType Leaf) {
            $files = @(Get-Item -LiteralPath $LogPath)
        } elseif (Test-Path -LiteralPath $LogPath) {
            $files = @(Get-ChildItem -LiteralPath $LogPath -Recurse -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })
        } else {
            throw "LogPath not found: $LogPath"
        }
    } else {
        $folders = @(Get-IisLogFolders)
        if ($folders.Count -eq 0) {
            Add-Finding 'Warn' 'IIS logs' 'No IIS log folder found; logs were not scanned.'
            return
        }
        Write-Log "Log folders: $($folders -join ', ')"
        foreach ($d in $folders) {
            $files += @(Get-ChildItem -LiteralPath $d -Recurse -Filter '*.log' -ErrorAction SilentlyContinue |
                Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -ge $startLocal })
        }
    }
    if ($files.Count -eq 0) {
        Add-Finding 'Warn' 'IIS logs' "No IIS log files written since $startText UTC."
        return
    }

    $iocIps = @($PublishedIocIps)
    if ($ExtraIocIps) { $iocIps += @($ExtraIocIps -split '[,; ]+' | Where-Object { $_ }) }
    $ipAlternation = ($iocIps | ForEach-Object { [regex]::Escape($_.Trim()) }) -join '|'

    $opts = [Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled'
    $rxExploit = New-Object Text.RegularExpressions.Regex($ExploitPattern, $opts)
    $rxShell   = New-Object Text.RegularExpressions.Regex($WebShellStemPattern, $opts)
    $rxC2      = New-Object Text.RegularExpressions.Regex($C2StemPattern, $opts)
    $rxIp      = New-Object Text.RegularExpressions.Regex("(^|\s)($ipAlternation)(\s|$)", $opts)
    $rxUa      = New-Object Text.RegularExpressions.Regex('nemesiis', $opts)
    # Cheap first pass so most lines cost one regex test.
    $rxAny     = New-Object Text.RegularExpressions.Regex("$ExploitPattern|nemesiis|\.aspx|swagger|(^|\s)($ipAlternation)(\s|$)", $opts)
    $rxBuild   = New-Object Text.RegularExpressions.Regex('aspnet_webadmin_[0-9a-f]+_([0-9.]+)_', $opts)

    $totalLines = 0
    foreach ($file in ($files | Sort-Object FullName)) {
        $idx = @{}
        $lines = 0
        $fs = New-Object IO.FileStream($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try {
            $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)
            try {
                while ($null -ne ($line = $sr.ReadLine())) {
                    if ($line.StartsWith('#')) {
                        if ($line.StartsWith('#Fields:')) {
                            $idx = @{}
                            $names = $line.Substring(8).Trim().Split(' ')
                            for ($i = 0; $i -lt $names.Length; $i++) { $idx[$names[$i]] = $i }
                        }
                        continue
                    }
                    $lines++
                    if (-not $rxAny.IsMatch($line)) { continue }
                    if ($idx.Count -eq 0) { continue }   # not a W3C log
                    $c = $line.Split(' ')

                    $get = { param($n) if ($idx.ContainsKey($n) -and $idx[$n] -lt $c.Length) { $c[$idx[$n]] } else { '' } }
                    $time = "$(& $get 'date') $(& $get 'time')"
                    if ($time.Trim() -and $time -lt $startText) { continue }
                    $method = & $get 'cs-method'
                    $stem   = & $get 'cs-uri-stem'
                    $query  = & $get 'cs-uri-query'
                    $ua     = & $get 'cs(User-Agent)'
                    $ip     = & $get 'c-ip'
                    $status = & $get 'sc-status'
                    $text   = "$stem $query $ua"
                    # The payload is in the URL; a NemesIIS user agent alone is a scanner.
                    $isPayload = $rxExploit.IsMatch("$stem $query")

                    $kind = $null
                    if ($isPayload -or $rxUa.IsMatch($ua)) { $kind = 'NemesIIS' }
                    elseif ($rxShell.IsMatch($stem) -and $status -eq '200' -and $method -ne 'OPTIONS') { $kind = 'Web shell name' }
                    elseif ($rxC2.IsMatch($stem)) { $kind = 'C2 path' }
                    elseif ($rxIp.IsMatch(" $ip ")) { $kind = 'IOC IP' }
                    if (-not $kind) { continue }

                    # A 200 or 500 to a payload can mean the code ran; IIS answers
                    # OPTIONS with 200 for any path, so it never counts.
                    $class = 'Other'
                    if ($kind -ne 'NemesIIS') { $class = 'Indicator' }
                    elseif (-not $isPayload) { $class = 'Recon (user agent only)' }
                    elseif ($method -eq 'OPTIONS') { $class = 'Other' }
                    elseif ($status -eq '200' -or $status -eq '500') { $class = 'Possible execution' }
                    elseif ($status -eq '404') { $class = 'Failed (404)' }
                    elseif ($status -eq '400') { $class = 'Rejected (400)' }

                    $m = $rxBuild.Match($text)
                    [void]$LogHits.Add((New-Object PSObject -Property @{
                        Time = $time; ClientIP = $ip; Method = $method; Status = $status
                        SubStatus = (& $get 'sc-substatus'); Win32Status = (& $get 'sc-win32-status')
                        BytesSent = (& $get 'sc-bytes'); TimeTakenMs = (& $get 'time-taken')
                        Kind = $kind; Class = $class; Payload = (Get-PayloadType $text)
                        WinSxsBuild = $(if ($m.Success) { $m.Groups[1].Value } else { '' })
                        UserAgent = (Limit-Text $ua 150); UriStem = (Limit-Text $stem 400)
                        File = $file.FullName
                    }))
                }
            } finally { $sr.Close() }
        } finally { $fs.Close() }
        $totalLines += $lines
    }
    Write-Log "Scanned $($files.Count) log file(s), $totalLines request line(s), from $startText UTC."

    $hits = @($LogHits | Where-Object { $_.Kind -eq 'NemesIIS' })
    if ($hits.Count -eq 0) {
        Add-Finding 'Info' 'IIS logs' 'No NemesIIS requests found in the IIS logs.'
    } else {
        $ips = @($hits | ForEach-Object { $_.ClientIP } | Sort-Object -Unique)
        $first = ($hits | Sort-Object Time | Select-Object -First 1).Time
        $last  = ($hits | Sort-Object Time | Select-Object -Last 1).Time
        Add-Finding 'Warn' 'IIS logs' "$($hits.Count) NemesIIS request(s) from $($ips.Count) source IP(s), $first to $last UTC."
        $hits | Group-Object Class | Sort-Object Name | ForEach-Object { Write-Log "  $($_.Name): $($_.Count)" }

        $exec = @($hits | Where-Object { $_.Class -eq 'Possible execution' } | Sort-Object Time)
        foreach ($h in $exec) {
            Add-Finding 'Alert' 'IIS logs' "Possible code execution: $($h.Method) from $($h.ClientIP) at $($h.Time) UTC got $($h.Status) ($($h.Payload), $($h.BytesSent) bytes, $($h.TimeTakenMs) ms)" "build $($h.WinSxsBuild) | $(Limit-Text $h.UriStem 160)"
        }
        $builds = @($exec | Where-Object { $_.WinSxsBuild } | ForEach-Object { $_.WinSxsBuild } | Sort-Object -Unique)
        if ($builds.Count -gt 0) { Write-Log "WinSxS build(s) that drew 200/500 (likely present on this server): $($builds -join ', ')" }
        Write-Log "Source IPs: $($ips -join ', ')"
    }
    foreach ($h in @($LogHits | Where-Object { $_.Kind -ne 'NemesIIS' })) {
        Add-Finding 'Alert' 'IIS logs' "$($h.Kind): $($h.Method) $($h.UriStem) from $($h.ClientIP) at $($h.Time) UTC got $($h.Status)"
    }
}

# ------------------------------------------------------------------------------
# 4. ASP.NET events
# ------------------------------------------------------------------------------
function Invoke-AspNetEventCheck {
    Write-Section '4. ASP.NET events (Application log 1309/1310)'
    $events = @(Get-EventsSince -LogName 'Application' -Ids @(1309, 1310) -Since $startLocal | Where-Object { "$($_.ProviderName)" -like 'ASP.NET*' })
    $matched = 0
    foreach ($e in $events) {
        if ("$($e.Message)" -match $CompiledMarkerPattern) {
            $matched++
            $url = if ("$($e.Message)" -match 'Request URL:\s*(.+)') { $Matches[1].Trim() } else { '' }
            $ip  = if ("$($e.Message)" -match 'User host address:\s*(.+)') { $Matches[1].Trim() } else { '' }
            Add-Finding 'Alert' 'ASP.NET events' "Event $($e.Id) at $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) local references WinSxS or payload code (client $ip)" (Limit-Text $url 250)
        }
    }
    Add-Finding 'Info' 'ASP.NET events' "$($events.Count) ASP.NET 1309/1310 event(s) since the start time; $matched reference NemesIIS markers."
}

# ------------------------------------------------------------------------------
# 5. Processes started by w3wp.exe
# ------------------------------------------------------------------------------
function Get-ChildSeverity {
    param([string]$Image)
    $name = [IO.Path]::GetFileName("$Image").ToLower()
    if ($SuspiciousChildren -contains $name) { return 'Alert' }
    if ($CompilerChildren -contains $name) { return 'Info' }
    return 'Warn'
}

function Invoke-ProcessCheck {
    Write-Section '5. Processes started by w3wp.exe'
    $t = Get-XPathTime
    $w3wpPaths = @("$env:windir\System32\inetsrv\w3wp.exe", "$env:windir\SysWOW64\inetsrv\w3wp.exe")
    $compilers = 0

    # Sysmon event 1 (ParentImage)
    $parentOr = ($w3wpPaths | ForEach-Object { "Data[@Name='ParentImage']='$_'" }) -join ' or '
    $sysmon = @(Get-EventsSince -LogName 'Microsoft-Windows-Sysmon/Operational' -XPath "*[System[(EventID=1) and $t]] and *[EventData[$parentOr]]")
    foreach ($e in $sysmon) {
        $img = if ("$($e.Message)" -match '(?m)^Image:\s*(.+)$') { $Matches[1].Trim() } else { '' }
        $cmd = if ("$($e.Message)" -match '(?m)^CommandLine:\s*(.+)$') { $Matches[1].Trim() } else { '' }
        $sev = Get-ChildSeverity $img
        if ($sev -eq 'Info') { $compilers++; continue }
        Add-Finding $sev 'Processes' "Sysmon: w3wp.exe started $img at $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) local" (Limit-Text $cmd 250)
    }

    # Security 4688 with ParentProcessName (Server 2016+)
    $parentOr = ($w3wpPaths | ForEach-Object { "Data[@Name='ParentProcessName']='$_'" }) -join ' or '
    $sec = @(Get-EventsSince -LogName 'Security' -XPath "*[System[(EventID=4688) and $t]] and *[EventData[$parentOr]]")
    foreach ($e in $sec) {
        $img = Get-EventProperty $e 5
        $cmd = Get-EventProperty $e 8
        $sev = Get-ChildSeverity $img
        if ($sev -eq 'Info') { $compilers++; continue }
        Add-Finding $sev 'Processes' "4688: w3wp.exe started $img at $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) local" (Limit-Text $cmd 250)
    }
    if ($compilers -gt 0) { Add-Finding 'Info' 'Processes' "$compilers compiler process(es) (vbc/csc) started by w3wp.exe; normal for ASP.NET, but expected around any payload compile." }

    # whoami.exe runs (any parent; older 4688 has no parent name)
    $whoOr = (@("$env:windir\System32\whoami.exe", "$env:windir\SysWOW64\whoami.exe") | ForEach-Object { "Data[@Name='NewProcessName']='$_'" }) -join ' or '
    foreach ($e in @(Get-EventsSince -LogName 'Security' -XPath "*[System[(EventID=4688) and $t]] and *[EventData[$whoOr]]")) {
        Add-Finding 'Warn' 'Processes' "whoami.exe ran at $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) local as $(Get-EventProperty $e 1)" (Get-EventProperty $e 13)
    }

    # Is process auditing on at all?
    $sysmonOn = @(Get-EventsSince -LogName 'Microsoft-Windows-Sysmon/Operational' -XPath "*[System[(EventID=1)]]" -Max 1).Count -gt 0
    $auditOn  = @(Get-EventsSince -LogName 'Security' -XPath "*[System[(EventID=4688) and $t]]" -Max 1).Count -gt 0
    if (-not $sysmonOn -and -not $auditOn) {
        Add-Finding 'Warn' 'Processes' 'No Sysmon or 4688 process-creation events since the start time: process history is not available here. Check EDR telemetry.'
    } else {
        $sources = @()
        if ($sysmonOn) { $sources += 'Sysmon' }
        if ($auditOn)  { $sources += 'Security 4688' }
        Add-Finding 'Info' 'Processes' "Process history sources: $($sources -join ', ')"
    }

    # Live children of w3wp.exe
    $procs = @(Get-WmiData 'Win32_Process')
    $w3wpIds = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
    foreach ($p in @($procs | Where-Object { $w3wpIds -contains $_.ParentProcessId })) {
        $sev = Get-ChildSeverity $p.Name
        if ($sev -eq 'Info') { continue }
        Add-Finding $sev 'Processes' "Running now: w3wp.exe (PID $($p.ParentProcessId)) child $($p.Name) PID $($p.ProcessId)" (Limit-Text "$($p.CommandLine)" 250)
    }
}

# ------------------------------------------------------------------------------
# 6. Temporary ASP.NET Files
# ------------------------------------------------------------------------------
function Invoke-CompiledOutputCheck {
    Write-Section '6. Temporary ASP.NET Files'
    $roots = @()
    foreach ($fw in @('Framework', 'Framework64')) {
        foreach ($clr in @('v4.0.30319', 'v2.0.50727')) {
            $d = Join-Path $env:windir "Microsoft.NET\$fw\$clr\Temporary ASP.NET Files"
            if (Test-Path -LiteralPath $d) { $roots += $d }
        }
    }
    $scanned = 0; $matched = 0
    foreach ($r in $roots) {
        $files = @(Get-ChildItem -LiteralPath $r -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
            -not $_.PSIsContainer -and $_.LastWriteTime -ge $startLocal -and $_.Length -lt 2MB -and
            @('.compiled', '.vb', '.cs', '.xml', '.cmdline', '.out', '.err') -contains $_.Extension.ToLower() })
        foreach ($f in $files) {
            $scanned++
            try { $text = Read-TextFile $f.FullName } catch { continue }
            if ($text -match $CompiledMarkerPattern) {
                $matched++
                Add-Finding 'Alert' 'Compiled output' "Compiled file written $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) local references WinSxS or payload code" $f.FullName
            }
        }
    }
    Add-Finding 'Info' 'Compiled output' "$scanned compiled file(s) written since the start time checked in $($roots.Count) folder(s); $matched match."
}

# ------------------------------------------------------------------------------
# 7. Web roots
# ------------------------------------------------------------------------------
$WebRootChanges = New-Object System.Collections.ArrayList

function Invoke-WebRootCheck {
    param([string[]]$Roots)
    Write-Section '7. Web roots: files created or changed since the start time'
    $scriptExt = @('.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.asp', '.cshtml', '.vbhtml', '.svc', '.soap', '.rem', '.php', '.jsp')
    $binExt    = @('.dll', '.exe', '.ps1', '.bat', '.cmd', '.vbs', '.js', '.b64', '.txt')
    $cfgExt    = @('.config')
    foreach ($root in $Roots) {
        Write-Log "Sweeping $root"
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
            -not $_.PSIsContainer -and ($_.LastWriteTime -ge $startLocal -or $_.CreationTime -ge $startLocal) })
        $shown = 0
        foreach ($f in $files) {
            $ext = $f.Extension.ToLower()
            $isScript = $scriptExt -contains $ext
            if (-not ($isScript -or ($binExt -contains $ext) -or ($cfgExt -contains $ext))) { continue }

            $sev = 'Warn'; $why = 'changed'
            if ($f.Name -match '^w[0-9a-f]{8}\.aspx$') { $sev = 'Alert'; $why = 'web shell naming pattern (w + 8 hex)' }
            elseif ($f.Name -eq 'zz_probe.txt') { $sev = 'Alert'; $why = 'published probe artifact' }
            elseif ($ext -eq '.txt') { continue }
            elseif ($isScript -and $f.Length -lt 1MB) {
                try { if ((Read-TextFile $f.FullName) -match $WebShellCodePattern) { $sev = 'Alert'; $why = "web shell code ($($Matches[0]))" } } catch { }
            }
            [void]$WebRootChanges.Add((New-Object PSObject -Property @{
                Severity = $sev; Reason = $why; Path = $f.FullName; Size = $f.Length
                Created = $f.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'); Modified = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
            }))
            $quiet = ($sev -ne 'Alert' -and $shown -ge 25)
            if (-not $quiet) { $shown++ }
            Add-Finding $sev 'Web roots' "$why (created $($f.CreationTime.ToString('yyyy-MM-dd HH:mm')), modified $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) local)" $f.FullName -Quiet:$quiet
        }
        if ($shown -ge 25) { Write-Log "  (more changed files in webroot-changes.csv)" }
    }
    if ($WebRootChanges.Count -eq 0) { Add-Finding 'Info' 'Web roots' 'No script, binary or config file created or changed since the start time.' }
}

# ------------------------------------------------------------------------------
# 8. IOC files
# ------------------------------------------------------------------------------
function Invoke-IocFileCheck {
    Write-Section '8. Published artifact files'
    $tempDirs = @(Join-Path $env:windir 'Temp')
    $tempDirs += Join-Path $System32 'config\systemprofile\AppData\Local\Temp'
    foreach ($svc in @('LocalService', 'NetworkService')) { $tempDirs += Join-Path $env:windir "ServiceProfiles\$svc\AppData\Local\Temp" }
    $usersRoot = if ($env:PUBLIC) { Split-Path -Parent $env:PUBLIC } else { $null }
    if (-not $usersRoot) { $usersRoot = Join-Path $env:SystemDrive 'Users' }
    foreach ($u in @(Get-ChildItem -LiteralPath $usersRoot -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })) {
        $tempDirs += Join-Path $u.FullName 'AppData\Local\Temp'
    }

    $found = 0
    $exact = Join-Path $env:ProgramData 'winsvc.exe'
    if (Test-Path -LiteralPath $exact) { $found++; Add-Finding 'Alert' 'IOC files' 'Published artifact winsvc.exe' $exact }

    $names = '^(svchost\.exe_\d+\.b64|s\.b64|p\.ps1|svc\.exe|nw\.exe|zz_probe\.txt|o_.{6}\.txt|o|e)$'
    foreach ($d in ($tempDirs | Where-Object { Test-Path -LiteralPath $_ })) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })) {
            $hit = $false
            if ($f.Name -match $names) { $hit = $true }
            elseif ($f.Name -match '^KB\d+\.tmp$' -and $f.LastWriteTime -ge $startLocal) { $hit = $true }
            if ($hit) { $found++; Add-Finding 'Alert' 'IOC files' "Published artifact name ($($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) local)" $f.FullName }
        }
    }
    if ($found -eq 0) { Add-Finding 'Info' 'IOC files' "No published artifact files in $(@($tempDirs | Where-Object { Test-Path -LiteralPath $_ }).Count) temp folder(s) or ProgramData." }
}

# ------------------------------------------------------------------------------
# 9. Persistence
# ------------------------------------------------------------------------------
function Get-RunEntries {
    $entries = @()
    $keys = @('SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')
    $targets = @()
    foreach ($k in $keys) {
        $targets += New-Object PSObject -Property @{ Hive = 'LocalMachine'; Key = $k; Wow64 = $false; Label = "HKLM\$k" }
        $targets += New-Object PSObject -Property @{ Hive = 'LocalMachine'; Key = $k; Wow64 = $true; Label = "HKLM\$k (32-bit)" }
    }
    foreach ($sid in @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -notmatch '_Classes$' })) {
        foreach ($k in $keys) { $targets += New-Object PSObject -Property @{ Hive = 'Users'; Key = "$sid\$k"; Wow64 = $false; Label = "HKU\$sid\$k" } }
    }
    foreach ($t in $targets) {
        $key = Open-RegKey -Hive $t.Hive -SubKey $t.Key -Wow64:$t.Wow64
        if (-not $key) { continue }
        try {
            foreach ($n in $key.GetValueNames()) {
                $entries += New-Object PSObject -Property @{ Location = $t.Label; Name = $n; Command = "$($key.GetValue($n))" }
            }
        } finally { $key.Close() }
    }
    return ,$entries
}

function Invoke-PersistenceCheck {
    Write-Section '9. Persistence'

    foreach ($e in (Get-EventsSince -LogName 'System' -Ids @(7045) -Since $startLocal)) {
        $img = Get-EventProperty $e 1
        $sev = if ($img -match $SuspiciousPathPattern) { 'Alert' } else { 'Warn' }
        Add-Finding $sev 'Persistence' "Service installed at $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) local: $(Get-EventProperty $e 0)" $img
    }
    foreach ($e in (Get-EventsSince -LogName 'Security' -Ids @(4720) -Since $startLocal)) {
        Add-Finding 'Alert' 'Persistence' "Local account created at $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) local: $(Get-EventProperty $e 0)" "by $(Get-EventProperty $e 4)"
    }
    foreach ($e in (Get-EventsSince -LogName 'Security' -Ids @(4732) -Since $startLocal)) {
        $group = Get-EventProperty $e 2
        $sev = if ($group -match 'Administrators|Remote Desktop') { 'Alert' } else { 'Warn' }
        Add-Finding $sev 'Persistence' "Member added to local group $group at $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) local" "member $(Get-EventProperty $e 1) by $(Get-EventProperty $e 6)"
    }

    # Scheduled tasks: task files created or changed since the start time.
    $tasksDir = Join-Path $System32 'Tasks'
    $taskCount = 0
    foreach ($f in @(Get-ChildItem -LiteralPath $tasksDir -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
            -not $_.PSIsContainer -and ($_.LastWriteTime -ge $startLocal -or $_.CreationTime -ge $startLocal) })) {
        $taskCount++
        $cmd = ''
        try {
            $x = [xml](Read-TextFile $f.FullName)
            $cmd = (@($x.Task.Actions.Exec | Where-Object { $_ } | ForEach-Object { "$($_.Command) $($_.Arguments)".Trim() })) -join ' ; '
        } catch { }
        $name = $f.FullName.Substring($tasksDir.Length)
        $sev = 'Warn'
        if ($cmd -match $SuspiciousPathPattern) { $sev = 'Alert' }
        elseif ($name -like '\Microsoft\*') { $sev = 'Info' }
        Add-Finding $sev 'Persistence' "Scheduled task created/changed $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) local: $name" (Limit-Text $cmd 250) -Quiet:($sev -eq 'Info')
    }
    Add-Finding 'Info' 'Persistence' "$taskCount scheduled task file(s) created or changed since the start time (Microsoft tasks listed in findings.csv only)."

    foreach ($r in (Get-RunEntries)) {
        if ($r.Command -match $SuspiciousPathPattern) {
            Add-Finding 'Alert' 'Persistence' "Run entry $($r.Name) in $($r.Location) points to a suspicious path" (Limit-Text $r.Command 250)
        } else {
            Add-Finding 'Info' 'Persistence' "Run entry $($r.Name) in $($r.Location)" (Limit-Text $r.Command 250) -Quiet
        }
    }
}

# ------------------------------------------------------------------------------
# 10. Network and running processes
# ------------------------------------------------------------------------------
function Invoke-NetworkCheck {
    Write-Section '10. Outbound connections and processes in temp folders'
    $procs = @{}
    foreach ($p in @(Get-WmiData 'Win32_Process')) { $procs[[int]$p.ProcessId] = $p }

    # Processes running from temp / shared folders.
    foreach ($p in $procs.Values) {
        $path = "$($p.ExecutablePath)"
        if ($path -match '\\Temp\\|\\Users\\Public\\|^[A-Za-z]:\\ProgramData\\[^\\]+\.exe$') {
            $sev = if ($path -match 'winsvc\.exe|svc\.exe|nw\.exe') { 'Alert' } else { 'Warn' }
            Add-Finding $sev 'Network' "Process running from a temp/shared folder: $($p.Name) PID $($p.ProcessId)" $path
        }
    }

    $netstat = Join-Path $System32 'netstat.exe'
    $lines = @(& $netstat -ano 2>$null)
    $listening = @{}
    $parsed = @()
    foreach ($l in $lines) {
        $c = @("$l".Trim() -split '\s+')
        if ($c.Count -lt 5 -or $c[0] -ne 'TCP') { continue }
        $localPort = $c[1].Substring($c[1].LastIndexOf(':') + 1)
        if ($c[3] -eq 'LISTENING') { $listening[$localPort] = $true; continue }
        if ($c[3] -ne 'ESTABLISHED') { continue }
        $remote = $c[2]
        $remoteIp = $remote.Substring(0, $remote.LastIndexOf(':')).Trim('[', ']')
        $parsed += New-Object PSObject -Property @{ LocalPort = $localPort; Remote = $remote; RemoteIp = $remoteIp; ProcessId = [int]$c[4] }
    }
    $out = 0
    foreach ($conn in $parsed) {
        if ($listening.ContainsKey($conn.LocalPort)) { continue }   # inbound to a listening port
        if (Test-PrivateIp $conn.RemoteIp) { continue }
        $p = $procs[$conn.ProcessId]
        $name = if ($p) { $p.Name } else { "PID $($conn.ProcessId)" }
        $path = if ($p) { "$($p.ExecutablePath)" } else { '' }
        $sev = $null
        if ($name -eq 'w3wp.exe') { $sev = 'Warn' }
        if ($SuspiciousChildren -contains $name.ToLower() -or $path -match '\\Temp\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.exe$') { $sev = 'Alert' }
        if (-not $sev) { continue }
        $out++
        Add-Finding $sev 'Network' "Outbound connection from $name (PID $($conn.ProcessId)) to $($conn.Remote)" $path
    }
    Add-Finding 'Info' 'Network' "$out outbound connection(s) from w3wp.exe or suspicious processes right now. Review firewall/proxy logs for the past window; this only shows current connections."
}

# ------------------------------------------------------------------------------
# 11. Secrets to rotate and machine key age
# ------------------------------------------------------------------------------
function Invoke-SecretsInventory {
    param([string[]]$Roots)
    Write-Section '11. Secrets to rotate (inventory only; nothing is changed)'
    $configs = 0
    foreach ($root in $Roots) {
        foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -Force -Filter 'web.config' -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })) {
            $configs++
            try { $text = Read-TextFile $f.FullName } catch { continue }
            if ($text -match '<machineKey[^>]*validationKey\s*=\s*"(?!AutoGenerate)[0-9A-Fa-f]') {
                Add-Finding 'Info' 'Rotate' 'Explicit machineKey: generate new keys after cleanup (a stolen key allows ViewState code execution even after patching).' $f.FullName
            }
            if ($text -match '(?i)<add[^>]*connectionString\s*=\s*"[^"]*(password|pwd)\s*=') {
                Add-Finding 'Info' 'Rotate' 'Connection string with a password: rotate that account.' $f.FullName
            }
        }
    }
    Add-Finding 'Info' 'Rotate' "$configs web.config file(s) checked. Also rotate app pool identity passwords for custom accounts."

    if (-not $DoKeys) { Write-Log 'machineKey age skipped (IIS_AUDIT_KEYS off).'; return }

    # Auto-generated ASP.NET keys (HKLM\SOFTWARE\Microsoft\ASP.NET\<ver>\AutoGenKeys\<SID>).
    # Read only: the original audit mounted user hives, which this does not.
    $baseline = if ($script:KeyBaseline) { $script:KeyBaseline } else { $startLocal }
    $keyCount = 0; $oldKeys = 0
    foreach ($ver in @('4.0.30319.0', '2.0.50727.0')) {
        foreach ($wow in @($false, $true)) {
            $root = Open-RegKey -SubKey "SOFTWARE\Microsoft\ASP.NET\$ver\AutoGenKeys" -Wow64:$wow
            if (-not $root) { continue }
            try {
                foreach ($sid in $root.GetSubKeyNames()) {
                    $k = $root.OpenSubKey($sid)
                    if (-not $k) { continue }
                    $created = $null
                    try {
                        $raw = $k.GetValue('AutoGenKeyCreationTime')
                        if ($raw -is [byte[]]) { $raw = [BitConverter]::ToInt64($raw, 0) }
                        if ($null -ne $raw) { $created = [DateTime]::FromFileTimeUtc([long]$raw).ToLocalTime() }
                    } catch { } finally { $k.Close() }
                    if (-not $created) { continue }
                    $who = $sid
                    try { $who = (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value } catch { }
                    $keyCount++
                    $older = ($created -lt $baseline)
                    if ($older) { $oldKeys++ }
                    Add-Finding 'Info' 'Rotate' "ASP.NET $ver$(if ($wow) { ' (32-bit)' }) auto-generated key for $who created $($created.ToString('yyyy-MM-dd'))$(if ($older) { ', older than the patch' })"
                }
            } finally { $root.Close() }
        }
    }
    if ($keyCount -eq 0) {
        Add-Finding 'Info' 'Rotate' 'No auto-generated machine keys in HKLM. Pools that run as a user or as LocalSystem keep theirs in that profile or in LSA secrets.'
    } elseif ($oldKeys -gt 0) {
        Add-Finding 'Info' 'Rotate' "$oldKeys auto-generated key(s) predate the patch ($($baseline.ToString('yyyy-MM-dd'))). IISBleed can leak the machineKey and patching does not undo it: if this server was reachable unpatched, delete the key(s) and recycle the pools to rotate."
    }
}

# ==============================================================================
# Main
# ==============================================================================
$compromise = @()
$patch = $null
$RunFolderReady = $false
try {
    $today = (Get-Date).ToString('yyyy-MM-dd')
    $startUtc = [DateTime]::Parse($StartTime, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal')
    $startLocal = $startUtc.ToLocalTime()
    $startText  = $startUtc.ToString('yyyy-MM-dd HH:mm:ss')
    $script:KeyBaseline = $null

    # Results go to a new folder for each run under the output root.
    $OutputRoot = if ($OutputPath) { $OutputPath } else { 'C:\Temp\Audit' }
    $RunName = "$env:COMPUTERNAME-$((Get-Date).ToString('yyyyMMdd-HHmmss'))"
    $OutputPath = Join-Path $OutputRoot $RunName
    $ZipPath = Join-Path $OutputRoot "$RunName.zip"
    $Restrict = -not $LogsOnly      # elevated (checked above) unless logs-only

    Write-Host '============================================================'
    Write-Host 'IIS December 2026 audit: NemesIIS, CVE-2026-105519, IISBleed'
    Write-Host '============================================================'
    Write-Log "Computer: $env:COMPUTERNAME | PowerShell $($PSVersionTable.PSVersion)$(if ($Is32On64) { ' (32-bit on 64-bit Windows)' })"
    Write-Log "Window: from $startText UTC ($($startLocal.ToString('yyyy-MM-dd HH:mm:ss')) local) to now"
    $on = @(); $off = @()
    foreach ($pair in @(@('patches', $DoPatches), @('compromise', $DoIoc), @('logs', $DoLogs), @('keys', $DoKeys), @('history', $DoHistory))) {
        if ($pair[1]) { $on += $pair[0] } else { $off += $pair[0] }
    }
    Write-Log "Checks on: $($on -join ', ')$(if ($off.Count) { " | off: $($off -join ', ')" })"
    if ($LogsOnly) { Write-Log 'Logs-only mode: host checks skipped, no fields written.' }

    # --------------------------------------------------------------------------
    # 1. IIS
    # --------------------------------------------------------------------------
    if (-not $LogsOnly) {
        Write-Section '1. IIS'
        $iis = Get-IisInventory
        Write-Log "IIS: $($iis.Value)"
        Write-NinjaResult -Name $VersionField -Value $iis.Value -What "'$($iis.Value)'"
        if (-not $iis.Present) {
            if (-not $Force) {
                $na = "Not applicable (no IIS) [$today]"
                Write-Log 'No IIS web server (W3SVC) on this device: nothing to audit.'
                Write-NinjaResult -Name $PatchField -Value $na -What "'$na'"
                Write-NinjaResult -Name $IocField -Value $na -What "'$na'"
                exit 0
            }
            Write-Log 'No IIS web server found; continuing because Force is set.' 'Warn'
        }
    }

    New-AuditFolder -Path $OutputRoot -Restrict $Restrict
    New-AuditFolder -Path $OutputPath -Restrict $Restrict
    $RunFolderReady = $true
    Write-Log "Output: $OutputPath"

    # --------------------------------------------------------------------------
    # 2-11. Checks
    # --------------------------------------------------------------------------
    if ($DoPatches) { $patch = @(Invoke-PatchCheck)[-1] }

    $webRoots = @()
    if ($DoIoc -and -not $LogsOnly) { $webRoots = @(Get-IisPhysicalPaths) }

    if ($DoIoc -and $DoLogs) { Invoke-LogScan }

    if ($DoIoc -and -not $LogsOnly) {
        Invoke-AspNetEventCheck
        Invoke-ProcessCheck
        Invoke-CompiledOutputCheck
        Invoke-WebRootCheck -Roots $webRoots
        Invoke-IocFileCheck
        Invoke-PersistenceCheck
        Invoke-NetworkCheck
        Invoke-SecretsInventory -Roots $webRoots
    }

    # --------------------------------------------------------------------------
    # Output files
    # --------------------------------------------------------------------------
    Export-AuditCsv -Rows $Findings -Path (Join-Path $OutputPath 'findings.csv') -Columns @('Severity', 'Check', 'Detail', 'Evidence')
    Export-AuditCsv -Rows $LogHits -Path (Join-Path $OutputPath 'iis-log-hits.csv') -Columns @('Time', 'ClientIP', 'Method', 'Status', 'SubStatus', 'Win32Status', 'BytesSent', 'TimeTakenMs', 'Kind', 'Class', 'Payload', 'WinSxsBuild', 'UserAgent', 'UriStem', 'File')
    Export-AuditCsv -Rows $WebRootChanges -Path (Join-Path $OutputPath 'webroot-changes.csv') -Columns @('Severity', 'Reason', 'Path', 'Size', 'Created', 'Modified')

    # --------------------------------------------------------------------------
    # Verdicts
    # --------------------------------------------------------------------------
    $alerts = @($Findings | Where-Object { $_.Severity -eq 'Alert' })
    $warns  = @($Findings | Where-Object { $_.Severity -eq 'Warn' })
    $compromise = @($alerts | Where-Object { $_.Check -ne 'Patch' })
    $execHits = @($LogHits | Where-Object { $_.Class -eq 'Possible execution' }).Count

    $iocText = $null
    if ($DoIoc) {
        if ($compromise.Count -gt 0) {
            $iocText = "INDICATORS ($($compromise.Count))"
            if ($execHits -gt 0) { $iocText += ", $execHits possible exec in IIS logs" }
        } else {
            $iocText = 'No compromise indicators'
            if (-not $DoLogs) { $iocText += ' (logs not scanned)' }
        }
        $iocText += " [$today]"
    }

    $summary = @('', '============================================================',
                 "Alerts: $($alerts.Count) | Warnings: $($warns.Count) | Findings: $($Findings.Count)")
    if ($patch)   { $summary += "Patch:      $($patch.Text)" }
    if ($iocText) { $summary += "Compromise: $iocText" }
    $summary += "Results:    $ZipPath"
    if ($compromise.Count -gt 0) {
        $summary += 'Next: treat the server as compromised. Isolate it, preserve evidence, then rotate'
        $summary += 'machineKeys and credentials (section 11) and block the source IPs.'
    }
    $summary += '============================================================'
    foreach ($l in $summary) { Write-Host $l; [void]$DetailLines.Add($l) }

    if (-not $LogsOnly) {
        if ($patch)   { Write-NinjaResult -Name $PatchField -Value $patch.Text -What 'the patch verdict' }
        if ($iocText) { Write-NinjaResult -Name $IocField -Value $iocText -What 'the compromise verdict' }
        if ($DetailField) {
            $text = ($DetailLines -join "`n")
            if ($text.Length -gt 9500) { $text = $text.Substring(0, 9500) + "`n...(truncated)" }
            Write-NinjaResult -Name $DetailField -Value $text -What 'the detail'
        }
    }

    # --------------------------------------------------------------------------
    # Console log and zip (a zip failure does not fail the audit)
    # --------------------------------------------------------------------------
    [IO.File]::WriteAllText((Join-Path $OutputPath 'audit-log.txt'), ($DetailLines -join "`r`n"), (New-Object Text.UTF8Encoding($true)))
    try {
        $how = Compress-AuditFolder -Folder $OutputPath -ZipPath $ZipPath
        Write-Log "Results zipped ($how): $ZipPath" 'Success'
    } catch {
        Write-Log "Could not zip the results ($($_.Exception.Message)); copy the folder instead: $OutputPath" 'Warn'
    }

} catch {
    Write-Log "Unhandled error: $($_.Exception.Message)" 'Error'
    if ($RunFolderReady) {
        try { [IO.File]::WriteAllText((Join-Path $OutputPath 'audit-log.txt'), ($DetailLines -join "`r`n"), (New-Object Text.UTF8Encoding($true))) } catch { }
    }
    if (-not $LogsOnly) {
        foreach ($f in @($PatchField, $IocField)) {
            if ($f) { try { [void](Set-NinjaField -Name $f -Value 'Failed audit') } catch { } }
        }
    }
    exit 1
}

if ($compromise.Count -gt 0) { exit 3 }
if ($patch -and $patch.Overall -ne 'PATCHED') { exit 2 }
exit 0

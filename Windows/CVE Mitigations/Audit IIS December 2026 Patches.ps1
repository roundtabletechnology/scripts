<#
.SYNOPSIS
    Audits an IIS server for the December 2026 IIS fixes: NemesIIS (CVE-2026-142748,
    .NET Framework), CVE-2026-105519 (IIS) and IISBleed (CVE-2026-145705, HTTP.sys).
    Writes a one-line patch verdict and the IIS version to NinjaOne custom fields.

.DESCRIPTION
    Patch status only, read-only, safe to schedule against every server. It does not
    look for signs of compromise: "Detect CVE-2026-142748 NemesIIS.ps1" does that, and
    is run on purpose on the servers that need it (Defender blocks that one).

      1. IIS          Role / feature, W3SVC, version and IIS Express, in the same
                      format as "Get IIS Version.ps1" (field iisInstalled). A device
                      without an IIS web server reports "Not applicable" and stops.
      2. Patch status
         NemesIIS     System.Web.dll file version (the GAC copy ASP.NET loads) against
                      the fixed build for the installed .NET line. The .NET 3.5 copy
                      counts only when an app pool runs v2.0. IIS without ASP.NET is
                      not applicable.
         CVE-2026-105519 and IISBleed
                      This OS's KB (or hotpatch KB), or an OS revision at or above the
                      fixed one, so a later cumulative also counts. Hotpatch revisions
                      are lower than the normal update's and are matched exactly.
         Also         Which policy-list KBs are installed, failed install attempts
                      (Windows Update history), restart pending, w3wp.exe workers
                      started before a fix was installed, and the IISBleed surface
                      (HTTP/2 or HTTP/3 enabled with an HTTPS binding).

    Verdict (field iisPatchStatus), worst first:
      UNPATCHED       a fix is missing, or the OS has no fix (NO FIX)
      REVIEW          this OS build is not in the patch table
      RESTART NEEDED  patched on disk, not loaded yet
      PATCHED         everything present and loaded
      Not applicable  no IIS web server
    Example:
      UNPATCHED: .NET ok, IIS-OOB MISSING, HTTP.sys ok | install failed KB5143581 [2026-12-21]

.PARAMETER ExtraKbs
    Comma-separated KB numbers to add to the policy KB list.

.PARAMETER Force
    Run the checks even when IIS is not found (for testing on a workstation).

.NOTES
    Designed for NinjaOne RMM deployment at SYSTEM level. Also runs directly with
    Administrator rights. Typical run time is under a minute; the Windows Update
    history read is the slowest part.

    Compatible with Windows PowerShell 2.0 through 5.1 and PowerShell 7. Keep it that
    way when editing: no Requires statement of any kind (not even in a comment), no
    Get-CimInstance / [PSCustomObject] / ConvertTo-Json / .NET 4 APIs without a
    fallback, wrap collections in @(), and keep the script ASCII. In this help block,
    never start a line with a dot followed by a word.

    Keep compromise checks and exploit strings OUT of this script. They are why
    Defender blocks the Detect script, and this one must run fleet-wide without
    tripping Defender (or an EDR that responds to Defender detections).

    The KB numbers, fixed OS revisions and fixed file versions are in the patch
    tables near the top of the script, with their sources (Microsoft's December
    2026 security update data, checked 2026-12-21). Edit them there. Windows Server
    2008 R2, 2012 and 2012 R2 have no fix for any of the three and report
    UNPATCHED (NO FIX); Server 2016 is not affected by IISBleed.

    Environment Variables (NinjaOne script variables). Checkboxes arrive as the
    text "true" or "false"; create the default-on one with a default of checked.
      IIS_AUDIT_HISTORY   - (checkbox, default on)  Read the Windows Update history
                            (failed installs, install times).
      IIS_AUDIT_FORCE     - (checkbox, default off) Same as -Force.
      IIS_AUDIT_EXTRA_KBS - (text, optional) Same as -ExtraKbs.
      IIS_PATCH_FIELD     - (text, default "iisPatchStatus") Text field, patch verdict.
      IIS_VERSION_FIELD   - (text, default "iisInstalled") Text field, IIS version, same
                            values as "Get IIS Version.ps1".
      IIS_DETAIL_FIELD    - (text, default "none") Multi-line field for the full log.
      "none" skips a field write (an empty variable may arrive unset, which means
      the default).

    Exit codes: 0 = PATCHED or not applicable,
                1 = the script failed, or was not run as Administrator / SYSTEM,
                2 = UNPATCHED, REVIEW or RESTART NEEDED (NinjaOne shows a failure so
                    the device gets attention).

.EXAMPLE
    .\Audit IIS December 2026 Patches.ps1

.EXAMPLE
    .\Audit IIS December 2026 Patches.ps1 -Force -ExtraKbs 'KB5139773'
#>

param(
    [string]$ExtraKbs,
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

$v = Get-EnvSetting @('IIS_AUDIT_EXTRA_KBS'); if ($v) { $ExtraKbs = $v }
if ((Get-EnvSetting @('IIS_AUDIT_FORCE')) -eq 'true') { $Force = [switch]$true }
$DoHistory = Test-EnvOn 'IIS_AUDIT_HISTORY' $true

function Get-FieldName {
    param([string]$Name, [string]$Default)
    $v = Get-EnvSetting @($Name)
    if ($null -eq $v) { $v = $Default }
    if ($v -eq 'none') { return '' }
    return $v
}
$PatchField   = Get-FieldName 'IIS_PATCH_FIELD'   'iisPatchStatus'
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
if ($ExtraKbs) {
    foreach ($k in @($ExtraKbs -split '[,; ]+' | Where-Object { $_ })) {
        $k = $k.Trim().ToUpper()
        if ($k -notmatch '^KB') { $k = "KB$k" }
        if ($PolicyKbs -notcontains $k) { $PolicyKbs += $k }
    }
}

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

# ------------------------------------------------------------------------------
# Administrator check at runtime (SYSTEM counts as Administrator); see NOTES.
# ------------------------------------------------------------------------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Log 'This script must run as Administrator or SYSTEM.' 'Error'
    exit 1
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
# IIS configuration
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

# ==============================================================================
# Main
# ==============================================================================
$patch = $null
try {
    $today = (Get-Date).ToString('yyyy-MM-dd')
    Write-Host '============================================================'
    Write-Host 'IIS December 2026 patch audit: NemesIIS, CVE-2026-105519, IISBleed'
    Write-Host '============================================================'
    Write-Log "Computer: $env:COMPUTERNAME | PowerShell $($PSVersionTable.PSVersion)$(if ($Is32On64) { ' (32-bit on 64-bit Windows)' })"

    Write-Section '1. IIS'
    $iis = Get-IisInventory
    Write-Log "IIS: $($iis.Value)"
    Write-NinjaResult -Name $VersionField -Value $iis.Value -What "'$($iis.Value)'"
    if (-not $iis.Present) {
        if (-not $Force) {
            $na = "Not applicable (no IIS) [$today]"
            Write-Log 'No IIS web server (W3SVC) on this device: nothing to audit.'
            Write-NinjaResult -Name $PatchField -Value $na -What "'$na'"
            exit 0
        }
        Write-Log 'No IIS web server found; continuing because Force is set.' 'Warn'
    }

    $patch = @(Invoke-PatchCheck)[-1]

    Write-Host ''
    Write-Host '============================================================'
    Write-Host "Result: $($patch.Text)"
    Write-Host '============================================================'

    Write-NinjaResult -Name $PatchField -Value $patch.Text -What 'the patch verdict'
    if ($DetailField) {
        $text = ($DetailLines -join "`n")
        if ($text.Length -gt 9500) { $text = $text.Substring(0, 9500) + "`n...(truncated)" }
        Write-NinjaResult -Name $DetailField -Value $text -What 'the detail'
    }

} catch {
    Write-Log "Unhandled error: $($_.Exception.Message)" 'Error'
    if ($PatchField) { try { [void](Set-NinjaField -Name $PatchField -Value 'Failed audit') } catch { } }
    exit 1
}

if ($patch.Overall -eq 'PATCHED') { exit 0 }
exit 2

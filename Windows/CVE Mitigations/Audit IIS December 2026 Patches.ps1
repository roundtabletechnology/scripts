<#
.SYNOPSIS
    Audits an IIS server for the December 2026 fixes: NemesIIS (CVE-2026-142748, .NET
    Framework), CVE-2026-105519 (IIS access-restriction bypass) and IISBleed
    (CVE-2026-145705, HTTP.sys). Writes a one-line verdict to a NinjaOne custom field.

.DESCRIPTION
    Read-only. Makes no change to the server. Answers one question per server: is it
    patched, and if not, which fix is missing? It does NOT look for signs of compromise;
    run "Detect CVE-2026-142748 NemesIIS.ps1" for that.

    Checks (each can be tuned with script variables, see NOTES):

      1. IIS present     W3SVC service. A server without IIS reports "Not applicable"
                         and exits, so the script can be scheduled against every
                         server. Target it with the iisInstalled field set by
                         "Get IIS Version.ps1" and skip the rest of the fleet.
      2. NemesIIS        System.Web.dll file version (the copy ASP.NET loads, from the
                         GAC) against the fixed build for the installed .NET Framework
                         servicing line. The .NET 3.5 copy counts only when an app pool
                         runs v2.0. Server 2012 / 2012 R2 are reported as having no fix.
                         IIS without ASP.NET is not applicable.
      3. CVE-2026-105519 The out-of-band IIS cumulative for this OS (KB or hotpatch KB),
                         or an OS revision (UBR) at or above the published fixed one.
      4. IISBleed        The December HTTP.sys cumulative for this OS, same rules. Also
                         reports whether the leak is reachable: HTTP/2 over TLS or
                         HTTP/3 enabled in HTTP.sys with an HTTPS binding.
      5. Policy KBs      Which of the early-approval KBs are installed, and which
                         install attempts failed (Windows Update history).
      6. Loaded          Restart pending flags, and updates installed after the last
                         boot while a w3wp.exe worker predates them.
      7. machineKeys     Creation date of each auto-generated ASP.NET machine key.
                         IISBleed can leak the key, and patching does not undo a leak:
                         a key older than the patch is a rotation candidate. Reported
                         in the detail only; it never changes the verdict. Deleting
                         keys is a change and is not done here.

    Verdict, in priority order:
      UNPATCHED       a fix is missing, or the OS has no fix
      REVIEW          no KB is mapped for this OS, or a build is between known fixes
      RESTART NEEDED  patched on disk, not yet loaded
      PATCHED         everything present and loaded
      Not applicable  no IIS (or no ASP.NET for the .NET check)

    Field value example:
      UNPATCHED: .NET MISSING, IIS-OOB ok, HTTP.sys MISSING (h2 reachable) | install failed KB5143581 [2026-12-21]

    The fixed builds and KB numbers are in the tables near the top of the script. They
    came from the in-house assessment script and the Detect script's notes, not from
    Microsoft. Confirm against the MSRC advisories, and edit the tables when Microsoft
    publishes more.

.PARAMETER Force
    Run the checks even when IIS is not found (for testing on a workstation).

.PARAMETER ExtraKbs
    Comma-separated KB numbers to add to the policy list.

.PARAMETER StartTime
    Patch release time, ISO 8601. Default 2026-12-08T00:00:00Z. Machine keys created
    before the first fix installed (or this time, if none is found) are flagged.

.NOTES
    Designed for NinjaOne RMM deployment at SYSTEM level. Also runs directly with
    Administrator rights.

    Compatible with Windows PowerShell 2.0 through 5.1 and PowerShell 7. Keep it that
    way when editing: no Requires statement of any kind (not even in a comment), no
    Get-CimInstance / [PSCustomObject] / ConvertTo-Json / .NET 4 APIs without a
    fallback, wrap collections in @(), and keep the script ASCII. In this help block,
    never start a line with a dot followed by a word.

    This script holds no exploit strings, so Defender should not block it (the Detect
    script is the one that needs the Defender procedure).

    Environment Variables (NinjaOne script variables). Checkbox variables arrive as
    the text "true" or "false"; give the default-on ones a default of checked.
      IIS_AUDIT_KEYS         - (checkbox, default on) machineKey age audit. "false" skips it.
      IIS_AUDIT_HISTORY      - (checkbox, default on) read the Windows Update history for
                               failed installs and install times. "false" skips it (faster,
                               and the only way to skip the Windows Update COM call).
      IIS_AUDIT_FORCE        - (checkbox, default off) "true" = run on a device without IIS.
      IIS_AUDIT_EXTRA_KBS    - (text, optional) extra KBs for the policy list.
      IIS_AUDIT_START        - (text, optional) overrides -StartTime.
      NINJA_FIELD_NAME       - (text, default "iisPatchStatus") Text field for the verdict.
                               "none" skips the write. Max 200 characters; longer is cut.
      NINJA_DETAIL_FIELD_NAME- (text, default empty = off) Multi-line text or WYSIWYG
                               field for the full per-check detail.

    Exit codes: 0 = PATCHED or not applicable,
                1 = the script failed, or was not run as Administrator / SYSTEM,
                2 = UNPATCHED, REVIEW or RESTART NEEDED (NinjaOne shows a failure so
                    the device gets attention).

.EXAMPLE
    .\Audit IIS December 2026 Patches.ps1
    Audit this server.

.EXAMPLE
    .\Audit IIS December 2026 Patches.ps1 -Force -ExtraKbs 'KB5139776'
    Run on a device without IIS, with one more KB in the policy list.
#>

param(
    [switch]$Force,
    [string]$ExtraKbs,
    [string]$StartTime
)

$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------
# Configuration (NinjaOne environment variables override parameters)
# ------------------------------------------------------------------------------
if ($env:IIS_AUDIT_FORCE -eq 'true')    { $Force = [switch]$true }
if ($env:IIS_AUDIT_EXTRA_KBS)           { $ExtraKbs = $env:IIS_AUDIT_EXTRA_KBS }
if ($env:IIS_AUDIT_START)               { $StartTime = $env:IIS_AUDIT_START }
if (-not $StartTime)                    { $StartTime = '2026-12-08T00:00:00Z' }
$DoKeys    = -not ($env:IIS_AUDIT_KEYS -eq 'false')
$DoHistory = -not ($env:IIS_AUDIT_HISTORY -eq 'false')
$NinjaFieldName   = if ($null -ne $env:NINJA_FIELD_NAME) { $env:NINJA_FIELD_NAME } else { 'iisPatchStatus' }
$NinjaDetailField = if ($null -ne $env:NINJA_DETAIL_FIELD_NAME) { $env:NINJA_DETAIL_FIELD_NAME } else { '' }
# "none" skips a field write (an empty variable may arrive unset, which means the default).
if ($NinjaFieldName -eq 'none')   { $NinjaFieldName = '' }
if ($NinjaDetailField -eq 'none') { $NinjaDetailField = '' }

# Early-approval KB list from the patch policy. "KB513464" in the source list was a
# typo for KB5133464 (the Server 2022 IISBleed update in the table below). The last
# entry in that list, "KB1539776", could not be resolved to a real KB and is left out;
# add the right number with IIS_AUDIT_EXTRA_KBS.
$PolicyKbs = @('KB5134635', 'KB5133464', 'KB5134640', 'KB5143580', 'KB5143581', 'KB5143582',
               'KB5143584', 'KB5143588', 'KB5137289', 'KB5137284', 'KB5137295', 'KB5137282',
               'KB5137297', 'KB5137299', 'KB5137287', 'KB5139772')
if ($ExtraKbs) {
    foreach ($k in @($ExtraKbs -split '[,; ]+' | Where-Object { $_ })) {
        $k = $k.Trim().ToUpper()
        if ($k -notmatch '^KB') { $k = "KB$k" }
        if ($PolicyKbs -notcontains $k) { $PolicyKbs += $k }
    }
}

# ------------------------------------------------------------------------------
# Logging
# ------------------------------------------------------------------------------
$Detail = New-Object System.Collections.ArrayList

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
    [void]$Detail.Add("$prefix $Message")
    if ($Level -eq 'Error') {
        [Console]::Error.WriteLine("$prefix $Message")
    } else {
        Write-Host "$prefix $Message"
    }
}

function Write-Section {
    param([string]$Title)
    Write-Host ''
    Write-Host "--- $Title"
    [void]$Detail.Add('')
    [void]$Detail.Add("--- $Title")
}

# Administrator check at runtime (SYSTEM counts as Administrator); see NOTES.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Log 'This script must run as Administrator or SYSTEM.' 'Error'
    exit 1
}

# ------------------------------------------------------------------------------
# Platform
# ------------------------------------------------------------------------------
$Is32On64  = ([IntPtr]::Size -eq 4) -and (Test-Path -LiteralPath (Join-Path $env:windir 'Sysnative'))
$Is64BitOS = $Is32On64 -or ([IntPtr]::Size -eq 8)
$System32  = if ($Is32On64) { Join-Path $env:windir 'Sysnative' } else { Join-Path $env:windir 'System32' }
$HasRegistryViews = $null -ne [Microsoft.Win32.RegistryKey].GetMethod('OpenBaseKey')

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

# Open an HKLM subkey read-only, 64-bit view by default or 32-bit with -Wow64.
function Open-HklmKey {
    param([string]$SubKey, [switch]$Wow64)
    if ($HasRegistryViews) {
        $view = if ($Wow64) { 'Registry32' } else { 'Registry64' }
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        return $base.OpenSubKey($SubKey)
    }
    if ($Wow64) {
        if (-not $Is64BitOS) { return $null }
        $SubKey = $SubKey -replace '^SOFTWARE\\', 'SOFTWARE\Wow6432Node\'
    }
    return [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($SubKey)
}

# All values of an HKLM key as a hashtable, or $null if the key does not exist.
function Get-HklmValues {
    param([string]$SubKey, [switch]$Wow64)
    $key = Open-HklmKey -SubKey $SubKey -Wow64:$Wow64
    if (-not $key) { return $null }
    try {
        $values = @{}
        foreach ($name in $key.GetValueNames()) { $values[$name] = $key.GetValue($name) }
        return $values
    } finally { $key.Close() }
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
# Patch tables (edit here). Sources: the in-house assessment script, plus the Detect
# script's fixed System.Web.dll builds. Not verified against Microsoft.
# ------------------------------------------------------------------------------

# Per-OS KBs. Ubr = first OS revision that contains the fix (0 = not published, so a
# superseding cumulative cannot be recognised by revision). Hot = hotpatch KB (no restart).
function Get-OsPatchMap {
    param([int]$Build, [bool]$IsServer, [string]$Caption)
    $m = @{ Product = $Caption; OobKb = ''; OobHot = ''; OobUbr = 0; HttpKb = ''; HttpHot = ''; HttpUbr = 0 }
    if ($IsServer) {
        switch ($Build) {
            26100 { $m.Product = 'Windows Server 2025'; $m.OobKb = 'KB5143580'; $m.OobHot = 'KB5143588'
                    $m.HttpKb = 'KB5134635'; $m.HttpHot = 'KB5134633'; $m.HttpUbr = 34029 }
            20348 { $m.Product = 'Windows Server 2022'; $m.OobKb = 'KB5143584'; $m.OobHot = 'KB5143584'
                    $m.HttpKb = 'KB5133464'; $m.HttpUbr = 6016 }
            17763 { $m.Product = 'Windows Server 2019'; $m.OobKb = 'KB5143582'; $m.OobUbr = 9625
                    $m.HttpKb = 'KB5134640' }
            14393 { $m.Product = 'Windows Server 2016'; $m.OobKb = 'KB5143581'; $m.OobUbr = 9784 }   # no IISBleed KB in the source table
        }
    } else {
        if ($Build -eq 28000) {
            $m.Product = 'Windows 11 26H1'; $m.OobKb = 'KB5143578'; $m.HttpKb = 'KB5135564'; $m.HttpUbr = 3779
        } elseif ($Build -eq 26100 -or $Build -eq 26200 -or $Build -eq 26300) {
            $m.Product = 'Windows 11 24H2/25H2/26H2'; $m.OobKb = 'KB5143579'; $m.OobHot = 'KB5143587'
            $m.HttpKb = 'KB5135566'; $m.HttpHot = 'KB5135659'; $m.HttpUbr = 10248
        } elseif ($Build -eq 17763) {
            $m.Product = 'Windows 10 1809'; $m.OobKb = 'KB5143582'; $m.OobUbr = 9625; $m.HttpKb = 'KB5134640'
        } elseif ($Build -eq 14393) {
            $m.Product = 'Windows 10 1607'; $m.OobKb = 'KB5143581'; $m.OobUbr = 9784
        } elseif ($Build -ge 19041 -and $Build -lt 22000) {
            $m.Product = 'Windows 10 21H2/22H2'; $m.OobKb = 'KB5143583'; $m.HttpKb = 'KB5134642'
        }
    }
    return $m
}

# Fixed System.Web.dll build for a .NET 4.x file version. $null Fixed = no fix for that line.
function Get-NetFix {
    param([Version]$V)
    if ($V.Major -eq 4 -and $V.Minor -eq 8) {
        if ($V.Build -ge 10000) { return @{ Line = '4.8 (Windows 11 26H2)'; Fixed = (New-Object Version(4, 8, 10011, 0)); Kb = '' } }
        if ($V.Build -ge 9000)  { return @{ Line = '4.8.1';                 Fixed = (New-Object Version(4, 8, 9366, 0));  Kb = 'KB5137282' } }
        return @{ Line = '4.8'; Fixed = (New-Object Version(4, 8, 4813, 0)); Kb = '' }
    }
    if ($V.Major -eq 4 -and $V.Minor -eq 7) { return @{ Line = '4.6.2-4.7.2'; Fixed = (New-Object Version(4, 7, 4152, 0)); Kb = '' } }
    return @{ Line = "$V"; Fixed = $null; Kb = '' }
}

# State ranking for combining several checks into one.
$StateRank = @{ 'NotInstalled' = 0; 'Patched' = 1; 'Review' = 2; 'Unpatched' = 3; 'NoFix' = 4 }
function Merge-State {
    param([string]$Current, [string]$New)
    if ($StateRank[$New] -gt $StateRank[$Current]) { return $New }
    return $Current
}

# ------------------------------------------------------------------------------
# IIS configuration
# ------------------------------------------------------------------------------
$AppCmd = Join-Path $System32 'inetsrv\appcmd.exe'
$AppHostConfig = Join-Path $System32 'inetsrv\config\applicationHost.config'

# Application pool runtime versions: 'v4.0', 'v2.0', '' (no managed code).
function Get-IisPoolRuntimes {
    $pools = @()
    if (Test-Path -LiteralPath $AppCmd) {
        try {
            $raw = & $AppCmd list apppool /xml 2>$null | Out-String
            if ($LASTEXITCODE -eq 0 -and $raw.Trim()) {
                $xml = [xml]$raw
                $pools = @($xml.appcmd.APPPOOL | Where-Object { $_ } | ForEach-Object {
                    New-Object PSObject -Property @{ Name = $_.'APPPOOL.NAME'; Runtime = "$($_.RuntimeVersion)" }
                })
                return ,$pools
            }
        } catch { Write-Log "appcmd list apppool failed: $($_.Exception.Message)" 'Warn' }
    }
    if (Test-Path -LiteralPath $AppHostConfig) {
        try {
            $xml = [xml][IO.File]::ReadAllText($AppHostConfig)
            $ap = $xml.configuration.'system.applicationHost'.applicationPools
            $default = 'v4.0'
            if ($ap.applicationPoolDefaults -and $null -ne $ap.applicationPoolDefaults.managedRuntimeVersion) { $default = "$($ap.applicationPoolDefaults.managedRuntimeVersion)" }
            $pools = @($ap.add | Where-Object { $_ } | ForEach-Object {
                $rt = if ($null -ne $_.managedRuntimeVersion) { "$($_.managedRuntimeVersion)" } else { $default }
                New-Object PSObject -Property @{ Name = $_.name; Runtime = $rt }
            })
        } catch { Write-Log "Could not read applicationHost.config: $($_.Exception.Message)" 'Warn' }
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
    if (Test-Path -LiteralPath $AppHostConfig) {
        try {
            $xml = [xml][IO.File]::ReadAllText($AppHostConfig)
            $b = @($xml.configuration.'system.applicationHost'.sites.site | Where-Object { $_ } | ForEach-Object { $_.bindings.binding } | Where-Object { $_ -and $_.protocol -eq 'https' })
            return ($b.Count -gt 0)
        } catch { }
    }
    return $null
}

# ------------------------------------------------------------------------------
# Updates: Get-HotFix plus the Windows Update history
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

    if (-not $DoHistory) { Write-Log 'Windows Update history skipped (IIS_AUDIT_HISTORY=false).'; return }
    try {
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $searcher = $session.CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -le 0) { return }
        $n = [Math]::Min($count, 400)
        $failed = @{}
        foreach ($e in @($searcher.QueryHistory(0, $n))) {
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

function Test-KbInstalled {
    param([string[]]$Kbs)
    foreach ($k in @($Kbs | Where-Object { $_ })) { if ($Installed.ContainsKey($k)) { return $k } }
    return $null
}

# OS-level fix check: KB (or hotpatch KB) installed, or OS revision at/above the fixed one.
function Test-OsFix {
    param([string]$Kb, [string]$Hot, [int]$FixedUbr, $CurrentUbr)
    if (-not $Kb) { return @{ State = 'Review'; By = 'no KB mapped for this OS in the script table' } }
    $found = Test-KbInstalled @($Kb, $Hot)
    if ($found) { return @{ State = 'Patched'; By = "$found installed" } }
    if ($FixedUbr -gt 0 -and $null -ne $CurrentUbr -and [int]$CurrentUbr -ge $FixedUbr) {
        return @{ State = 'Patched'; By = "OS revision $CurrentUbr >= fixed $FixedUbr (superseding update)" }
    }
    $why = "$Kb not found"
    if ($Hot -and $Hot -ne $Kb) { $why += " (nor hotpatch $Hot)" }
    if ($FixedUbr -le 0) { $why += '; no fixed OS revision known, so a superseding update would not be recognised' }
    return @{ State = 'Unpatched'; By = $why }
}

# ==============================================================================
# Main
# ==============================================================================
try {
    $today = (Get-Date).ToString('yyyy-MM-dd')
    $startUtc = [DateTime]::Parse($StartTime, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal')
    $startLocal = $startUtc.ToLocalTime()

    Write-Host '============================================================'
    Write-Host 'IIS December 2026 patch audit'
    Write-Host '============================================================'
    Write-Log "Computer: $env:COMPUTERNAME | PowerShell $($PSVersionTable.PSVersion)$(if ($Is32On64) { ' (32-bit on 64-bit Windows)' })"

    # --------------------------------------------------------------------------
    # IIS present?
    # --------------------------------------------------------------------------
    $w3svc = @(Get-WmiData 'Win32_Service' "Name='W3SVC'")
    $iisPresent = $w3svc.Count -gt 0
    $inetStp = Get-HklmValues -SubKey 'SOFTWARE\Microsoft\InetStp'
    $iisLabel = if ($inetStp -and $null -ne $inetStp['MajorVersion']) { "IIS $($inetStp['MajorVersion']).$([int]$inetStp['MinorVersion'])" } else { 'IIS' }
    if ($iisPresent) {
        Write-Log "${iisLabel}: W3SVC $($w3svc[0].State) ($($w3svc[0].StartMode))"
    } elseif (-not $Force) {
        $result = "Not applicable (no IIS) [$today]"
        Write-Log 'IIS (W3SVC) is not installed on this device.'
        Write-Host "Result: $result"
        Write-NinjaResult -Name $NinjaFieldName -Value $result -What "'$result'"
        exit 0
    } else {
        Write-Log 'IIS (W3SVC) not found; continuing because Force is set.' 'Warn'
    }

    # --------------------------------------------------------------------------
    # OS
    # --------------------------------------------------------------------------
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
    Write-Section 'Host'
    Write-Log "OS: $($os.Caption) $($os.Version) build $build$(if ($null -ne $ubr) { ".$ubr" }) | mapped as: $($map.Product)"
    if ($lastBoot) { Write-Log "Last boot: $($lastBoot.ToString('yyyy-MM-dd HH:mm'))" }
    $isLegacyServer = ("$($os.Version)" -match '^6\.[0-3]\.')

    # --------------------------------------------------------------------------
    # Updates
    # --------------------------------------------------------------------------
    Read-Updates
    Write-Log "Updates found: $($Installed.Count) (Get-HotFix$(if ($DoHistory) { ' + update history' }))"

    # --------------------------------------------------------------------------
    # 1. NemesIIS (CVE-2026-142748): .NET Framework System.Web.dll
    # --------------------------------------------------------------------------
    Write-Section 'CVE-2026-142748 NemesIIS (.NET Framework)'
    $netState = 'NotInstalled'
    $netKb = ''
    $pools = @(Get-IisPoolRuntimes)
    $uses2 = @($pools | Where-Object { $_.Runtime -eq 'v2.0' })
    if ($pools.Count -gt 0) {
        Write-Log "App pools: $(($pools | ForEach-Object { "$($_.Name) [$(if ($_.Runtime) { $_.Runtime } else { 'no managed code' })]" }) -join ', ')"
    }

    $gac4 = @('GAC_64', 'GAC_32') | ForEach-Object { Join-Path $env:windir "Microsoft.NET\assembly\$_\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll" }
    foreach ($dll in $gac4) {
        if (-not (Test-Path -LiteralPath $dll)) { continue }
        $v = Get-FileVersion4 $dll
        $bits = if ($dll -match 'GAC_(\d+)') { "$($Matches[1])-bit " } else { '' }
        $fix = Get-NetFix $v
        if ($fix.Kb) { $netKb = $fix.Kb }
        if ($null -eq $fix.Fixed) {
            Write-Log "${bits}System.Web.dll $v has no fix (older than .NET 4.6.2). Upgrade .NET Framework." 'Alert'
            $netState = Merge-State $netState 'NoFix'
        } elseif ($v -lt $fix.Fixed) {
            Write-Log "${bits}System.Web.dll $v is below the fixed build $($fix.Fixed) for .NET $($fix.Line)." 'Alert'
            $netState = Merge-State $netState 'Unpatched'
        } else {
            Write-Log "${bits}System.Web.dll $v is at or above the fixed build $($fix.Fixed) for .NET $($fix.Line)." 'Success'
            $netState = Merge-State $netState 'Patched';
        }
    }

    # .NET 3.5 (CLR 2.0) matters only when an app pool runs v2.0.
    $gac2 = @('GAC_64', 'GAC_32') | ForEach-Object { Join-Path $env:windir "assembly\$_\System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll" }
    foreach ($dll in $gac2) {
        if (-not (Test-Path -LiteralPath $dll)) { continue }
        $v = Get-FileVersion4 $dll
        $bits = if ($dll -match 'GAC_(\d+)') { "$($Matches[1])-bit " } else { '' }
        $min = New-Object Version(2, 0, 50727, 8990)
        $max = New-Object Version(2, 0, 50727, 9192)
        $used = ($uses2.Count -gt 0)
        $note = if ($used) { "used by app pool(s) $(($uses2 | ForEach-Object { $_.Name }) -join ', ')" } else { 'no app pool runs v2.0' }
        if ($v -lt $min) {
            Write-Log ".NET 3.5 ${bits}System.Web.dll $v is below every published fixed build (8990 / 9077 / 9192); $note." $(if ($used) { 'Alert' } else { 'Info' })
            if ($used) { $netState = Merge-State $netState 'Unpatched' }
        } elseif ($v -lt $max) {
            Write-Log ".NET 3.5 ${bits}System.Web.dll ${v}: the fixed build for this Windows version is 8990, 9077 or 9192. Confirm against the MSRC advisory; $note." 'Warn'
            if ($used) { $netState = Merge-State $netState 'Review' }
        } else {
            Write-Log ".NET 3.5 ${bits}System.Web.dll $v is at or above every published fixed build; $note."
            if ($used) { $netState = Merge-State $netState 'Patched' }
        }
    }

    if ($isLegacyServer -and $netState -ne 'NotInstalled') {
        Write-Log "$($os.Caption) is reported to have no fix for CVE-2026-142748. Check ESU coverage or migrate." 'Alert'
        $netState = Merge-State $netState 'NoFix'
    }
    if ($netState -eq 'NotInstalled') { Write-Log 'No ASP.NET Framework (System.Web.dll) installed: not applicable.' }

    # Expected .NET KB, for the message only (the file version decides).
    if (-not $netKb) {
        if ($isServer -and $build -eq 17763) {
            $sw = $gac4 | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
            if ($sw) { $sv = Get-FileVersion4 $sw; if ($sv.Minor -eq 8) { $netKb = 'KB5137289' } elseif ($sv.Minor -eq 7) { $netKb = 'KB5137290' } }
        }
    }
    if ($netState -eq 'Unpatched' -or $netState -eq 'NoFix') {
        Write-Log "Install the December .NET Framework update$(if ($netKb) { " ($netKb)" }) for this OS, then recycle the app pools."
    }

    # --------------------------------------------------------------------------
    # 2. CVE-2026-105519 (out-of-band IIS fix)
    # --------------------------------------------------------------------------
    Write-Section 'CVE-2026-105519 (IIS access-restriction bypass)'
    $oob = Test-OsFix -Kb $map.OobKb -Hot $map.OobHot -FixedUbr $map.OobUbr -CurrentUbr $ubr
    $oobState = $oob.State
    Write-Log "$($oob.State): $($oob.By)" $(if ($oob.State -eq 'Patched') { 'Success' } elseif ($oob.State -eq 'Unpatched') { 'Alert' } else { 'Warn' })

    # --------------------------------------------------------------------------
    # 3. CVE-2026-145705 IISBleed (HTTP.sys)
    # --------------------------------------------------------------------------
    Write-Section 'CVE-2026-145705 IISBleed (HTTP.sys)'
    $http = Test-OsFix -Kb $map.HttpKb -Hot $map.HttpHot -FixedUbr $map.HttpUbr -CurrentUbr $ubr
    $httpState = $http.State
    Write-Log "$($http.State): $($http.By)" $(if ($http.State -eq 'Patched') { 'Success' } elseif ($http.State -eq 'Unpatched') { 'Alert' } else { 'Warn' })

    $httpParams = Get-HklmValues -SubKey 'SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $h2 = $true; $h3 = $false
    if ($httpParams) {
        if ($null -ne $httpParams['EnableHttp2Tls'] -and [int]$httpParams['EnableHttp2Tls'] -eq 0) { $h2 = $false }
        if ($null -ne $httpParams['EnableHttp3'] -and [int]$httpParams['EnableHttp3'] -eq 1) { $h3 = $true }
    }
    if ($build -lt 14393) { $h2 = $false }          # HTTP/2 needs Server 2016 / Windows 10 or later
    $https = Test-IisHttpsBinding
    $surface = (($h2 -or $h3) -and ($https -ne $false))
    $surfaceText = "HTTP/2(TLS) $(if ($h2) { 'on' } else { 'off' }), HTTP/3 $(if ($h3) { 'on' } else { 'off' }), HTTPS binding $(if ($null -eq $https) { 'unknown' } elseif ($https) { 'yes' } else { 'no' })"
    Write-Log "Leak surface: $(if ($surface) { 'REACHABLE' } else { 'not reachable as configured' }) ($surfaceText)"
    if ($httpState -eq 'Unpatched') {
        Write-Log 'Until patched, disable HTTP/2 and HTTP/3 (EnableHttp2Tls=0, EnableHttp3=0 under HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters, restart HTTP.sys). Rotate machineKeys after patching.'
    }

    # --------------------------------------------------------------------------
    # 4. Policy KBs and failed installs
    # --------------------------------------------------------------------------
    Write-Section 'Policy KB list'
    $relevant = @($PolicyKbs) + @($map.OobKb, $map.OobHot, $map.HttpKb, $map.HttpHot, $netKb) | Where-Object { $_ } | Select-Object -Unique
    $have = @($relevant | Where-Object { $Installed.ContainsKey($_) } | Sort-Object)
    Write-Log "Relevant KBs installed ($($have.Count)): $(if ($have.Count) { $have -join ', ' } else { 'none' })"
    $failedRel = @($relevant | Where-Object { $FailedTries.ContainsKey($_) } | Sort-Object)
    foreach ($kb in $failedRel) {
        Write-Log "Install FAILED $($FailedTries[$kb].Date.ToString('yyyy-MM-dd HH:mm')): $($FailedTries[$kb].Title)" 'Alert'
    }
    if ($have.Count -eq 0 -and $failedRel.Count -eq 0) { Write-Log 'None of the policy KBs (or this OS''s mapped KBs) are installed.' 'Warn' }

    # --------------------------------------------------------------------------
    # 5. Loaded? (restart pending, updates newer than boot)
    # --------------------------------------------------------------------------
    Write-Section 'Restart / loaded state'
    $restartReasons = @()
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $restartReasons += 'CBS RebootPending' }
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $restartReasons += 'WU RebootRequired' }
    $restartNeeded = $restartReasons.Count -gt 0
    if ($restartNeeded) { Write-Log "Restart pending: $($restartReasons -join ', ')" 'Warn' } else { Write-Log 'No restart pending flag.' }

    # A fix installed after the last boot while a worker started before it: not loaded yet.
    # Hotpatch KBs apply in memory and are excluded.
    $hot = @($map.OobHot, $map.HttpHot) | Where-Object { $_ }
    $installTimes = @($relevant | Where-Object { $Installed.ContainsKey($_) -and ($hot -notcontains $_) -and $Installed[$_].Date } | ForEach-Object { $Installed[$_].Date })
    $lastFix = $null
    if ($installTimes.Count -gt 0) { $lastFix = ($installTimes | Sort-Object | Select-Object -Last 1) }
    $recycleNeeded = $false
    if ($lastFix -and $lastBoot -and $lastFix -gt $lastBoot) {
        $old = @(Get-Process -Name 'w3wp' -ErrorAction SilentlyContinue | Where-Object { try { $_.StartTime -lt $lastFix } catch { $false } })
        if ($old.Count -gt 0) {
            $recycleNeeded = $true
            Write-Log "A fix was installed $($lastFix.ToString('yyyy-MM-dd')) after the last boot ($($lastBoot.ToString('yyyy-MM-dd HH:mm'))); $($old.Count) w3wp.exe worker(s) started before it." 'Warn'
        }
    }
    if (-not $recycleNeeded -and -not $restartNeeded) { Write-Log 'Nothing waiting to be loaded.' }

    # --------------------------------------------------------------------------
    # 6. machineKey age (information only)
    # --------------------------------------------------------------------------
    if ($DoKeys) {
        Write-Section 'ASP.NET auto-generated machine keys (information only)'
        $baseline = if ($lastFix) { $lastFix } else { $startLocal }
        $keyCount = 0; $oldKeys = 0
        foreach ($ver in @('4.0.30319.0', '2.0.50727.0')) {
            foreach ($wow in @($false, $true)) {
                $root = Open-HklmKey -SubKey "SOFTWARE\Microsoft\ASP.NET\$ver\AutoGenKeys" -Wow64:$wow
                if (-not $root) { continue }
                try {
                    foreach ($sid in $root.GetSubKeyNames()) {
                        $k = $root.OpenSubKey($sid)
                        if (-not $k) { continue }
                        try {
                            $raw = $k.GetValue('AutoGenKeyCreationTime')
                            if ($null -eq $raw) { continue }
                            if ($raw -is [byte[]]) { $raw = [BitConverter]::ToInt64($raw, 0) }
                            $created = [DateTime]::FromFileTimeUtc([long]$raw).ToLocalTime()
                        } catch { continue } finally { $k.Close() }
                        $who = $sid
                        try { $who = (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value } catch { }
                        $keyCount++
                        $older = ($created -lt $baseline)
                        if ($older) { $oldKeys++ }
                        Write-Log "ASP.NET $ver$(if ($wow) { ' (32-bit)' }) key for $who created $($created.ToString('yyyy-MM-dd'))$(if ($older) { ' - older than the patch' })"
                    }
                } finally { $root.Close() }
            }
        }
        if ($keyCount -eq 0) {
            Write-Log 'No auto-generated machine keys in HKLM (pools that run as a user, SYSTEM, or with an explicit machineKey keep theirs elsewhere).'
        } elseif ($oldKeys -gt 0) {
            Write-Log "$oldKeys key(s) predate the patch ($($baseline.ToString('yyyy-MM-dd'))). IISBleed can leak the machineKey and patching does not undo that: rotate them if this server was exposed unpatched. Deleting the keys is a change and this script does not do it."
        }
    }

    # --------------------------------------------------------------------------
    # Verdict
    # --------------------------------------------------------------------------
    $word = @{ 'Patched' = 'ok'; 'Unpatched' = 'MISSING'; 'Review' = 'review'; 'NoFix' = 'NO FIX'; 'NotInstalled' = 'n/a' }
    $parts = @(".NET $($word[$netState])", "IIS-OOB $($word[$oobState])", "HTTP.sys $($word[$httpState])$(if ($httpState -eq 'Unpatched' -and $surface) { ' (h2 reachable)' })")
    $worst = 'Patched'
    foreach ($s in @($netState, $oobState, $httpState)) { if ($StateRank[$s] -gt $StateRank[$worst]) { $worst = $s } }

    $overall = 'PATCHED'
    if ($worst -eq 'Unpatched' -or $worst -eq 'NoFix') { $overall = 'UNPATCHED' }
    elseif ($worst -eq 'Review') { $overall = 'REVIEW' }
    elseif ($restartNeeded -or $recycleNeeded) { $overall = 'RESTART NEEDED' }

    $tail = @()
    if ($failedRel.Count -gt 0) { $tail += "install failed $($failedRel -join ',')" }
    if ($restartNeeded) { $tail += 'restart pending' } elseif ($recycleNeeded) { $tail += 'recycle app pools' }
    $result = "${overall}: $($parts -join ', ')"
    if ($overall -eq 'PATCHED') { $result = "PATCHED ($($parts -join ', '))" }
    if ($tail.Count -gt 0) { $result += " | $($tail -join '; ')" }
    $result += " [$today]"
    if ($result.Length -gt 200) { $result = $result.Substring(0, 197) + '...' }

    Write-Host ''
    Write-Host '============================================================'
    Write-Host "Result: $result"
    Write-Host '============================================================'

    Write-NinjaResult -Name $NinjaFieldName -Value $result -What "'$result'"
    if ($NinjaDetailField) {
        $text = ($Detail -join "`n")
        if ($text.Length -gt 9500) { $text = $text.Substring(0, 9500) + "`n...(truncated)" }
        Write-NinjaResult -Name $NinjaDetailField -Value $text -What 'the detail'
    }

} catch {
    Write-Log "Unhandled error: $($_.Exception.Message)" 'Error'
    if ($NinjaFieldName) {
        try { [void](Set-NinjaField -Name $NinjaFieldName -Value 'Failed audit') } catch { }
    }
    exit 1
}

if ($overall -eq 'PATCHED') { exit 0 }
exit 2

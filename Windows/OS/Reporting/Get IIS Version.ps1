<#
.SYNOPSIS
    Checks for the IIS (Internet Information Services) role and software and
    writes the installed IIS version to a NinjaOne custom field.

.DESCRIPTION
    Finds devices with IIS, whether it was added as a Windows Server role, turned
    on as a Windows optional feature (Windows 10/11), or installed as IIS Express
    alongside developer tools.

    Evidence:

      1. Role / feature  Get-WindowsFeature Web-Server (Server), falling back to
                         Get-WindowsOptionalFeature IIS-WebServerRole, then
                         dism.exe, when the ServerManager module is unavailable.
      2. Services        W3SVC (World Wide Web Publishing Service) and FTPSVC.
                         W3SVC exists only when the IIS web server is installed.
      3. Version         HKLM\SOFTWARE\Microsoft\InetStp (MajorVersion/MinorVersion).
      4. Sites           appcmd list site (name, bindings, started/stopped),
                         falling back to reading applicationHost.config.
      5. IIS Express     Uninstall registry entries, iisexpress.exe under Program
                         Files, and running iisexpress.exe processes.

    Each product is graded:

      Active     IIS: W3SVC is running. IIS Express: iisexpress.exe is running.
      Installed  Installed but not running (service stopped or disabled).
      Leftover   The Web-Server role is not installed, but the W3SVC service
                 still exists (an incomplete removal).

    C:\inetpub is deliberately NOT used as evidence. The April 2025 Windows
    security updates (CVE-2025-21204) create an empty C:\inetpub folder on every
    device, whether or not IIS is installed.

    The version and grade are written to a NinjaOne custom device field and
    printed to stdout. Services and sites (name, state, bindings) are printed to
    the activity log only. Field value examples:
      Not installed
      IIS 10.0 [Active]
      IIS 10.0 [Installed]
      IIS 10.0 [Leftover]
      IIS 10.0 Express [Installed]
      IIS 10.0 [Active]; IIS 10.0 Express [Installed]

.NOTES
    Designed for NinjaOne RMM deployment at SYSTEM level. Also runs directly with
    Administrator rights. Compatible with Windows PowerShell 3.0 through 5.1 and
    PowerShell 7, Windows Server 2012 and later, and Windows 10/11. Works from
    32-bit PowerShell on 64-bit Windows (reads the 64-bit registry and System32).

    No #Requires -RunAsAdministrator: PowerShell 3.0 (the default on Server
    2012) cannot parse it and the script would not run at all. The
    Administrator check is done at runtime instead.

    Use a Text custom field (default name iisInstalled).

    Environment Variables (NinjaOne / RMM):
      NINJA_FIELD_NAME - (optional) Custom field to write the result into.
                         Defaults to "iisInstalled". Set to empty to skip.

    Exit codes: 0 = audit completed (whether or not IIS was found),
                1 = the audit failed (field set to "Failed audit").

.EXAMPLE
    .\Get IIS Version.ps1
#>

param()

$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------
# Configuration (NinjaOne environment variables override defaults)
# ------------------------------------------------------------------------------
$NinjaFieldName = if ($null -ne $env:NINJA_FIELD_NAME) { $env:NINJA_FIELD_NAME } else { 'iisInstalled' }

# ------------------------------------------------------------------------------
# Logging
# ------------------------------------------------------------------------------
function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('Info', 'Success', 'Warn', 'Error')]
        [string]$Level = 'Info'
    )
    $prefix = switch ($Level) {
        'Info'    { '[INFO]   ' }
        'Success' { '[SUCCESS]' }
        'Warn'    { '[WARN]   ' }
        'Error'   { '[ERROR]  ' }
    }
    if ($Level -eq 'Error') {
        [Console]::Error.WriteLine("$prefix $Message")
    } else {
        Write-Host "$prefix $Message"
    }
}

# Runtime Administrator check (SYSTEM counts as Administrator). Replaces
# #Requires -RunAsAdministrator, which PowerShell 3.0 cannot parse.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Log 'This script must run as Administrator or SYSTEM.' 'Error'
    exit 1
}

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

# Real System32 even when running as 32-bit PowerShell on 64-bit Windows.
$System32 = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Join-Path $env:windir 'Sysnative'
} else {
    Join-Path $env:windir 'System32'
}

# Read all values of an HKLM key from the given registry view (64-bit by default),
# so results are the same from 32-bit and 64-bit PowerShell. Returns $null if the
# key does not exist.
function Get-HklmValues {
    param(
        [string]$SubKey,
        [Microsoft.Win32.RegistryView]$View = [Microsoft.Win32.RegistryView]::Registry64
    )
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $View)
    try {
        $key = $base.OpenSubKey($SubKey)
        if (-not $key) { return $null }
        try {
            $values = @{}
            foreach ($name in $key.GetValueNames()) { $values[$name] = $key.GetValue($name) }
            return $values
        } finally { $key.Close() }
    } finally { $base.Close() }
}

# Names of the subkeys of an HKLM key in the given registry view.
function Get-HklmSubKeyNames {
    param(
        [string]$SubKey,
        [Microsoft.Win32.RegistryView]$View
    )
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $View)
    try {
        $key = $base.OpenSubKey($SubKey)
        if (-not $key) { return @() }
        try { return $key.GetSubKeyNames() } finally { $key.Close() }
    } finally { $base.Close() }
}

# Is the IIS web server role / feature installed?
# Returns @{ Installed = $true/$false/$null; Source = '...' }. $null = unknown.
function Get-IisRoleState {
    # Windows Server: ServerManager module
    if (Get-Command 'Get-WindowsFeature' -ErrorAction SilentlyContinue) {
        try {
            $feature = Get-WindowsFeature -Name 'Web-Server' -ErrorAction Stop
            if ($feature) {
                return @{ Installed = ($feature.InstallState -eq 'Installed'); Source = "Server role Web-Server: $($feature.InstallState)" }
            }
        } catch {
            Write-Log "Get-WindowsFeature failed: $($_.Exception.Message)" 'Warn'
        }
    }

    # Windows 10/11, or Server without ServerManager: DISM cmdlets
    if (Get-Command 'Get-WindowsOptionalFeature' -ErrorAction SilentlyContinue) {
        try {
            $feature = Get-WindowsOptionalFeature -Online -FeatureName 'IIS-WebServerRole' -ErrorAction Stop
            if ($feature) {
                return @{ Installed = ($feature.State -eq 'Enabled'); Source = "Optional feature IIS-WebServerRole: $($feature.State)" }
            }
        } catch {
            Write-Log "Get-WindowsOptionalFeature failed: $($_.Exception.Message)" 'Warn'
        }
    }

    # Last resort: dism.exe (English output only)
    $dism = Join-Path $System32 'dism.exe'
    if (Test-Path $dism) {
        try {
            $out = & $dism /English /Online /Get-FeatureInfo /FeatureName:IIS-WebServerRole 2>&1 | Out-String
            if ($out -match 'State\s*:\s*(\S+)') {
                return @{ Installed = ($Matches[1] -eq 'Enabled'); Source = "dism IIS-WebServerRole: $($Matches[1])" }
            }
        } catch {
            Write-Log "dism.exe failed: $($_.Exception.Message)" 'Warn'
        }
    }

    return @{ Installed = $null; Source = 'Role state unknown (no feature query worked)' }
}

# IIS sites as objects with Name, Bindings, State ('Started', 'Stopped', or $null
# when unknown). Returns $null if the site list could not be read.
function Get-IisSites {
    $appcmd = Join-Path $System32 'inetsrv\appcmd.exe'
    if (Test-Path $appcmd) {
        try {
            $raw = & $appcmd list site /xml 2>$null | Out-String
            if ($LASTEXITCODE -eq 0 -and $raw.Trim()) {
                $xml = [xml]$raw
                return @($xml.appcmd.SITE | Where-Object { $_ } | ForEach-Object {
                    [PSCustomObject]@{
                        Name     = $_.'SITE.NAME'
                        Bindings = $_.bindings
                        State    = $_.state
                    }
                })
            }
            Write-Log "appcmd list site returned exit code $LASTEXITCODE." 'Warn'
        } catch {
            Write-Log "appcmd list site failed: $($_.Exception.Message)" 'Warn'
        }
    }

    # Fallback: read applicationHost.config directly (no running state)
    $config = Join-Path $System32 'inetsrv\config\applicationHost.config'
    if (Test-Path $config) {
        try {
            $xml = [xml](Get-Content -LiteralPath $config -Raw)
            $sites = $xml.configuration.'system.applicationHost'.sites.site
            return @($sites | Where-Object { $_ } | ForEach-Object {
                [PSCustomObject]@{
                    Name     = $_.name
                    Bindings = (@($_.bindings.binding | Where-Object { $_ } | ForEach-Object { "$($_.protocol)/$($_.bindingInformation)" }) -join ',')
                    State    = $null
                }
            })
        } catch {
            Write-Log "Could not read applicationHost.config: $($_.Exception.Message)" 'Warn'
        }
    }

    return $null
}

# IIS Express installs from the uninstall registry (64- and 32-bit views).
function Get-IisExpressInstalls {
    $uninstall = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    $found = @{}
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        foreach ($sub in Get-HklmSubKeyNames -SubKey $uninstall -View $view) {
            $values = Get-HklmValues -SubKey "$uninstall\$sub" -View $view
            if (-not $values) { continue }
            $name = "$($values['DisplayName'])"
            # "IIS 10.0 Express", "IIS 8.0 Express", "IIS Express" - not the
            # "IIS Express Application Compatibility Database" entries.
            if ($name -match '^IIS (\d+(\.\d+)? )?Express$') { $found[$name] = $true }
        }
    }
    return @($found.Keys | Sort-Object)
}

# ==============================================================================
# Main
# ==============================================================================
try {
    $parts = New-Object 'System.Collections.Generic.List[string]'

    Write-Host '============================================================'
    Write-Host 'IIS Detection'
    Write-Host '============================================================'

    # --------------------------------------------------------------------------
    # IIS (full web server)
    # --------------------------------------------------------------------------
    $role = Get-IisRoleState
    Write-Log $role.Source

    $services = @{}
    foreach ($svc in @(Get-CimInstance -ClassName Win32_Service -Filter "Name='W3SVC' OR Name='FTPSVC' OR Name='WAS'")) {
        $services[$svc.Name] = $svc
        Write-Log "Service $($svc.Name): $($svc.State) ($($svc.StartMode))"
    }
    $w3svc = $services['W3SVC']

    $inetStp = Get-HklmValues -SubKey 'SOFTWARE\Microsoft\InetStp'
    $iisLabel = 'IIS'
    if ($inetStp -and $null -ne $inetStp['MajorVersion']) {
        $iisLabel = "IIS $($inetStp['MajorVersion']).$([int]$inetStp['MinorVersion'])"
        Write-Log "InetStp version: $iisLabel"
    }

    $iisGrade = $null
    if ($w3svc -and $w3svc.State -eq 'Running') {
        $iisGrade = 'Active'
    } elseif ($role.Installed -eq $true -or ($null -eq $role.Installed -and $w3svc)) {
        $iisGrade = 'Installed'
    } elseif ($role.Installed -eq $false -and $w3svc) {
        $iisGrade = 'Leftover'
    }

    if ($iisGrade) {
        $parts.Add("$iisLabel [$iisGrade]")
        Write-Log "IIS: $iisLabel [$iisGrade]"

        if ($iisGrade -eq 'Leftover') {
            Write-Log 'The Web-Server role is not installed, but the W3SVC service remains.' 'Warn'
        } else {
            # Site details go to the activity log only; the field holds the version.
            $sites = Get-IisSites
            if ($null -eq $sites) {
                Write-Log 'Could not read the IIS site list.' 'Warn'
            } elseif ($sites.Count -eq 0) {
                Write-Log 'No IIS sites configured.'
            } else {
                Write-Host "Sites ($($sites.Count)):"
                foreach ($s in $sites) {
                    $state = if ($s.State) { $s.State } else { 'state unknown' }
                    Write-Host "  - $($s.Name) [$state] $($s.Bindings)"
                }
            }
        }
    }

    # --------------------------------------------------------------------------
    # IIS Express (developer web server, separate from the role)
    # --------------------------------------------------------------------------
    $expressNames = @(Get-IisExpressInstalls)
    # ProgramW6432 / ProgramFiles(x86) are unset on 32-bit Windows; skip empty roots.
    $expressExe = @($env:ProgramW6432, ${env:ProgramFiles(x86)}, $env:ProgramFiles) |
        Where-Object { $_ } | Select-Object -Unique |
        ForEach-Object { Join-Path $_ 'IIS Express\iisexpress.exe' } |
        Where-Object { Test-Path -LiteralPath $_ }
    $expressRunning = @(Get-Process -Name 'iisexpress' -ErrorAction SilentlyContinue).Count -gt 0

    if ($expressNames.Count -gt 0 -or $expressExe -or $expressRunning) {
        $expressLabel = if ($expressNames.Count -gt 0) { $expressNames -join ' / ' } else { 'IIS Express' }
        $expressGrade = if ($expressRunning) { 'Active' } else { 'Installed' }
        Write-Log "IIS Express: $expressLabel [$expressGrade]"
        $parts.Add("$expressLabel [$expressGrade]")
    }

    # --------------------------------------------------------------------------
    # Output summary
    # --------------------------------------------------------------------------
    $result = if ($parts.Count -gt 0) { $parts -join '; ' } else { 'Not installed' }

    Write-Host '------------------------------------------------------------'
    Write-Host "Reported value: $result"
    Write-Host '============================================================'

    # --------------------------------------------------------------------------
    # Write to NinjaOne custom field
    # --------------------------------------------------------------------------
    if ($NinjaFieldName) {
        try {
            if (Get-Command 'Ninja-Property-Set' -ErrorAction SilentlyContinue) {
                Ninja-Property-Set $NinjaFieldName $result
                Write-Log "Wrote '$result' to Ninja field '$NinjaFieldName'." 'Success'
            } else {
                Write-Log 'Ninja-Property-Set not available (not running under NinjaOne) - skipping field write.' 'Warn'
            }
        } catch {
            Write-Log "Could not write to Ninja field '$NinjaFieldName': $($_.Exception.Message)" 'Warn'
        }
    }

} catch {
    Write-Log "Unhandled error: $($_.Exception.Message)" 'Error'
    if ($NinjaFieldName) {
        try { if (Get-Command 'Ninja-Property-Set' -ErrorAction SilentlyContinue) { Ninja-Property-Set $NinjaFieldName 'Failed audit' } } catch {}
    }
    exit 1
}

exit 0

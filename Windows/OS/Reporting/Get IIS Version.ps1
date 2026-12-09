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
      IIS 7.5 [Installed]
      IIS 10.0 [Leftover]
      IIS 10.0 Express [Installed]
      IIS 10.0 [Active]; IIS 10.0 Express [Installed]

.NOTES
    Designed for NinjaOne RMM deployment at SYSTEM level. Also runs directly with
    Administrator rights.

    Compatible with Windows PowerShell 2.0 through 5.1 and PowerShell 7, so it
    runs on the default PowerShell of Windows Server 2008 R2 (2.0), Server 2012
    (3.0), Server 2012 R2 (4.0), Server 2016 and later (5.1), and Windows 10/11.
    Keep it that way when editing:
      - No Requires statement of any kind, not even inside a one-line comment:
        PowerShell 2.0 treats a line comment starting with the word "requires"
        as a real Requires statement and refuses to run the script. The
        Administrator check is done at runtime instead.
      - No Get-CimInstance, Get-Content -Raw, [PSCustomObject], module
        auto-loading, or .NET 4 APIs without a fallback.
      - PowerShell 2.0 runs a foreach loop once over $null, and pipes $null
        into a pipeline once. Wrap collections in @() and filter pipelines
        with Where-Object { $_ }.

    32-bit PowerShell on 64-bit Windows reads the real System32 (Sysnative). On
    PowerShell 3.0+ it also reads the 64-bit registry. On PowerShell 2.0 the
    registry is read through the process's own view, which is complete from
    64-bit PowerShell (the NinjaOne default).

    Use a Text custom field (default name iisInstalled). The field is written
    with Ninja-Property-Set, falling back to ninjarmm-cli.exe.

    Environment Variables (NinjaOne / RMM):
      NINJA_FIELD_NAME - (optional) Custom field to write the result into.
                         Defaults to "iisInstalled". Set to empty to skip.

    Exit codes: 0 = audit completed (whether or not IIS was found),
                1 = the audit failed (field set to "Failed audit"), or the
                    script was not run as Administrator / SYSTEM.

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

# Administrator check at runtime (SYSTEM counts as Administrator); see NOTES
# for why it is done here and not at the top of the script.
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
# .NET 4, and not PROCESSOR_ARCHITEW6432, which a 64-bit process can inherit
# from a 32-bit parent.)
$Is32On64  = ([IntPtr]::Size -eq 4) -and (Test-Path -LiteralPath (Join-Path $env:windir 'Sysnative'))
$Is64BitOS = $Is32On64 -or ([IntPtr]::Size -eq 8)

# Real System32 even when running as 32-bit PowerShell on 64-bit Windows.
$System32 = if ($Is32On64) { Join-Path $env:windir 'Sysnative' } else { Join-Path $env:windir 'System32' }

# Registry views (OpenBaseKey) need .NET 4, i.e. PowerShell 3.0 or later.
$HasRegistryViews = $null -ne [Microsoft.Win32.RegistryKey].GetMethod('OpenBaseKey')

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

# Open an HKLM subkey read-only, in the 64-bit view by default or the 32-bit
# (WOW64) view with -Wow64. Returns $null if the key does not exist.
function Open-HklmKey {
    param(
        [string]$SubKey,
        [switch]$Wow64
    )
    if ($HasRegistryViews) {
        $view = if ($Wow64) { 'Registry32' } else { 'Registry64' }
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        return $base.OpenSubKey($SubKey)
    }

    # PowerShell 2.0: no registry views; use the explicit Wow6432Node path for
    # the 32-bit view.
    if ($Wow64) {
        if (-not $Is64BitOS) { return $null }   # 32-bit Windows has one view
        $SubKey = $SubKey -replace '^SOFTWARE\\', 'SOFTWARE\Wow6432Node\'
    }
    return [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($SubKey)
}

# All values of an HKLM key as a hashtable, or $null if the key does not exist.
function Get-HklmValues {
    param(
        [string]$SubKey,
        [switch]$Wow64
    )
    $key = Open-HklmKey -SubKey $SubKey -Wow64:$Wow64
    if (-not $key) { return $null }
    try {
        $values = @{}
        foreach ($name in $key.GetValueNames()) { $values[$name] = $key.GetValue($name) }
        return $values
    } finally { $key.Close() }
}

# Names of the subkeys of an HKLM key (empty if the key does not exist).
function Get-HklmSubKeyNames {
    param(
        [string]$SubKey,
        [switch]$Wow64
    )
    $key = Open-HklmKey -SubKey $SubKey -Wow64:$Wow64
    if (-not $key) { return }
    try { return $key.GetSubKeyNames() } finally { $key.Close() }
}

# Is the IIS web server role / feature installed?
# Returns @{ Installed = $true/$false/$null; Source = '...' }. $null = unknown.
function Get-IisRoleState {
    # Windows Server: ServerManager module. PowerShell 2.0 (Server 2008 R2) does
    # not auto-load modules, so import it explicitly.
    if (-not (Get-Command 'Get-WindowsFeature' -ErrorAction SilentlyContinue)) {
        try { Import-Module ServerManager -ErrorAction Stop } catch { }
    }
    if (Get-Command 'Get-WindowsFeature' -ErrorAction SilentlyContinue) {
        try {
            $feature = Get-WindowsFeature -Name 'Web-Server' -ErrorAction Stop
            if ($feature) {
                # Server 2012+ has InstallState; Server 2008 R2 only has Installed.
                if ($null -ne $feature.InstallState) {
                    $state = "$($feature.InstallState)"
                    $installed = ($state -eq 'Installed')
                } else {
                    $installed = [bool]$feature.Installed
                    $state = if ($installed) { 'Installed' } else { 'Not installed' }
                }
                return @{ Installed = $installed; Source = "Server role Web-Server: $state" }
            }
        } catch {
            Write-Log "Get-WindowsFeature failed: $($_.Exception.Message)" 'Warn'
        }
    }

    # Windows 8 / Server 2012 and later: DISM cmdlets
    if (Get-Command 'Get-WindowsOptionalFeature' -ErrorAction SilentlyContinue) {
        try {
            $feature = Get-WindowsOptionalFeature -Online -FeatureName 'IIS-WebServerRole' -ErrorAction Stop
            if ($feature) {
                return @{ Installed = ("$($feature.State)" -eq 'Enabled'); Source = "Optional feature IIS-WebServerRole: $($feature.State)" }
            }
        } catch {
            Write-Log "Get-WindowsOptionalFeature failed: $($_.Exception.Message)" 'Warn'
        }
    }

    # Last resort: dism.exe (forced to English output so it can be parsed)
    $dism = Join-Path $System32 'dism.exe'
    if (Test-Path -LiteralPath $dism) {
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

function New-SiteInfo {
    param([string]$Name, [string]$Bindings, [string]$State)
    New-Object PSObject -Property @{ Name = $Name; Bindings = $Bindings; State = $State }
}

# IIS sites as objects with Name, Bindings, State ('Started', 'Stopped', or
# empty when unknown). Returns $null if the site list could not be read, and an
# empty array (not $null) when IIS has no sites.
function Get-IisSites {
    $appcmd = Join-Path $System32 'inetsrv\appcmd.exe'
    if (Test-Path -LiteralPath $appcmd) {
        try {
            $raw = & $appcmd list site /xml 2>$null | Out-String
            if ($LASTEXITCODE -eq 0 -and $raw.Trim()) {
                $xml = [xml]$raw
                $sites = @($xml.appcmd.SITE | Where-Object { $_ } | ForEach-Object {
                    New-SiteInfo -Name $_.'SITE.NAME' -Bindings $_.bindings -State $_.state
                })
                return ,$sites   # comma keeps an empty array from becoming $null
            }
            Write-Log "appcmd list site returned exit code $LASTEXITCODE." 'Warn'
        } catch {
            Write-Log "appcmd list site failed: $($_.Exception.Message)" 'Warn'
        }
    }

    # Fallback: read applicationHost.config directly (no running state)
    $config = Join-Path $System32 'inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $config) {
        try {
            $xml = [xml][IO.File]::ReadAllText($config)
            $sites = @($xml.configuration.'system.applicationHost'.sites.site | Where-Object { $_ } | ForEach-Object {
                $bindings = @($_.bindings.binding | Where-Object { $_ } | ForEach-Object { "$($_.protocol)/$($_.bindingInformation)" }) -join ','
                New-SiteInfo -Name $_.name -Bindings $bindings -State ''
            })
            return ,$sites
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
    foreach ($wow64 in @($false, $true)) {
        foreach ($sub in @(Get-HklmSubKeyNames -SubKey $uninstall -Wow64:$wow64)) {
            $values = Get-HklmValues -SubKey "$uninstall\$sub" -Wow64:$wow64
            if (-not $values) { continue }
            $name = "$($values['DisplayName'])"
            # "IIS 10.0 Express", "IIS 8.0 Express", "IIS Express" - not the
            # "IIS Express Application Compatibility Database" entries.
            if ($name -match '^IIS (\d+(\.\d+)? )?Express$') { $found[$name] = $true }
        }
    }
    return @($found.Keys | Sort-Object)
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

# ==============================================================================
# Main
# ==============================================================================
try {
    $parts = @()

    Write-Host '============================================================'
    Write-Host 'IIS Detection'
    Write-Host '============================================================'
    Write-Log "PowerShell $($PSVersionTable.PSVersion)$(if ($Is32On64) { ' (32-bit on 64-bit Windows)' })"

    # --------------------------------------------------------------------------
    # IIS (full web server)
    # --------------------------------------------------------------------------
    $role = Get-IisRoleState
    Write-Log $role.Source

    $filter = "Name='W3SVC' OR Name='FTPSVC' OR Name='WAS'"
    # @() around the whole if: an empty result assigned straight from an if
    # statement becomes $null, and PowerShell 2.0 runs foreach once over $null.
    $serviceList = @(if (Get-Command 'Get-CimInstance' -ErrorAction SilentlyContinue) {
        Get-CimInstance -ClassName Win32_Service -Filter $filter
    } else {
        Get-WmiObject -Class Win32_Service -Filter $filter
    })
    $services = @{}
    foreach ($svc in $serviceList) {
        if (-not $svc) { continue }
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
        $parts += "$iisLabel [$iisGrade]"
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
    $expressExe = @(@($env:ProgramW6432, ${env:ProgramFiles(x86)}, $env:ProgramFiles) |
        Where-Object { $_ } | Select-Object -Unique |
        ForEach-Object { Join-Path $_ 'IIS Express\iisexpress.exe' } |
        Where-Object { Test-Path -LiteralPath $_ })
    $expressRunning = @(Get-Process -Name 'iisexpress' -ErrorAction SilentlyContinue).Count -gt 0

    if ($expressNames.Count -gt 0 -or $expressExe.Count -gt 0 -or $expressRunning) {
        $expressLabel = if ($expressNames.Count -gt 0) { $expressNames -join ' / ' } else { 'IIS Express' }
        $expressGrade = if ($expressRunning) { 'Active' } else { 'Installed' }
        Write-Log "IIS Express: $expressLabel [$expressGrade]"
        $parts += "$expressLabel [$expressGrade]"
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
            if (Set-NinjaField -Name $NinjaFieldName -Value $result) {
                Write-Log "Wrote '$result' to Ninja field '$NinjaFieldName'." 'Success'
            } else {
                Write-Log 'NinjaOne agent not found (no Ninja-Property-Set or ninjarmm-cli.exe) - skipping field write.' 'Warn'
            }
        } catch {
            Write-Log "Could not write to Ninja field '$NinjaFieldName': $($_.Exception.Message)" 'Warn'
        }
    }

} catch {
    Write-Log "Unhandled error: $($_.Exception.Message)" 'Error'
    if ($NinjaFieldName) {
        try { [void](Set-NinjaField -Name $NinjaFieldName -Value 'Failed audit') } catch { }
    }
    exit 1
}

exit 0

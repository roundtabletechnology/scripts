<#
.SYNOPSIS
    Removes the 1Password browser extension and the policies that force-install it
    from Chrome, Edge, Brave and Firefox.

.DESCRIPTION
    Undoes a registry-based deployment of the 1Password extension. Only 1Password
    entries are touched: other extensions in the same policies are kept.

    Registry, under HKLM and every user hive that is loaded (signed-in users):
      Chrome / Edge / Brave policies
        ExtensionInstallForcelist, ExtensionInstallAllowlist  matching values
        ExtensionSettings            1Password subkey, or its entry in the JSON value
        3rdparty\extensions          1Password subkey
      Firefox policies
        ExtensionSettings            1Password subkey, or its entry in the JSON value
        Extensions\Install, Extensions\Locked                 matching values
      Non-policy installs (HKLM, 64-bit and Wow6432Node, and loaded users)
        <browser>\Extensions         1Password subkey
    Policy keys left empty by the removal are deleted.

    Extension:
      Chrome / Edge / Brave uninstall a force-installed extension themselves once
      the policy is gone (at the next policy refresh or browser restart). A copy
      the user installed themselves stays. Profiles that still hold the extension
      are listed.
      Firefox keeps the add-on after the policy is gone, so its .xpi is deleted
      from every user's Firefox profiles, including copies users installed
      themselves. Firefox must be closed for this.

    Not touched: the 1Password desktop app, its native messaging hosts, and
    policies that turn off the browsers' own password managers.

    If the policy comes from a domain GPO or Intune, remove it there too, or it
    will be written back at the next refresh.

.PARAMETER DryRun
    Lists what would be removed without changing anything.
    Env: DRY_RUN (true/1).

.NOTES
    Designed for NinjaOne RMM deployment at SYSTEM level. Also runs directly with
    Administrator rights. Written for PowerShell 2.0 and later.

    Exit codes:
      0 = done (or nothing to remove)
      1 = failed, or an entry could not be removed
      2 = policies removed, but Firefox was running: run again once it is closed

.EXAMPLE
    .\Remove 1Password Browser Extension.ps1

.EXAMPLE
    .\Remove 1Password Browser Extension.ps1 -DryRun
#>

param(
    [switch]$DryRun
)

$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

if ($env:DRY_RUN -match '^(true|1|yes)$') { $DryRun = $true }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    [Console]::Error.WriteLine('This script must run as Administrator or SYSTEM.')
    exit 1
}

# 32-bit PowerShell on 64-bit Windows cannot see the 64-bit registry: relaunch.
if ([IntPtr]::Size -eq 4 -and (Test-Path "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe")) {
    $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $MyInvocation.MyCommand.Path)
    if ($DryRun) { $relaunch += '-DryRun' }
    & "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe" $relaunch
    exit $LASTEXITCODE
}

# ------------------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------------------
$ChromiumIds = @(
    'aeblfdkhhhdcdjpifhhbdiojplfjncoa',   # Chrome Web Store (Chrome, Brave, Edge)
    'dppgmdbiimibapkepcbdbmkaabgiofem'    # Edge Add-ons
)
$FirefoxId = '{d634138d-c276-4fc8-924b-40a0ea21d284}'

$ChromiumPolicyPaths = @(
    'SOFTWARE\Policies\Google\Chrome',
    'SOFTWARE\Policies\Microsoft\Edge',
    'SOFTWARE\Policies\BraveSoftware\Brave'
)
$FirefoxPolicyPath = 'SOFTWARE\Policies\Mozilla\Firefox'

$ExternalExtensionPaths = @(
    'SOFTWARE\Google\Chrome\Extensions',
    'SOFTWARE\Microsoft\Edge\Extensions',
    'SOFTWARE\BraveSoftware\Brave-Browser\Extensions',
    'SOFTWARE\Wow6432Node\Google\Chrome\Extensions',
    'SOFTWARE\Wow6432Node\Microsoft\Edge\Extensions',
    'SOFTWARE\Wow6432Node\BraveSoftware\Brave-Browser\Extensions'
)

$ChromiumUserData = @(
    'AppData\Local\Google\Chrome\User Data',
    'AppData\Local\Microsoft\Edge\User Data',
    'AppData\Local\BraveSoftware\Brave-Browser\User Data'
)

$ChromiumPattern = $ChromiumIds -join '|'
$FirefoxPattern  = [regex]::Escape($FirefoxId) + '|1password'

$script:Removed = 0
$script:Failed  = 0

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------
function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    if ($Level -eq 'ERROR') { [Console]::Error.WriteLine("[ERROR] $Message") }
    else { Write-Host "[$Level] $Message" }
}

# Runs one removal. A failure is counted and logged, and the rest still runs.
function Invoke-Removal {
    param([string]$What, [scriptblock]$Action)
    if ($DryRun) {
        Write-Log "Would remove: $What" 'DRYRUN'
        $script:Removed++
        return
    }
    try {
        & $Action
        $script:Removed++
        Write-Log "Removed: $What" 'OK'
    }
    catch {
        $script:Failed++
        Write-Log "Could not remove ${What}: $($_.Exception.Message)" 'ERROR'
    }
}

# Deletes a key only if it has no values and no subkeys.
function Remove-KeyIfEmpty {
    param($Root, [string]$Path)
    if ($DryRun) { return }
    $key = $Root.OpenSubKey($Path)
    if ($null -eq $key) { return }
    $isEmpty = ($key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0)
    $key.Close()
    if ($isEmpty) {
        Invoke-Removal "$($Root.Name)\$Path (empty key)" { $Root.DeleteSubKey($Path) }
    }
}

# Deletes the values whose data matches the pattern (numbered list policies).
function Remove-ListEntry {
    param($Root, [string]$Path, [string]$Pattern)
    $key = $Root.OpenSubKey($Path, (-not $DryRun))
    if ($null -eq $key) { return }
    $found = $false
    foreach ($name in @($key.GetValueNames())) {
        $data = [string]$key.GetValue($name)
        if ($data -match $Pattern) {
            $found = $true
            Invoke-Removal "$($Root.Name)\$Path [$name] = $data" { $key.DeleteValue($name) }
        }
    }
    $key.Close()
    if ($found) { Remove-KeyIfEmpty $Root $Path }
}

# Deletes the extension's own subkey.
function Remove-IdSubKey {
    param($Root, [string]$Path, [string[]]$Ids)
    $found = $false
    foreach ($id in $Ids) {
        $key = $Root.OpenSubKey("$Path\$id")
        if ($null -eq $key) { continue }
        $key.Close()
        $found = $true
        Invoke-Removal "$($Root.Name)\$Path\$id" { $Root.DeleteSubKeyTree("$Path\$id") }
    }
    if ($found) { Remove-KeyIfEmpty $Root $Path }
}

# Returns the JSON without the given top-level names, or '' if none are left.
function Remove-JsonName {
    param([string]$Json, [string[]]$Names)
    if (Get-Command ConvertFrom-Json -ErrorAction SilentlyContinue) {
        $data = ConvertFrom-Json $Json
        foreach ($name in $Names) { $data.PSObject.Properties.Remove($name) }
        if (@($data.PSObject.Properties).Count -eq 0) { return '' }
        return (ConvertTo-Json $data -Depth 50 -Compress)
    }
    # PowerShell 2.0
    Add-Type -AssemblyName System.Web.Extensions
    $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $data = $serializer.DeserializeObject($Json)
    foreach ($name in $Names) { [void]$data.Remove($name) }
    if ($data.Count -eq 0) { return '' }
    return $serializer.Serialize($data)
}

# ExtensionSettings can also be one JSON value that covers every extension.
function Remove-JsonEntry {
    param($Root, [string]$Path, [string[]]$Ids)
    $key = $Root.OpenSubKey($Path, (-not $DryRun))
    if ($null -eq $key) { return }
    $valueName = 'ExtensionSettings'
    $raw = $key.GetValue($valueName)
    if ($null -ne $raw) {
        $json = @($raw) -join "`n"
        $pattern = @($Ids | ForEach-Object { [regex]::Escape($_) }) -join '|'
        if ($json -match $pattern) {
            Invoke-Removal "1Password entry in $($Root.Name)\$Path [$valueName]" {
                $newJson = Remove-JsonName $json $Ids
                if ($newJson -match $pattern) { throw 'the ID is still in the JSON, edit it by hand' }
                if ($newJson -eq '') {
                    $key.DeleteValue($valueName)
                } else {
                    $kind = $key.GetValueKind($valueName)
                    if ($kind -eq [Microsoft.Win32.RegistryValueKind]::MultiString) {
                        $key.SetValue($valueName, [string[]]@($newJson), $kind)
                    } else {
                        $key.SetValue($valueName, [string]$newJson, $kind)
                    }
                }
            }
        }
    }
    $key.Close()
}

function Remove-FromHive {
    param($Root, [string]$Prefix)
    foreach ($path in $ChromiumPolicyPaths) {
        $policy = $Prefix + $path
        Remove-ListEntry $Root "$policy\ExtensionInstallForcelist" $ChromiumPattern
        Remove-ListEntry $Root "$policy\ExtensionInstallAllowlist" $ChromiumPattern
        Remove-IdSubKey  $Root "$policy\ExtensionSettings" $ChromiumIds
        Remove-JsonEntry $Root $policy $ChromiumIds
        Remove-IdSubKey  $Root "$policy\3rdparty\extensions" $ChromiumIds
    }

    $policy = $Prefix + $FirefoxPolicyPath
    Remove-IdSubKey  $Root "$policy\ExtensionSettings" @($FirefoxId)
    Remove-JsonEntry $Root $policy @($FirefoxId)
    Remove-ListEntry $Root "$policy\Extensions\Install" $FirefoxPattern
    Remove-ListEntry $Root "$policy\Extensions\Locked" $FirefoxPattern

    foreach ($path in $ExternalExtensionPaths) {
        Remove-IdSubKey $Root ($Prefix + $path) $ChromiumIds
    }
}

function Get-UserProfilePath {
    $list = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    Get-ChildItem $list |
        Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-' } |
        ForEach-Object { [string]$_.GetValue('ProfileImagePath') } |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) }
}

# ------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------
try {
    if ($DryRun) { Write-Log 'Dry run: nothing will be changed.' }

    # Registry
    Remove-FromHive ([Microsoft.Win32.Registry]::LocalMachine) ''
    $users = [Microsoft.Win32.Registry]::Users
    foreach ($sid in @($users.GetSubKeyNames() | Where-Object { $_ -match '^S-1-(5-21|12-1)-[\d-]+$' })) {
        Remove-FromHive $users "$sid\"
    }

    $profilePaths = @(Get-UserProfilePath)

    # Firefox add-on files
    $firefoxPending = $false
    $xpiFiles = @(foreach ($userPath in $profilePaths) {
        $root = Join-Path $userPath 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $root) {
            Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.PSIsContainer } |
                ForEach-Object { Join-Path $_.FullName "extensions\$FirefoxId.xpi" } |
                Where-Object { Test-Path -LiteralPath $_ }
        }
    })
    if ($xpiFiles.Count -gt 0) {
        if (-not $DryRun -and @(Get-Process -Name firefox -ErrorAction SilentlyContinue).Count -gt 0) {
            $firefoxPending = $true
            Write-Log 'Firefox is running, so its 1Password add-on was not deleted. Run this again once Firefox is closed.' 'WARN'
        } else {
            foreach ($xpi in $xpiFiles) {
                Invoke-Removal $xpi { Remove-Item -LiteralPath $xpi -Force }
            }
        }
    }

    # Chrome / Edge / Brave copies still on disk (report only)
    $leftovers = @(foreach ($userPath in $profilePaths) {
        foreach ($userData in $ChromiumUserData) {
            $root = Join-Path $userPath $userData
            if (-not (Test-Path -LiteralPath $root)) { continue }
            Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.PSIsContainer } |
                ForEach-Object {
                    foreach ($id in $ChromiumIds) {
                        $folder = Join-Path $_.FullName "Extensions\$id"
                        if (Test-Path -LiteralPath $folder) { $folder }
                    }
                }
        }
    })
    if ($leftovers.Count -gt 0) {
        Write-Log 'The extension is still on disk in these profiles. If it was force-installed, the browser removes it at its next policy refresh or restart. If the user installed it, they must remove it.'
        foreach ($folder in $leftovers) { Write-Log "  $folder" }
    }

    # Policy sources that would bring it back
    $polFile = "$env:windir\System32\GroupPolicy\Machine\Registry.pol"
    if (Test-Path -LiteralPath $polFile) {
        $polText = [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($polFile))
        if ($polText -match "$ChromiumPattern|$FirefoxPattern") {
            Write-Log 'Local Group Policy also sets a 1Password policy. Remove it in gpedit.msc or it will come back.' 'WARN'
        }
    }
    foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $base) { continue }
        $policiesJson = Join-Path $base 'Mozilla Firefox\distribution\policies.json'
        if ((Test-Path -LiteralPath $policiesJson) -and ([IO.File]::ReadAllText($policiesJson) -match $FirefoxPattern)) {
            Write-Log "$policiesJson also deploys 1Password. Edit it by hand or Firefox will reinstall the add-on." 'WARN'
        }
    }

    # Result
    if ($script:Removed -eq 0 -and $script:Failed -eq 0 -and -not $firefoxPending) {
        Write-Log 'No 1Password extension policies or registry keys found.'
    } elseif ($DryRun) {
        Write-Log "$($script:Removed) item(s) would be removed."
    } else {
        Write-Log "$($script:Removed) item(s) removed, $($script:Failed) failed."
        Write-Log 'If a domain GPO or Intune deploys this policy, remove it there too.'
    }

    if ($script:Failed -gt 0) { exit 1 }
    if ($firefoxPending) { exit 2 }
    exit 0
}
catch {
    Write-Log "Failed: $($_.Exception.Message)" 'ERROR'
    exit 1
}

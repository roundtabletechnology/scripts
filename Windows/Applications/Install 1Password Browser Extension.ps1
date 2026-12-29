<#
.SYNOPSIS
    Force-installs the 1Password browser extension in Chrome, Edge, Brave and
    Firefox, and pins it to the toolbar.

.DESCRIPTION
    Adds 1Password to the machine-wide ExtensionSettings policy (a JSON value) of
    each browser. Other extensions already in that value are kept, and an existing
    1Password entry is replaced.

      HKLM\SOFTWARE\Policies\Google\Chrome          toolbar_pin = force_pinned
      HKLM\SOFTWARE\Policies\BraveSoftware\Brave    toolbar_pin = force_pinned
      HKLM\SOFTWARE\Policies\Microsoft\Edge         toolbar_state = force_shown
      HKLM\SOFTWARE\Policies\Mozilla\Firefox        default_area = navbar

    The policies are written whether or not the browser is installed, so a browser
    added later also gets the extension. The browser downloads the extension itself
    at its next policy refresh or restart. Users cannot remove it.

    Good to know:
      - Firefox applies default_area only when the add-on is first installed. If it
        is already installed, its toolbar position does not change.
      - If an existing ExtensionSettings value is not valid JSON, it is left as it
        is and the script exits 1, so other extensions' settings are not lost.
      - If a domain GPO or Intune also sets ExtensionSettings, it overwrites this
        value at the next refresh. Add 1Password there instead.

    To undo: Remove 1Password Browser Extension.ps1
    Mac equivalent: Mac/MDM Custom Payloads/1Password Extension.plist

.NOTES
    Designed for NinjaOne RMM deployment at SYSTEM level. Also runs directly with
    Administrator rights. Written for PowerShell 2.0 and later. No parameters or
    NinjaOne script variables.

    Exit codes: 0 = policy set for all browsers, 1 = failed for at least one.

    Attribution: adapted from a script whose original author and source are unknown
    (searched the web and GitHub 2026-12-29, no match). Add the credit here if the
    source is found.

    Sources:
      https://support.1password.com/deploy-1password-browser/
      https://learn.microsoft.com/deployedge/microsoft-edge-manage-extensions-ref-guide

.EXAMPLE
    .\Install 1Password Browser Extension.ps1
#>

param()

$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    [Console]::Error.WriteLine('This script must run as Administrator or SYSTEM.')
    exit 1
}

# ------------------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------------------
$Root = [Microsoft.Win32.Registry]::LocalMachine

# Chrome and Brave both use the Chrome Web Store extension and "toolbar_pin".
$ChromeId       = 'aeblfdkhhhdcdjpifhhbdiojplfjncoa'
$ChromeSettings = '{"installation_mode":"force_installed","update_url":"https://clients2.google.com/service/update2/crx","toolbar_pin":"force_pinned"}'

# Edge has its own store ID, and "toolbar_state" instead of "toolbar_pin".
$EdgeId       = 'dppgmdbiimibapkepcbdbmkaabgiofem'
$EdgeSettings = '{"installation_mode":"force_installed","update_url":"https://edge.microsoft.com/extensionwebstorebase/v1/crx","toolbar_state":"force_shown"}'

$FirefoxId       = '{d634138d-c276-4fc8-924b-40a0ea21d284}'
$FirefoxSettings = '{"installation_mode":"force_installed","install_url":"https://addons.mozilla.org/firefox/downloads/latest/1password-x-password-manager/latest.xpi","default_area":"navbar"}'

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

# Returns the JSON with the extension's entry added or replaced.
function Add-JsonEntry {
    param([string]$Json, [string]$ExtensionId, [string]$SettingsJson)
    $entry = '"' + $ExtensionId + '":' + $SettingsJson
    if ($Json.Trim() -eq '') { return '{' + $entry + '}' }
    if (-not $Json.Trim().StartsWith('{')) { throw 'the existing ExtensionSettings value is not a JSON object' }

    # Drop any old 1Password entry, then append the new one to what is left.
    if (Get-Command ConvertFrom-Json -ErrorAction SilentlyContinue) {
        $data = ConvertFrom-Json $Json
        $data.PSObject.Properties.Remove($ExtensionId)
        $count = @($data.PSObject.Properties).Count
        $others = ConvertTo-Json $data -Depth 50 -Compress
    } else {
        # PowerShell 2.0
        Add-Type -AssemblyName System.Web.Extensions
        $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $data = $serializer.DeserializeObject($Json)
        [void]$data.Remove($ExtensionId)
        $count = $data.Count
        $others = $serializer.Serialize($data)
    }
    if ($count -eq 0) { return '{' + $entry + '}' }
    return $others.Substring(0, $others.Length - 1) + ',' + $entry + '}'
}

function Set-ExtensionPolicy {
    param([string]$Path, [string]$ExtensionId, [string]$SettingsJson)
    $valueName = 'ExtensionSettings'
    $key = $Root.CreateSubKey($Path)
    try {
        $kind = [Microsoft.Win32.RegistryValueKind]::String
        $existing = $key.GetValue($valueName)
        if ($null -ne $existing) { $kind = $key.GetValueKind($valueName) }

        $newJson = Add-JsonEntry (@($existing) -join "`n") $ExtensionId $SettingsJson

        # Firefox's own GPO template stores this as REG_MULTI_SZ: keep the type.
        if ($kind -eq [Microsoft.Win32.RegistryValueKind]::MultiString) {
            $key.SetValue($valueName, [string[]]@($newJson), $kind)
        } else {
            $key.SetValue($valueName, [string]$newJson, $kind)
        }
        if ((@($key.GetValue($valueName)) -join "`n") -ne $newJson) { throw 'the value did not read back as written' }
    }
    finally { $key.Close() }
}

# ------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------
$failed = 0

function Install-ForBrowser {
    param([string]$Name, [string]$Path, [string]$ExtensionId, [string]$SettingsJson)
    try {
        Set-ExtensionPolicy $Path $ExtensionId $SettingsJson
        Write-Host "[OK] ${Name}: 1Password is set to force-install."
    }
    catch {
        $script:failed++
        [Console]::Error.WriteLine("[ERROR] ${Name}: $($_.Exception.Message)")
    }
}

try {
    Install-ForBrowser 'Chrome'  'SOFTWARE\Policies\Google\Chrome'       $ChromeId  $ChromeSettings
    Install-ForBrowser 'Brave'   'SOFTWARE\Policies\BraveSoftware\Brave' $ChromeId  $ChromeSettings
    Install-ForBrowser 'Edge'    'SOFTWARE\Policies\Microsoft\Edge'      $EdgeId    $EdgeSettings
    Install-ForBrowser 'Firefox' 'SOFTWARE\Policies\Mozilla\Firefox'     $FirefoxId $FirefoxSettings

    if ($failed -gt 0) {
        [Console]::Error.WriteLine("[ERROR] $failed browser(s) could not be configured.")
        exit 1
    }
    Write-Host '[INFO] Browsers install the extension at their next policy refresh or restart.'
    exit 0
}
catch {
    [Console]::Error.WriteLine("[ERROR] Failed: $($_.Exception.Message)")
    exit 1
}

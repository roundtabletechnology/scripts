<#
.SYNOPSIS
    Locks Windows after a period of inactivity and requires a password or PIN to unlock.

.DESCRIPTION
    Sets the "Interactive logon: Machine inactivity limit" policy
    (InactivityTimeoutSecs). After the specified idle time the session is locked and
    the user must sign in again with their password or Windows Hello PIN.

    Also enforces "Require a password when the computer wakes from sleep" for both
    AC and battery power, so waking from sleep or hibernate cannot bypass the lock.

    Settings are written to HKLM so they apply to every user and persist across
    reboots. Re-running the script updates the timeout.

.PARAMETER TimeoutMinutes
    Minutes of inactivity before the screen locks. Defaults to 15.
    Set to 0 to remove the policy values (reverses the configuration).
    Can also be set via the Ninja script variable 'lockTimeoutMinutes'.

.EXAMPLE
    .\Configure Screen Lock Timeout.ps1

.EXAMPLE
    .\Configure Screen Lock Timeout.ps1 -TimeoutMinutes 5

.EXAMPLE
    .\Configure Screen Lock Timeout.ps1 -TimeoutMinutes 0
    Removes the inactivity limit and wake password policy values.

.NOTES
    Deployed via NinjaOne RMM. Runs at SYSTEM level with no interactive UI.

    Registry values written:
      HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
          InactivityTimeoutSecs (DWord) - seconds of inactivity before lock
      HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51
          ACSettingIndex / DCSettingIndex (DWord) = 1 - require sign-in on wake

    The inactivity limit takes effect at the next sign-in or lock screen cycle;
    a reboot or "gpupdate /force" is not required for new sessions but currently
    signed-in users may need to sign out and back in. A domain GPO configuring the
    same settings will override this script.
#>

#Requires -RunAsAdministrator

param(
    [int]$TimeoutMinutes = 15
)

function Write-Log {
    param([string]$Message, [string]$Level = "Info")
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Write-Output "[$ts] [$Level] $Message"
}

# Ninja script variable override
if ($env:lockTimeoutMinutes) { $TimeoutMinutes = [int]$env:lockTimeoutMinutes }

if ($TimeoutMinutes -lt 0 -or $TimeoutMinutes -gt 9999) {
    Write-Log "TimeoutMinutes must be between 0 and 9999 (got $TimeoutMinutes)." "Error"
    exit 1
}

$systemKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$powerKey  = "HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51"

try {
    Write-Log "=== Configure Screen Lock Timeout Start ==="

    if ($TimeoutMinutes -eq 0) {
        Remove-ItemProperty -Path $systemKey -Name InactivityTimeoutSecs -ErrorAction SilentlyContinue
        if (Test-Path $powerKey) { Remove-Item -Path $powerKey -Recurse -Force -ErrorAction Stop }
        Write-Log "Removed inactivity timeout and wake password policy values." "Success"
        exit 0
    }

    $seconds = $TimeoutMinutes * 60

    if (-not (Test-Path $systemKey)) { New-Item -Path $systemKey -Force | Out-Null }
    Set-ItemProperty -Path $systemKey -Name InactivityTimeoutSecs -Value $seconds -Type DWord -ErrorAction Stop
    Write-Log "Set InactivityTimeoutSecs = $seconds ($TimeoutMinutes minutes)."

    if (-not (Test-Path $powerKey)) { New-Item -Path $powerKey -Force | Out-Null }
    Set-ItemProperty -Path $powerKey -Name ACSettingIndex -Value 1 -Type DWord -ErrorAction Stop
    Set-ItemProperty -Path $powerKey -Name DCSettingIndex -Value 1 -Type DWord -ErrorAction Stop
    Write-Log "Enabled 'require sign-in on wake' for AC and battery."

    # Verify
    $check = (Get-ItemProperty -Path $systemKey -Name InactivityTimeoutSecs).InactivityTimeoutSecs
    if ($check -ne $seconds) {
        Write-Log "Verification failed: InactivityTimeoutSecs is $check, expected $seconds." "Error"
        exit 1
    }

    Write-Log "Screen will lock after $TimeoutMinutes minutes of inactivity and require a password or PIN." "Success"
    exit 0
}
catch {
    Write-Log "Fatal error: $($_.Exception.Message)" "Error"
    exit 1
}

<#
.SYNOPSIS
    Locks a Windows computer remotely: resets and disables every local account,
    turns off cached domain logons, signs everyone out, deletes user profiles,
    keeps one recovery account, and restarts.

.DESCRIPTION
    For a lost, stolen or unreturned computer that is still online. Steps, in
    order:

      1. Recovery account  Creates the recovery account (default GuestUser) with
                           GuestAccountPassword, or resets and enables it if it
                           already exists, and makes it a member of the local
                           Users group. Done first, so a password that fails the
                           password policy is reported before anything else.
      2. Local accounts    Every other local account gets NewPassword and is
                           disabled, including the built-in Administrator.
      3. Cached logons     Sets CachedLogonsCount to 0, so domain accounts can
                           no longer sign in without reaching a domain
                           controller.
      4. Sign out          Signs out every session that has a desktop (logoff),
                           then waits up to 60 seconds for profiles to unload.
      5. Profiles          Deletes every user profile that is not loaded (the
                           folder under C:\Users and its registry entry), except
                           the recovery account's. User data in those profiles
                           is gone.
      6. Restart           Forced restart 30 seconds after the script finishes,
                           so NinjaOne receives the output first.

    A failed step is reported and the script goes on with the rest, so the
    computer is locked as far as possible.

    Not covered: Entra ID (Azure AD) and Microsoft account sign-ins are cloud
    accounts, not local ones. Disable the user or the device in Entra ID; a
    cached Entra sign-in or Windows Hello PIN may still work offline. BitLocker
    is not changed.

    Based on "Remotely Lock Computer" 1.4.1 by Anthony Simone. Changes from it:
      - Runs on Windows 7 and 8 (PowerShell 2.0 to 4.0) and in 32-bit
        PowerShell, which have no Get-LocalUser: falls back to ADSI (WinNT).
      - Reads NinjaOne script variables as well as parameters.
      - The recovery account is made first and is not then disabled; running
        the script again resets it instead of failing.
      - Cached domain logons are actually turned off. Deleting a profile does
        not remove the cached credentials.
      - Profiles are deleted after sign-out, so the signed-in user's profile is
        no longer skipped as loaded.
      - The Users group is found by its SID, so non-English Windows works.
      - ReportOnly mode lists what would change without changing anything.

.PARAMETER NewPassword
    Password set on every local account before it is disabled.
    NinjaOne script variable: New Password (newPassword).

.PARAMETER GuestAccountPassword
    Password of the recovery account.
    NinjaOne script variable: Guest Account Password (guestAccountPassword).

.PARAMETER GuestAccountName
    Name of the recovery account. Default GuestUser. At most 20 characters.
    NinjaOne script variable: Guest Account Name (guestAccountName).

.PARAMETER ReportOnly
    Lists what would change and exits 0. Nothing is changed and the computer
    does not restart. Does not need Administrator.
    NinjaOne script variable: Report Only (reportOnly), a checkbox.

.NOTES
    Designed for NinjaOne RMM deployment at SYSTEM level. Also runs directly with
    Administrator rights.

    NinjaOne setup: add script variables named "New Password" and "Guest Account
    Password" (Secure or String type), optionally "Guest Account Name" (String)
    and "Report Only" (Checkbox). NinjaOne passes them as environment variables.
    Parameters typed into the Preset Parameter field also work, but a value
    containing a space, #, ; or $ must be in single quotes there; script
    variables avoid the problem.

    Compatible with Windows PowerShell 2.0 through 5.1 and PowerShell 7, so it
    runs on the default PowerShell of Windows 7 (2.0), Windows 8 (3.0), Windows
    8.1 (4.0) and Windows 10/11 (5.1). Keep it that way when editing:
      - No Requires statement of any kind, not even inside a one-line comment:
        PowerShell 2.0 treats a line comment starting with the word "requires"
        as a real Requires statement and refuses to run the script. The
        Administrator check is done at runtime instead.
      - Get-LocalUser and the other LocalAccounts cmdlets exist only in 64-bit
        PowerShell 5.1 and later. Use them when present, ADSI otherwise.
      - PowerShell 2.0 runs a foreach loop once over $null. Wrap collections
        in @().
      - logoff.exe is not in SysWOW64: call System32 tools through Sysnative
        from 32-bit PowerShell.

    Exit codes: 0 = locked (warnings, such as a profile that could not be
                    deleted, are listed in the output), or ReportOnly finished,
                1 = a required step failed (an account was not disabled, the
                    recovery account was not set up, cached logons were not
                    turned off, or the restart was not scheduled), a password
                    is missing, or the script was not run as Administrator /
                    SYSTEM.

.EXAMPLE
    .\Run Remote Lockout.ps1 -NewPassword '<long random>' -GuestAccountPassword '<recovery password>'

.EXAMPLE
    .\Run Remote Lockout.ps1 -NewPassword 'x' -GuestAccountPassword 'y' -ReportOnly
#>

param(
    [string]$NewPassword,
    [string]$GuestAccountPassword,
    [string]$GuestAccountName,
    [switch]$ReportOnly
)

$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------
# Configuration (NinjaOne script variables fill in parameters not given)
# ------------------------------------------------------------------------------
if (-not $NewPassword -and $env:newPassword) { $NewPassword = $env:newPassword }
if (-not $GuestAccountPassword -and $env:guestAccountPassword) { $GuestAccountPassword = $env:guestAccountPassword }
if (-not $GuestAccountName) {
    if ($env:guestAccountName) { $GuestAccountName = $env:guestAccountName.Trim() } else { $GuestAccountName = 'GuestUser' }
}
$DryRun = [bool]$ReportOnly
if ($env:reportOnly -match '^(1|true|yes|on)$') { $DryRun = $true }

$RebootDelaySeconds = 30
$UsersGroupSid      = 'S-1-5-32-545'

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

# Innermost exception message (ADSI wraps COM errors in TargetInvocationException).
function Get-ErrorText {
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    return ($e.Message -replace '\s+', ' ').Trim()
}

# ------------------------------------------------------------------------------
# Checks
# ------------------------------------------------------------------------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin -and -not $DryRun) {
    Write-Log 'This script must run as Administrator or SYSTEM.' 'Error'
    exit 1
}

$missing = @()
if (-not $NewPassword)          { $missing += 'NewPassword (script variable "New Password")' }
if (-not $GuestAccountPassword) { $missing += 'GuestAccountPassword (script variable "Guest Account Password")' }
if ($missing.Count -gt 0) {
    Write-Log ('Missing: ' + ($missing -join '; ') + '. Nothing was changed.') 'Error'
    exit 1
}

# Local account names: 1-20 characters, none of " / \ [ ] : ; | = , + * ? < > @
if ($GuestAccountName -notmatch '^[^"/\\\[\]:;|=,+*?<>@]{1,20}$' -or $GuestAccountName -match '^[\s.]+$') {
    Write-Log "GuestAccountName '$GuestAccountName' is not a valid local account name (1-20 characters, none of `" / \ [ ] : ; | = , + * ? < > @). Nothing was changed." 'Error'
    exit 1
}

# ------------------------------------------------------------------------------
# Platform
# ------------------------------------------------------------------------------

# A 32-bit process has 4-byte pointers, and the Sysnative alias exists only for
# 32-bit processes on 64-bit Windows.
$Is32On64 = ([IntPtr]::Size -eq 4) -and (Test-Path -LiteralPath (Join-Path $env:windir 'Sysnative'))
$System32 = if ($Is32On64) { Join-Path $env:windir 'Sysnative' } else { Join-Path $env:windir 'System32' }

$HasCim           = $null -ne (Get-Command -Name 'Get-CimInstance' -ErrorAction SilentlyContinue)
$UseLocalAccounts = $null -ne (Get-Command -Name 'Get-LocalUser' -ErrorAction SilentlyContinue)
$ComputerPath     = "WinNT://$env:COMPUTERNAME"

# ------------------------------------------------------------------------------
# Helpers: WMI
# ------------------------------------------------------------------------------
function Get-WmiClass {
    param([string]$Class)
    if ($HasCim) { Get-CimInstance -ClassName $Class } else { Get-WmiObject -Class $Class }
}

# ------------------------------------------------------------------------------
# Helpers: local accounts (LocalAccounts cmdlets when present, ADSI otherwise)
# ------------------------------------------------------------------------------
function Get-AdsiUser {
    param([string]$Name)
    return [ADSI]"$ComputerPath/$Name,user"
}

# Local accounts as objects with Name and Enabled.
function Get-LocalAccountList {
    if ($UseLocalAccounts) {
        Get-LocalUser | ForEach-Object {
            New-Object PSObject -Property @{ Name = [string]$_.Name; Enabled = [bool]$_.Enabled }
        }
        return
    }
    $computer = [ADSI]"$ComputerPath,computer"
    $computer.psbase.Children | Where-Object { $_.psbase.SchemaClassName -eq 'User' } | ForEach-Object {
        $flags = [int]$_.psbase.Properties['UserFlags'].Value
        New-Object PSObject -Property @{ Name = [string]$_.psbase.Name; Enabled = -not ($flags -band 2) }
    }
}

function Test-LocalAccount {
    param([string]$Name)
    if ($UseLocalAccounts) {
        return $null -ne (Get-LocalUser -Name $Name -ErrorAction SilentlyContinue)
    }
    try { return [System.DirectoryServices.DirectoryEntry]::Exists("$ComputerPath/$Name,user") } catch { return $false }
}

function Set-LocalAccountPassword {
    param([string]$Name, [string]$Password)
    if ($UseLocalAccounts) {
        Set-LocalUser -Name $Name -Password (ConvertTo-SecureString -String $Password -AsPlainText -Force) -ErrorAction Stop
        return
    }
    $user = Get-AdsiUser $Name
    [void]$user.SetPassword($Password)
}

function Set-LocalAccountEnabled {
    param([string]$Name, [bool]$Enabled)
    if ($UseLocalAccounts) {
        if ($Enabled) { Enable-LocalUser -Name $Name -ErrorAction Stop } else { Disable-LocalUser -Name $Name -ErrorAction Stop }
        return
    }
    $user  = Get-AdsiUser $Name
    $flags = [int]$user.psbase.Properties['UserFlags'].Value
    if ($Enabled) { $flags = $flags -band (-bnot 2) } else { $flags = $flags -bor 2 }   # 2 = ACCOUNTDISABLE
    [void]$user.Put('UserFlags', $flags)
    [void]$user.SetInfo()
}

function New-LocalAccount {
    param([string]$Name, [string]$Password)
    $description = 'Recovery account created by Run Remote Lockout'
    if ($UseLocalAccounts) {
        $secure = ConvertTo-SecureString -String $Password -AsPlainText -Force
        New-LocalUser -Name $Name -Password $secure -FullName 'Guest Account' -Description $description -ErrorAction Stop | Out-Null
        return
    }
    $computer = [ADSI]"$ComputerPath,computer"
    $user = $computer.Create('User', $Name)
    [void]$user.SetPassword($Password)
    [void]$user.Put('FullName', 'Guest Account')
    [void]$user.Put('Description', $description)
    [void]$user.SetInfo()
}

# Adds the account to the local Users group (found by SID, so the group's
# localized name does not matter). Returns $true if added, $false if it was
# already a member.
function Add-ToUsersGroup {
    param([string]$Name)
    if ($UseLocalAccounts) {
        try {
            Add-LocalGroupMember -SID $UsersGroupSid -Member "$env:COMPUTERNAME\$Name" -ErrorAction Stop
            return $true
        } catch {
            if ($_.Exception.GetType().Name -eq 'MemberExistsException') { return $false }
            throw
        }
    }
    $groupName = (New-Object Security.Principal.SecurityIdentifier($UsersGroupSid)).Translate([Security.Principal.NTAccount]).Value
    $groupName = $groupName.Substring($groupName.IndexOf('\') + 1)
    $group = [ADSI]"$ComputerPath/$groupName,group"
    try {
        [void]$group.Add("$ComputerPath/$Name,user")
        return $true
    } catch {
        # 0x80070562 ERROR_MEMBER_IN_ALIAS: already a member
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        if (($e -is [Runtime.InteropServices.COMException] -and $e.ErrorCode -eq -2147023518) -or $e.Message -match 'already a member') {
            return $false
        }
        throw
    }
}

function Get-LocalAccountSid {
    param([string]$Name)
    try {
        return (New-Object Security.Principal.NTAccount($env:COMPUTERNAME, $Name)).Translate([Security.Principal.SecurityIdentifier]).Value
    } catch { return $null }
}

# ------------------------------------------------------------------------------
# Helpers: sessions, profiles, restart
# ------------------------------------------------------------------------------

# Sessions with a desktop (explorer.exe), connected or disconnected.
function Get-DesktopSessionIds {
    @(Get-Process -Name 'explorer' -ErrorAction SilentlyContinue |
        Where-Object { $_.SessionId -gt 0 } |
        ForEach-Object { $_.SessionId } |
        Sort-Object -Unique)
}

function Get-LockoutProfiles {
    param([string]$KeepSid)
    $windowsDir = $env:windir.TrimEnd('\') + '\'
    @(Get-WmiClass 'Win32_UserProfile' | Where-Object {
        (-not $_.Special) -and
        ($_.SID -ne $KeepSid) -and
        -not ([string]$_.LocalPath).StartsWith($windowsDir, [StringComparison]::OrdinalIgnoreCase)
    })
}

function Remove-UserProfile {
    param($UserProfile)
    if ($HasCim) { Remove-CimInstance -InputObject $UserProfile -ErrorAction Stop } else { [void]$UserProfile.Delete() }
}

# Forced restart after $RebootDelaySeconds, so the script can exit and NinjaOne
# receives the output. Returns $true if the restart was scheduled.
function Invoke-LockoutRestart {
    $shutdownExe = Join-Path $System32 'shutdown.exe'
    & $shutdownExe /r /f /t $RebootDelaySeconds
    if ($LASTEXITCODE -eq 0) {
        Write-Log "Restart scheduled in $RebootDelaySeconds seconds." 'Success'
        return $true
    }
    Write-Log "shutdown.exe exited with $LASTEXITCODE (1190 = a shutdown was already scheduled). Restarting now with Restart-Computer." 'Warn'
    try {
        Restart-Computer -Force -ErrorAction Stop
        return $true
    } catch {
        Write-Log "Restart failed: $(Get-ErrorText $_)" 'Error'
        return $false
    }
}

# ------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------
$failures    = 0
$warnings    = 0
$changesMade = $false

try {
    $os = @(Get-WmiClass 'Win32_OperatingSystem')[0]
    $accountMethod = if ($UseLocalAccounts) { 'LocalAccounts cmdlets' } else { 'ADSI (WinNT)' }
    Write-Log "$($os.Caption) $($os.Version), PowerShell $($PSVersionTable.PSVersion), $([IntPtr]::Size * 8)-bit process, accounts via $accountMethod"
    if ($DryRun) { Write-Log 'REPORT ONLY: nothing will be changed and the computer will not restart.' }

    # 1. Recovery account ------------------------------------------------------
    Write-Log "Step 1: recovery account '$GuestAccountName'"
    $guestExists = Test-LocalAccount $GuestAccountName
    if ($DryRun) {
        if ($guestExists) { Write-Log "Would reset the password of '$GuestAccountName', enable it and add it to Users." }
        else              { Write-Log "Would create '$GuestAccountName' and add it to Users." }
    } else {
        try {
            if ($guestExists) {
                Set-LocalAccountPassword $GuestAccountName $GuestAccountPassword
                Set-LocalAccountEnabled $GuestAccountName $true
                Write-Log "'$GuestAccountName' already existed: password reset and account enabled." 'Success'
            } else {
                New-LocalAccount $GuestAccountName $GuestAccountPassword
                Write-Log "'$GuestAccountName' created." 'Success'
            }
            $changesMade = $true
            if (Add-ToUsersGroup $GuestAccountName) { Write-Log "'$GuestAccountName' added to Users." 'Success' }
            else                                    { Write-Log "'$GuestAccountName' is already in Users." }
        } catch {
            Write-Log "Recovery account '$GuestAccountName' was not set up: $(Get-ErrorText $_)" 'Error'
            Write-Log 'Continuing the lockout. The computer stays reachable through NinjaOne; run again with a password that meets the policy to add the recovery account.' 'Warn'
            $failures++
        }
    }
    $guestSid = Get-LocalAccountSid $GuestAccountName

    # 2. Local accounts --------------------------------------------------------
    Write-Log 'Step 2: reset and disable all other local accounts'
    $accounts = @(Get-LocalAccountList | Where-Object { $_.Name -ne $GuestAccountName })
    foreach ($account in $accounts) {
        $name  = $account.Name
        $state = if ($account.Enabled) { 'enabled' } else { 'already disabled' }
        if ($DryRun) {
            Write-Log "Would reset the password of '$name' and disable it ($state)."
            continue
        }
        try {
            Set-LocalAccountPassword $name $NewPassword
            $changesMade = $true
        } catch {
            Write-Log "Password of '$name' not changed: $(Get-ErrorText $_)" 'Warn'
            $warnings++
        }
        try {
            Set-LocalAccountEnabled $name $false
            $changesMade = $true
            Write-Log "'$name' disabled ($state before)." 'Success'
        } catch {
            Write-Log "'$name' NOT disabled: $(Get-ErrorText $_)" 'Error'
            $failures++
        }
    }

    # 3. Cached domain logons --------------------------------------------------
    Write-Log 'Step 3: turn off cached domain logons (CachedLogonsCount = 0)'
    if ($DryRun) {
        Write-Log 'Would set HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon CachedLogonsCount to 0.'
    } else {
        $regExe = Join-Path $System32 'reg.exe'
        & $regExe add 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' /v CachedLogonsCount /t REG_SZ /d 0 /f | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $changesMade = $true
            Write-Log 'CachedLogonsCount set to 0.' 'Success'
        } else {
            Write-Log "reg.exe exited with $LASTEXITCODE; cached domain logons are still on." 'Error'
            $failures++
        }
    }

    # 4. Sign out --------------------------------------------------------------
    Write-Log 'Step 4: sign out all sessions'
    $sessionIds = @(Get-DesktopSessionIds)
    if ($sessionIds.Count -eq 0) {
        Write-Log 'No signed-in sessions with a desktop.'
    } elseif ($DryRun) {
        Write-Log "Would sign out session(s) $($sessionIds -join ', ')."
    } else {
        $logoffExe = Join-Path $System32 'logoff.exe'
        if (Test-Path -LiteralPath $logoffExe) {
            foreach ($id in $sessionIds) {
                & $logoffExe $id
                if ($LASTEXITCODE -eq 0) { Write-Log "Session $id signed out." 'Success' }
                else { Write-Log "logoff.exe $id exited with $LASTEXITCODE." 'Warn'; $warnings++ }
            }
        } else {
            # No logoff.exe (some Home editions): forced logoff through WMI.
            try {
                if ($HasCim) {
                    Get-CimInstance -ClassName Win32_OperatingSystem | Invoke-CimMethod -MethodName Win32Shutdown -Arguments @{ Flags = 4 } | Out-Null
                } else {
                    [void](Get-WmiObject -Class Win32_OperatingSystem).Win32Shutdown(4)
                }
                Write-Log 'Forced logoff requested through WMI (no logoff.exe).' 'Success'
            } catch {
                Write-Log "Forced logoff failed: $(Get-ErrorText $_)" 'Warn'
                $warnings++
            }
        }

        # Wait for the signed-out users' profiles to unload.
        $deadline = (Get-Date).AddSeconds(60)
        do {
            Start-Sleep -Seconds 5
            $loaded = @(Get-LockoutProfiles $guestSid | Where-Object { $_.Loaded })
        } while ($loaded.Count -gt 0 -and (Get-Date) -lt $deadline)
    }

    # 5. Profiles --------------------------------------------------------------
    Write-Log 'Step 5: delete user profiles'
    $profiles = @(Get-LockoutProfiles $guestSid)
    if ($profiles.Count -eq 0) { Write-Log 'No user profiles to delete.' }
    foreach ($userProfile in $profiles) {
        $path = $userProfile.LocalPath
        if ($DryRun) {
            if ($userProfile.Loaded) { Write-Log "Would delete $path (loaded now: deleted only if it unloads after the sign-out)." }
            else                     { Write-Log "Would delete $path." }
            continue
        }
        if ($userProfile.Loaded) {
            Write-Log "$path is still loaded and was not deleted. The account is disabled; the profile can be deleted after the restart." 'Warn'
            $warnings++
            continue
        }
        try {
            Remove-UserProfile $userProfile
            $changesMade = $true
            Write-Log "$path deleted." 'Success'
        } catch {
            Write-Log "$path not deleted: $(Get-ErrorText $_)" 'Warn'
            $warnings++
        }
    }

    # 6. Restart ---------------------------------------------------------------
    Write-Log 'Step 6: restart'
    if ($DryRun) {
        Write-Log "Would restart in $RebootDelaySeconds seconds."
    } elseif (-not (Invoke-LockoutRestart)) {
        $failures++
    }
} catch {
    Write-Log "Unexpected error: $(Get-ErrorText $_)" 'Error'
    $failures++
    if ($changesMade -and -not $DryRun) {
        Write-Log 'Changes were already made; restarting anyway.' 'Warn'
        [void](Invoke-LockoutRestart)
    }
}

# ------------------------------------------------------------------------------
# Result
# ------------------------------------------------------------------------------
if ($DryRun) {
    Write-Log "Report only finished. Warnings: $warnings."
    exit 0
}
if ($failures -gt 0) {
    Write-Log "Lockout finished with $failures failure(s) and $warnings warning(s). See the errors above." 'Error'
    exit 1
}
Write-Log "Lockout complete. Warnings: $warnings." 'Success'
exit 0

<#
.SYNOPSIS
    Locks a Windows computer remotely: resets and disables every local account
    with a random password, turns off cached domain logons, signs everyone out,
    optionally deletes user profiles, keeps one recovery account, and restarts.

.DESCRIPTION
    For a lost, stolen or unreturned computer that is still online. Run it from
    NinjaOne; it needs no passwords as input. It generates them and saves them
    to NinjaOne secure custom fields, so no password ever appears in the
    activity log or the script's output.

    What it does, in order:

      1. Passwords        Generates two random passwords (default 20
                          characters, upper and lower case, digits and
                          symbols, from the cryptographic random number
                          generator):
                            - the recovery account's password
                            - the password given to every other local account
                          Saves them to the device custom fields
                          lockoutGuestPassword and lockoutAccountsPassword.
                          If either field cannot be written, the script stops
                          here and changes nothing, so no password is lost.
      2. Recovery account Creates the recovery account (default GuestUser), or
                          resets and enables it if it already exists, and makes
                          it a member of the local Users group (not
                          Administrators). This is the only account left
                          enabled, so someone with the password from NinjaOne
                          can still sign in at the computer.
      3. Local accounts   Every other local account gets the second password
                          and is disabled, including the built-in
                          Administrator, Guest, DefaultAccount and
                          WDAGUtilityAccount.
      4. Cached logons    Sets CachedLogonsCount to 0 (HKLM\SOFTWARE\Microsoft\
                          Windows NT\CurrentVersion\Winlogon), so domain
                          accounts can no longer sign in without reaching a
                          domain controller.
      5. Sign out         Signs out every session with a desktop, connected or
                          disconnected (logoff.exe, or a forced logoff through
                          WMI where logoff.exe is missing). With DeleteProfiles,
                          then waits up to 60 seconds for the profiles to
                          unload.
      6. Profiles         Only with DeleteProfiles (the Delete Profiles
                          checkbox, off by default). Deletes every user profile
                          that is not loaded: the folder under C:\Users and its
                          registry entry. The recovery account's profile and
                          Windows' own service profiles are kept. User data in
                          the deleted profiles is gone. A profile still loaded
                          is reported and left.
                          Without DeleteProfiles, profiles and their files stay
                          on the disk. The computer is still locked: the
                          accounts are disabled and cached domain logons are
                          off, so nobody can sign in to them. The files can
                          still be read by anyone who removes the disk, unless
                          BitLocker is on.
      7. Restart          Forced restart 30 seconds after the script finishes,
                          so NinjaOne receives the output first. Disabled
                          accounts cannot sign back in after it.

    A failed step is reported and the script goes on with the rest, so the
    computer is locked as far as possible. The computer stays manageable
    through NinjaOne throughout, because the agent runs as SYSTEM.

    Not covered:
      - Entra ID (Azure AD) and Microsoft account sign-ins are cloud accounts,
        not local ones. Disable the user or the device in Entra ID; a cached
        Entra sign-in or Windows Hello PIN may still work offline.
      - Services that run under a local account stop working once it is
        disabled.
      - BitLocker is not changed.

    Updated from the original "Remotely Lock Computer" 1.4.1 by Anthony Simone
    (17 March 2020, updated 4 May 2021), which this keeps the name and purpose
    of. 
    - Modified by Brad Brown (2024-06-06) with Claude Opus 5.5 High, to run on
    Windows 7 through 11, and to generate and store passwords in NinjaOne secure
    custom fields instead of taking them as parameters.
    
    Changes from the original:
      - Passwords are generated and stored in NinjaOne secure custom fields.
        The original took NewPassword and GuestAccountPassword as parameters,
        which put them in the activity log, and stopped with "You must supply
        a value for GuestAccountPassword" when one was missing.
      - Runs on Windows 7, 8, 8.1, 10 and 11 (PowerShell 2.0 to 5.1, and 7).
        The original used Get-LocalUser and the other LocalAccounts cmdlets,
        which exist only in 64-bit PowerShell 5.1; this falls back to ADSI
        (WinNT) where they are missing, including 32-bit PowerShell.
      - The recovery account is set up first, so a password problem shows
        before anything else changes, and running the script again resets it
        instead of failing because it already exists.
      - The recovery account is not disabled afterwards.
      - Cached domain logons are actually turned off. The original deleted
        profiles for this, but cached credentials are not stored in the
        profile, so a domain user could still sign in offline.
      - Deleting profiles is optional (DeleteProfiles, off by default). The
        original always deleted them.
      - Profiles are deleted after the sign-out. The original deleted them
        while the signed-in user's profile was still loaded, so that profile
        was always skipped.
      - The Users group is found by its SID (S-1-5-32-545), so non-English
        Windows works.
      - The restart waits 30 seconds, so NinjaOne gets the script's result.
      - ReportOnly mode lists what would change without changing anything.
      - Every step is logged, and the exit code says whether it worked.

.PARAMETER GuestAccountName
    Name of the recovery account. Default GuestUser. At most 20 characters.
    NinjaOne script variable: Guest Account Name (guestAccountName).

.PARAMETER PasswordLength
    Length of both generated passwords, 14 to 64. Default 20.
    NinjaOne script variable: Password Length (passwordLength).

.PARAMETER GuestPasswordField
    Device custom field for the recovery account's password. Default
    lockoutGuestPassword.
    NinjaOne script variable: Guest Password Field (guestPasswordField).

.PARAMETER AccountsPasswordField
    Device custom field for the password given to the disabled accounts.
    Default lockoutAccountsPassword.
    NinjaOne script variable: Accounts Password Field (accountsPasswordField).

.PARAMETER DeleteProfiles
    Also deletes every user profile (step 6), including the users' files under
    C:\Users. Off by default: without it, profiles and files are kept.
    NinjaOne script variable: Delete Profiles (deleteProfiles), a checkbox.

.PARAMETER ReportOnly
    Lists what would change and exits 0. No password is generated, no field is
    written, nothing is changed and the computer does not restart. Does not
    need Administrator.
    NinjaOne script variable: Report Only (reportOnly), a checkbox.

.NOTES
    Designed for NinjaOne RMM deployment at SYSTEM level. Also runs directly with
    Administrator rights, but it writes the passwords to NinjaOne custom fields,
    so it needs the NinjaOne agent.

    NinjaOne setup:
      - Create two device custom fields of type Secure: lockoutGuestPassword
        and lockoutAccountsPassword. Give both Automations permission Write
        (or Read/Write), and Technician permission Read for whoever may need
        to sign in after a lockout.
      - Optional script variables: Delete Profiles (Checkbox), Guest Account
        Name (String), Password Length (Integer), Guest Password Field and
        Accounts Password Field (String, to use other field names), Report
        Only (Checkbox).
      - To sign in at the computer afterwards: open the device in NinjaOne,
        read lockoutGuestPassword, and sign in as GuestUser. To give the
        computer back, re-enable the accounts (their password is in
        lockoutAccountsPassword) and set CachedLogonsCount back, for example
        with Enable Cached Domain Credentials.bat.

    Compatible with Windows PowerShell 2.0 through 5.1 and PowerShell 7, so it
    runs on the default PowerShell of Windows 7 (2.0), Windows 8 (3.0), Windows
    8.1 (4.0) and Windows 10/11 (5.1). Keep it that way when editing:
      - No Requires statement of any kind, not even inside a one-line comment:
        PowerShell 2.0 treats a line comment starting with the word "requires"
        as a real Requires statement and refuses to run the script. The
        Administrator check is done at runtime instead.
      - Get-LocalUser and the other LocalAccounts cmdlets exist only in 64-bit
        PowerShell 5.1 and later. Use them when present, ADSI otherwise.
      - Ninja-Property-Set may be missing on PowerShell 2.0; fall back to
        ninjarmm-cli.exe.
      - PowerShell 2.0 runs a foreach loop once over $null. Wrap collections
        in @().
      - logoff.exe is not in SysWOW64: call System32 tools through Sysnative
        from 32-bit PowerShell.
      - Never write a password to the output.

    Exit codes: 0 = locked (warnings, such as a profile that could not be
                    deleted, are listed in the output), or ReportOnly finished,
                1 = the passwords could not be saved (nothing was changed), a
                    required step failed (an account was not disabled, the
                    recovery account was not set up, cached logons were not
                    turned off, or the restart was not scheduled), a setting
                    is invalid, or the script was not run as Administrator /
                    SYSTEM.

.EXAMPLE
    .\Remotely Lock Computer.ps1

.EXAMPLE
    .\Remotely Lock Computer.ps1 -DeleteProfiles

.EXAMPLE
    .\Remotely Lock Computer.ps1 -DeleteProfiles -ReportOnly

.EXAMPLE
    .\Remotely Lock Computer.ps1 -GuestAccountName 'ITRecovery' -PasswordLength 24
#>

param(
    [string]$GuestAccountName,
    [int]$PasswordLength,
    [string]$GuestPasswordField,
    [string]$AccountsPasswordField,
    [switch]$DeleteProfiles,
    [switch]$ReportOnly
)

$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------
# Configuration: parameters, then NinjaOne script variables, then defaults
# ------------------------------------------------------------------------------
function Get-Setting {
    param([string]$Value, [string]$EnvValue, [string]$Default)
    if ($Value) { return $Value }
    if ($EnvValue -and $EnvValue.Trim()) { return $EnvValue.Trim() }
    return $Default
}
$GuestAccountName      = Get-Setting $GuestAccountName      $env:guestAccountName      'GuestUser'
$GuestPasswordField    = Get-Setting $GuestPasswordField    $env:guestPasswordField    'lockoutGuestPassword'
$AccountsPasswordField = Get-Setting $AccountsPasswordField $env:accountsPasswordField 'lockoutAccountsPassword'
if (-not $PasswordLength) {
    if ($env:passwordLength -match '^\s*\d+\s*$') { $PasswordLength = [int]$env:passwordLength } else { $PasswordLength = 20 }
}
# Checkboxes arrive as "true" / "false".
$DryRun = [bool]$ReportOnly
if ($env:reportOnly -match '^(1|true|yes|on)$') { $DryRun = $true }
$WipeProfiles = [bool]$DeleteProfiles
if ($env:deleteProfiles -match '^(1|true|yes|on)$') { $WipeProfiles = $true }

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

# Administrator check at runtime (SYSTEM counts as Administrator); see NOTES
# for why it is done here and not at the top of the script.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin -and -not $DryRun) {
    Write-Log 'This script must run as Administrator or SYSTEM.' 'Error'
    exit 1
}

# Local account names: 1-20 characters, none of " / \ [ ] : ; | = , + * ? < > @
if ($GuestAccountName -notmatch '^[^"/\\\[\]:;|=,+*?<>@]{1,20}$' -or $GuestAccountName -match '^[\s.]+$') {
    Write-Log "Guest Account Name '$GuestAccountName' is not a valid local account name (1-20 characters, none of `" / \ [ ] : ; | = , + * ? < > @). Nothing was changed." 'Error'
    exit 1
}
if ($PasswordLength -lt 14 -or $PasswordLength -gt 64) {
    Write-Log "Password Length $PasswordLength is outside 14-64. Nothing was changed." 'Error'
    exit 1
}
if ($GuestPasswordField -eq $AccountsPasswordField) {
    Write-Log "Both passwords would go to the same custom field '$GuestPasswordField'. Use two fields. Nothing was changed." 'Error'
    exit 1
}

# ------------------------------------------------------------------------------
# Platform
# ------------------------------------------------------------------------------

# A 32-bit process has 4-byte pointers, and the Sysnative alias exists only for
# 32-bit processes on 64-bit Windows. (Not [Environment]::Is64Bit*, which needs
# .NET 4.)
$Is32On64 = ([IntPtr]::Size -eq 4) -and (Test-Path -LiteralPath (Join-Path $env:windir 'Sysnative'))
$System32 = if ($Is32On64) { Join-Path $env:windir 'Sysnative' } else { Join-Path $env:windir 'System32' }

$HasCim           = $null -ne (Get-Command -Name 'Get-CimInstance' -ErrorAction SilentlyContinue)
$UseLocalAccounts = $null -ne (Get-Command -Name 'Get-LocalUser' -ErrorAction SilentlyContinue)
$ComputerPath     = "WinNT://$env:COMPUTERNAME"

# ------------------------------------------------------------------------------
# Helpers: passwords and NinjaOne custom fields
# ------------------------------------------------------------------------------

# Random password from the cryptographic RNG, with at least one character of
# each class so it meets the Windows complexity policy. No look-alike
# characters (0 O 1 l I) and no characters that need quoting in cmd or
# PowerShell (" ' ` $ % & ^ ; space).
function New-RandomPassword {
    param([int]$Length)
    $classes = @('abcdefghjkmnpqrstuvwxyz', 'ABCDEFGHJKMNPQRSTUVWXYZ', '23456789', '!@#*-_=+?')
    $all     = -join $classes
    $rng     = New-Object Security.Cryptography.RNGCryptoServiceProvider
    $byte    = New-Object byte[] 1

    # Unbiased random integer 0..($Max - 1): reject bytes from the uneven top.
    $nextIndex = {
        param([int]$Max)
        $limit = 256 - (256 % $Max)
        do { $rng.GetBytes($byte) } while ($byte[0] -ge $limit)
        return [int]($byte[0] % $Max)
    }

    $chars = New-Object 'System.Collections.Generic.List[char]'
    foreach ($class in $classes) { $chars.Add($class[(& $nextIndex $class.Length)]) }
    while ($chars.Count -lt $Length) { $chars.Add($all[(& $nextIndex $all.Length)]) }

    # Fisher-Yates shuffle, so the guaranteed characters are not always first.
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $j = & $nextIndex ($i + 1)
        $tmp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $tmp
    }
    return -join $chars.ToArray()
}

# Path of the agent's CLI. The agent sets NINJARMMCLI; the ProgramData path is
# the default install location.
function Get-NinjaCliPath {
    if ($env:NINJARMMCLI) { return $env:NINJARMMCLI }
    $cli = Join-Path $env:ProgramData 'NinjaRMMAgent\ninjarmm-cli.exe'
    if (Test-Path -LiteralPath $cli) { return $cli }
    return $null
}

# How a field will be written, for the log: Ninja-Property-Set, the CLI, or
# $null when there is no NinjaOne agent.
function Get-NinjaFieldMethod {
    if (Get-Command 'Ninja-Property-Set' -ErrorAction SilentlyContinue) { return 'Ninja-Property-Set' }
    if (Get-NinjaCliPath) { return 'ninjarmm-cli.exe' }
    return $null
}

# Writes a NinjaOne custom field and throws if NinjaOne reports a problem
# (missing field, no Write permission). The value never appears in the output:
# it is removed from any error text before that text is shown.
function Set-NinjaField {
    param([string]$Name, [string]$Value)
    $ErrorActionPreference = 'Continue'   # collect error output instead of stopping on it
    $method = Get-NinjaFieldMethod
    if (-not $method) { throw 'NinjaOne agent not found (no Ninja-Property-Set or ninjarmm-cli.exe).' }

    $exitCode = 0
    try {
        if ($method -eq 'Ninja-Property-Set') {
            $out = @(Ninja-Property-Set $Name $Value 2>&1)
        } else {
            $out = @(& (Get-NinjaCliPath) set $Name $Value 2>&1)
            $exitCode = $LASTEXITCODE
        }
    } catch {
        $out = @($_)
    }

    $text = (@($out | ForEach-Object { "$_" }) -join ' ').Trim()
    if ($Value) { $text = $text.Replace($Value, '<password>') }
    $hasError = @($out | Where-Object { $_ -is [Management.Automation.ErrorRecord] }).Count -gt 0
    if ($hasError -or $exitCode -ne 0 -or $text -match 'error|fail|unable|not found|denied|invalid|permission') {
        if (-not $text) { $text = "exit code $exitCode" }
        throw $text
    }
}

# ------------------------------------------------------------------------------
# Helpers: WMI (CIM on PowerShell 3.0+, WMI cmdlets on 2.0)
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
    $description = 'Recovery account created by Remotely Lock Computer'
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

# User profiles to delete: not special (SYSTEM, LOCAL SERVICE, NETWORK SERVICE),
# not under the Windows folder (service profiles), not the recovery account's.
function Get-LockoutProfiles {
    param([string]$KeepSid)
    $windowsDir = $env:windir.TrimEnd('\') + '\'
    @(Get-WmiClass 'Win32_UserProfile' | Where-Object {
        (-not $_.Special) -and
        ($_.SID -ne $KeepSid) -and
        -not ([string]$_.LocalPath).StartsWith($windowsDir, [StringComparison]::OrdinalIgnoreCase)
    })
}

# Deleting the Win32_UserProfile instance removes the profile folder and its
# ProfileList registry entry, as "Delete" in System Properties does.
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

    # 1. Passwords: generate both and save them before changing anything ------
    Write-Log "Step 1: generate passwords and save them to custom fields '$GuestPasswordField' and '$AccountsPasswordField'"
    $fieldMethod = Get-NinjaFieldMethod
    if ($DryRun) {
        if ($fieldMethod) { Write-Log "Would generate two $PasswordLength-character passwords and save them with $fieldMethod." }
        else { Write-Log 'NinjaOne agent not found: a real run would stop here without changing anything.' 'Warn'; $warnings++ }
        $guestPassword    = $null
        $accountsPassword = $null
    } else {
        $guestPassword    = New-RandomPassword $PasswordLength
        $accountsPassword = New-RandomPassword $PasswordLength
        foreach ($field in @(@($GuestPasswordField, $guestPassword), @($AccountsPasswordField, $accountsPassword))) {
            try {
                Set-NinjaField $field[0] $field[1]
                Write-Log "Password saved to custom field '$($field[0])'." 'Success'
            } catch {
                Write-Log "Could not save the password to custom field '$($field[0])': $(Get-ErrorText $_)" 'Error'
                Write-Log 'Check that the field exists as a device Secure field with Automations permission Write. Nothing on the computer was changed.' 'Error'
                exit 1
            }
        }
    }

    # 2. Recovery account ------------------------------------------------------
    Write-Log "Step 2: recovery account '$GuestAccountName'"
    $guestExists = Test-LocalAccount $GuestAccountName
    if ($DryRun) {
        if ($guestExists) { Write-Log "Would reset the password of '$GuestAccountName', enable it and add it to Users." }
        else              { Write-Log "Would create '$GuestAccountName' and add it to Users." }
    } else {
        try {
            if ($guestExists) {
                Set-LocalAccountPassword $GuestAccountName $guestPassword
                Set-LocalAccountEnabled $GuestAccountName $true
                Write-Log "'$GuestAccountName' already existed: password reset and account enabled." 'Success'
            } else {
                New-LocalAccount $GuestAccountName $guestPassword
                Write-Log "'$GuestAccountName' created." 'Success'
            }
            $changesMade = $true
            if (Add-ToUsersGroup $GuestAccountName) { Write-Log "'$GuestAccountName' added to Users." 'Success' }
            else                                    { Write-Log "'$GuestAccountName' is already in Users." }
        } catch {
            Write-Log "Recovery account '$GuestAccountName' was not set up: $(Get-ErrorText $_)" 'Error'
            Write-Log "Continuing the lockout. The computer stays reachable through NinjaOne; '$GuestPasswordField' does not match any account until a run succeeds." 'Warn'
            $failures++
        }
    }
    $guestSid = Get-LocalAccountSid $GuestAccountName

    # 3. Local accounts: new password, then disabled ---------------------------
    Write-Log 'Step 3: reset and disable all other local accounts'
    $accounts = @(Get-LocalAccountList | Where-Object { $_.Name -ne $GuestAccountName })
    foreach ($account in $accounts) {
        $name  = $account.Name
        $state = if ($account.Enabled) { 'enabled' } else { 'already disabled' }
        if ($DryRun) {
            Write-Log "Would reset the password of '$name' and disable it ($state)."
            continue
        }
        try {
            Set-LocalAccountPassword $name $accountsPassword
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

    # 4. Cached domain logons --------------------------------------------------
    # reg.exe from the real System32, so 32-bit PowerShell writes the 64-bit key.
    Write-Log 'Step 4: turn off cached domain logons (CachedLogonsCount = 0)'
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

    # 5. Sign out --------------------------------------------------------------
    Write-Log 'Step 5: sign out all sessions'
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

        # Wait for the signed-out users' profiles to unload, so they can be deleted.
        if ($WipeProfiles) {
            $deadline = (Get-Date).AddSeconds(60)
            do {
                Start-Sleep -Seconds 5
                $loaded = @(Get-LockoutProfiles $guestSid | Where-Object { $_.Loaded })
            } while ($loaded.Count -gt 0 -and (Get-Date) -lt $deadline)
        }
    }

    # 6. Profiles (only with Delete Profiles) ---------------------------------
    $profiles = @()
    if ($WipeProfiles) {
        Write-Log 'Step 6: delete user profiles'
        $profiles = @(Get-LockoutProfiles $guestSid)
        if ($profiles.Count -eq 0) { Write-Log 'No user profiles to delete.' }
    } else {
        $kept = @(Get-LockoutProfiles $guestSid)
        Write-Log "Step 6: user profiles kept ($($kept.Count) on the computer); check Delete Profiles to delete them."
    }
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

    # 7. Restart ---------------------------------------------------------------
    Write-Log 'Step 7: restart'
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
Write-Log "Sign in as '$GuestAccountName' with the password in custom field '$GuestPasswordField'. The disabled accounts' password is in '$AccountsPasswordField'."
if ($failures -gt 0) {
    Write-Log "Lockout finished with $failures failure(s) and $warnings warning(s). See the errors above." 'Error'
    exit 1
}
Write-Log "Lockout complete. Warnings: $warnings." 'Success'
exit 0

<#
.SYNOPSIS
    Checks a list of email addresses against a Microsoft 365 tenant and reports
    whether each account exists, can sign in, and is licensed. Without a list, it
    reports every account in the tenant.

.DESCRIPTION
    Read-only. Give it addresses in any of these ways:
      - Run it with no parameters and type or paste them (one per line, or separated
        by commas or semicolons; "Jane Doe <jane@contoso.com>" also works). Press
        Enter on an empty line to start. A CSV path can be entered instead.
      - -Email with one or more addresses
      - -CsvPath with a CSV or text file
    To report every account instead, press Enter without typing anything, or use
    -All. This includes guests, shared mailboxes and rooms, but not deleted accounts.
    A list that was given but holds no email addresses is an error, not "everyone".

    An address matches an account by its sign-in name (UPN), primary email or any
    alias, in any letter case. Duplicates are checked once.

    Columns in the report:
      Account    Active      the account exists
                 Deleted     in the recycle bin (kept for 30 days)
                 Not found   no user account has this address. It can still be a
                             group, distribution list or contact: these are not
                             checked.
      SignIn     Enabled or Blocked
      Licensed   Yes         at least one paid license
                 Free only   only free licenses, such as Power Automate Free
                 Expired     only licenses whose subscription has lapsed
                 No          no license. Normal for shared mailboxes and guests.
      Result     OK, or what is wrong

    The tenant that was checked is shown on screen. If an address is not found and
    its domain is not in that tenant, Result says so (a sign of the wrong tenant).

.PARAMETER Email
    One or more addresses.

.PARAMETER CsvPath
    CSV or text file. The email column is found by its name (Email, EmailAddress,
    UserPrincipalName, Mail and similar) or, failing that, by its contents. A file
    without a header row also works.

.PARAMETER EmailColumn
    Name of the CSV column to use, if the wrong one is picked.

.PARAMETER All
    Report every account in the tenant without asking for a list.

.PARAMETER TenantId
    Tenant ID or domain to sign in to. Use it to reach a customer tenant with a
    partner (GDAP) account. Default: the home tenant of the account you sign in with.

.PARAMETER OutputPath
    CSV report to write. Default: C:\Temp\Account Status <tenant> <date-time>.csv

.PARAMETER UseDeviceCode
    Sign in with a code in any browser, if the normal sign-in window fails.

.NOTES
    Context: technician workstation (interactive), Windows PowerShell 5.1 or
    PowerShell 7. Administrator is not needed. Installs the
    Microsoft.Graph.Authentication module for the current user if it is missing.

    Graph permissions (delegated, read-only): User.Read.All, Organization.Read.All.
    The first use in a tenant may need an admin to consent.

    Exit codes: 0 = report written (whatever it found), 1 = failed or no addresses.

.EXAMPLE
    & '.\Get Account Status by Email Address.ps1'

.EXAMPLE
    & '.\Get Account Status by Email Address.ps1' -CsvPath C:\Temp\users.csv -TenantId contoso.com

.EXAMPLE
    & '.\Get Account Status by Email Address.ps1' -All -TenantId contoso.com

.EXAMPLE
    & '.\Get Account Status by Email Address.ps1' -Email jane@contoso.com, bob@contoso.com
#>

param(
    [string[]]$Email,
    [string]$CsvPath,
    [string]$EmailColumn,
    [switch]$All,
    [string]$TenantId,
    [string]$OutputPath,
    [switch]$UseDeviceCode
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$GraphUrl = 'https://graph.microsoft.com/v1.0'

# Common license names. Anything else is shown by its Microsoft part number.
$LicenseNames = @{
    'O365_BUSINESS_ESSENTIALS'       = 'Microsoft 365 Business Basic'
    'O365_BUSINESS_PREMIUM'          = 'Microsoft 365 Business Standard'
    'SPB'                            = 'Microsoft 365 Business Premium'
    'O365_BUSINESS'                  = 'Microsoft 365 Apps for business'
    'OFFICESUBSCRIPTION'             = 'Microsoft 365 Apps for enterprise'
    'STANDARDPACK'                   = 'Office 365 E1'
    'ENTERPRISEPACK'                 = 'Office 365 E3'
    'ENTERPRISEPREMIUM'              = 'Office 365 E5'
    'DESKLESSPACK'                   = 'Office 365 F3'
    'SPE_E3'                         = 'Microsoft 365 E3'
    'SPE_E5'                         = 'Microsoft 365 E5'
    'M365_F1'                        = 'Microsoft 365 F1'
    'SPE_F1'                         = 'Microsoft 365 F3'
    'EXCHANGESTANDARD'               = 'Exchange Online (Plan 1)'
    'EXCHANGEENTERPRISE'             = 'Exchange Online (Plan 2)'
    'EXCHANGEDESKLESS'               = 'Exchange Online Kiosk'
    'AAD_PREMIUM'                    = 'Microsoft Entra ID P1'
    'AAD_PREMIUM_P2'                 = 'Microsoft Entra ID P2'
    'EMS'                            = 'Enterprise Mobility + Security E3'
    'EMSPREMIUM'                     = 'Enterprise Mobility + Security E5'
    'INTUNE_A'                       = 'Microsoft Intune Plan 1'
    'ATP_ENTERPRISE'                 = 'Defender for Office 365 (Plan 1)'
    'THREAT_INTELLIGENCE'            = 'Defender for Office 365 (Plan 2)'
    'MCOEV'                          = 'Teams Phone Standard'
    'POWER_BI_PRO'                   = 'Power BI Pro'
    'POWER_BI_STANDARD'              = 'Power BI Free'
    'FLOW_FREE'                      = 'Power Automate Free'
    'POWERAPPS_VIRAL'                = 'Power Apps Trial'
    'POWERAPPS_DEV'                  = 'Power Apps Developer'
    'TEAMS_EXPLORATORY'              = 'Teams Exploratory'
    'STREAM'                         = 'Microsoft Stream Trial'
    'VISIOCLIENT'                    = 'Visio Plan 2'
    'PROJECTPROFESSIONAL'            = 'Project Plan 3'
    'Microsoft_365_Copilot'          = 'Microsoft 365 Copilot'
}
$FreeLicenses = @('POWER_BI_STANDARD', 'FLOW_FREE', 'POWERAPPS_VIRAL', 'POWERAPPS_DEV', 'TEAMS_EXPLORATORY',
    'STREAM', 'WINDOWS_STORE', 'RIGHTSMANAGEMENT_ADHOC', 'CCIBOTS_PRIVPREV_VIRAL')

$Addresses = New-Object System.Collections.Generic.List[string]
$Seen      = @{}
$Ignored   = New-Object System.Collections.Generic.List[string]

# ------------------------------------------------------------------------------
# Reading the list
# ------------------------------------------------------------------------------

# Picks the addresses out of any text. Entries without one are kept in $Ignored.
function Add-Address {
    param([string]$Text)
    foreach ($entry in ($Text -split '[,;\t\r\n]+')) {
        $entry = $entry.Trim()
        if ($entry -eq '') { continue }
        $found = [regex]::Matches($entry, '[^\s:<>()\[\]"|]+@[^\s:<>()\[\]"|@]+\.[^\s:<>()\[\]"|@]+')
        if ($found.Count -eq 0) { $Ignored.Add($entry); continue }
        foreach ($match in $found) {
            $address = $match.Value.Trim("'", '.')
            if (-not $Seen.ContainsKey($address)) {
                $Seen[$address] = $true
                $Addresses.Add($address)
            }
        }
    }
}

function Import-AddressFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "File not found: $Path" }
    if ($Path -match '\.xls[xmb]?$') { throw 'This is an Excel workbook. Save it as CSV first, or paste the addresses.' }

    $lines = @(Get-Content -LiteralPath $Path | Where-Object { $_.Trim() -ne '' })
    if ($lines.Count -eq 0) { throw "The file is empty: $Path" }

    # An address on the first line means there is no header row.
    if (-not $EmailColumn -and $lines[0] -match '@') {
        foreach ($line in $lines) { Add-Address $line }
        return
    }

    $delimiter = ','
    if ($lines[0] -notmatch ',') {
        if ($lines[0] -match ';') { $delimiter = ';' } elseif ($lines[0] -match "`t") { $delimiter = "`t" }
    }
    $rows = @(Import-Csv -LiteralPath $Path -Delimiter $delimiter)
    if ($rows.Count -eq 0) { throw "The file has a header but no rows: $Path" }
    $columns = @($rows[0].PSObject.Properties | ForEach-Object { $_.Name })

    $column = $null
    if ($EmailColumn) {
        $column = $columns | Where-Object { $_.Trim() -eq $EmailColumn.Trim() } | Select-Object -First 1
        if (-not $column) { throw "The file has no column '$EmailColumn'. Columns: $($columns -join ', ')" }
    } else {
        $withAddress = @($columns | Where-Object { $name = $_; @($rows | Where-Object { $_.$name -match '@' }).Count -gt 0 })
        foreach ($known in 'email', 'emailaddress', 'primaryemail', 'primarysmtpaddress', 'mail', 'workemail', 'userprincipalname', 'upn', 'username') {
            $column = $withAddress | Where-Object { ($_ -replace '[^A-Za-z]', '') -eq $known } | Select-Object -First 1
            if ($column) { break }
        }
        if (-not $column) { $column = $withAddress | Select-Object -First 1 }
        if (-not $column) { throw "No column with email addresses found. Columns: $($columns -join ', ')" }
    }
    Write-Host "Using column '$column' from $Path"
    foreach ($row in $rows) { Add-Address ([string]$row.$column) }
}

function Read-AddressList {
    Write-Host ''
    Write-Host 'Type or paste email addresses, or enter the path of a CSV file.'
    Write-Host 'Press Enter on an empty line when done, or right away to list every account in the tenant.'
    $first = $true
    while ($true) {
        $line = Read-Host
        if ([string]::IsNullOrEmpty($line) -or $line.Trim() -eq '') {
            # An empty line inside a pasted list has more text waiting behind it.
            $more = $false
            try { Start-Sleep -Milliseconds 100; $more = [Console]::KeyAvailable } catch { $more = $false }
            if ($more) { continue }
            return
        }
        if ($first) {
            $path = $line.Trim().Trim('"', "'")
            if ($path -match '\.(csv|txt|tsv|xls[xmb]?)$' -and ($path -notmatch '@' -or (Test-Path -LiteralPath $path -PathType Leaf))) {
                Import-AddressFile $path
                return
            }
        }
        $first = $false
        Add-Address $line
    }
}

# ------------------------------------------------------------------------------
# Microsoft Graph
# ------------------------------------------------------------------------------
function Get-GraphList {
    param([string]$Uri)
    $next = $Uri
    while ($next) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType Hashtable
        foreach ($item in @($page['value'])) { if ($null -ne $item) { $item } }
        $next = $page['@odata.nextLink']
    }
}

# Maps every address of every user to the users that have it.
function New-AddressIndex {
    param($Users)
    $index = @{}
    foreach ($user in $Users) {
        # A deleted user's UPN has the object ID (32 characters) in front of it.
        $upn = [string]$user['userPrincipalName']
        if ($user['deletedDateTime']) { $upn = $upn -replace '^[0-9a-fA-F]{32}', '' }
        $names = @($upn, [string]$user['mail'])
        foreach ($proxy in @($user['proxyAddresses'])) {
            if ($proxy -match '^smtp:(.+)$') { $names += $Matches[1] }
        }
        foreach ($name in @($names | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)) {
            if (-not $index.ContainsKey($name)) { $index[$name] = New-Object System.Collections.ArrayList }
            [void]$index[$name].Add($user)
        }
    }
    return $index
}

function Get-LicenseSummary {
    param($User, $Skus)
    $names = @(); $paid = 0; $free = 0; $expired = 0
    foreach ($license in @($User['assignedLicenses'])) {
        if ($null -eq $license) { continue }
        $id  = [string]$license['skuId']
        $sku = $Skus[$id]
        $part = if ($sku) { [string]$sku['skuPartNumber'] } else { $id }
        $name = if ($LicenseNames.ContainsKey($part)) { $LicenseNames[$part] } else { $part }
        if ($sku -and @('Suspended', 'Deleted', 'LockedOut') -contains $sku['capabilityStatus']) {
            $expired++
            $name += ' (expired)'
        }
        elseif ($FreeLicenses -contains $part) { $free++ }
        else { $paid++ }
        $names += $name
    }
    $state = 'No'
    if ($paid) { $state = 'Yes' } elseif ($free) { $state = 'Free only' } elseif ($expired) { $state = 'Expired' }
    New-Object PSObject -Property @{ State = $state; Names = (($names | Sort-Object) -join '; ') }
}

function New-ReportRow {
    param([string]$Address, $User, [string]$Account, $Skus, [string[]]$Problems)
    $signIn = ''; $licensed = ''; $licenses = ''; $upn = ''; $displayName = ''; $userType = ''
    $issues = @($Problems | Where-Object { $_ })
    if ($User) {
        $upn = [string]$User['userPrincipalName']
        $displayName = [string]$User['displayName']
        $userType = [string]$User['userType']
    }
    if ($Account -eq 'Active') {
        $signIn = if ($User['accountEnabled']) { 'Enabled' } else { 'Blocked' }
        $summary = Get-LicenseSummary $User $Skus
        $licensed = $summary.State
        $licenses = $summary.Names
        if ($signIn -eq 'Blocked') { $issues += 'Sign-in blocked' }
        switch ($licensed) {
            'No'        { $issues += 'Not licensed' }
            'Free only' { $issues += 'Only free licenses' }
            'Expired'   { $issues += 'License expired' }
        }
    }
    [PSCustomObject]@{
        Email       = $Address
        Account     = $Account
        SignIn      = $signIn
        Licensed    = $licensed
        Result      = $(if ($issues.Count) { $issues -join '; ' } else { 'OK' })
        Licenses    = $licenses
        DisplayName = $displayName
        SignInName  = $upn
        UserType    = $userType
    }
}

# ------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------
$connected = $false
$exitCode = 0
try {
    $listGiven = $PSBoundParameters.ContainsKey('Email') -or $PSBoundParameters.ContainsKey('CsvPath')
    if ($All -and $listGiven) { throw 'Use either -All or a list of addresses, not both.' }
    if ($Email)   { foreach ($item in $Email) { Add-Address $item } }
    if ($CsvPath) { Import-AddressFile $CsvPath }
    if (-not $All -and -not $listGiven) {
        Read-AddressList
        if ($Addresses.Count -eq 0 -and $Ignored.Count -eq 0) { $All = $true }
    }

    if ($Ignored.Count) {
        Write-Warning "Skipped $($Ignored.Count) entries that are not email addresses: $(@($Ignored | Select-Object -First 10) -join ', ')$(if ($Ignored.Count -gt 10) { ', ...' })"
    }
    if ($All) {
        Write-Host 'Every account in the tenant will be listed.'
    } else {
        if ($Addresses.Count -eq 0) { throw 'No email addresses to check.' }
        Write-Host "$($Addresses.Count) address(es) to check."
    }

    if (-not (Get-Command Invoke-MgGraphRequest -ErrorAction SilentlyContinue)) {
        Write-Host 'Installing Microsoft.Graph.Authentication for the current user...'
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Install-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber
        Import-Module Microsoft.Graph.Authentication
    }

    # Always a fresh sign-in, so a session left open for another customer is not used.
    try { Disconnect-MgGraph -ErrorAction Stop | Out-Null } catch { Write-Verbose 'No earlier Graph session.' }
    $connectArgs = @{ Scopes = @('User.Read.All', 'Organization.Read.All'); ContextScope = 'Process' }
    if ((Get-Command Connect-MgGraph).Parameters.ContainsKey('NoWelcome')) { $connectArgs.NoWelcome = $true }
    if ($TenantId)      { $connectArgs.TenantId = $TenantId }
    if ($UseDeviceCode) { $connectArgs.UseDeviceCode = $true }
    Write-Host 'Sign in to the tenant to check...'
    if ($UseDeviceCode) { Connect-MgGraph @connectArgs | Out-Host } else { Connect-MgGraph @connectArgs | Out-Null }
    $connected = $true

    $org = @(Get-GraphList "$GraphUrl/organization?`$select=id,displayName,verifiedDomains")[0]
    $tenantName = [string]$org['displayName']
    $domains = @($org['verifiedDomains'] | ForEach-Object { $_['name'] })
    Write-Host "Tenant: $tenantName ($($org['id']))" -ForegroundColor Cyan

    $skus = @{}
    foreach ($sku in @(Get-GraphList "$GraphUrl/subscribedSkus")) { $skus[[string]$sku['skuId']] = $sku }

    Write-Host 'Reading accounts...'
    $select = 'id,displayName,userPrincipalName,mail,proxyAddresses,accountEnabled,assignedLicenses,userType'
    $allUsers = @(Get-GraphList "$GraphUrl/users?`$select=$select&`$top=999")
    $activeIndex = @{}
    $deletedIndex = @{}
    $deletedNote = $null
    if (-not $All) {
        $activeIndex = New-AddressIndex $allUsers
        try {
            $deletedIndex = New-AddressIndex @(Get-GraphList "$GraphUrl/directory/deletedItems/microsoft.graph.user?`$select=id,displayName,userPrincipalName,mail,proxyAddresses,userType,deletedDateTime")
        }
        catch {
            $deletedNote = 'deleted accounts could not be checked'
            Write-Warning "Could not read deleted accounts, so they will show as Not found: $($_.Exception.Message)"
        }
    }

    $report = @(if ($All) {
        foreach ($user in ($allUsers | Sort-Object { [string]$_['userPrincipalName'] })) {
            $address = if ($user['mail']) { [string]$user['mail'] } else { [string]$user['userPrincipalName'] }
            New-ReportRow $address $user 'Active' $skus @()
        }
    } else { foreach ($address in $Addresses) {
        $lookup = $address.ToLowerInvariant()
        if ($activeIndex.ContainsKey($lookup)) {
            $users = @($activeIndex[$lookup])
            $note = if ($users.Count -gt 1) { "Address is on $($users.Count) accounts" } else { $null }
            foreach ($user in $users) { New-ReportRow $address $user 'Active' $skus @($note) }
        }
        elseif ($deletedIndex.ContainsKey($lookup)) {
            foreach ($user in @($deletedIndex[$lookup])) {
                New-ReportRow $address $user 'Deleted' $skus @("Deleted $(([datetime]$user['deletedDateTime']).ToString('yyyy-MM-dd'))")
            }
        }
        else {
            $problems = @('No user account with this address')
            if ($domains -notcontains ($lookup -split '@')[-1]) { $problems += 'domain is not in this tenant' }
            if ($deletedNote) { $problems += $deletedNote }
            New-ReportRow $address $null 'Not found' $skus $problems
        }
    } })

    $report | Format-Table Email, Account, SignIn, Licensed, Result -AutoSize -Wrap | Out-Host

    if (-not $OutputPath) {
        $safeName = $tenantName -replace '[\\/:*?"<>|\[\]]', ''
        $OutputPath = "C:\Temp\Account Status $safeName $(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
    }
    $folder = Split-Path -Parent $OutputPath
    if ($folder -and -not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
    # With a BOM, so Excel shows accented names correctly.
    $encoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
    $report | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding $encoding

    $ok = @($report | Where-Object { $_.Result -eq 'OK' }).Count
    Write-Host "$ok OK, $($report.Count - $ok) need a look. Licenses and names are in the CSV."
    Write-Host "Report: $OutputPath"
}
catch {
    Write-Host "Failed: $($_.Exception.Message)" -ForegroundColor Red
    $exitCode = 1
}
finally {
    if ($connected) { try { Disconnect-MgGraph -ErrorAction Stop | Out-Null } catch { Write-Verbose 'Already signed out.' } }
}
exit $exitCode

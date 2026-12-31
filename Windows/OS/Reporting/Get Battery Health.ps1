<#
.SYNOPSIS
    Checks laptop battery health and writes a short status to a NinjaOne custom
    field.

.DESCRIPTION
    Compares how much charge each built-in battery holds now with how much it
    was designed to hold, and rates it:

      Good     80% or more of design capacity
      Fair     60% to 79%
      Replace  below 60%
      Unknown  a battery is present but does not report its capacity

    The data comes from Windows, not from a manufacturer's tool, so it works on
    any brand (Dell, HP, Lenovo, Surface and so on) whose battery reports its
    capacity.

    Sources, in order:

      1. powercfg /batteryreport  Windows 8 and later.
      2. WMI (root\wmi)           Windows 7, or if powercfg gives no batteries.
      3. Win32_Battery            Presence, charge level and charging state.

    A UPS connected by USB can appear to Windows as a battery. It is listed in
    the output but never rated, because a UPS does not report real wear.

    The status is written to a NinjaOne custom device field. Computer and battery
    details are printed to stdout, kept short for the activity log. Field value
    examples:
      Good - 87% (212 cycles)
      Fair - 66%
      Replace - 48% (812 cycles); Good - 91% (30 cycles)
      Unknown - capacity not reported
      No battery
      No battery (laptop)             Battery removed, disconnected or dead
      No battery (UPS attached)
      No battery (virtual machine)
      Failed audit

    With more than one battery, the worst is listed first. The cycle count is
    left out when the battery does not report one.

.NOTES
    Designed for NinjaOne RMM deployment at SYSTEM level. Reading the battery
    does not need Administrator rights; writing the custom field may.

    Written for Windows PowerShell 2.0 through 5.1 and PowerShell 7 (Windows 7 /
    Server 2008 R2 and later). See "Backwards Compatibility" in CONTRIBUTING.md
    before editing. Two things that look wrong but are deliberate:
      - Get-WmiObject is tried before Get-CimInstance. Get-CimInstance can fail
        with "Generic failure" on BatteryStaticData where Get-WmiObject works.
      - 32-bit PowerShell runs powercfg.exe from Sysnative. The 32-bit copy
        cannot create a battery report (it has no energy.dll).

    A UPS is only seen when Windows itself reads it over USB. One connected by
    network or serial cable, or managed by its maker's software, may not appear.

    Use a Text custom field (default name batteryStatus). The field is written
    with Ninja-Property-Set, falling back to ninjarmm-cli.exe.

    Environment Variables (NinjaOne / RMM):
      NINJA_FIELD_NAME - (optional) Custom field to write the result into.
                         Defaults to "batteryStatus".

    Exit codes: 0 = check completed, whatever the battery status,
                1 = the check failed (field set to "Failed audit"), or the
                    custom field could not be written.

.EXAMPLE
    .\Get Battery Health.ps1
#>

param()

$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------------------
$NinjaFieldName = if ($env:NINJA_FIELD_NAME) { $env:NINJA_FIELD_NAME } else { 'batteryStatus' }

$FairBelow       = 80   # percent of design capacity
$ReplaceBelow    = 60
$PowercfgTimeout = 60   # seconds

# ------------------------------------------------------------------------------
# Helpers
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

# One aligned "Label : value" line; skipped when there is no value.
function Write-Detail {
    param([string]$Label, [string]$Value)
    if ($Value.Trim()) { Write-Host ('  {0,-16}: {1}' -f $Label, $Value.Trim()) }
}

# Whole number, or 0 when missing, not a number, or the 0xFFFFFFFF that battery
# drivers use for "unknown".
function ConvertTo-Number {
    param($Value)
    if ("$Value" -notmatch '^\d{1,10}$') { return [int64]0 }
    $number = [int64]"$Value"
    if ($number -ge 4294967295) { return [int64]0 }
    return $number
}

# WMI query that throws on failure. See NOTES for the order.
function Get-WmiData {
    param([string]$Class, [string]$Namespace = 'root\cimv2')
    if (Get-Command 'Get-WmiObject' -ErrorAction SilentlyContinue) {
        Get-WmiObject -Namespace $Namespace -Class $Class -ErrorAction Stop
    } else {
        Get-CimInstance -Namespace $Namespace -ClassName $Class -ErrorAction Stop
    }
}

function New-BatteryInfo {
    param($Name, $Maker, $Serial, $Chemistry, $Design, $Full, $Cycles, [bool]$IsUps, [bool]$IsRelative)

    $designed = ConvertTo-Number $Design
    $current  = ConvertTo-Number $Full
    $percent  = -1
    $rating   = 'Unknown'
    # Relative capacity has no real unit, so it says nothing about wear.
    if (-not $IsRelative -and $designed -gt 0 -and $current -gt 0) {
        # Rounded down so the number shown always agrees with the rating. A new
        # battery can hold slightly more than its design capacity.
        $percent = [int][Math]::Min(100, [Math]::Floor($current * 100 / $designed))
        $rating = if ($percent -lt $ReplaceBelow) { 'Replace' } elseif ($percent -lt $FairBelow) { 'Fair' } else { 'Good' }
    }

    New-Object PSObject -Property @{
        Name      = "$Name".Trim()
        Maker     = "$Maker".Trim()
        Serial    = "$Serial".Trim()
        Chemistry = "$Chemistry".Trim()
        Design    = $designed
        Full      = $current
        Cycles    = ConvertTo-Number $Cycles
        # Lead-acid (PbAc) covers a UPS whose driver does not flag itself.
        IsUps     = ($IsUps -or "$Chemistry" -match '^PbAc')
        Percent   = $percent
        Rating    = $rating
    }
}

# The Windows battery report as XML, or $null if it is not available.
function Get-PowercfgReport {
    # /batteryreport was added in Windows 8 (6.2).
    if ([Environment]::OSVersion.Version -lt [Version]'6.2') { return $null }

    $system32 = Join-Path $env:windir 'System32'
    if ([IntPtr]::Size -eq 4 -and (Test-Path -LiteralPath "$env:windir\Sysnative")) {
        $system32 = Join-Path $env:windir 'Sysnative'
    }

    $path = Join-Path ([IO.Path]::GetTempPath()) ("battery-{0}.xml" -f [Guid]::NewGuid())
    try {
        $start = New-Object Diagnostics.ProcessStartInfo
        $start.FileName = Join-Path $system32 'powercfg.exe'
        $start.Arguments = "/batteryreport /xml /output `"$path`""
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $process = [Diagnostics.Process]::Start($start)
        if (-not $process.WaitForExit($PowercfgTimeout * 1000)) {
            try { $process.Kill() } catch { }
            throw "no answer after $PowercfgTimeout seconds"
        }
        if ($process.ExitCode -ne 0) { throw "exit code $($process.ExitCode)" }
        return [xml][IO.File]::ReadAllText($path)
    } catch {
        Write-Log "powercfg battery report not available: $($_.Exception.Message)" 'Warn'
        return $null
    } finally {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

function Get-ReportBatteries {
    param($Report)
    $Report.BatteryReport.Batteries.Battery | Where-Object { $_ } | ForEach-Object {
        New-BatteryInfo -Name $_.Id -Maker $_.Manufacturer -Serial $_.SerialNumber `
            -Chemistry $_.Chemistry -Design $_.DesignCapacity -Full $_.FullChargeCapacity `
            -Cycles $_.CycleCount -IsUps ($_.LongTerm -eq '0') -IsRelative ($_.RelativeCapacity -eq '1')
    }
}

# Batteries from the battery driver's WMI classes, joined on InstanceName.
# These classes raise an error, rather than returning nothing, when there is no
# battery, so a failed query is not treated as a failed check.
function Get-WmiBatteries {
    $data = @{}
    foreach ($class in @('BatteryStaticData', 'BatteryFullChargedCapacity', 'BatteryCycleCount')) {
        $data[$class] = @{}
        try {
            Get-WmiData -Class $class -Namespace 'root\wmi' | Where-Object { $_ } |
                ForEach-Object { $data[$class]["$($_.InstanceName)"] = $_ }
        } catch { }
    }

    foreach ($id in @(@($data['BatteryStaticData'].Keys) + @($data['BatteryFullChargedCapacity'].Keys) | Select-Object -Unique)) {
        if (-not $id) { continue }
        $static = $data['BatteryStaticData'][$id]
        $full   = $data['BatteryFullChargedCapacity'][$id]
        $cycle  = $data['BatteryCycleCount'][$id]

        # Capabilities: 0x20000000 = short-term (UPS), 0x40000000 = relative.
        $flags = [int64]0
        $chemistry = ''
        if ($static) {
            $flags = ConvertTo-Number $static.Capabilities
            # Four ASCII characters packed into a number, e.g. "LiP"
            $chemistry = [Text.Encoding]::ASCII.GetString([BitConverter]::GetBytes([int64](ConvertTo-Number $static.Chemistry))).Trim([char]0, ' ')
        }
        New-BatteryInfo -Name $static.DeviceName -Maker $static.ManufactureName -Serial $static.SerialNumber `
            -Chemistry $chemistry -Design $static.DesignedCapacity -Full $full.FullChargedCapacity `
            -Cycles $cycle.CycleCount `
            -IsUps ((($flags -band 0x20000000) -ne 0) -or $id -like 'HID\*') `
            -IsRelative (($flags -band 0x40000000) -ne 0)
    }
}

# Write a NinjaOne custom field. Ninja-Property-Set where available, else the
# agent's CLI (covers PowerShell 2.0). Returns $false if neither is present.
function Set-NinjaField {
    param([string]$Name, [string]$Value)
    if (Get-Command 'Ninja-Property-Set' -ErrorAction SilentlyContinue) {
        [void](Ninja-Property-Set $Name $Value)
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
$exitCode = 0
try {
    # --------------------------------------------------------------------------
    # Computer
    # --------------------------------------------------------------------------
    $computer = $null; $bios = $null; $os = $null
    try { $computer = @(Get-WmiData 'Win32_ComputerSystem')[0] } catch { }
    try { $bios = @(Get-WmiData 'Win32_BIOS')[0] } catch { }
    try { $os = @(Get-WmiData 'Win32_OperatingSystem')[0] } catch { }

    $isLaptop  = "$($computer.PCSystemType)" -eq '2'
    $isVirtual = "$($computer.Manufacturer) $($computer.Model)" -match 'VMware|VirtualBox|QEMU|KVM|Xen|Parallels|Virtual Machine'

    Write-Host '=== Computer ==='
    Write-Detail 'Name' $env:COMPUTERNAME
    Write-Detail 'Model' "$($computer.Manufacturer) $($computer.Model)"
    Write-Detail 'Serial number' "$($bios.SerialNumber)"
    Write-Detail 'BIOS version' "$($bios.SMBIOSBIOSVersion)"
    Write-Detail 'Windows' "$($os.Caption) $($os.Version)"

    # --------------------------------------------------------------------------
    # Batteries
    # --------------------------------------------------------------------------
    $report = Get-PowercfgReport
    $all = @(if ($report) { Get-ReportBatteries $report })
    if ($all.Count -eq 0) { $all = @(Get-WmiBatteries) }

    # Charge level, and the last word on whether there is a battery at all.
    $charge = @()
    try {
        $charge = @(Get-WmiData 'Win32_Battery' | Where-Object { $_ })
    } catch {
        if ($all.Count -eq 0 -and -not $report) { throw "No battery source could be read. $($_.Exception.Message)" }
        Write-Log "Win32_Battery could not be read: $($_.Exception.Message)" 'Warn'
    }
    if ($all.Count -eq 0) {
        $all = @($charge | Where-Object { $_ } | ForEach-Object {
            New-BatteryInfo -Name $_.Name -IsUps ("$($_.Name) $($_.DeviceID)" -match '\bUPS\b')
        })
    }

    # A virtual machine can show a made-up copy of its host's battery.
    if ($isVirtual) { $all = @(); $charge = @() }

    $upsList   = @($all | Where-Object { $_.IsUps })
    $batteries = @($all | Where-Object { -not $_.IsUps } | Sort-Object -Property @{ Expression = { if ($_.Percent -lt 0) { 101 } else { $_.Percent } } })

    $number = 0
    foreach ($battery in $batteries) {
        $number++
        Write-Host ''
        Write-Host "=== Battery $number of $($batteries.Count) ==="
        Write-Detail 'Rating' $battery.Rating
        if ($battery.Percent -ge 0) { Write-Detail 'Health' "$($battery.Percent)% of design capacity" }
        if ($battery.Full -gt 0)    { Write-Detail 'Holds now' ('{0:N0} mWh' -f $battery.Full) }
        if ($battery.Design -gt 0)  { Write-Detail 'Designed to hold' ('{0:N0} mWh' -f $battery.Design) }
        Write-Detail 'Charge cycles' $(if ($battery.Cycles -gt 0) { "$($battery.Cycles)" } else { 'Not reported' })
        Write-Detail 'Name' $battery.Name
        Write-Detail 'Manufacturer' $battery.Maker
        Write-Detail 'Serial number' $battery.Serial
        Write-Detail 'Chemistry' $battery.Chemistry
    }

    foreach ($ups in $upsList) {
        Write-Host ''
        Write-Host '=== UPS (not rated) ==='
        Write-Detail 'Name' $ups.Name
        Write-Detail 'Manufacturer' $ups.Maker
        Write-Detail 'Serial number' $ups.Serial
    }

    if ($charge.Count -gt 0) {
        $states = @{
            '1' = 'on battery power'; '2' = 'plugged in'; '3' = 'fully charged'; '4' = 'low'; '5' = 'critical'
            '6' = 'charging'; '7' = 'charging'; '8' = 'charging'; '9' = 'charging'; '11' = 'partially charged'
        }
        Write-Host ''
        Write-Host '=== Charge right now ==='
        foreach ($item in $charge) {
            $level = if ("$($item.EstimatedChargeRemaining)") { "$($item.EstimatedChargeRemaining)%" } else { 'level unknown' }
            $state = $states["$($item.BatteryStatus)"]
            if ($state) { $level += ", $state" }
            Write-Host "  $("$($item.Name)".Trim()): $level"
        }
    }

    # --------------------------------------------------------------------------
    # Result
    # --------------------------------------------------------------------------
    if ($batteries.Count -gt 0) {
        $result = @($batteries | ForEach-Object {
            if ($_.Percent -lt 0) {
                'Unknown - capacity not reported'
            } else {
                "$($_.Rating) - $($_.Percent)%$(if ($_.Cycles -gt 0) { " ($($_.Cycles) cycle$(if ($_.Cycles -ne 1) { 's' }))" })"
            }
        }) -join '; '
    }
    elseif ($isVirtual)            { $result = 'No battery (virtual machine)' }
    elseif ($isLaptop)             { $result = 'No battery (laptop)' }
    elseif ($upsList.Count -gt 0)  { $result = 'No battery (UPS attached)' }
    else                           { $result = 'No battery' }

    Write-Host ''
    if ($result -eq 'No battery (laptop)') {
        Write-Log 'This is a laptop, but Windows sees no battery. It may be removed, disconnected or dead.' 'Warn'
    }
    Write-Log "Battery status: $result"
} catch {
    Write-Log "Battery check failed: $($_.Exception.Message)" 'Error'
    $result = 'Failed audit'
    $exitCode = 1
}

# ------------------------------------------------------------------------------
# Write to NinjaOne custom field
# ------------------------------------------------------------------------------
try {
    if (Set-NinjaField -Name $NinjaFieldName -Value $result) {
        Write-Log "Wrote '$result' to Ninja field '$NinjaFieldName'." 'Success'
    } else {
        Write-Log 'NinjaOne agent not found (no Ninja-Property-Set or ninjarmm-cli.exe) - skipping field write.' 'Warn'
    }
} catch {
    Write-Log "Could not write to Ninja field '$NinjaFieldName': $($_.Exception.Message)" 'Error'
    $exitCode = 1
}

exit $exitCode

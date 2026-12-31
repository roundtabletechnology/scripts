#!/bin/bash
# Get battery health [MAC]
# Checks a MacBook's battery health, prints computer and battery details to
# stdout, and publishes a short status to the Ninja RMM custom field
# "batteryStatus". Mac version of "Get Battery Health.ps1"; both write the same
# kind of value to the same field.
#
# Rating, from the battery's maximum capacity compared with when it was new:
#   Good     80% or more
#   Fair     60% to 79%
#   Replace  below 60%, or macOS itself recommends battery service
#   Unknown  a battery is present but its capacity could not be read
#
# Field value examples:
#   Good - 87% (212 cycles)
#   Replace - 78% (1012 cycles, service recommended)
#   Unknown - capacity not reported
#   No battery
#   No battery (laptop)             Battery removed, disconnected or dead
#   No battery (UPS attached)
#   No battery (virtual machine)
#   Failed audit
#
# Written for macOS 15 to 27, Apple silicon and Intel. Sources:
#   1. system_profiler -json  Apple's own Maximum Capacity and Condition, as
#                             shown in System Settings. JSON keys are used
#                             because the plain text output can be translated.
#   2. ioreg                  Capacity in mAh, and the fallback for the
#                             percentage and cycle count. macOS 27 moved these
#                             values into a nested "BatteryData" entry, printed
#                             without spaces around "=" and, by some reports,
#                             under a new name. Both layouts are read.
#   3. pmset                  Charge level, and any UPS connected by USB. A UPS
#                             is listed but never rated.
#
# The percentage is Apple's figure, so it can differ by a few points from the
# mAh values printed next to it. Apple does not document how it is calculated.
#
# Environment variables (NinjaOne script variables):
#   NINJA_FIELD_NAME - (optional) Custom field to write the result into.
#                      Defaults to "batteryStatus".
#
# Exit codes: 0 = check completed, whatever the battery status
#             1 = the check failed (field set to "Failed audit"), or the custom
#                 field could not be written

# Configuration
NINJA_CUSTOM_FIELD="${NINJA_FIELD_NAME:-batteryStatus}"
NINJA_CLI="/Applications/NinjaRMMAgent/programdata/ninjarmm-cli"
FAIR_BELOW=80       # Percent of original capacity
REPLACE_BELOW=60
PROFILER_TIMEOUT=60 # Seconds

export LC_ALL=C
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

# Print one aligned "Label : value" line; skipped when there is no value.
detail() {
    [[ -n "$2" ]] && printf '  %-16s: %s\n' "$1" "$2"
}

# Print a command's output, giving up after a number of seconds (macOS has no
# "timeout" command).
run_limited() {
    local limit="$1" out pid ticks=0
    shift
    out=$(mktemp "${TMPDIR:-/tmp}/battery.XXXXXX") || return 1
    "$@" > "$out" 2>/dev/null &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        if (( ticks >= limit * 5 )); then
            kill -9 "$pid" 2>/dev/null
            wait "$pid" 2>/dev/null
            rm -f "$out"
            return 1
        fi
        sleep 0.2
        ticks=$((ticks + 1))
    done
    wait "$pid" 2>/dev/null
    cat "$out"
    rm -f "$out"
}

# First value of a key in the system_profiler JSON (text or whole number).
json_value() {
    printf '%s\n' "$profile" | sed -nE \
        -e 's/^.*"'"$1"'" *: *"([^"]*)".*$/\1/p' \
        -e 's/^.*"'"$1"'" *: *([0-9]+).*$/\1/p' | head -n 1
}

# First whole number stored under a key in the ioreg output. Matches both
# "Key" = 123 (up to macOS 26) and "Key"=123 (macOS 27 BatteryData).
ioreg_number() {
    printf '%s\n' "$registry" | grep -oE "\"$1\" ?= ?[0-9]+" | head -n 1 | grep -oE '[0-9]+$'
}

# Percentage rounded down, at most 100. Nothing if either number is unusable.
percent_of() {
    [[ "$1" =~ ^[0-9]{1,9}$ && "$2" =~ ^[0-9]{1,9}$ ]] || return
    (( 10#$1 > 0 && 10#$2 > 0 )) || return
    local value=$(( 10#$1 * 100 / 10#$2 ))
    (( value > 100 )) && value=100
    echo "$value"
}

# ------------------------------------------------------------------------------
# Collect
# ------------------------------------------------------------------------------
profile=$(run_limited "$PROFILER_TIMEOUT" system_profiler SPHardwareDataType SPPowerDataType -json)
registry=$(ioreg -r -w0 -n AppleSmartBattery 2>/dev/null)
power=$(pmset -g batt 2>/dev/null)

# pmset lists one power source per line:
#    -InternalBattery-0 (id=1234567)	95%; charging; 1:20 remaining present: true
# Anything other than InternalBattery is a UPS.
sources=$(printf '%s\n' "$power" | grep -E '^ *-.*[0-9]+%')
internal=$(printf '%s\n' "$sources" | grep 'InternalBattery' | head -n 1)
ups=$(printf '%s\n' "$sources" | grep -v 'InternalBattery' | grep .)

model_name=$(json_value machine_name)
model_id=$(json_value machine_model)
chip=$(json_value chip_type)
[[ -n "$chip" ]] || chip=$(json_value cpu_type)

is_virtual=false
if [[ "$model_id" == VirtualMac* || "$(sysctl -n kern.hv_vmm_present 2>/dev/null)" == "1" ]]; then
    is_virtual=true
fi

has_battery=false
if [[ "$profile" == *'"sppower_battery_health_info"'* || -n "$internal" ]] ||
   printf '%s\n' "$registry" | grep -qE '"BatteryInstalled" ?= ?Yes'; then
    has_battery=true
fi
if printf '%s\n' "$registry" | grep -qE '"BatteryInstalled" ?= ?No'; then
    has_battery=false
fi
# A virtual machine can show a made-up copy of its host's battery.
[[ "$is_virtual" == true ]] && has_battery=false

echo "=== Computer ==="
detail "Name" "$(scutil --get ComputerName 2>/dev/null)"
detail "Model" "${model_name}${model_id:+ ($model_id)}"
detail "Chip" "$chip"
detail "Serial number" "$(json_value serial_number)"
detail "macOS" "$(sw_vers -productVersion 2>/dev/null)"

# ------------------------------------------------------------------------------
# Rate
# ------------------------------------------------------------------------------
exit_code=0
if [[ "$has_battery" == true ]]; then
    # Capacity now and when new, in mAh. MaxCapacity is mAh on older Intel Macs
    # but a percentage (100 or less) on Apple silicon, so only use it above 100.
    design=$(ioreg_number DesignCapacity)
    full=$(ioreg_number AppleRawMaxCapacity)
    [[ -n "$full" ]] || full=$(ioreg_number FullChargeCapacity)
    if [[ -z "$full" ]]; then
        full=$(ioreg_number MaxCapacity)
        [[ -n "$full" ]] && (( ${#full} > 9 || 10#$full <= 100 )) && full=""
    fi

    percent=$(percent_of "$(json_value sppower_battery_health_maximum_capacity | tr -cd '0-9')" 100)
    percent_source="reported by macOS"
    if [[ -z "$percent" ]]; then
        percent=$(percent_of "$full" "$design")
        percent_source="calculated from mAh"
    fi

    cycles=$(json_value sppower_battery_cycle_count)
    [[ -n "$cycles" ]] || cycles=$(ioreg_number CycleCount)

    # "Good" or "Normal" when healthy; "Check Battery", "Service Recommended"
    # and similar when macOS wants the battery serviced.
    condition=$(json_value sppower_battery_health)
    needs_service=false
    if printf '%s\n' "$condition" | grep -qiE 'service|check|replace|poor'; then
        needs_service=true
    fi

    if [[ "$needs_service" == true ]]; then
        rating="Replace"
    elif [[ -z "$percent" ]]; then
        rating="Unknown"
    elif (( percent < REPLACE_BELOW )); then
        rating="Replace"
    elif (( percent < FAIR_BELOW )); then
        rating="Fair"
    else
        rating="Good"
    fi

    notes=""
    if [[ "$cycles" == "1" ]]; then
        notes="1 cycle"
    elif [[ -n "$cycles" && "$cycles" != "0" ]]; then
        notes="$cycles cycles"
    fi
    [[ "$needs_service" == true ]] && notes="${notes:+$notes, }service recommended"

    if [[ -n "$percent" ]]; then
        result="$rating - ${percent}%"
    else
        result="$rating - capacity not reported"
    fi
    result="$result${notes:+ ($notes)}"

    echo ""
    echo "=== Battery ==="
    detail "Rating" "$rating"
    [[ -n "$percent" ]] && detail "Health" "${percent}% of original capacity ($percent_source)"
    detail "macOS condition" "$condition"
    [[ -n "$full" ]] && detail "Holds now" "$full mAh"
    [[ -n "$design" ]] && detail "Designed to hold" "$design mAh"
    detail "Charge cycles" "${cycles:-Not reported}"
    detail "Serial number" "$(json_value sppower_battery_serial_number)"
    detail "Charge now" "$(printf '%s\n' "$internal" | sed -nE 's/^.*[^0-9]([0-9]+%); *([^;]*).*$/\1, \2/p' | sed -E 's/ *present:.*$//')"
elif [[ "$is_virtual" == true ]]; then
    result="No battery (virtual machine)"
elif [[ -z "$profile" ]]; then
    # Nothing found, but the main source did not answer, so "no battery" would
    # be a guess.
    echo "[ERROR] system_profiler returned nothing, so the battery could not be checked." >&2
    result="Failed audit"
    exit_code=1
elif [[ "$model_name" == *MacBook* ]]; then
    result="No battery (laptop)"
elif [[ -n "$ups" ]]; then
    result="No battery (UPS attached)"
else
    result="No battery"
fi

if [[ -n "$ups" ]]; then
    echo ""
    echo "=== UPS (not rated) ==="
    printf '%s\n' "$ups" | sed -E -e 's/^ *-/  /' -e 's/ *\(id=[0-9-]*\)[[:space:]]*/: /' -e 's/ *present:.*$//'
fi

echo ""
if [[ "$result" == "No battery (laptop)" ]]; then
    echo "[WARN] This is a MacBook, but macOS sees no battery. It may be removed, disconnected or dead."
fi
echo "Battery status: $result"

# ------------------------------------------------------------------------------
# Publish
# ------------------------------------------------------------------------------
if [[ -f "$NINJA_CLI" ]]; then
    # ninjarmm-cli needs root: SYSTEM when deployed via NinjaOne, sudo by hand.
    if [[ $EUID -ne 0 ]]; then
        echo "[WARN] Not running as root - ninjarmm-cli set may fail due to permissions."
    fi
    if cli_error=$("$NINJA_CLI" set "$NINJA_CUSTOM_FIELD" "$result" 2>&1); then
        echo "Published '$result' to Ninja custom field: $NINJA_CUSTOM_FIELD"
    else
        echo "[ERROR] Failed to write Ninja custom field '$NINJA_CUSTOM_FIELD': $cli_error" >&2
        exit_code=1
    fi
else
    echo "ninjarmm-cli not found at $NINJA_CLI (or not running as root) - skipping Ninja field write."
fi

exit "$exit_code"

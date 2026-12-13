#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Battery use of one app on a real phone, from Android's batterystats, over adb.
# docs/architecture/battery.md says how to run a comparable measurement.
#
#   phone-battery.sh reset  [options]   clear the statistics; then unplug the phone
#   phone-battery.sh read   [options]   after the run: save them
#
#   --serial S    the device, as `adb devices` names it   (VARSTO_BENCH_SERIAL)
#   --package P   the app to report                       (VARSTO_BENCH_PACKAGE, net.varsto.app)
#   --out DIR     where results go, outside any git tree  (VARSTO_BENCH_OUT, read only)
#   --label L     names the run in the file names         (VARSTO_BENCH_LABEL, run)
#   --force-idle  reset: force Doze (`dumpsys deviceidle force-idle`); read: leave it
#   --dry-run     print the adb commands, run nothing (adb is not even started)
#
# The device is always named: nothing is done to whatever adb happens to see.
# Results are never written over: each read gets its own directory.
set -euo pipefail

die() {
    echo "phone-battery: $*" >&2
    exit 2
}

usage() {
    sed -n '3,18p' "$0" | sed 's/^# \{0,1\}//'
}

phase=""
serial="${VARSTO_BENCH_SERIAL:-}"
package="${VARSTO_BENCH_PACKAGE:-net.varsto.app}"
out="${VARSTO_BENCH_OUT:-}"
label="${VARSTO_BENCH_LABEL:-run}"
force_idle=0
dry_run=0

while [ $# -gt 0 ]; do
    case "$1" in
        reset | read) phase="$1" ;;
        --serial | --package | --out | --label)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --serial) serial="$2" ;;
                --package) package="$2" ;;
                --out) out="$2" ;;
                --label) label="$2" ;;
            esac
            shift
            ;;
        --force-idle) force_idle=1 ;;
        --dry-run) dry_run=1 ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
    shift
done

[ -n "$phase" ] || die "say reset or read (see --help)"
[ -n "$serial" ] || die "no device: --serial or VARSTO_BENCH_SERIAL"
# Both end up in a command line on the phone or in a file name.
[[ "$package" =~ ^[A-Za-z0-9_.]+$ ]] || die "not a package name: $package"
[[ "$label" =~ ^[A-Za-z0-9_-]+$ ]] || die "a label holds letters, digits, - and _ only"

run_adb() {
    if [ "$dry_run" = 1 ]; then
        echo "adb -s $serial $*"
    else
        adb -s "$serial" "$@"
    fi
}

# Save the output of one adb command as $dir/$1.
save() {
    local name="$1"
    shift
    if [ "$dry_run" = 1 ]; then
        echo "adb -s $serial $* > $dir/$name"
    else
        adb -s "$serial" "$@" > "$dir/$name"
    fi
}

if [ "$phase" = reset ]; then
    run_adb shell dumpsys batterystats --reset
    if [ "$force_idle" = 1 ]; then
        # Doze is only entered on a phone that believes it runs on battery.
        run_adb shell dumpsys battery unplug
        run_adb shell dumpsys deviceidle force-idle
    fi
    echo "Statistics cleared. Unplug the phone now (USB power and Wi-Fi adb distort the run),"
    echo "turn the screen off, and run 'read' when the run is over."
    exit 0
fi

[ -n "$out" ] || die "no result directory: --out or VARSTO_BENCH_OUT"
# The nearest directory that exists tells whether this is inside a repository.
probe="$out"
while [ ! -d "$probe" ]; do
    probe="$(dirname "$probe")"
done
if git -C "$probe" rev-parse --git-dir > /dev/null 2>&1; then
    die "$out is inside a git repository: results stay out of repositories"
fi
dir="$out/$label-$(date -u +%Y%m%dT%H%M%SZ)"
if [ "$dry_run" = 0 ]; then
    mkdir -p "$out"
    mkdir "$dir" || die "$dir exists"
fi

save batterystats.txt shell dumpsys batterystats --charged "$package"
save battery.txt shell dumpsys battery
save deviceidle.txt shell dumpsys deviceidle
if [ "$force_idle" = 1 ]; then
    run_adb shell dumpsys deviceidle unforce
    run_adb shell dumpsys battery reset
fi
if [ "$dry_run" = 0 ]; then
    # The lines worth a first look; the whole report is beside them.
    grep -E 'Time on battery:|Time on battery screen off|Computed drain|Wake lock|Wakeup alarm|Mobile radio active|Wi-Fi Running' \
        "$dir/batterystats.txt" > "$dir/summary.txt" || true
    echo "saved to $dir"
fi

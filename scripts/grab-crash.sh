#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Pull the boot log and the guest's iOS crash reports after a boot.sh run (or a
# crash of Weather.app's animated background, whose backtraces give the new-cache
# play/pause addresses; see PORT-STAGE-B-PROGRESS.md 5.3). Output: build/device-crash/.
#
#   scripts/grab-crash.sh          pull boot.log + crash reports
#   scripts/grab-crash.sh tail     only show the last 80 log lines
set -e
cd "$(dirname "$0")/.."
IDROID_TARGET=shell
export IDROID_TARGET
. scripts/device.sh
OUT=build/device-crash
if [ "$1" = tail ]; then
  adb shell "tail -n 80 $D/boot.log"
  exit 0
fi
mkdir -p "$OUT"
adb shell "cat $D/boot.log" > "$OUT/boot.log" 2>/dev/null && echo "boot.log -> $OUT/boot.log"
# guest crash reports: the guest's CrashReporter lives under the root's mobile home
adb shell "ls $D/root/var/mobile/Library/Logs/CrashReporter/ 2>/dev/null" | while read -r f; do
  [ -n "$f" ] || continue
  adb shell "cat '$D/root/var/mobile/Library/Logs/CrashReporter/$f'" > "$OUT/$f" 2>/dev/null \
    && echo "crash: $f -> $OUT/$f"
done
echo
echo "next: run the crash2addr.py helper (analysis toolset) on these files:" 2>/dev/null
echo "  $OUT/boot.log and the crash reports above"

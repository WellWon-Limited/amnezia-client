#!/bin/bash
# Every host check of the client, side by side: the static wiring checks, the standalone test programs, the service's and
# the platforms' own. The gate of every release (native/scripts mac-release.sh, the Windows and mobile release steps):
# until 31.12.2026 each release ran the few that its author remembered, and 158 went out with one of them red.
#   run_all.sh [jobs]     exit 0 = all green; logs in $AVPN_CHECKS_OUT (default: a new temporary directory)
#   BUILD_DIR = a macOS build tree made with the Xcode in use (the compile checks read its flags)
set -u
T="$(cd "$(dirname "$0")/../../../.." && pwd)"; cd "$T" || exit 2
export QT_ROOT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"; export QT_ROOT_PATH="${QT_ROOT_PATH:-${QT_ROOT%/macos}}"
export BUILD_DIR="${BUILD_DIR:-$T/deploy/build-macos-desktop}"; export PATH="$QT_ROOT/bin:/opt/homebrew/bin:$PATH"
export AVPN_CHECKS_OUT="${AVPN_CHECKS_OUT:-$(mktemp -d "${TMPDIR:-/tmp}/avpn-checks.XXXXXX")}"; mkdir -p "$AVPN_CHECKS_OUT"
[ -f "$BUILD_DIR/client/CMakeFiles/AmneziaVPN.dir/flags.make" ] || { echo "no macOS build tree at $BUILD_DIR - set BUILD_DIR"; exit 2; }
SDK="$(grep -ho 'isysroot [^ ]*' "$BUILD_DIR/client/CMakeFiles/AmneziaVPN.dir/flags.make" | head -1 | cut -d' ' -f2)"
[ -z "$SDK" ] || [ -d "$SDK" ] || { echo "the build tree was made with an Xcode that is gone ($SDK) - set BUILD_DIR"; exit 2; }
if [ "${1:-}" = --one ]; then
  n="$(echo "$2" | tr '/' '_')"; s=$(date +%s)
  (cd "$(dirname "$2")" && perl -e 'alarm 900; exec @ARGV' bash "$(basename "$2")") > "$AVPN_CHECKS_OUT/$n.log" 2>&1; r=$?
  echo "$r $(($(date +%s) - s))s $2" > "$AVPN_CHECKS_OUT/$n.rc"; [ $r = 0 ] || echo "RED $2 (exit $r): $AVPN_CHECKS_OUT/$n.log"; exit 0
fi
LIST="$(ls client/core/serviceEngine/tests/{check_,build_}*.sh service/server/tests/build_*.sh client/platforms/*/tests/*.sh | sort -u)"
printf '%s\n' "$LIST" | xargs -P "${1:-5}" -n 1 bash "$T/client/core/serviceEngine/tests/run_all.sh" --one
N="$(printf '%s\n' "$LIST" | wc -l | tr -d ' ')"; DONE="$(cat "$AVPN_CHECKS_OUT"/*.rc | wc -l | tr -d ' ')"; RED="$(cat "$AVPN_CHECKS_OUT"/*.rc | grep -vc '^0 ')"
echo "checks: $N, run: $DONE, red: $RED, logs: $AVPN_CHECKS_OUT"
[ "$N" = "$DONE" ] && [ "$RED" = 0 ]

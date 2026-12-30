#!/bin/bash
# Build + run tests/mac_menu_state_check.cpp: what the macOS menu bar shows (MacMenuState.h, pure) next to the orb's own
# tap policy (DebugSnapshot.h decideOrbTap). Headers only, QtCore. No network, no tunnel.
#   --mutate : each rule broken in a copy of the header must fail the check.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SE="$(cd "$HERE/.." && pwd)"
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/tribe-mac-menu.XXXXXX")"
trap 'rm -rf -- "${WORK:?}"' EXIT
build() {
  clang++ -std=c++17 -fPIC -include arm_acle.h -Wall -Wextra -Wno-unused-parameter -I"$1" -I"$SE" -I"$SE/../.." -I"$HERE" \
    -I"$QT/lib/QtCore.framework/Headers" -F"$QT/lib" "$HERE/mac_menu_state_check.cpp" -framework QtCore \
    -Wl,-rpath,"$QT/lib" -o "$2"
}
if [ "${1:-}" = "--mutate" ]; then
  missed=0; total=0
  while IFS='|' read -r name from to; do
    total=$((total + 1)); dir="$WORK/m-$name"; mkdir -p "$dir"
    FROM="${from//@/|}" TO="${to//@/|}" python3 -I -c 'import os,sys; s=open(sys.argv[1]).read(); f=os.environ["FROM"]; assert s.count(f)==1; open(sys.argv[2],"w").write(s.replace(f, os.environ["TO"]))' \
      "$SE/MacMenuState.h" "$dir/MacMenuState.h" || { echo "$name NOT APPLIED"; missed=$((missed + 1)); continue; }
    build "$dir" "$dir/check"
    if "$dir/check" >"$dir/run.log" 2>&1; then echo "$name MISSED"; missed=$((missed + 1)); else echo "$name caught: $(grep -m1 FAIL "$dir/run.log")"; fi
  done <<'LIST'
stop-shown-as-connecting|(in.busy && !in.stopping)|in.busy
verifying-shown-as-connected|in.waitingUplink @@ in.verifying @@|in.waitingUplink @@
adopting-pressable| && !(in.adopting && pending)|
refused-connects|                            && !(refused && out.offersConnect);|;
refused-min-version-ignored|newerAvailable @@ updateState == 1 @@ updateState == 2|newerAvailable @@ updateState == 1
scanner-switch-ignored|out.serversEnabled && in.scannerEnabled|out.serversEnabled
LIST
  echo ">>> mutations: $total, missed $missed"
  [ "$missed" -eq 0 ]; exit $?
fi
build "$SE" "$WORK/check"
"$WORK/check"

#!/bin/bash
# Windows (5.1.113 (143), PC 30.11.2026): build + run tests/win_app_path_check.cpp - the pure half of the Windows "app path"
# fact (WinAppPath.h: the adapter's GUID, the decision, the vpnDefault encoding, the route filter) and the NotRouted blame
# (DebugSnapshot.h). QtCore only, no Windows API: runs on the Mac.
#   --mutate : each rule in MUTATIONS is broken in a copy of WinAppPath.h; the check must fail for each.
set -euo pipefail
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
SE="$(cd "$HERE/.." && pwd)"
WORK="$(mktemp -d /tmp/tribe-win-app-path.XXXXXX)"
trap 'rm -rf -- "${WORK:?}"' EXIT
ARCH_FLAGS=()
[ "$(uname -m)" = "arm64" ] && ARCH_FLAGS=(-include arm_acle.h)
build() { # $1 = directory searched first for WinAppPath.h, $2 = output
  clang++ -std=c++17 ${ARCH_FLAGS[@]+"${ARCH_FLAGS[@]}"} -Wall -Wextra -I"$1" -I"$SE" -I"$QT/lib/QtCore.framework/Headers" \
    -F"$QT/lib" "$HERE/win_app_path_check.cpp" -F"$QT/lib" -framework QtCore -Wl,-rpath,"$QT/lib" -o "$2"
}
if [ "${1:-}" = "--mutate" ]; then
  MUTATIONS=(
    "guid-label@@\"Fixed WireGuard Windows GUID v1 jason@zx2c4.com\"@@\"Deterministic WireGuard Windows GUID v1 jason@zx2c4.com\""
    "guid-no-length@@    in.append(n);\n    return@@    in = QByteArray(kWinFixedGuidLabel) + n;\n    return"
    "guid-tail@@Blake2s_256).left(16)@@Blake2s_256).right(16)"
    "route-ignored@@    if (!f.routeIntoAdapter)\n        return WinAppPath::RouteElsewhere;@@    if (false)\n        return WinAppPath::RouteElsewhere;"
    "tentative-ok@@    if (!f.sourcePreferred)\n        return WinAppPath::AddressNotReady;@@    if (false)\n        return WinAppPath::AddressNotReady;"
    "dns-ignored@@    if (!f.dnsOnAdapter)\n        return WinAppPath::NoDns;@@    if (false)\n        return WinAppPath::NoDns;"
    "down-ok@@    if (!f.adapterUp)\n        return WinAppPath::AdapterDown;@@    if (false)\n        return WinAppPath::AdapterDown;"
    "vpn-default-inverted@@    return p == WinAppPath::Usable ? 1 : 0;@@    return p == WinAppPath::NoAdapter ? 0 : 1;"
    "route-filter-all@@    return prefixLength == 0 || (ourLuid != 0 && routeLuid == ourLuid);@@    return true;"
    "route-filter-unknown-luid@@(ourLuid != 0 && routeLuid == ourLuid)@@(routeLuid == ourLuid)"
  )
  caught=0; missed=0; broken=0
  for m in "${MUTATIONS[@]}"; do
    name="${m%%@@*}"; rest="${m#*@@}"; from="${rest%%@@*}"; to="${rest#*@@}"
    dir="$WORK/m-$name"; mkdir -p "$dir"
    if ! FROM="$from" TO="$to" python3 -I - "$SE/WinAppPath.h" "$dir/WinAppPath.h" <<'PY'
import os, sys
src = open(sys.argv[1], encoding="utf-8").read()
frm = os.environ["FROM"].replace("\\n", "\n"); to = os.environ["TO"].replace("\\n", "\n")
if src.count(frm) != 1:
    sys.stderr.write("pattern occurs %d times\n" % src.count(frm)); sys.exit(3)
open(sys.argv[2], "w", encoding="utf-8").write(src.replace(frm, to))
PY
    then printf '%-28s %s\n' "$name" "NOT APPLIED"; broken=$((broken + 1)); continue; fi
    if ! build "$dir" "$dir/check" 2>"$dir/build.log"; then printf '%-28s %s\n' "$name" "BUILD FAILED"; broken=$((broken + 1)); continue; fi
    if "$dir/check" >"$dir/run.log" 2>&1; then printf '%-28s %s\n' "$name" "MISSED"; missed=$((missed + 1))
    else printf '%-28s caught\n' "$name"; caught=$((caught + 1)); fi
  done
  echo ">>> mutations: ${#MUTATIONS[@]}, caught $caught, missed $missed, not applied/build $broken"
  [ "$missed" -eq 0 ] && [ "$broken" -eq 0 ]
  exit $?
fi
build "$SE" "$WORK/win_app_path_check"
"$WORK/win_app_path_check"

#!/bin/bash
# AVPN (Scanner, lane L4): build + run of ios_scan_host_check.cpp - the pure QtCore parts of the iOS probe host
# (client/core/serviceEngine/IosScanHost.h) against the app's contract decoder (ScanHostContract.h) and the
# shared vectors. macOS Qt only; no device, no network. IosScanHost.mm itself is iOS-only: its syntax check is
# check_ios_scan_compile.sh.
set -eu
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$(cd "$HERE/../../.." && pwd)"
OUT_DIR="${OUT_DIR:-$(mktemp -d /tmp/tribe-ios-scan-host.XXXXXX)}"
mkdir -p "$OUT_DIR"

# --mutate: every routing rule of the in-app host named below is broken one at a time in a copy of IosAppScanHost.h
# (found first on the include path); ios_app_scan_host_check must fail for each (exit 0 only when all are caught).
if [ "${1:-}" = "--mutate" ]; then
  MUTATIONS=(
    "notawg-tunnel-awg-to-extension@@        if (s.livePeer == IosLivePeer::NotAwg && iosAppScanAwgBesideTunnelInApp(s))\n            return IosAppScanRoute::App;\n@@"
    "notawg-in-app-without-a-path@@        if (s.livePeer == IosLivePeer::NotAwg && iosAppScanAwgBesideTunnelInApp(s))@@        if (s.livePeer == IosLivePeer::NotAwg)"
    "awg-tunnel-peer-from-the-app@@        if (s.livePeer == IosLivePeer::NotAwg && iosAppScanAwgBesideTunnelInApp(s))@@        if (iosAppScanAwgBesideTunnelInApp(s))"
    "extension-not-preferred-for-unknown-peer@@        if (s.extensionRunning && !s.awgBesideTunnelRefuse)\n            return IosAppScanRoute::Extension;\n        return iosAppScanAwgBesideTunnelInApp(s)@@        return iosAppScanAwgBesideTunnelInApp(s)"
  )
  caught=0; missed=0; broken=0
  for m in "${MUTATIONS[@]}"; do
    name="${m%%@@*}"; sites="${m#*@@}"
    dir="$OUT_DIR/m-$name"; mkdir -p "$dir/core/serviceEngine"
    cp "$CLIENT/core/serviceEngine/IosAppScanHost.h" "$dir/core/serviceEngine/"
    if ! SITES="$sites" python3 -I - "$dir/core/serviceEngine/IosAppScanHost.h" <<'PY'
import os, sys
path = sys.argv[1]
src = open(path, encoding="utf-8").read()
for site in os.environ["SITES"].split("%%"):
    frm, to = site.split("@@", 1)
    frm = frm.replace("\\n", "\n")
    to = to.replace("\\n", "\n")
    if src.count(frm) != 1:
        sys.stderr.write("pattern occurs %d times: %r\n" % (src.count(frm), frm[:60]))
        sys.exit(3)
    src = src.replace(frm, to)
open(path, "w", encoding="utf-8").write(src)
PY
    then
      echo "$name NOT APPLIED"; broken=$((broken + 1)); continue
    fi
    if ! clang++ -std=c++17 -fPIC -include arm_acle.h -w -I"$dir" \
        -I"$QT/lib/QtCore.framework/Headers" -I"$CLIENT" -I"$CLIENT/core/serviceEngine" -F"$QT/lib" \
        "$HERE/ios_app_scan_host_check.cpp" -framework QtCore -Wl,-rpath,"$QT/lib" -o "$dir/check" 2>"$dir/build.log"; then
      echo "$name BUILD FAILED"; head -5 "$dir/build.log"; broken=$((broken + 1)); continue
    fi
    if "$dir/check" "$CLIENT/core/serviceEngine/tests/vectors" >"$dir/run.log" 2>&1; then
      echo "$name MISSED"; missed=$((missed + 1))
    else
      echo "$name caught ($(grep -m1 '^FAIL' "$dir/run.log" | cut -c1-100))"; caught=$((caught + 1))
    fi
  done
  echo ">>> in-app host mutations: ${#MUTATIONS[@]}, caught $caught, missed $missed, not applied/build $broken"
  [ "$missed" -eq 0 ] && [ "$broken" -eq 0 ]
  exit $?
fi
clang++ -std=c++17 -fPIC -include arm_acle.h -Wall -Wextra -Wno-unused-parameter \
  -I"$QT/lib/QtCore.framework/Headers" -I"$CLIENT" -I"$CLIENT/core/serviceEngine" -F"$QT/lib" \
  "$HERE/ios_scan_host_check.cpp" -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT_DIR/ios_scan_host_check"
"$OUT_DIR/ios_scan_host_check" "$CLIENT/core/serviceEngine/tests/vectors"
# AVPN (path engine stage 0): the in-app probe host's pure parts (IosAppScanHost.h).
clang++ -std=c++17 -fPIC -include arm_acle.h -Wall -Wextra -Wno-unused-parameter \
  -I"$QT/lib/QtCore.framework/Headers" -I"$CLIENT" -I"$CLIENT/core/serviceEngine" -F"$QT/lib" \
  "$HERE/ios_app_scan_host_check.cpp" -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT_DIR/ios_app_scan_host_check"
"$OUT_DIR/ios_app_scan_host_check" "$CLIENT/core/serviceEngine/tests/vectors"

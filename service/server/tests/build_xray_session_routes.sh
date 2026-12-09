#!/bin/bash
# AVPN (release 148): build and run the check of the macOS service's ownership of an Xray session's routes
# (service/server/xraysessionroutes.h): every end of a session - explicit disconnect, app quit, app crash, a start
# over a session that never stopped, a service restart - leaves the table at its baseline, and a network change
# rebuilds the ranges on the new gateway. QtCore + QtNetwork headers, no link with the service - the pattern of
# build_xray_session.sh. Where the owner is called from: client/core/serviceEngine/tests/check_mac_xray_routes_owner_wiring.sh.
set -euo pipefail
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT=/tmp/avpn_xray_session_routes_check
clang++ -std=c++17 -fPIC -Wall \
  -I"$QT/include" -I"$QT/include/QtCore" -I"$QT/include/QtNetwork" \
  -I"$QT/lib/QtCore.framework/Headers" -I"$QT/lib/QtNetwork.framework/Headers" \
  -F"$QT/lib" \
  "$HERE/xray_session_routes_check.cpp" \
  -framework QtCore -framework QtNetwork -framework Foundation \
  -Wl,-rpath,"$QT/lib" \
  -o "$OUT"
echo ">>> build ok: $OUT"
"$OUT"

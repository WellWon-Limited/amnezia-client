#!/bin/bash
# AVPN (H-16): which Xray sessions must keep IPv6 routable for the service itself (service/server/xrayipv6endpoint.h).
set -e
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT=/tmp/avpn_xray_ipv6_endpoint_check
clang++ -std=c++17 -fPIC \
  -I"$QT/include" -I"$QT/include/QtCore" -I"$QT/include/QtNetwork" \
  -I"$QT/lib/QtNetwork.framework/Headers" \
  -I"$QT/lib/QtCore.framework/Headers" \
  -F"$QT/lib" \
  "$HERE/xray_ipv6_endpoint_check.cpp" \
  -framework QtCore -framework QtNetwork -framework Foundation \
  -Wl,-rpath,"$QT/lib" -F"$QT/lib" \
  -o "$OUT"
echo ">>> build ok: $OUT"
"$OUT"

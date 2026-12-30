#!/bin/bash
# Standalone build + run of the iOS Scanner's start routing (IosAppScanHost.h). QtCore only.
set -eu
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mktemp -d /tmp/tribe-ios-app-scan-route.XXXXXX)"
trap 'rm -rf -- "${OUT:?}"' EXIT
clang++ -std=c++17 -fPIC -Wall -Wextra \
  -I"$QT/include" -I"$QT/include/QtCore" -I"$QT/lib/QtCore.framework/Headers" -F"$QT/lib" \
  "$HERE/ios_app_scan_route_check.cpp" \
  -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT/check"
"$OUT/check"

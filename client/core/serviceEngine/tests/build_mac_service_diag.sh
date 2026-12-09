#!/bin/bash
# Standalone build + run of the macOS service diagnostics (release 148, MacServiceDiag.h): the installer's marker
# protocol, the records shared by the installer, the service and the app, launchd's facts, the reasons; release 149:
# the service's own ready round trip (MacServiceSelfProbe.h, QtNetwork).
set -eu
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mktemp -d /tmp/tribe-mac-service-diag.XXXXXX)"
trap 'rm -rf -- "${OUT:?}"' EXIT
clang++ -std=c++17 -fPIC -Wall -Wextra \
  -I"$QT/include" -I"$QT/include/QtCore" -I"$QT/lib/QtCore.framework/Headers" \
  -I"$QT/include/QtNetwork" -I"$QT/lib/QtNetwork.framework/Headers" -I"$HERE/.." -F"$QT/lib" \
  "$HERE/mac_service_diag_check.cpp" \
  -framework QtCore -framework QtNetwork -Wl,-rpath,"$QT/lib" -o "$OUT/mac_service_diag_check"
"$OUT/mac_service_diag_check"

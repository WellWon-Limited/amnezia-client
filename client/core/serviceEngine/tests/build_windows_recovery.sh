#!/bin/bash
# Standalone build+run of the F8 Windows recovery rules (tunnel service crash, route/power watch, network identity,
# session switches). QtCore only. OUT_DIR - where the binary goes.
set -eu
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$HERE/../../.."
OUT_DIR="${OUT_DIR:-$(mktemp -d /tmp/tribe-windows-recovery.XXXXXX)}"
mkdir -p "$OUT_DIR"
clang++ -std=c++17 -fPIC -Wall -Wextra -F"$QT/lib" \
  -I"$QT/lib/QtCore.framework/Headers" -I"$QT/lib/QtNetwork.framework/Headers" -I"$CLIENT" -I"$HERE/.." \
  "$HERE/windows_recovery_check.cpp" \
  -framework QtCore -framework QtNetwork -Wl,-rpath,"$QT/lib" -o "$OUT_DIR/windows_recovery_check"
"$OUT_DIR/windows_recovery_check"

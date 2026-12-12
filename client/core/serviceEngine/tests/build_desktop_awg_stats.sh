#!/bin/bash
# Standalone build+run of the desktop AmneziaWG live-stats gate (DesktopAwgStats.h) and the health loop fed through it
# (dead tunnel -> DEAD, idle live tunnel -> never, old daemon / flag off -> as before). QtCore only. OUT_DIR - where the
# binary goes.
set -eu
QT="${QT_ROOT:-$HOME/Qt/6.10.2/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$HERE/../../.."
OUT_DIR="${OUT_DIR:-$(mktemp -d /tmp/tribe-desktop-awg-stats.XXXXXX)}"
mkdir -p "$OUT_DIR"
clang++ -std=c++17 -fPIC -F"$QT/lib" \
  -I"$QT/lib/QtCore.framework/Headers" -I"$CLIENT" -I"$HERE/.." \
  "$HERE/desktop_awg_stats_check.cpp" \
  -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT_DIR/desktop_awg_stats_check"
"$OUT_DIR/desktop_awg_stats_check"

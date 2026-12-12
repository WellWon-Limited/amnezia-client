#!/bin/bash
# Standalone build+run of the F9 orphan watch (the desktop service watching a session no app is attached to).
# QtCore only. OUT_DIR - where the binary goes.
set -eu
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$HERE/../../.."
OUT_DIR="${OUT_DIR:-$(mktemp -d /tmp/tribe-orphan-watch.XXXXXX)}"
mkdir -p "$OUT_DIR"
clang++ -std=c++17 -fPIC -Wall -Wextra -F"$QT/lib" \
  -I"$QT/lib/QtCore.framework/Headers" -I"$CLIENT" -I"$HERE/.." \
  "$HERE/orphan_watch_check.cpp" \
  -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT_DIR/orphan_watch_check"
"$OUT_DIR/orphan_watch_check"

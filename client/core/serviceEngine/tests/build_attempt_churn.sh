#!/bin/bash
# Standalone build+run of the attempt owner under network-key churn (path/AttemptOwner.h churn guard, F8 / H4).
# QtCore only. OUT_DIR - where the binary goes.
set -eu
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$HERE/../../.."
OUT_DIR="${OUT_DIR:-$(mktemp -d /tmp/tribe-attempt-churn.XXXXXX)}"
mkdir -p "$OUT_DIR"
clang++ -std=c++17 -fPIC -Wall -Wextra -Wno-unused-parameter \
  -I"$QT/lib/QtCore.framework/Headers" -I"$CLIENT" -I"$HERE/.." \
  -F"$QT/lib" \
  "$HERE/attempt_churn_check.cpp" \
  -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT_DIR/attempt_churn_check"
"$OUT_DIR/attempt_churn_check"

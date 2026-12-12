#!/bin/bash
# Android service watch (reliability audit 12.12.2026 F4, CONNECT-INVARIANTS §20a): build + run android_service_watch_check -
# AndroidServiceWatch.h (the server switch and numbers as the file the VPN service reads). QtCore, no network.
set -euo pipefail
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/avpn_android_service_watch.XXXXXX")"
trap 'rm -rf -- "${OUT:?}"' EXIT
clang++ -std=c++17 -fPIC -Wall -Wextra -F"$QT/lib" -I"$QT/lib/QtCore.framework/Headers" -I"$HERE/.." \
  "$HERE/android_service_watch_check.cpp" -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT/android_service_watch_check"
"$OUT/android_service_watch_check"

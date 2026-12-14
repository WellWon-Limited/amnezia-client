#!/bin/bash
# AVPN: Windows update decision on a QtCore host, without a VPN or registry.
set -euo pipefail
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/avpn_restore_after_update.XXXXXX")"
trap 'rm -rf -- "${OUT:?}"' EXIT
clang++ -std=c++17 -fPIC -Wall -Wextra -F"$QT/lib" -I"$QT/lib/QtCore.framework/Headers" -I"$HERE/.." \
  "$HERE/restore_after_update_check.cpp" -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT/restore_after_update_check"
"$OUT/restore_after_update_check"

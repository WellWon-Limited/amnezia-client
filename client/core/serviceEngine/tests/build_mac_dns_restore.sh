#!/bin/bash
# Standalone build + run of the DNS give-back rule of the macOS service (release 157): client/platforms/macos/daemon/macdnsrestore.h.
# QtCore only.
set -eu
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mktemp -d /tmp/tribe-mac-dns-restore.XXXXXX)"
trap 'rm -rf -- "${OUT:?}"' EXIT
clang++ -std=c++17 -fPIC -Wall -Wextra \
  -I"$QT/include" -I"$QT/include/QtCore" -I"$QT/lib/QtCore.framework/Headers" -I"$HERE/../../../platforms/macos/daemon" -F"$QT/lib" \
  "$HERE/mac_dns_restore_check.cpp" \
  -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT/mac_dns_restore_check"
"$OUT/mac_dns_restore_check"

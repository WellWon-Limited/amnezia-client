#!/bin/bash
# Release 148 (RU sites bypass on Windows Xray and provider sessions; plan rel-148/plans/win-ru-split.md): build + run
# win_xray_ru_split_check - core/protocols/xrayWinRuSplit.h, the client's config shaping, the service's reading of the
# ranges and the chunked seeding state machine (WFP permit, then the exclusion route). QtCore + QtNetwork, no network.
set -euo pipefail
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$(cd "$HERE/../../.." && pwd)"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/avpn_win_xray_ru_split.XXXXXX")"
trap 'rm -rf -- "${OUT:?}"' EXIT
clang++ -std=c++17 -fPIC -Wall -Wextra -F"$QT/lib" -I"$QT/lib/QtCore.framework/Headers" \
  -I"$QT/lib/QtNetwork.framework/Headers" -I"$CLIENT" \
  "$HERE/win_xray_ru_split_check.cpp" -framework QtCore -framework QtNetwork -Wl,-rpath,"$QT/lib" -o "$OUT/win_xray_ru_split_check"
"$OUT/win_xray_ru_split_check"

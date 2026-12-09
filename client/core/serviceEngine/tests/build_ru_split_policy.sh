#!/bin/bash
# Release 147 (RU split on every transport): build + run ru_split_policy_check - RuSplitPolicy.h, the one RU-split
# decision of a start (own AmneziaWG, own Xray, provider Xray; every platform). QtCore + QtNetwork (QHostAddress of the
# API host check, review round 2 F1), no network access.
set -euo pipefail
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/avpn_ru_split_policy.XXXXXX")"
trap 'rm -rf -- "${OUT:?}"' EXIT
clang++ -std=c++17 -fPIC -Wall -Wextra -F"$QT/lib" -I"$QT/lib/QtCore.framework/Headers" \
  -I"$QT/lib/QtNetwork.framework/Headers" -I"$HERE/.." \
  "$HERE/ru_split_policy_check.cpp" -framework QtCore -framework QtNetwork -Wl,-rpath,"$QT/lib" -o "$OUT/ru_split_policy_check"
"$OUT/ru_split_policy_check"

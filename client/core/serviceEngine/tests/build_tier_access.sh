#!/bin/bash
# AVPN two tiers (plan 2026-12-02-premium-tiers.md, contract 1.23.0): parsing of the tier, the access block, the locked
# nodes and the promised day's outcome (TierAccess.h). QtCore only, no network.
set -eu
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$HERE/../../.."
OUT="$(mktemp -d /tmp/tribe-tier-access.XXXXXX)"
trap 'rm -rf -- "$OUT"' EXIT
clang++ -std=c++17 -fPIC -F"$QT/lib" \
  -I"$QT/lib/QtCore.framework/Headers" -I"$CLIENT" -I"$HERE/.." \
  "$HERE/tier_access_check.cpp" \
  -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT/tier_access_check"
"$OUT/tier_access_check"

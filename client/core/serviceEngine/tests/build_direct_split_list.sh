#!/bin/bash
# Android userspace RU split (CONNECT-INVARIANTS §28 on Android): build + run direct_split_list_check - DirectSplitList.h
# (the list file, the core mechanism's gate, the live «sites go direct» fact) with RuSplitPolicy.h (RuSplitMech::Core,
# switch-off parity). QtCore + QtNetwork, no network.
set -euo pipefail
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/avpn_direct_split_list.XXXXXX")"
trap 'rm -rf -- "${OUT:?}"' EXIT
# The session id comes from the service. A pool entry is needed only to decide "split" (its exit country); a drained node
# whose switches say "no split" is still known (review of the P2 fixes, Sol F1).
facade="$HERE/../AvpnEngineQml.cpp"
grep -qF 'const auto *node = m_engine.nodeById(sessionNodeId);' "$facade"
grep -qF '&& !(node && avpn::isUpstreamNode(*node));' "$facade"
grep -qF 'const bool own = ownSession && (node || !core);' "$facade"
grep -qF 'const bool would = own && core && !avpn::ruExitOf(node->countryCode);' "$facade"
clang++ -std=c++17 -fPIC -Wall -Wextra -F"$QT/lib" -I"$QT/lib/QtCore.framework/Headers" \
  -I"$QT/lib/QtNetwork.framework/Headers" -I"$HERE/.." \
  "$HERE/direct_split_list_check.cpp" -framework QtCore -framework QtNetwork -Wl,-rpath,"$QT/lib" -o "$OUT/direct_split_list_check"
"$OUT/direct_split_list_check"

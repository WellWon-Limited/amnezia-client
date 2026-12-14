#!/bin/bash
# Android userspace RU split (CONNECT-INVARIANTS §28 on Android): build + run direct_split_list_check - DirectSplitList.h
# (the list file, the core mechanism's gate, the live «sites go direct» fact) with RuSplitPolicy.h (RuSplitMech::Core,
# switch-off parity). QtCore + QtNetwork, no network.
set -euo pipefail
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/avpn_direct_split_list.XXXXXX")"
trap 'rm -rf -- "${OUT:?}"' EXIT
# The session id comes from the service. An absent pool entry must suppress both directions.
facade="$HERE/../AvpnEngineQml.cpp"
grep -qF 'const auto *node = m_engine.nodeById(m_serviceSessionMeta.value(QStringLiteral("node_id")).toString());' "$facade"
grep -qF 'const bool own = node && !avpn::isUpstreamNode(*node)' "$facade"
grep -qF 'const bool would = own && !avpn::ruExitOf(node->countryCode)' "$facade"
clang++ -std=c++17 -fPIC -Wall -Wextra -F"$QT/lib" -I"$QT/lib/QtCore.framework/Headers" \
  -I"$QT/lib/QtNetwork.framework/Headers" -I"$HERE/.." \
  "$HERE/direct_split_list_check.cpp" -framework QtCore -framework QtNetwork -Wl,-rpath,"$QT/lib" -o "$OUT/direct_split_list_check"
"$OUT/direct_split_list_check"

#!/bin/bash
# Standalone build+run of the desktop AmneziaWG live-stats gate (DesktopAwgStats.h) and the health loop fed through it
# (dead tunnel -> DEAD, idle live tunnel -> never, old daemon / flag off -> as before). QtCore only. OUT_DIR - where the
# binary goes.
set -eu
QT="${QT_ROOT:-$HOME/Qt/6.10.2/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$HERE/../../.."
OUT_DIR="${OUT_DIR:-$(mktemp -d /tmp/tribe-desktop-awg-stats.XXXXXX)}"
mkdir -p "$OUT_DIR"
clang++ -std=c++17 -fPIC -F"$QT/lib" \
  -I"$QT/lib/QtCore.framework/Headers" -I"$CLIENT" -I"$HERE/.." \
  "$HERE/desktop_awg_stats_check.cpp" \
  -framework QtCore -Wl,-rpath,"$QT/lib" -o "$OUT_DIR/desktop_awg_stats_check"
# Wiring (review of PR #35, followup F3): the queued status request re-reads the switch on VpnConnection's thread, so a
# request queued before the switch went off never reaches the daemon.
ADAPTER="$HERE/../VpnConnectionTunnelControl.cpp"
if awk '/^void VpnConnectionTunnelControl::pollAwgStatus\(\)/,/^}/' "$ADAPTER" \
    | tr -d '\n' | grep -Eq 'invokeMethod\(conn, \[conn, session\] \{[^}]*if \(desktopAwgLiveStatsEnabled\(\)\)[^}]*requestAwgLiveStats\(session\)'; then
  echo "OK   queued status request re-checks the switch before asking the daemon"
else
  echo "FAIL queued status request must re-check the switch before asking the daemon"
  exit 1
fi
"$OUT_DIR/desktop_awg_stats_check"

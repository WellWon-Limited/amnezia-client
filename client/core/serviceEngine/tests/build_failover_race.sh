#!/bin/bash
# Standalone build + run of the failover check (owner decisions D1 and D4 of 12.12.2026; reliability audit F5, F6):
# the pure rules (FailoverRetry.h, path/PathSelect.h decideFailoverStart, path/PathLedger.h "Proof tier",
# ConnectTunables.h switches and clamps) and the real ServiceEngine driven as the facade drives it, against a fake
# tunnel and a fake probe host: the race next to a lost live session, the retry episode, the order by proof tier.
# Link stubs for the network functions of Enrollment/Identity - no network in the test. QtCore/QtNetwork.
set -e
QT="${QT_ROOT:-$HOME/Qt/6.10.2/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$HERE/../../.."
# Fallback for 3rd submodule headers (qtkeychain): a git worktree may not have them checked out.
MAIN_CLIENT="${AVPN_MAIN_CLIENT:-$HOME/amnezia-client/client}"
OUT="${OUT:-/tmp/avpn_failover_race_check}"
# Shim of the generated qkeychain_export.h (only reached through secureQSettings.h).
SHIM="$(mktemp -d)"
trap 'rm -rf "$SHIM"' EXIT
printf '#pragma once\n#define QKEYCHAIN_EXPORT\n' > "$SHIM/qkeychain_export.h"
# Wiring (review of PR #40, Neon F5): the facade's tick takes the due retry only while a start can go - the intent on
# and no pause - so a paused tunnel keeps its due for later instead of losing it.
grep -qF 'if (m_wantConnected && !m_paused && m_engine.takeFailoverRetryDue(&switchedOff))' "$HERE/../AvpnEngineQml.cpp" \
  || { echo "FAIL wiring: the failover retry due is taken before the intent/pause check (AvpnEngineQml.cpp)"; exit 1; }
# A wait switched off by the operator: the journal is drained and no network keeps the intent (review of the P2 fixes, Neon F2/F3)
switch_off_branch="$(awk '/else if \(switchedOff\) \{/ { on = 1 } on { print } on && /^        }$/ { exit }' "$HERE/../AvpnEngineQml.cpp")"
printf '%s\n' "$switch_off_branch" | grep -F 'm_engine.takeAttemptJournal()' > /dev/null \
  && printf '%s\n' "$switch_off_branch" | grep -F 'm_waitUplink = true;' > /dev/null \
  && printf '%s\n' "$switch_off_branch" | grep -F 'giveUpAttempt(reason);' > /dev/null \
  || { echo "FAIL wiring: the switched-off retry must drain the journal and wait for a network like syncAttempt"; exit 1; }
# Check the Windows call site even on the macOS host.
awk '
  /^bool ServiceEngine::beginRaceForFailover\(/ { inside=1 }
  inside && /^#ifndef Q_OS_WIN/ { guarded=1 }
  inside && /^#endif/ { guarded=0 }
  inside && /prepareProber\(\);/ { if (!guarded) exit 1; seen++ }
  inside && /^}/ { inside=0 }
  END { if (seen != 1) exit 1 }
' "$HERE/../ServiceEngine.cpp"
clang++ -std=c++17 -fPIC -include arm_acle.h -Wall -Wextra -Wno-unused-parameter \
  -I"$SHIM" \
  -I"$QT/include" -I"$QT/include/QtCore" -I"$QT/include/QtNetwork" \
  -I"$QT/lib/QtCore.framework/Headers" -I"$QT/lib/QtNetwork.framework/Headers" \
  -I"$CLIENT" -I"$MAIN_CLIENT" \
  -F"$QT/lib" \
  "$HERE/../ServiceEngine.cpp" "$HERE/../SubscriptionParser.cpp" "$HERE/../Prober.cpp" \
  "$HERE/../AwgConfigBuilder.cpp" \
  "$HERE/failover_race_check.cpp" \
  -framework QtCore -framework QtNetwork -framework Foundation \
  -Wl,-rpath,"$QT/lib" -F"$QT/lib" \
  -o "$OUT"
"$OUT"

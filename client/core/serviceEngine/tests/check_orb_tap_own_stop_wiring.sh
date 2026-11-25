#!/bin/bash
# A Connect during our own stop is queued behind it (device round air-F 25.11, iPhone Air, dea025cda: R quick
# Stop->Connect, E1 08:51:58, W3 09:18:30). The orb tap during "Disconnecting…" was read as a second stop
# (decision=stop_again, a no-op on a stop already in flight) and the VPN stayed off. The rule is pure
# (DebugSnapshot.h decideOrbTap, facade_policy_check) and the sequences run in facade_engine_check (FacadeSim against the
# real engine); AvpnEngineQml.cpp has no unit harness, so its wiring is checked at source level: the tap's Start calls
# start() (intent on, reconcile waits for the terminal state), the orb label and the decision read the same ownStopping(),
# and the answer that confirms our pending stop is never classified as an external loss.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SE="$HERE/.."
FAC="$SE/AvpnEngineQml.cpp"
FHDR="$SE/AvpnEngineQml.h"
POL="$SE/DebugSnapshot.h"
QML="$SE/../../ui/qml/Tribe/Pages/PageConnectTribe.qml"
fail=0
bad() { echo "FAIL: $1"; fail=1; }
body_of() { awk -v start="$1" 'index($0, start) == 1 { on = 1 } on { print } on && /^}/ { exit }' "$2"; }
strip() { grep -v '^[[:space:]]*//' | sed 's://.*$::' | tr -s ' \n' ' '; }

pol="$(body_of 'inline OrbTap decideOrbTap(' "$POL" | strip)"
[ -n "$pol" ] || bad "decideOrbTap() not found"
printf '%s\n' "$pol" | grep -qF '{ if (ownStopping) return OrbTap::Start;' \
    || bad "decideOrbTap: our own stop in flight comes first and is the person's Connect (OrbTap::Start)"
cat "$POL" "$FAC" | strip | grep -qE 'StopAgain|stop_again' && bad "no StopAgain decision: a tap is never a second stop"

tap="$(body_of 'QString AvpnEngineQml::orbTap(' "$FAC" | strip)"
[ -n "$tap" ] || bad "orbTap() not found"
printf '%s\n' "$tap" | grep -qF 'decideOrbTap(st == QLatin1String("connected"), m_busy, m_wantConnected, ownStopping(),' \
    || bad "orbTap must decide with ownStopping() - the same value the orb label reads"
printf '%s\n' "$tap" | grep -qF 'case OrbTap::Start: start(); break;' \
    || bad "orbTap's Start must call start() (intent on; reconcile starts from the terminal state)"

start="$(body_of 'void AvpnEngineQml::start(' "$FAC" | strip)"
printf '%s\n' "$start" | grep -qF 'noteUserStart(); reconcile();' || bad "start() = noteUserStart + reconcile"
rec="$(body_of 'void AvpnEngineQml::reconcile(' "$FAC" | strip)"
printf '%s\n' "$rec" | grep -qF 'if (m_opInFlight) return;' \
    || bad "reconcile must wait while our operation (the stop) is in flight"
printf '%s\n' "$rec" | grep -qF 'switch (reconcileGate(m_latch, observed, m_wantConnected,' \
    || bad "reconcile must pass the stop latch gate before a start"

grep -qF 'return ownStopInFlight(m_wantConnected, m_op == Op::Stopping, m_latch.awaitingStopConfirm);' "$FHDR" \
    || bad "ownStopping() = ownStopInFlight(want, op Stopping, latch)"
grep -qF 'text: root.engineOwnStopping ? "Disconnecting…"' "$QML" \
    || bad "the orb label reads the same ownStopping as the tap decision"

app="$(body_of 'void AvpnEngineQml::applyNativeState(' "$FAC" | strip)"
printf '%s\n' "$app" | grep -qF 'ourStopPendingBefore = m_latch.awaitingStopConfirm;' \
    || bad "applyNativeState must read the stop latch before the state clears it"
printf '%s\n' "$app" | grep -qE 'const bool weAreOperating = \(m_op != Op::None\) \|\| liveSessionLost \|\| ourStopPendingBefore \|\| confirmsOwnStop;' \
    || bad "the answer to our pending stop is our operation (weAreOperating includes ourStopPendingBefore)"

[ "$fail" = 0 ] && echo "orb tap own stop wiring: ok"
exit "$fail"

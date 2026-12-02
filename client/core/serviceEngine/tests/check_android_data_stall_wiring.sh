#!/bin/bash
# AVPN (AND-76, 02.12.2026, Android): a live AmneziaWG session whose path dies without a network change never failed over
# (emulator round 143 emu-3 B2b: "Connected, but traffic is not getting through" for minutes; release 144 emulator: the
# blocked node noticed only ~5 min later, on a network change). The engine's AmneziaWG death rule had no input on Android:
# the service sent statistics for Xray only (decision A-5), so the failing live probe was never corroborated. Now the
# AmneziaWG service judges its own counters the way the iOS extension does (TribeDataStall.kt, its JVM tests in
# client/android/utils/src/test/kotlin/TribeDataStallTest.kt) and sends the verdict with every statistics update; the
# engine reads it through the SAME rules as iOS (HealthLoop::probeDeadCorroborated, judgeThawStall - tested by behaviour
# in engine_reliability_check / facade_policy_check). What is checked here is where it is wired; each line fails if its
# call site is reverted:
#   S1  Wireguard.statistics is the one place that feeds the verdict, with the time of its counter read;
#   S2  one verdict per tunnel handle: created when awgTurnOn succeeds, dropped when the handle is turned off;
#   S3  the service samples an AmneziaWG session while connected even with no activity registered (the background pace),
#       Xray keeps its rule (only while the activity is registered), OpenVPN has no sender;
#   S4  the activity hands the verdict to the native side (guarded optional native), only with a measure time;
#   S5  the optional JNI "(JJ)V" and its signal;
#   S6  the tunnel control keeps the verdict with the counter read's time (never the apply time) for the probe rule;
#   S7  the facade's Android reader (onAndroidDataStall): every verdict goes through judgeStallWatch (tested by behaviour
#       in facade_policy_check and76StallWatch), fresh as the probe rule reads it, not without a physical uplink; a Check
#       re-verifies the live session through the existing data check - the iOS data watch's entry - once per episode;
#       the iOS-only thaw judgement stays iOS-only;
#   S8  the Android built-in threshold is the key's floor (20 s): no repair ladder below the app to wait for.
# Run by the check sweep (every check_*.sh of this directory).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$(cd "$HERE/../../.." && pwd)"
fail=0
bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
has() { printf '%s\n' "$1" | grep -F -- "$2" > /dev/null; }
count() { printf '%s\n' "$1" | grep -c -F -- "$2" || true; }

WG="$CLIENT/android/wireguard/src/main/kotlin/org/amnezia/vpn/protocol/wireguard/Wireguard.kt"
SVC="$CLIENT/android/src/org/amnezia/vpn/AmneziaVpnService.kt"
ACT="$CLIENT/android/src/org/amnezia/vpn/AmneziaActivity.kt"
QTC="$CLIENT/android/src/org/amnezia/vpn/qt/QtAndroidController.kt"
STATS="$CLIENT/android/protocolApi/src/main/kotlin/Statistics.kt"
JNI="$CLIENT/platforms/android/android_controller.cpp"
JNIH="$CLIENT/platforms/android/android_controller.h"
VCTC="$HERE/../VpnConnectionTunnelControl.cpp"
FACADE="$HERE/../AvpnEngineQml.cpp"
TUN="$HERE/../ConnectTunables.h"

wg="$(code "$WG")"; svc="$(code "$SVC")"; act="$(code "$ACT")"; jni="$(code "$JNI")"; vctc="$(code "$VCTC")"
facade="$(code "$FACADE")"; tun="$(code "$TUN")"

# ---- S1 ----
[ "$(count "$wg" 'stall.observe(readAtMs, rxBytes, txBytes, lastHandshakeSec)')" = "1" ] || bad "S1: the verdict must be fed from exactly one place (Wireguard.statistics)"
has "$wg" 'val readAtMs = System.currentTimeMillis()' || bad "S1: the counter read is not timed"
has "$wg" 'setDataStallSec(verdict)' && has "$wg" 'setMeasuredAtMs(readAtMs)' || bad "S1: the verdict and its time are not put into the statistics"
has "$(code "$STATS")" 'putLong(DATA_STALL_SEC_KEY, statistics.dataStallSec)' || bad "S1: the verdict does not cross the IPC"

# ---- S2 ----
has "$wg" 'dataStall = if (tunnelHandle >= 0) newDataStall(config) else null' || bad "S2: no verdict created for a new handle"
tof="$(printf '%s\n' "$wg" | awk '/private fun turnOffVpn\(\)/ { on = 1 } on { print } on && /^    }$/ { exit }')"
has "$tof" 'dataStall = null' || bad "S2: the verdict outlives its handle"

# ---- S3 ----
lss="$(printf '%s\n' "$svc" | awk '/private fun launchSendingStatistics\(\)/ { on = 1 } on { print } on && /^    }$/ { exit }')"
has "$lss" 'val protocol = xray ?: awg ?: return' || bad "S3: the sender does not cover AmneziaWG"
has "$lss" 'if (xray != null && !isActivityConnected) return' || bad "S3: Xray must keep its rule (only with the activity registered)"
has "$lss" 'AWG_BACKGROUND_SAMPLE_TIMEOUT' || bad "S3: no background pace for AmneziaWG"
has "$svc" 'VpnProto.AWG, VpnProto.WIREGUARD -> vpnProto?.protocol as? Wireguard' || bad "S3: the AmneziaWG protocol is not found"
has "$svc" 'if (it.name == ACTIVITY_MESSENGER_NAME && !isActivityConnected) launchSendingStatistics()' \
    || bad "S3: the activity leaving must keep the AmneziaWG sampler at the background pace"
has "$svc" 'launchSendingStatistics() // AVPN (AND-76): it decides by protocol and activity' || bad "S3: CONNECTED must start the sampler"

# ---- S4 ----
has "$act" 'if (statistics.measuredAtMs > 0) {' && has "$act" 'QtAndroidController.onDataStall(statistics.dataStallSec, statistics.measuredAtMs)' \
    || bad "S4: the activity does not hand the verdict over"
has "$(code "$QTC")" 'external fun onDataStall(dataStallSec: Long, measuredAtMs: Long)' || bad "S4: no Kotlin native"

# ---- S5 ----
has "$jni" '{"onDataStall", "(JJ)V", reinterpret_cast<void *>(onDataStall)},' || bad "S5: the optional native is not registered"
has "$jni" 'emit AndroidController::instance()->dataStallChanged(dataStallSec >= 0 ? (qint64) dataStallSec : -1,' || bad "S5: no signal"
has "$(code "$JNIH")" 'void dataStallChanged(qint64 dataStallSec, qint64 measuredAtMs);' || bad "S5: no signal declared"

# ---- S6 ----
has "$vctc" 'connect(AndroidController::instance(), &AndroidController::dataStallChanged, this,' || bad "S6: the tunnel control does not take the verdict"
has "$vctc" 'm_stats.dataStallAtMs = measuredAtMs;' || bad "S6: the verdict is not kept with its measure time"
has "$vctc" 'dataStallAtMs = QDateTime' && bad "S6: the verdict must not be dated by the apply time"

# ---- S7 ----
has "$facade" 'connect(AndroidController::instance(), &AndroidController::dataStallChanged, this,' \
    && has "$facade" '[this](qint64 seconds, qint64 measuredAtMs) { onAndroidDataStall(seconds, measuredAtMs); },' \
    || bad "S7: Android's verdict does not reach the stall watch"
sw="$(printf '%s\n' "$facade" | awk '/^void AvpnEngineQml::onAndroidDataStall\(/ { on = 1 } on { print } on && /^}$/ { exit }')"
[ -n "$sw" ] || bad "S7: onAndroidDataStall not found"
has "$sw" 'in.stallSec = m_engine.freshDataStallSec(nowEpoch, reply);' || bad "S7: the verdict is not read as the probe rule reads it (fresh)"
has "$sw" 'in.networkGrace = m_engine.inNetworkGrace(nowEpoch) || !uplinkUp();' || bad "S7: judged during a network change or without an uplink"
has "$sw" 'switch (avpn::judgeStallWatch(in)) {' || bad "S7: not decided by the pure rule"
order() { printf '%s\n' "$1" | awk -v a="$2" -v b="$3" 'index($0,a) && !x { x = NR } index($0,b) && !y { y = NR } END { exit !(x && y && x < y) }'; }
order "$sw" 'm_stallEpisodeJudged = true;' 'if (!m_engine.reenterVerifying())' || bad "S7: one check per episode must be marked before the check"
order "$sw" 'if (!m_engine.reenterVerifying())' 'startDataPathVerification();' || bad "S7: the check must enter through reenterVerifying (the iOS data watch's entry)"
[ "$(count "$facade" 'm_thawStallArmedMs = now;')" = "1" ] || bad "S7: the thaw judgement stays iOS-only (one arming)"
thaw="$(printf '%s\n' "$facade" | grep -B1 -F 'void AvpnEngineQml::checkStalledTunnelAfterThaw(' | head -1)"
has "$thaw" '#ifdef Q_OS_IOS' || bad "S7: checkStalledTunnelAfterThaw must stay under Q_OS_IOS"

# ---- S8 ----
has "$tun" 'TuningStore::numberOr(QStringLiteral("awg_probe_dead_stall_s"), awgProbeDeadStallDefaultS())' || bad "S8: the threshold ignores the platform default"
dflt="$(printf '%s\n' "$tun" | awk '/inline int awgProbeDeadStallDefaultS\(\)/ { on = 1 } on { print } on && /^}$/ { exit }')"
has "$dflt" '#if defined(Q_OS_ANDROID)' && has "$dflt" 'return 20;' && has "$dflt" 'return 45;' || bad "S8: Android 20 s, elsewhere 45 s"

[ "$fail" = 0 ] && echo "check_android_data_stall_wiring: OK"
exit "$fail"

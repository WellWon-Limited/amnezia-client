#!/bin/bash
# AVPN (release 157, owner 30.12.2026): the site APK updates itself without a tap. The decisions are tested as pure code
# (build_apk_update_policy.sh, TribeUpdatePolicyTest); these lines hold what the tests cannot see:
#   A1  the permissions, the job and the receiver are in the oss manifest only - the Play build gets none of them;
#   A2  the engine orders only by a fresh config and only while the switch is on, never through the macOS updater;
#   A3  the job needs an unmetered network and downloads over it, and the session is committed only while the VPN is off
#       and no screen is open, under the order it belongs to; a session that is not committed is abandoned;
#   A4  the processors CI builds, signs and the app asks for are one list, built from one commit.
# Run by the check sweep (every check_*.sh of this directory).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$(cd "$HERE/../../.." && pwd)"
AND="$CLIENT/android"
KT="$AND/src/org/amnezia/vpn"
WF="$CLIENT/../.github/workflows/tribe-android.yml"
fail=0
bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
has() { printf '%s\n' "$1" | tr -s ' \n' ' ' | grep -F -- "$2" > /dev/null; }

# ---- A1 ----
for word in REQUEST_INSTALL_PACKAGES UPDATE_PACKAGES_WITHOUT_USER_ACTION TribeAutoUpdateJob TribeUpdateReceiver; do
    grep -q "$word\"" "$AND/oss/AndroidManifest.xml" || bad "A1: $word is missing in the oss manifest"
    grep -q "android:name=\"[^\"]*$word\"" "$AND/AndroidManifest.xml" && bad "A1: $word is in the main manifest: the Play build would get it"
done
auto="$(code "$KT/TribeAutoUpdate.kt")"
self="$(code "$KT/TribeSelfUpdate.kt")"
has "$self" 'fun isSupported(): Boolean = !BuildConfig.IS_PLAY_BUILD' || bad "A1: isSupported must be false in the Play build"
has "$auto" 'if (!TribeSelfUpdate.isSupported() || Application.getProcessName() != app.packageName) return' \
    || bad "A1: init must do nothing in the Play build"
[ "$(printf '%s\n' "$auto" | grep -c 'if (!TribeSelfUpdate.isSupported()) return$')" -eq 2 ] || bad "A1: order and cancel must do nothing in the Play build"

# ---- A2 ----
engine="$(sed -n '/^void AvpnEngineQml::orderAndroidAutoUpdate()/,/^}/p' "$CLIENT/core/serviceEngine/AvpnEngineQml.cpp")"
has "$engine" 'if (!autoUpdate())' && has "$engine" 'if (!m_freshConfig) return;' && has "$engine" 'newerAvailable()' \
    || bad "A2: the order must follow the switch, the fresh config and newerAvailable()"
grep -A6 '^void AvpnEngineQml::maybeAutoUpdate()' "$CLIENT/core/serviceEngine/AvpnEngineQml.cpp" | tr -s ' \n' ' ' \
    | grep -qF '#if defined(Q_OS_ANDROID) orderAndroidAutoUpdate(); return; #endif' || bad "A2: maybeAutoUpdate must end in the order on Android"
has "$(cat "$CLIENT/core/serviceEngine/AvpnEngineQml.cpp")" 'm_freshConfig = true; avpn::LaunchGuard::instance().onConfigApplied();' \
    && grep -A8 'onConfigApplied(); //' "$CLIENT/core/serviceEngine/AvpnEngineQml.cpp" | tr -s ' \n' ' ' | grep -q 'defined(Q_OS_ANDROID).* orderAndroidAutoUpdate(); #else' \
    || bad "A2: a fresh config must reach the order at once (a recalled version)"
has "$auto" 'if (version.isEmpty() || !TribeUpdatePolicy.urlAllowed(url)) return cancel(app)' \
    || bad "A2: a config that names nothing installable must withdraw the order"

# ---- A3 ----
has "$auto" 'setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)' || bad "A3: the job must need an unmetered network"
has "$auto" 'network.openConnection(' && ! has "$auto" 'URL(order.url).openConnection(' \
    || bad "A3: the download must use the job's own network"
has "$auto" 'book.handOver(order.id, session) { previous -> if (run.stopped || (!offer && (startedActivities > 0 || TribeSelfUpdate.vpnRuns(app)))) throw MomentPassed()' \
    || bad "A3: the order, the VPN and the screen must be looked at again right before the commit"
has "$self" 'catch (e: Exception) { runCatching { installer.abandonSession(sessionId) } throw e }' \
    || bad "A3: a session that was not committed must be abandoned"
grep -rl 'org.tribevpn.update"' "$KT" | grep -v '/TribeAutoUpdate.kt$' && bad "A3: the order is written by UpdateOrderBook only"
[ "$(grep -c 'setRequireUserAction(' "$KT"/*.kt | awk -F: '{n += $2} END {print n}')" -eq 1 ] \
    || bad "A3: one place opens an install session (TribeSelfUpdate.commitSession)"

# ---- A4 ----
app="$(sed -nE 's/.*kPublishedAbis\[\] = \{(.*)\};/\1/p' "$CLIENT/core/serviceEngine/ApkUpdatePolicy.h" | tr -d '" ' | tr ',' '\n' | sort)"
built="$(sed -nE 's/.*\{ abi: ([^,]+), +qt:.*/\1/p' "$WF" | sort)"
signed="$(sed -nE 's/.*\{ abi: ([^,]+), +sha256:.*/\1/p' "$WF" | sort)"
[ -n "$app" ] && [ "$app" = "$built" ] && [ "$app" = "$signed" ] \
    || bad "A4: processors differ: app [$(echo $app)], built [$(echo $built)], signed [$(echo $signed)]"
has "$(cat "$WF")" 'ref: ${{ needs.seed.outputs.sha }}' || bad "A4: every leg must build the commit the seed job resolved"

[ "$fail" -eq 0 ] && echo "android auto update wiring: OK"
exit "$fail"

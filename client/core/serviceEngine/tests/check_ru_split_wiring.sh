#!/bin/bash
# Release 147 (RU split on every transport; plan rel-147/plans/ru-split-all-transports.md, review round 1). The rule is
# pure and tested by behaviour (build_ru_split_policy.sh, build_xray_protocol_end.sh E7-E9, build_rusentinel_check.sh).
# What is checked here is that every start goes through it and nothing goes around it:
#   R1  up(), upUpstream() and bringUpUpstream() all take the decision (applyRuSplit -> ruSplitDecide); bringUpUpstream
#       takes it before the connect; no forced split-off is left for provider sessions or for desktop Xray;
#   R2  the provider profile's own Xray routing is never edited: no RU rule, no `tribe-direct` outbound, no directSplit
#       in the provider bring-up (the OS routes are the only mechanism - review F3/F4/F5/F7/F13);
#   R3  the macOS service's Xray session places the tunnel routes in the split mode too and the RU ranges on the
#       uplink gateway; VpnConnection's generic branch leaves an Xray session's split alone and keeps its resolvers in
#       the tunnel;
#   R4  the RU list reaches every mechanism only through the seeded store (appendSplitTunnelingConfig): the tunnel
#       control never reads ru_prefixes / the bypass snapshot's CIDRs for the split;
#   R5  the tunnel API host of provider sessions joins the carve list (F6) at both standby pack installs and the
#       seat's data check;
#   R6  the RU-sites check: session facts, journal, suspend/resume on iOS/Android app state and on the macOS sleep;
#   R7  the Scanner's probe hosts never take the RU-split decision (a scan never touches the tunnel's routes).
# Review round 2 of the code:
#   R1  (F1) bringUpUpstream asks the engine's API host gate with the lease's and the provisional base before the
#       decision, and the decision takes its answer; the engine's gate reseeds, then checks the store's list;
#   R3  (F2) the resolvers' tunnel routes come before the RU ranges and gate them; (F3) no gateway fallback;
#   R6  (F5) the mobile hooks are checked inside their own iOS/Android block (the macOS sleep handlers no longer
#       satisfy them);
#   R8  (F4) Android: a provider Xray session reaches the same routes and apps layer as AmneziaWG - one seed for every
#       transport, the same store write, appendSplitTunnelingConfig for every connect, Xray.kt applies the routes for
#       every session and changes the apps list only by keeping its own package in the tunnel; a large envelope goes
#       by file whatever the protocol (binder limit).
# Release 148 (plan rel-148/plans/win-ru-split.md):
#   R9  Windows Xray (own and provider) takes the routes: the policy has no Windows exception; setupRouting places the
#       tunnel routes in the split mode, its resolvers' routes before anything direct (gating the ranges), and sends the
#       kill switch and enablePeerTraffic the full-tunnel shape (no allowAllTraffic, no synchronous permit loop) with
#       the ranges under their own key; the service seeds them from enablePeerTraffic (WFP permit, then the exclusion
#       route of a route monitor bound to the tun adapter) and ends the seeding at the kill switch's end, xrayStart,
#       xrayStop, clearSavedRoutes and its quit; orphans are purged at the service start; VpnConnection's Windows branch
#       leaves an Xray split session's DNS and site routes to it - only in that split mode (review F1: "VPN only for
#       selected sites" keeps its addSitesRoutes); a refused kill-switch peer transaction seeds nothing (F3); a refused
#       permit removal stays tracked and is asked again, the firewall forgets filters only after a committed delete
#       (F4); the strict kill switch's end ends the split before its block, unconditionally (F5); the seeding ticks are
#       generation-guarded single shots (F6).
# Android userspace split (features.android_userspace_split, CONNECT-INVARIANTS §28 on Android; unit:
# build_direct_split_list.sh, Kotlin XrayDirectSplitTest):
#   R10 the core mechanism exists only on Android: applyRuSplit takes it inside the Android block by the one gate
#       (directSplitCoreApplies) from the server switch and the seed's list state; up() asks Xray.kt for the rule only
#       when the decision is Core (never in a provider bring-up - R2); the seed writes the list file inside an Android
#       block before its early returns; Xray.kt injects through XrayDirectSplit.apply with the provider flag.
#   R11 (review of PR #27, F1) the live fact follows the applied result the tunnel side reports.
#   R12 (follow-up review of PR #27) Windows reports Applied only for ranges the service seeds (F1); the list is revoked
#       (removed or emptied) on switch-off and after a failed write (F2); an adopted Android session reads the applied
#       file (F3); a refresh writes only after the signed list is loaded and follows every applied list (R1); a Core start
#       whose RU resolver mask stands on the core rule alone carries the plain resolvers, which the tunnel side installs
#       unless the list it loaded sends the RU pair direct (R2).
#   R13 (final follow-up) the applied result is live: Android/iOS read the applied file on every refresh (every change
#       and every health tick), no cached first answer (R3); Windows Applied needs a placed route and follows the
#       service's seeding on every stats poll (F1).
#   R14 (lane B, own AmneziaWG; CONNECT-INVARIANTS §28-A, unit: recipes/awg-android/tests/run_directsplit_tests.sh, Kotlin
#       AwgDirectSplitTest): up()'s AmneziaWG branch asks for the split only when the decision is Core (Android block,
#       before the report reads it); a new session of Wireguard.kt revokes the previous applied result, reads the list
#       ONCE (AwgDirectSplit.prepare: libwg-go gets that text, the resolvers settle by what it accepted) before the VPN
#       interface and awgTurnOn, watches the physical uplink from then until after CONNECTED, records what libwg-go
#       confirmed before the status job runs, resets the direct flows on a reconnect only after the new TUN is attached,
#       ends the split on every failed start and on stop after the tunnel is off (reviews of PR #28); libwg-go's awgTurnOn
#       wraps the TUN (patch 0002), the recipe pins that patch's digest and the client requires the package version that
#       carries it. Contract Addendum 2: a Core start whose RU mask stands on the split alone carries the plain resolvers.
# Run by the check sweep (every check_*.sh of this directory).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$(cd "$HERE/../../.." && pwd)"
SE="$HERE/.."
fail=0
bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
has() { printf '%s\n' "$1" | grep -F -- "$2" > /dev/null; }
count() { printf '%s\n' "$1" | grep -cF -- "$2" || true; }
body() { code "$1" | awk -v sig="$2" 'index($0, sig) == 1 { on = 1 } on { print } on && /^}$/ { exit }'; }
before() { printf '%s\n' "$1" | awk -v a="$2" -v b="$3" 'index($0, a) && !sa { sa = NR } index($0, b) && !sb { sb = NR } END { exit !(sa && sb && sa < sb) }'; }

VTC="$SE/VpnConnectionTunnelControl.cpp"
ENG="$SE/AvpnEngineQml.cpp"
XP="$CLIENT/core/protocols/xrayProtocol.cpp"
VC="$CLIENT/vpnConnection.cpp"

# ---- R1 ----
up="$(body "$VTC" 'TunnelResult VpnConnectionTunnelControl::up(')"
upu="$(body "$VTC" 'TunnelResult VpnConnectionTunnelControl::upUpstream(')"
bring="$(body "$VTC" 'void VpnConnectionTunnelControl::bringUpUpstream(')"
apply="$(body "$VTC" 'avpn::RuSplitDecision VpnConnectionTunnelControl::applyRuSplit(')"
[ -n "$up" ] && [ -n "$upu" ] && [ -n "$bring" ] && [ -n "$apply" ] || bad "R1: up / upUpstream / bringUpUpstream / applyRuSplit not found"
has "$up" 'ruSplit = applyRuSplit(node, xrayNode, /*provider=*/false);' || bad "R1: up() must take the decision for own nodes"
has "$upu" 'm_upRuSplit = applyRuSplit(node, /*xray=*/true, /*provider=*/true);' || bad "R1: upUpstream() must take the decision"
has "$bring" 'm_upRuSplit = applyRuSplit(m_upStub, /*xray=*/true, /*provider=*/true, apiHosts == avpn::RuSplitApiHosts::Clear);' \
    || bad "R1: bringUpUpstream() must take the decision with the API host gate's answer (F1)"
before "$bring" 'm_upRuSplit = applyRuSplit(' 'invokeConnect(xcfg' || bad "R1: bringUpUpstream() decides before the connect"
has "$bring" 'm_upOwner.tunnelApiBase(), m_upOwner.sessionTunnelBase()' \
    || bad "R1 (F1): the gate is asked for the lease's and the provisional (standby pack) base"
before "$bring" 'm_ruSplitApiHostGate(apiBases)' 'm_upRuSplit = applyRuSplit(' || bad "R1 (F1): the API host gate is asked before the decision"
has "$apply" 'in.apiHostsClear = apiHostsClear;' && has "$apply" 'avpn::ruSplitStoreWrite(d)' \
    || bad "R1: applyRuSplit passes the gate's answer and writes the store by ruSplitStoreWrite"
has "$apply" 'avpn::ruSplitDecide(in)' && has "$apply" 'in.sitesOn = avpn::bypassSitesOn(s);' \
    && has "$apply" 'in.ruExit = avpn::ruExitOf(node.countryCode);' && has "$apply" 'in.platform = avpn::ruSplitPlatformHere();' \
    || bad "R1: applyRuSplit must decide by RuSplitPolicy.h from bypassSitesOn and the node's country"
[ "$(count "$(code "$VTC")" 'setSitesSplitTunnelingEnabled(')" -eq 1 ] || bad "R1: the store's split flag is written only by applyRuSplit"
has "$upu$bring" 'setSitesSplitTunnelingEnabled(false)' && bad "R1: a provider session must not force the split off"
has "$(code "$VTC")" 'splitOn = false' && bad "R1: no forced split-off is left (desktop Xray)"
has "$bring" '"split_on"), false' && bad "R1: the provider report must carry the decision, not a constant"

# ---- R2 ----
has "$bring" 'directSplit' && bad "R2: the provider bring-up must not put our list into the provider core"
for f in "$VTC" "$SE/XrayConfigBuilder.cpp" "$SE/XrayProfileSanitizer.h"; do
  has "$(code "$f")" 'tribe-direct' && bad "R2: $(basename "$f") must not add a tribe-direct rule to an Xray config"
done
true

# ---- R3 ----
xp="$(code "$XP")"
has "$xp" '|| m_routeMode == amnezia::RouteMode::VpnAllExceptSites;' || bad "R3: the macOS split mode must place the tunnel routes too"
has "$xp" 'iface->routeAddList(uplinkGw, ranges);' && has "$xp" 'avpnXrayBypassRanges(m_rawConfig)' \
    || bad "R3: the RU ranges go on the uplink gateway from the session's splitTunnelSites"
vc="$(code "$VC")"
has "$vc" 'const bool avpnXrayOwnsSplit = dynamic_cast<XrayProtocol *>(m_vpnProtocol.data()) != nullptr;' \
    && has "$vc" 'if (!avpnXrayOwnsSplit && m_appSettingsRepository->isSitesSplitTunnelingEnabled()) {' \
    && has "$vc" 'if (avpnXrayOwnsSplit ? !avpnXrayPlacedDns : (' \
    || bad "R3: VpnConnection must leave an Xray session's split routes (and its split-mode resolver routes) to XrayProtocol"
setup="$(body "$XP" 'ErrorCode XrayProtocol::setupRouting(')"
before "$setup" 'iface->routeAddList(m_vpnGateway, dnsHosts);' 'iface->routeAddList(uplinkGw, ranges);' \
    || bad "R3 (F2): the resolvers' tunnel routes come before the RU ranges"
has "$setup" 'dnsInTunnel = done && dnsRoutes.returnValue() == dnsHosts.size();' && has "$setup" 'if (!dnsInTunnel) {' \
    || bad "R3 (F2): the resolvers' routes are checked and gate the RU ranges"
has "$xp" 'avpnXrayUplinkGateway(m_routeGateway)' && bad "R3 (F3): no fallback to the gateway of the construction"
has "$setup" '&IpcInterfaceReplica::networkChanged' || bad "R3 (F3): no gateway at the start -> the next network change places the ranges"

# ---- R4 ----
vtc="$(code "$VTC")"
for t in 'ru_prefixes' 'bl.ruCidrs' 'kRuPrefixes'; do
  has "$vtc" "$t" && bad "R4: the tunnel control must not read the RU list ($t) - only the seeded store"
done
true

# ---- R5 ----
eng="$(code "$ENG")"
[ "$(count "$eng" 'carveTunnelApiHost(p.pack.tunnelApiBase);')" -eq 2 ] || bad "R5: both standby pack installs carve the tunnel API host"
has "$eng" 'carveTunnelApiHost(pr.base);' || bad "R5: the seat's data check carves its base"
has "$(body "$ENG" 'void AvpnEngineQml::carveTunnelApiHost(')" 'resolveApiCarveHosts({host});' || bad "R5: the carve goes through resolveApiCarveHosts"

# ---- R6 ----
has "$eng" 'm_ruSentinel->setSessionFacts(' && has "$eng" 'avpn::rusentinel::sessionFactsFrom(m_tunnel.lastConfigReport())' \
    || bad "R6: the RU-sites check gets the running session's facts"
has "$eng" 'm_ruSentinel->setJournal(' || bad "R6: the RU-sites check journals dropped rounds"
has "$(body "$ENG" 'void AvpnEngineQml::enterSystemSleep()')" 'm_ruSentinel->noteSuspended();' || bad "R6: sleep suspends the RU-sites check"
has "$(body "$ENG" 'void AvpnEngineQml::leaveSystemSleep()')" 'm_ruSentinel->noteResumed();' || bad "R6: the wake resumes the RU-sites check"
# F5: the mobile hooks inside their own block (the macOS sleep handlers above carry the same two calls)
mobile="$(code "$ENG" | awk '/^#if defined\(Q_OS_IOS\) \|\| defined\(Q_OS_ANDROID\)/ { on = 1; buf = "" } on { buf = buf $0 "\n" } on && /^#endif/ { on = 0; if (index(buf, "applicationStateChanged") && index(buf, "m_ruSentinel")) { printf "%s", buf } }')"
[ -n "$mobile" ] || bad "R6 (F5): the RU-sites check's iOS/Android applicationStateChanged hook is missing"
has "$mobile" 'avpn::rusentinel::appStateEdge(st)' && has "$mobile" 'm_ruSentinel->noteResumed();' \
    && has "$mobile" 'm_ruSentinel->noteSuspended();' \
    || bad "R6 (F5): the mobile hook suspends and resumes the RU-sites check by rusentinel::appStateEdge"
sen="$(code "$SE/RuSplitSentinel.cpp")"
has "$sen" 'rusentinel::roundSpanTooLong(m_roundStartWallMs, QDateTime::currentMSecsSinceEpoch())' || bad "R6: a round longer than its budget is dropped"
has "$sen" 'rusentinel::withSessionFacts(o,' || bad "R6: the report carries the session facts"

# ---- R5 (F1): the engine's API host gate ----
has "$eng" 'm_tunnel.setRuSplitApiHostGate(' || bad "R5 (F1): the engine installs the API host gate"
gate="$(body "$ENG" 'avpn::RuSplitApiHosts AvpnEngineQml::ruSplitApiHostGate(')"
has "$gate" 'return avpn::RuSplitApiHosts::Unresolved;' || bad "R5 (F1): an unresolved host is reported as such"
before "$gate" 'applyRuBypassSplit();' 'avpn::ruSplitApiHostsCheck(ipsPerHost, ranges)' \
    && has "$gate" 'm_store->vpnSites(amnezia::RouteMode::VpnAllExceptSites)' \
    || bad "R5 (F1): the gate reseeds first, then checks the store's list (what the start installs)"

# ---- R7 ----
hits=$(cd "$SE" && grep -lE 'applyRuSplit|ruSplitDecide' ScanHost*.* TribeScanner*.* IosAppScanHost*.* 2>/dev/null || true)
[ -z "$hits" ] || bad "R7: the Scanner's hosts must not take the RU-split decision: $hits"

# ---- R8 (F4): Android provider Xray = AmneziaWG's routes and apps ----
seed="$(body "$ENG" 'void AvpnEngineQml::applyRuBypassSplit()')"
[ -n "$seed" ] || bad "R8: applyRuBypassSplit not found"
for t in 'xray' 'Xray' 'upstream' 'provider'; do
  has "$seed" "$t" && bad "R8: the seed must not depend on the transport ($t) - one list for every session"
done
connectBody="$(body "$VC" 'void VpnConnection::connectToVpn(')"
printf '%s\n' "$connectBody" | grep -qE '^    appendSplitTunnelingConfig\(\);$' \
    || bad "R8: connectToVpn appends the split config for every connect (not under a protocol branch)"
XK="$CLIENT/android/xray/src/main/kotlin/Xray.kt"
xk="$(grep -v '^[[:space:]]*//' "$XK" || true)"
printf '%s\n' "$xk" | awk '/configSplitTunneling\(config\)/ { found = 1; if ($0 ~ /if *\(/ || prev ~ /if *\(.*\)[[:space:]]*$/) bad = 1 } NF { prev = $0 } END { exit !(found && !bad) }' \
    || bad "R8: Xray.kt applies the site routes for every session (provider included)"
has "$xk" 'if (upstreamSession) UpstreamAppSplit.withOwnPackageInTunnel(config, context.packageName) else config' \
    || bad "R8: a provider session's apps layer differs only by keeping this app in the tunnel"
grep -qF 'fun excludeListLosesTheOwnPackage()' "$CLIENT/android/xray/src/test/kotlin/runtime/XrayRuntimeHelpersTest.kt" \
    || bad "R8: the own-package rule of a provider session keeps its unit test (the bypass apps list is otherwise unchanged)"
AA="$CLIENT/android/src/org/amnezia/vpn/AmneziaActivity.kt"
[ "$(grep -cF 'if (vpnConfig.length > TribeConfigFile.INLINE_LIMIT)' "$AA")" -ge 2 ] \
    || bad "R8: a large envelope (the seeded routes plus a provider profile) goes by file on both start paths"

# ---- R9 (release 148): Windows Xray ----
ROOT="$(cd "$CLIENT/.." && pwd)"
KS="$ROOT/service/server/killswitch.cpp"
IPCS="$ROOT/ipc/ipcserver.cpp"
LS="$ROOT/service/server/localserver.cpp"
WIN="$ROOT/service/server/xrayrusplit_win.cpp"
pol="$(code "$SE/RuSplitPolicy.h")"
has "$pol" 'in.platform == RuSplitPlatform::WindowsService' && bad "R9: the policy must not keep Windows Xray off"
has "$pol" 'if (in.xray && in.platform == RuSplitPlatform::OtherDesktop) {' || bad "R9: only an other desktop has no route mechanism for Xray"
[ "$(count "$xp" '|| m_routeMode == amnezia::RouteMode::VpnAllExceptSites;')" -eq 2 ] \
    || bad "R9: the Windows split mode must place the tunnel routes too (as macOS)"
before "$setup" 'config = avpn::winxray::killSwitchConfig(config);' 'IpcClient::Interface()->enableKillSwitch(config, vpnAdapterIndex)' \
    || bad "R9: the Windows kill switch gets the full-tunnel shape (no allowAllTraffic for a split session)"
before "$setup" 'avpnWinDnsInTunnel = done && dnsRoutes.returnValue() == dnsHosts.size();' 'iface->enablePeerTraffic(config)' \
    || bad "R9: the resolvers' tunnel routes are placed and checked before the service gets any range"
has "$setup" 'avpnWinDnsInTunnel ? avpn::winxray::bypassRanges(m_rawConfig) : QStringList()' \
    || bad "R9: failed resolvers' routes send no range (full tunnel)"
before "$setup" 'config = avpn::winxray::peerTrafficConfig(config, avpnRanges);' 'iface->enablePeerTraffic(config)' \
    || bad "R9: enablePeerTraffic gets the full-tunnel shape plus the ranges key"
winvc="$(printf '%s\n' "$vc" | awk '/^#elif defined\(Q_OS_WIN\)/ { on = 1 } on { print } on && /^#else/ { exit }')"
winvc1="$(printf '%s\n' "$winvc" | tr -s ' \n' ' ')"
has "$winvc1" 'const bool avpnXrayOwnsSplit = dynamic_cast<XrayProtocol *>(m_vpnProtocol.data()) != nullptr && m_vpnConfiguration.value(configKey::splitTunnelType).toInt() == int(amnezia::RouteMode::VpnAllExceptSites);' \
    && has "$winvc" 'if (!avpnXrayPlacedDns)' \
    || bad "R9 (F1): VpnConnection (Windows) leaves only an Xray RU-split (VpnAllExceptSites) session's DNS and site routes to XrayProtocol and the service"
has "$vc" 'if (!avpnXrayOwnsSplit && m_appSettingsRepository->isSitesSplitTunnelingEnabled()) {' \
    || bad "R9 (F1): every other session keeps the upstream site routes (addSitesRoutes)"
ksPeer="$(body "$KS" 'bool KillSwitch::enablePeerTraffic(')"
before "$ksPeer" 'activateSplitTunnel(config, vpnAdapterIndex);' 'XrayRuSplitWin::instance().startSession(configStr, vpnAdapterIndex,' \
    || bad "R9: the service seeds the ranges from enablePeerTraffic, after its synchronous work"
before "$ksPeer" 'avpnPeerFirewallOk = WindowsFirewall::create(this)->enablePeerTraffic(config);' \
       'XrayRuSplitWin::instance().startSession(configStr, vpnAdapterIndex, avpnKillSwitch, avpnPeerFirewallOk);' \
    || bad "R9 (F3): the kill switch's peer transaction result reaches the seeder"
printf '%s\n' "$ksPeer" | grep -qE '^[[:space:]]*WindowsFirewall::create\(this\)->enablePeerTraffic\(config\);' && bad "R9 (F3): the peer transaction's result must not be discarded"
has "$(body "$KS" 'bool KillSwitch::enableKillSwitch(')" 'XrayRuSplit' && bad "R9: the kill switch's enable must not seed"
ksOff="$(body "$KS" 'bool KillSwitch::disableKillSwitch(')"
ksOffWin="$(printf '%s\n' "$ksOff" | awk '/^#ifdef Q_OS_WIN/ { on = 1 } on { print } on && /^#endif/ { exit }')"
[ "$(count "$ksOffWin" 'XrayRuSplitWin::instance().stop(')" -eq 1 ] \
    && printf '%s\n' "$ksOffWin" | grep -qE '^    XrayRuSplitWin::instance\(\)\.stop\(' \
    && before "$ksOffWin" 'XrayRuSplitWin::instance().stop(' 'if (isStrictKillSwitchEnabled()) {' \
    && before "$ksOffWin" 'XrayRuSplitWin::instance().stop(' 'return disableAllTraffic();' \
    && before "$ksOffWin" 'XrayRuSplitWin::instance().stop(' 'return WindowsFirewall::create(this)->allowAllTraffic();' \
    || bad "R9 (F5): the kill switch's end ends the RU split first, unconditionally, before the strict block and the plain end (no RU permit outlives the session under a strict block)"
for sig in 'bool IpcServer::xrayStart(' 'bool IpcServer::xrayStop(' 'bool IpcServer::clearSavedRoutes('; do
  has "$(body "$IPCS" "$sig")" 'XrayRuSplitWin::instance().stop(' || bad "R9: $sig must end the RU split session"
done
ls_="$(code "$LS")"
has "$ls_" 'XrayRuSplitWin::purgeOrphansAtServiceStart();' || bad "R9: the service start purges orphan exclusion routes"
has "$ls_" 'XrayRuSplitWin::instance().stop("service quit")' || bad "R9: the service's quit ends the RU split session"
win="$(code "$WIN")"
for t in 'avpn::winxray::acceptRanges(config)' 'ConvertInterfaceIndexToLuid(' 'new WindowsRouteMonitor(luid.Value, this)' \
         'allowExcludedTrafficChunk(chunk, avpn::winxray::permitKey())' 'addExclusionRoute(IPAddress(range))' \
         'disablePeerTraffic(avpn::winxray::permitKey())' 'm_monitor->beginBulkExclusion()' 'm_monitor->endBulkExclusion()' \
         'delete new WindowsRouteMonitor(0, nullptr);'; do
  has "$win" "$t" || bad "R9: xrayrusplit_win.cpp must bind the seeder to the AmneziaWG mechanism ($t)"
done
sw="$(body "$WIN" 'void XrayRuSplitWin::startSession(')"
before "$sw" 'if (!avpn::winxray::seedAllowed(killSwitch, peerFirewallOk)) {' 'new WindowsRouteMonitor(luid.Value, this)' \
    || bad "R9 (F3): a refused peer transaction seeds nothing"
has "$win" 'return fw && fw->disablePeerTraffic(avpn::winxray::permitKey());' \
    || bad "R9 (F4): the permit removal's result goes to the Seeder"
has "$(body "$WIN" 'void XrayRuSplitWin::stop(')" 'if (!m_seeder->active() && !m_monitor && !m_seeder->permitsHeld())' \
    || bad "R9 (F4): a stop with permits still held asks for their removal again"
fwd="$(body "$ROOT/client/platforms/windows/daemon/windowsfirewall.cpp" 'bool WindowsFirewall::disablePeerTraffic(')"
has "$fwd" 'm_peerRules.remove(pubkey, filterID);' && bad "R9 (F4): the firewall must not forget a peer's filters before the delete is committed"
before "$fwd" 'result = FwpmTransactionCommit0(m_sessionHandle);' 'm_peerRules.remove(pubkey);' \
    || bad "R9 (F4): the firewall forgets a peer's filters after the committed delete"
has "$win" 'm_timer' && bad "R9 (F6): the seeding is driven by SeederLoop (generation-guarded shots), not a reusable timer"
has "$win" 'QTimer::singleShot(0, this, std::move(fn))' && has "$win" 'm_loop->kick();' \
    || bad "R9 (F6): the seeding ticks are SeederLoop's single shots"
grep -qF 'if (g != m_seeder.generation())' "$CLIENT/core/protocols/xrayWinRuSplit.h" \
    || bad "R9 (F6): a shot of an ended session does nothing"
grep -qF 'xrayrusplit_win.cpp' "$ROOT/service/server/CMakeLists.txt" || bad "R9: the service builds xrayrusplit_win.cpp on Windows"

# ---- R10: Android userspace split ----
andr() { printf '%s\n' "$1" | awk '/^#if defined\(Q_OS_ANDROID\)$/ { on = 1 } on { print } on && /^#endif/ { on = 0 }'; }
apA="$(andr "$apply")"
has "$apA" 'avpn::directSplitCoreApplies(true, avpn::TuningStore::flag(avpn::kAndroidUserspaceSplitFlag, false), xray,' \
    && has "$apA" 'in.coreList = true;' && has "$apA" 'in.sitesOn = avpn::bypassModeOn(s);' \
    || bad "R10: applyRuSplit takes the core mechanism only on Android, by directSplitCoreApplies and the server switch"
upA="$(andr "$up")"
has "$upA" 'if (ruSplit.mech == avpn::RuSplitMech::Core)' && has "$upA" 'xcfg.insert(QStringLiteral("directSplit"), QStringLiteral("1"));' \
    || bad "R10: up() asks for the core rule only when the decision is Core (Android block)"
seedA="$(andr "$seed")"
has "$seedA" 'rebuildDirectSplitList(masterOn, liAutoOn, bl);' || bad "R10: the seed writes the list file (Android block)"
before "$seed" 'rebuildDirectSplitList(masterOn, liAutoOn, bl);' 'if (!sitesOn && !liAutoOn) {' \
    || bad "R10: the list file is written before the seed's early returns"
has "$xk" 'XrayDirectSplit.apply(config, xrayJsonConfig, upstreamSession = session != null)' \
    || bad "R10: Xray.kt injects the rule through XrayDirectSplit.apply, never for a provider session"
# review of PR #27 (F2): the list file is the replayed envelope's authorization - removed when the switch is off, and it
# follows every change of its inputs at once (switch / Li Auto / right via reapplyBypass and bypassMasterOnChanged, the
# server switch via configApplied), not only the next connect
rdl="$(body "$ENG" 'void AvpnEngineQml::rebuildDirectSplitList(')"
before "$rdl" 'if (!avpn::revokeDirectSplitListFile(path))' 'avpn::DirectSplitListStore::clear();' \
    || bad "R10 (F2): the clear branch removes the list file"
has "$(body "$ENG" 'void AvpnEngineQml::reapplyBypass()')" 'refreshDirectSplitList();' \
    && has "$eng" 'connect(this, &AvpnEngineQml::bypassMasterOnChanged, this, [this] { refreshDirectSplitList(); });' \
    && [ "$(count "$eng" '[this] { refreshDirectSplitList(); }); // features.android_userspace_split may have changed')" -eq 1 ] \
    || bad "R10 (F2): the list file follows the switches, the right and the server switch at once"
# review of PR #27 (F1): the live fact follows the APPLIED result - every start resets it, the tunnel side reports it
# (Android Xray.kt and the iOS extension write the applied file, the app removes the previous one first; macOS/Windows
# XrayProtocol set the store), and the engine reads it before the fact
has "$(body "$VTC" 'bool VpnConnectionTunnelControl::invokeConnect(')" 'avpn::RuSplitAppliedStore::reset();' \
    || bad "R11 (F1): every start resets the applied result"
has "$(andr "$(body "$VTC" 'bool VpnConnectionTunnelControl::invokeConnect(')")" 'QLatin1String(avpn::kDirectSplitAppliedFile));' \
    || bad "R11 (F1/F3): every Android start removes the previous applied file"
has "$xk" 'XrayDirectSplit.readListFile(context.filesDir).also { splitText = it }' \
    && has "$xk" 'DirectSplitRevision.of(splitText)' \
    && has "$xk" 'XrayDirectSplit.recordApplied(context.filesDir, directRanges, revision)' \
    || bad "R11 (F1): Xray.kt records the injected snapshot"
IOSD="$CLIENT/platforms/ios"
grep -qF 'XrayDirectSplit.recordApplied(routed, in:' "$IOSD/PacketTunnelProvider+Xray.swift" \
    && grep -qF 'XrayDirectSplit.recordApplied(Int(directSplitRanges), in: container)' "$IOSD/PacketTunnelProvider+WireGuard.swift" \
    || bad "R11 (F1): both iOS userspace paths record what they applied"
[ "$(grep -cF 'setDirectSplitApplied(nullptr);' "$IOSD/ios_controller.mm")" -eq 2 ] \
    && [ "$(grep -cF 'setDirectSplitApplied("routes\n");' "$IOSD/ios_controller.mm")" -eq 2 ] \
    || bad "R11 (F1): ios_controller removes the previous result and reports a routes fallback on both paths"
[ "$(grep -cF 'avpn::RuSplitAppliedStore::set(' "$XP")" -ge 5 ] || bad "R11 (F1): macOS/Windows XrayProtocol report placed or missing ranges"
has "$eng" 'text = f.read(adopted ? 128 : 64);' && has "$eng" 'avpn::RuSplitAppliedStore::set(avpn::appliedFromFile(text, adopted));' \
    || bad "R11 (F1): the engine reads the applied file"
has "$rdl" 'st.revision = avpn::directSplitRevision(text);' \
    && has "$eng" 'm_adoptSplitReapplyAsked, avpn::directSplitAppliedRevision(text), list.revision)' \
    || bad "AND-SW9: compare the running snapshot with the last successful seed"
# ---- R12: follow-up review of PR #27 - the replay's authorization and the applied fact ----
# F1 (Windows): the applied result is what the SERVICE did with the ranges (its seeding status after enablePeerTraffic),
# never "a non-empty list was handed"
has "$setup" 'placed = avpn::winxray::splitPlaced(split.returnValue());' \
    && before "$setup" 'iface->enablePeerTraffic(config)' 'auto split = iface->xrayRuntimeStatus(QString());' \
    && has "$setup" 'avpn::RuSplitAppliedStore::set(placed ? avpn::RuSplitApplied::Applied : avpn::RuSplitApplied::NotApplied);' \
    || bad "R12 (F1): Windows reports Applied only for ranges the service seeds"
has "$setup" 'avpnRanges.isEmpty() ? avpn::RuSplitApplied::NotApplied' && bad "R12 (F1): a handed list is not a placed one"
has "$(body "$IPCS" 'QJsonObject IpcServer::xrayRuntimeStatus(')" 'status.insert(avpn::winxray::splitStatusKey(), XrayRuSplitWin::instance().status());' \
    || bad "R12 (F1): the Windows service reports the RU split's seeding in xrayRuntimeStatus"
# F2: every revocation of the list (switch off, failed write) removes or empties it
[ "$(count "$rdl" 'avpn::revokeDirectSplitListFile(path)')" -eq 2 ] && ! has "$rdl" 'QFile::remove(path)' \
    || bad "R12 (F2): the list is revoked (removed or emptied) on the switch-off branch and after a failed write"
# F3: an adopted session's live fact - the applied file of the running session (every start removed the previous one)
has "$eng" 'const bool adopted = rep.isEmpty();' \
    && has "$eng" 'if (connected && (adopted || rep.value(QStringLiteral("userspace_split")).toBool())) {' \
    || bad "R12 (F3): Android reads the applied file for an adopted session too"
# R1: before the signed list is loaded a refresh only removes; the list follows every list the service applies
refr="$(body "$ENG" 'void AvpnEngineQml::refreshDirectSplitList()')"
before "$refr" 'if (!avpn::directSplitRefreshMayRun(m_directSplitListsLoaded,' 'rebuildDirectSplitList(modeOn, liAutoOn, avpn::BypassListStore::get());' \
    || bad "R12 (R1): a refresh writes only after the signed list is loaded"
before "$eng" 'm_bypassListSvc->start();' 'm_directSplitListsLoaded = true;' \
    && has "$eng" 'connect(m_bypassListSvc, &avpn::BypassListService::listsApplied, this, [this] { refreshDirectSplitList(); });' \
    && before "$eng" 'm_bypassListSvc, &avpn::BypassListService::onRemoteConfigApplied);' '[this] { refreshDirectSplitList(); }); // features.android_userspace_split may have changed' \
    || bad "R12 (R1): the list is loaded before the first write, follows each applied list, and the server config after the list service saw it"
[ "$(count "$eng" 'm_directSplitListsLoaded = true;')" -eq 1 ] || bad "R12 (R1): one place marks the signed list loaded"
# R2: a mask standing only on the core rule carries the plain resolvers; the tunnel side keeps the RU pair only when the
# list it loaded sends it direct
has "$up" 'maskOnlyByCore = avpn::ruDnsMaskOnlyByCore(sitesOn, ruSplit);' \
    && has "$upA" 'xcfg.insert(QLatin1String(avpn::kDirectSplitDnsKey), XrayConfigBuilder::envelopeDns(node.dns));' \
    || bad "R12 (R2): a Core start whose RU mask stands on the core rule alone carries the plain resolvers"
XDS="$CLIENT/android/xray/src/main/kotlin/XrayDirectSplit.kt"
xds="$(grep -v '^[[:space:]]*//' "$XDS" || true)"
before "$xds" 'settleDns(envelope, ranges)' 'return if (inject(core, ranges)) ranges.size else NO_RANGES' \
    && before "$xk" 'XrayDirectSplit.apply(config, xrayJsonConfig' 'val xrayConfig = parseConfig(config, xrayJsonConfig' \
    || bad "R12 (R2): the tunnel side settles the resolvers by the loaded list before the VPN interface takes them"
grep -qF 'fun replayWithoutListGetsThePlainResolvers()' "$CLIENT/android/xray/src/test/kotlin/runtime/XrayDirectSplitTest.kt" \
    || bad "R12 (R2): the Kotlin replay test"

# ---- R13: final follow-up review of PR #27 - the applied result is live, never a cached first answer ----
# R3: Android/iOS read the applied file on EVERY refresh while connected (an Always-on replay rewrites it without the
# app); the refresh runs on every engine change and every health tick
rsd="$(body "$ENG" 'void AvpnEngineQml::refreshRuSitesDirectNow(')"
has "$rsd" 'avpn::RuSplitAppliedStore::set(avpn::appliedFromFile(text, adopted));' \
    || bad "R13 (R3): the live fact reads the applied file on every refresh"
has "$rsd" 'RuSplitApplied::Unknown' && bad "R13 (R3): no 'only while Unknown' gate - the first answer must not stick"
has "$(body "$ENG" 'void AvpnEngineQml::onTick()')" 'refreshRuSitesDirectNow(state());' \
    && has "$eng" '        refreshRuSitesDirectNow(st);' \
    && [ "$(count "$eng" 'm_ruSitesDirectNow = direct;')" -eq 1 ] \
    || bad "R13 (R3): the live fact is refreshed on every change and every tick, written in one place"
# F1 (Windows): Applied needs routes on the uplink; the stats poll follows the service's seeding live
grep -qF '&& s.value(QStringLiteral("routed")).toInt() > 0 && !s.value(QStringLiteral("refused")).toBool();' "$CLIENT/core/protocols/xrayWinRuSplit.h" \
    || bad "R13 (F1): splitPlaced needs a placed route and no refused permit"
poll="$(body "$VTC" 'void VpnConnectionTunnelControl::pollXrayRuntimeStatus()')"
winpoll="$(printf '%s\n' "$poll" | awk '/^#if defined\(Q_OS_WIN\)$/ { on = 1 } on { print } on && /^#endif/ { on = 0 }')"
has "$winpoll" 'avpn::RuSplitAppliedStore::set(' \
    && has "$winpoll" 'avpn::followServiceSeeding(avpn::RuSplitAppliedStore::get(), avpn::winxray::splitPlaced(o)));' \
    && before "$poll" 'avpn::followServiceSeeding(' 'o.value(QStringLiteral("unsupported")).toBool())' \
    && before "$poll" 'statsSession != m_statsSession' 'avpn::followServiceSeeding(' \
    || bad "R13 (F1): every stats poll of the running session moves the result with the service's seeding (before the unsupported return)"

grep -qF 'fun providerSessionIsNeverTouched()' "$CLIENT/android/xray/src/test/kotlin/runtime/XrayDirectSplitTest.kt" \
    && grep -qF 'fun switchOffIsByteIdentical()' "$CLIENT/android/xray/src/test/kotlin/runtime/XrayDirectSplitTest.kt" \
    || bad "R10: the Kotlin twin keeps its provider and switch-off tests"

# ---- R14: Android userspace split for own AmneziaWG (lane B) ----
awgUp="$(printf '%s\n' "$up" | awk '/m_lastUpProto = QStringLiteral\("awg"\);/ { on = 1 } on { print }')"
awgA="$(andr "$awgUp")"
WGK="$CLIENT/android/wireguard/src/main/kotlin/org/amnezia/vpn/protocol/wireguard/Wireguard.kt"
wg="$(code "$WGK")"
has "$awgA" 'if (ruSplit.mech == avpn::RuSplitMech::Core) {' \
    && has "$awgA" 'cfg.insert(QStringLiteral("directSplit"), QStringLiteral("1"));' \
    || bad "R14: up()'s AmneziaWG branch asks for the split only when the decision is Core (Android block)"
has "$awgA" 'cfg.insert(QLatin1String(avpn::kDirectSplitDnsKey), XrayConfigBuilder::envelopeDns(node.dns));' \
    && has "$awgA" 'if (maskOnlyByCore && primary.dns != node.dns)' \
    || bad "R14 (Addendum 2, R2): an AmneziaWG Core start whose RU mask stands on the split alone carries the plain resolvers"
before "$wg" 'val ranges = AwgDirectSplit.startSession(config, context.filesDir, AwgDirectSplit.session, protect)' '        val wireguardConfig = try {' \
    || bad "R14 (Addendum 2, R2): Wireguard.kt settles the resolvers by the list it reads now, before the VPN interface takes them"
before "$awgUp" 'cfg.insert(QStringLiteral("directSplit"), QStringLiteral("1"));' \
    'm_lastConfigReport.insert(QStringLiteral("userspace_split"), cfg.contains(QStringLiteral("directSplit")));' \
    || bad "R14: the AmneziaWG envelope carries the key before the report reads it"
has "$wg" 'val asked = AwgDirectSplit.wanted(config)' \
    && has "$wg" 'val ranges = AwgDirectSplit.startSession(config, context.filesDir, AwgDirectSplit.session, protect)' \
    && has "$wg" 'AwgDirectSplit.session.pathChanged()' \
    || bad "R14: Wireguard.kt hands the list for a new session and resets the direct flows on a reconnect"
before "$wg" 'AwgDirectSplit.startSession(' 'GoBackend.awgTurnOn(' && ! has "$wg" 'AwgDirectSplit.session.begin' \
    && ! has "$wg" 'AwgDirectSplit.prepare(' \
    || bad "R14: the list reaches libwg-go before awgTurnOn, only through prepare (one read for the list and the resolvers)"
ADK="$CLIENT/android/wireguard/src/main/kotlin/org/amnezia/vpn/protocol/wireguard/AwgDirectSplit.kt"
ads="$(code "$ADK")"
# follow-up review of PR #28 (round 2): R1 one read - libwg-go gets the start's copy, the resolvers settle by what it accepted
# (final review Neon F4 / Astra R3: a copy that was not written is never handed over - no path at all)
has "$ads" 'session.beginFrom(true, if (copied) copy.path else "", protect, text)' \
    && has "$ads" 'settleDns(envelope, if (ranges > 0 && copied) text else null)' \
    && before "$ads" 'session.beginFrom(true, if (copied) copy.path else "", protect, text)' 'settleDns(envelope, if (ranges > 0 && copied) text else null)' \
    || bad "R14 (PR #28 R1): the resolvers settle by the very list libwg-go got and accepted"
# F2: a new session that asked revokes the previous result first; a failed write revokes it too
# (final review Astra F2: a revoke that fails keeps the split off - fail closed)
has "$ads" 'val clean = revokeApplied(filesDir)' \
    && has "$ads" 'return prepare(envelope, filesDir, session, protect, if (clean) readList else { -> null })' \
    && has "$ads" '            revokeApplied(filesDir)' \
    || bad "R14 (PR #28 F2): no previous positive result survives a start that asked (revoked first, and on a failed write)"
# F4: the uplink watch runs from the new session's start until after CONNECTED, ends with the split, yields to a TUN swap
before "$wg" 'if (AwgDirectSplit.session.active) startUplinkWatch()' '        start(wireguardConfig, vpnBuilder, protect, asked = asked)' \
    && has "$wg" 'delay(UPLINK_WATCH_AFTER_CONNECTED_MS)' \
    && has "$wg" 'uplinkSlot.stopIf(gen)' \
    && has "$wg" 'val swapWatch = if (stopExistingVpn) uplinkSlot.get()?.also { it.beginSwap() } else null' \
    && has "$wg" 'if (swapWatch?.endSwap() ?: uplinkChanged) {' \
    && has "$wg" 'start(config, vpnBuilder, protect, stopExistingVpn = true, uplinkChanged = false)' \
    && has "$wg" '        start(config, vpnBuilder, protect, true)' \
    && grep -qF 'HandlerThread("awg-uplink-watch")' "$CLIENT/android/wireguard/src/main/kotlin/org/amnezia/vpn/protocol/wireguard/AwgUplinkWatch.kt" \
    && ! grep -qF 'Looper.getMainLooper()' "$CLIENT/android/wireguard/src/main/kotlin/org/amnezia/vpn/protocol/wireguard/AwgUplinkWatch.kt" \
    && [ "$(printf '%s\n' "$wg" | awk '/private fun endDirectSplit/ { on = 1 } on { print } on && /^    }$/ { exit }' | grep -cF 'stopUplinkWatch()')" -eq 1 ] \
    || bad "R14 (PR #28 F4; final Neon F1/F5, Astra R2): the uplink watch runs from the start to after CONNECTED on its own thread, its delayed stop is its own session's, one reset per change with the reconnect"
before "$wg" 'GoBackend.awgTurnOn(' 'AwgDirectSplit.session.pathChanged()' \
    || bad "R14 (PR #28 Neon F1): the reconnect resets the direct flows only after the new TUN is attached"
# contract Addendum 3: every start that asked (re)writes the applied file before the status job can report CONNECTED -
# the start path, the already-up path and every failed start; the only writer is recordStart, gated by the start's ask
wgStart="$(printf '%s\n' "$wg" | awk '/    private fun start\(/ { on = 1 } on { print } on && /^    }$/ { exit }')"
[ "$(count "$wg" 'AwgDirectSplit.recordStart(context.filesDir, ')" -eq 3 ] \
    && has "$wg" 'AwgDirectSplit.recordStart(context.filesDir, asked, AwgDirectSplit.session)' \
    && ! has "$wg" 'AwgDirectSplit.recordApplied(' \
    && before "$wgStart" 'AwgDirectSplit.recordStart(context.filesDir, directSplitWanted, AwgDirectSplit.session)' 'launchStatusJob()' \
    && ! printf '%s\n' "$wgStart" | awk '/launchStatusJob\(\)/ { after = 1; next } after && /AwgDirectSplit\.recordStart\(/ { late = 1 } END { exit !late }' \
    && has "$wg" 'if (failedStart) AwgDirectSplit.recordStart(context.filesDir, directSplitWanted, AwgDirectSplit.NO_RANGES)' \
    && has "$wg" '            directSplitWanted = asked' \
    && has "$wg" '        start(wireguardConfig, vpnBuilder, protect, asked = asked)' \
    || bad "R14 (PR #28 F2, Addendum 3): every start that asked records what libwg-go applied (-1 when nothing) before CONNECTED, never one that did not"
has "$wg" 'if (!started) endDirectSplit(failedStart = true)' \
    || bad "R14 (PR #28 F7): every unsuccessful start ends the split"
stopv="$(printf '%s\n' "$wg" | awk '/override fun stopVpn\(\)/ { on = 1 } on { print } on && /^    }$/ { exit }')"
has "$stopv" 'endDirectSplit()' && before "$stopv" '            turnOffVpn()' '        } finally {' \
    || bad "R14 (PR #28 Neon F3): stopVpn turns the tunnel off, then ends the split"
for t in 'fun switchOffMakesNoNativeCall()' 'fun confirmedOnlyWhenTheEngineWrapsTheTunnel()' 'fun appliedResultIsRecordedForTheApp()' \
    'fun replayWithoutListGetsThePlainResolvers()' 'fun maskKeptWhileTheLoadedListSendsTheResolversDirect()' 'fun alwaysOnReplayAfterSwitchOff()' \
    'fun everyStartThatAskedRewritesTheAppliedFile()' 'fun appliedWriteFailureLeavesNothingPositive()' \
    'fun switchOffDuringStartupKeepsDnsAndSplitTogether()' 'fun uplinkChangeWhileConnectingIsSeen()' \
    'fun unvalidatedOrLostUplinkStillResets()' 'fun oneHandoffResetsOnce()' 'fun stoppedWatchIgnoresQueuedCallbacks()' \
    'fun delayedStopNeverStopsTheNextSessionsWatch()' 'fun aCopyThatCannotBeWrittenIsNeverHandedOver()' \
    'fun unremovableAppliedResultKeepsTheSplitOff()'; do
    grep -qF "$t" "$CLIENT/android/wireguard/src/test/kotlin/AwgDirectSplitTest.kt" || bad "R14: AwgDirectSplitTest keeps $t"
done
P2="$CLIENT/../recipes/awg-android/patches/0002-tribe-userspace-direct-split.patch"
grep -qF '+	tun = wrapDirectSplitIfEnabled(tun, logger.Verbosef)' "$P2" || bad "R14: awgTurnOn wraps the TUN (patch 0002)"
dig="$( (sha256sum "$P2" 2>/dev/null || shasum -a 256 "$P2") | cut -d' ' -f1)"
grep -qF "\"$dig\"" "$CLIENT/../recipes/awg-android/conanfile.py" || bad "R14: the recipe pins the digest of patch 0002"
grep -qF 'self.requires("awg-android/3.1.20260814-tribe.5")' "$CLIENT/../conanfile.py" \
    || bad "R14: the client requires the awg-android version with patch 0002 (tribe.5: + core v3.1.20261116, release 152)"

[ "$fail" -eq 0 ] && echo "ru split wiring: OK"
exit "$fail"

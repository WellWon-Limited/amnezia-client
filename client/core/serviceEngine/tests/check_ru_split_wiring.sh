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
has "$bring" 'm_upRuSplit = applyRuSplit(m_upStub, /*xray=*/true, /*provider=*/true);' || bad "R1: bringUpUpstream() must take the decision"
before "$bring" 'm_upRuSplit = applyRuSplit(' 'invokeConnect(xcfg' || bad "R1: bringUpUpstream() decides before the connect"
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
    && has "$vc" 'if (avpnXrayOwnsSplit || !m_appSettingsRepository->isSitesSplitTunnelingEnabled()' \
    || bad "R3: VpnConnection must leave an Xray session's split routes to XrayProtocol and keep its DNS in the tunnel"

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
has "$eng" 'm_ruSentinel->noteResumed();' && has "$eng" 'm_ruSentinel->noteSuspended();' || bad "R6: app state hooks"
sen="$(code "$SE/RuSplitSentinel.cpp")"
has "$sen" 'rusentinel::roundSpanTooLong(m_roundStartWallMs, QDateTime::currentMSecsSinceEpoch())' || bad "R6: a round longer than its budget is dropped"
has "$sen" 'rusentinel::withSessionFacts(o,' || bad "R6: the report carries the session facts"

# ---- R7 ----
hits=$(cd "$SE" && grep -lE 'applyRuSplit|ruSplitDecide' ScanHost*.* TribeScanner*.* IosAppScanHost*.* 2>/dev/null || true)
[ -z "$hits" ] || bad "R7: the Scanner's hosts must not take the RU-split decision: $hits"

[ "$fail" -eq 0 ] && echo "ru split wiring: OK"
exit "$fail"

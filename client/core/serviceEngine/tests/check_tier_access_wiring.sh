#!/bin/bash
# AVPN two tiers (plan docs/plans/2026-12-02-premium-tiers.md, contract 1.23.0): the rules are pure and tested by
# behaviour (build_tier_access.sh, build_bypass_master.sh). What is checked here is that the engine and the screens use
# them where they must - each line fails if a path goes around them:
#   T1  every parsed subscription body feeds noteTierAccess: the LKG at start (not live), bootstrap and refresh (live);
#   T2  «Доступ к сайтам РФ» in force = the switch AND the tier's right: the seed and the Doctor ask bypassModeOn, the
#       site routes' predicate (bypassSitesOn(QSettings)) asks bypassModeOn; the right never writes the switch's key;
#   T3  the right is written only by noteTierAccess, re-applied through reapplyBypass (no new mechanism);
#   T4  the parser drops our nodes only for a Basic device (dropNodeForTier);
#   T5  the main screen locks the card only on an explicit false (TribeEngine.ruDirectAllowed === false) and keeps the
#       switch (no write of the switch from the lock); the server's CTA falls back to today's gold button;
#   T6  the Premium sheet is one global host in PageStart and its button goes through the one-time web link.
# Run by the check sweep (every check_*.sh of this directory).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$(cd "$HERE/../../.." && pwd)"
fail=0
bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
has() { printf '%s\n' "$1" | grep -F -- "$2" > /dev/null; }
count() { printf '%s\n' "$1" | grep -cF -- "$2" || true; }
body() { code "$1" | awk -v sig="$2" 'index($0, sig) == 1 { on = 1 } on { print } on && /^}$/ { exit }'; }

ENG="$HERE/../AvpnEngineQml.cpp"
BM="$HERE/../BypassMaster.h"
PAR="$HERE/../SubscriptionParser.cpp"
PAGE="$CLIENT/ui/qml/Tribe/Pages/PageConnectTribe.qml"
START="$CLIENT/ui/qml/Pages2/PageStart.qml"
eng="$(code "$ENG")"

# ---- T1 ----
has "$eng" 'noteTierAccess(lkg, /*live=*/false);' || bad "T1: the LKG at start must feed the tier (not live)"
has "$(body "$ENG" 'void AvpnEngineQml::finishBootstrapSuccess(const QByteArray &body)')" 'noteTierAccess(body, /*live=*/true);' \
    || bad "T1: the bootstrap body must feed the tier"
has "$(body "$ENG" 'void AvpnEngineQml::refreshSubscription()')" 'noteTierAccess(body, /*live=*/true);' \
    || bad "T1: every refreshed body must feed the tier"

# ---- T2 ----
has "$(body "$ENG" 'void AvpnEngineQml::applyRuBypassSplit()')" 'const bool masterOn = avpn::bypassModeOn(s);' \
    || bad "T2: the seed must use the mode in force (the switch and the right)"
has "$eng" 'modeOn = avpn::bypassModeOn(st);' || bad "T2: the Doctor's RU stage must use the mode in force"
bm="$(code "$BM" | tr -s ' \n' ' ')"
has "$bm" 'return bypassSitesOn(bypassModeOn(s), bypassRouteBudgetHere());' || bad "T2: the site routes must follow the right"
has "$bm" 'inline bool bypassModeValue(bool masterOn, bool ruDirect) { return masterOn && ruDirect; }' \
    || bad "T2: the mode in force is the switch AND the right"

# ---- T3 ----
[ "$(count "$eng" 'setValue(avpn::kRuDirectKey')" -eq 1 ] || bad "T3: the right must be written in one place"
nt="$(body "$ENG" 'void AvpnEngineQml::noteTierAccess(const QByteArray &body, bool live)')"
has "$nt" 's.setValue(avpn::kRuDirectKey, *m_tierAccess.ruDirect);' && has "$nt" 's.remove(avpn::kRuDirectKey);' \
    || bad "T3: noteTierAccess must store the right and drop it when a body has none"
has "$nt" 'reapplyBypass();' || bad "T3: a change of the right must re-apply through reapplyBypass"
printf '%s\n' "$nt" | grep -qF 'kBypassMasterKey' && bad "T3: the right must never write the switch"

# ---- T4 ----
has "$(code "$PAR")" 'if (dropNodeForTier(tier, nodeTierIsPremium(no)))' || bad "T4: the parser must drop our nodes for Basic only"

# ---- T5 ----
page="$(code "$PAGE")"
has "$page" 'readonly property bool ruLocked: hasEngine && TribeEngine.ruDirectAllowed === false' \
    || bad "T5: the card locks only on the server's explicit false"
has "$page" 'visible: root.subExpired && !root.serverCta' || bad "T5: without access.cta the old gold button stays"
has "$page" 'readonly property bool serverCta: accessCta.present === true' || bad "T5: the server's CTA only when it came"

# ---- T6 ----
start="$(code "$START")"
has "$start" 'TribeLockSheet {' && has "$start" 'lockSheet.show(st === "expired" || st === "grace" ? "ended" : reason)' \
    && has "$start" 'function onRequestPremiumSheet(reason) { root.openPremiumSheet(reason) }' \
    && has "$start" 'if (!ta || ta.ui !== true) return' \
    || bad "T6: PageStart must host the one Premium sheet, only with features.tiers_ui"
has "$start" 'TribeEngine.requestCabinetLink("renew")' || bad "T6: the sheet's button opens the cabinet through the web link"

# ---- T7 ---- contract 1.23.0: the screens follow /v1/config features.tiers_ui and features.promised_day (default false);
# the web link sends its intent in the body; Android tells its channel
has "$eng" 'return featureEnabled(QStringLiteral("tiers_ui"), false);' || bad "T7: features.tiers_ui gates the tier UI"
has "$eng" 'featureEnabled(QStringLiteral("promised_day"), false)' || bad "T7: features.promised_day gates the promised-day button"
has "$page" 'readonly property bool showPromise: subExpired && promisedDay.available === true && tierAccess.promisedDayOn === true' \
    || bad "T7: the promised-day button only when available and switched on"
has "$(body "$ENG" 'void AvpnEngineQml::requestCabinetLink(const QString &intent)')" 'QJsonObject linkBody{{QStringLiteral("intent"),' \
    || bad "T7: the web link must send its intent in the body"
has "$(code "$HERE/../SubscriptionRequest.h")" 'query.addQueryItem(QStringLiteral("channel"), channel);' \
    || bad "T7: GET /v1/subscription carries the Android channel"

[ "$fail" -eq 0 ] && echo "tier access wiring: OK"
exit "$fail"

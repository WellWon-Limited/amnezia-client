#!/bin/bash
# AVPN (release 148, Mac mini 09.12: own Xray with the RU split, app Quit left 8,674 RU ranges on the physical gateway).
# The routes an Xray session places through the macOS service are owned by the service's session
# (service/server/xraysessionroutes.h); the rule is tested by behaviour in service/server/tests/xray_session_routes_check.cpp
# (build_xray_session_routes.sh). Each line below fails if its call site is reverted.
#   O1  every route the app places through the service is recorded as the session's before it is added (routeAddList);
#   O2  the app's clearSavedRoutes removes them through the owner (the record with them);
#   O3  a start over a session that never stopped ends that session's routes before the core starts;
#   O4  the service's xrayStop - the end of every session: the app's stop, its quit, the lost-client teardown - removes
#       them (before: only the app's unwaited clearSavedRoutes did, and on Quit it never left the app);
#   O5  the service start recovers a previous instance's record against the live table - off the constructor, in steps
#       on the service's event loop (review F4: 8,674 serial deletions held the service's start); the owner's hands are
#       RouterMac, the live table (read before every add: a prefix already there is never the session's, review F1),
#       the session tunnel's gateway (its routes go with the utun - placed even without a record, review F2) and the
#       durable record, which is its own file (the scan's and the Xray pair's recoveries never read it);
#   O6  the lost-client teardown still ends its session through xrayStop;
#   O7  XrayProtocol places the RU ranges only through routeAddList (the recorded path).
# Run by the check sweep (every check_*.sh of this directory) and by build_check.sh.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
IPC="$ROOT/ipc/ipcserver.cpp"
IPCH="$ROOT/ipc/ipcserver.h"
SCAN="$ROOT/service/server/tribe_scan.cpp"
SCANH="$ROOT/service/server/tribe_scan.h"
XP="$ROOT/client/core/protocols/xrayProtocol.cpp"
fail=0
bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
body() { code "$1" | awk -v sig="$2" 'index($0, sig) == 1 { on = 1 } on { print } on && /^}$/ { exit }'; }
has() { printf '%s\n' "$1" | grep -F -- "$2" > /dev/null; }
at() { printf '%s\n' "$1" | grep -nF -- "$2" | head -1 | cut -d: -f1 | sed 's/^$/0/'; }

ctor="$(body "$IPC" 'IpcServer::IpcServer(QObject *parent)')"
add="$(body "$IPC" 'int IpcServer::routeAddList(const QString &gw, const QStringList &ips)')"
clr="$(body "$IPC" 'bool IpcServer::clearSavedRoutes()')"
start="$(body "$IPC" 'bool IpcServer::xrayStart(const QString& cfg)')"
stop="$(body "$IPC" 'bool IpcServer::xrayStop()')"
lost="$(body "$IPC" 'void IpcServer::onProcessControllerLost(IpcServerProcess *process)')"
ops="$(body "$IPC" 'avpn::XraySessionRoutes::Ops sessionRouteOps(QObject *context)')"

# ---- O1 / O2 -------------------------------------------------------------------------------------------
has "$(code "$IPCH")" 'avpn::XraySessionRoutes m_sessionRoutes;' || bad "O1: IpcServer has no owner of the session's routes"
has "$add" 'return m_sessionRoutes.add(gw, ips);' || bad "O1: routeAddList does not record the routes as the session's"
macOnly=$(at "$add" '#ifdef Q_OS_MACOS')
viaOwner=$(at "$add" 'return m_sessionRoutes.add(gw, ips);')
others=$(at "$add" '#else')
direct=$(at "$add" 'return Router::routeAddList(gw, ips);')
[ "${macOnly:-0}" -gt 0 ] && [ "${viaOwner:-0}" -gt "${macOnly:-0}" ] && [ "${others:-0}" -gt "${viaOwner:-0}" ] \
    && [ "${direct:-0}" -gt "${others:-0}" ] \
    || bad "O1: on macOS routeAddList must go through the owner only (Router::routeAddList stays for the other platforms)"
has "$clr" 'return m_sessionRoutes.clear();' || bad "O2: clearSavedRoutes does not go through the owner"

# ---- O3 ------------------------------------------------------------------------------------------------
owned=$(at "$start" 'm_sessionRoutes.onCoreStart(avpn::XraySessionLedger::service().open);')
ledger=$(at "$start" 'avpn::XraySessionLedger::service().onCoreStart();')
core=$(at "$start" 'Xray::getInstance().startXray(cfg)')
[ "${owned:-0}" -gt 0 ] || bad "O3: xrayStart does not end the routes of a session that never stopped"
[ "${ledger:-0}" -gt "${owned:-0}" ] || bad "O3: the owner must read the ledger before the new session opens it"
[ "${core:-0}" -gt "${owned:-0}" ] || bad "O3: the old session's routes must go before the core starts"

# ---- O4 ------------------------------------------------------------------------------------------------
stopped=$(at "$stop" 'const bool stopped = Xray::getInstance().stopXray();')
ended=$(at "$stop" 'm_sessionRoutes.onCoreStop();')
[ "${ended:-0}" -gt 0 ] || bad "O4: xrayStop does not end the session's routes"
[ "${ended:-0}" -gt "${stopped:-0}" ] && [ "${stopped:-0}" -gt 0 ] || bad "O4: the routes end after the core stop"
has "$stop" 'return stopped;' || bad "O4: xrayStop no longer answers the core stop's result"

# ---- O5 ------------------------------------------------------------------------------------------------
has "$ctor" ', m_sessionRoutes(sessionRouteOps(this))' || bad "O5: the owner is not built with the service's hands"
has "$ctor" 'm_sessionRoutes.startRecovery();' || bad "O5: the service start does not recover a previous instance's routes"
! has "$ctor" 'finishRecovery' || bad "O5: the constructor runs the recovery to its end (the service's start waits for it)"
has "$ops" 'QTimer::singleShot(0, context, std::move(step))' || bad "O5: the recovery's steps do not run on the service's event loop"
has "$ops" 'ops.table = avpn::tribeUnscopedRoutesNow;' || bad "O5: the owner does not read the live table"
has "$ops" 'amnezia::protocols::xray::defaultLocalAddr' || bad "O5: the owner does not know the session tunnel's gateway"
has "$ops" 'Router::routeAddList(gw, ips)' || bad "O5: the owner does not add through RouterMac"
has "$ops" 'Router::clearSavedRoutes()' || bad "O5: the owner does not clear through RouterMac"
has "$ops" 'Router::routeDeleteList(r.gatewayText(), { r.cidr() })' || bad "O5: the recovery does not delete through RouterMac"
has "$ops" 'ops.recordRead = avpn::tribeXraySessionRoutesRead;' || bad "O5: the owner does not read its record"
has "$ops" 'ops.recordWrite = avpn::tribeXraySessionRoutesWrite;' || bad "O5: the owner does not write its record"
has "$(code "$SCANH")" 'kTribeXraySessionRoutesRecord[] = "/Library/Application Support/TribeVPN/scan/xray-session-routes";' \
    || bad "O5: the session routes' record path changed"
has "$(body "$SCAN" 'QByteArray tribeXraySessionRoutesRead()')" 'readRecordAt(kTribeXraySessionRoutesRecord,' \
    || bad "O5: the record is not read from its own file"
has "$(body "$SCAN" 'bool tribeXraySessionRoutesWrite(const QByteArray &bytes)')" 'writeRecordAt(kTribeXraySessionRoutesRecord, bytes)' \
    || bad "O5: the record is not written durably to its own file"
tableNow="$(body "$SCAN" 'bool tribeUnscopedRoutesNow(QList<SessionRoute> &out)')"
has "$tableNow" 'const QByteArray dump = dumpInetRoutes();' && has "$tableNow" 'out = tribeUnscopedRoutes(dump);' \
    && has "$tableNow" 'return false;' || bad "O5: the live table is not read, or a failed read is not reported"
[ "$(code "$SCAN" | grep -cF 'kTribeXraySessionRoutesRecord')" = "2" ] || bad "O5: the session record is used outside its reader and writer"

# ---- O6 ------------------------------------------------------------------------------------------------
has "$lost" 'xrayStop();' || bad "O6: the lost-client teardown no longer ends its session through xrayStop"

# ---- O7 ------------------------------------------------------------------------------------------------
[ "$(code "$XP" | grep -cF 'iface->routeAddList(uplinkGw, ranges)')" = "2" ] \
    || bad "O7: the RU ranges are placed somewhere other than setupRouting and the pending placement"
! code "$XP" | grep -F 'routeDeleteList' > /dev/null || bad "O7: XrayProtocol removes routes itself (the service owns them)"

[ "$fail" = "0" ] && echo "check_mac_xray_routes_owner_wiring: ok"
exit "$fail"

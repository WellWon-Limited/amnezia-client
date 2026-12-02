#!/usr/bin/env bash
# Windows 5.1.113 (143), PC 30.11.2026: right after "connected" the data check failed with Qt error 99 in ~20 ms - the
# service says connected on the first handshake, but Windows routes this app's sockets into the TribeVPN adapter only a
# moment later, and the kill switch (WFP) refuses them on this machine until then; the node was written "no data".
# Checked here:
#   W1  the Windows source of UplinkMonitor::vpnDefault(): our adapter by its GUID (never by the alias), the system's
#       best route for an ordinary socket, the Preferred source address, the adapter's DNS; read again on interface,
#       address and (filtered) route notifications, the registrations cancelled with the monitor;
#   W2  the data check's first request waits for that fact the way Android's does (same wait, same bound);
#   W3  a try sent before it is "not yet" (whoamiNext's sentBeforeUsable) and the journal names the fact that held it;
#   W4  a failed check none of whose requests left while the app's path was ours is not the node's (NotRouted).
# Run by the check sweep (every check_*.sh of this directory).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
fail=0
bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
has() { printf '%s\n' "$1" | grep -F -- "$2" > /dev/null; }
body() { code "$1" | awk -v sig="$2" 'index($0, sig) == 1 { on = 1 } on { print } on && /^}$/ { exit }'; }

UM="$HERE/../UplinkMonitor.cpp"
UMH="$HERE/../UplinkMonitor.h"
FACADE="$HERE/../AvpnEngineQml.cpp"

# ---- W1 ----
um="$(code "$UM" | tr -s ' \n' ' ')"
facts="$(body "$UM" 'WinAppPathFacts readWinAppPathFacts(quint64 *luidOut)' | tr -s ' \n' ' ')"
has "$facts" 'winTunnelAdapterGuidBytes(QString::fromLatin1(kWinTunnelAdapterName))' \
    && has "$facts" 'ConvertInterfaceGuidToLuid(&guid, &luid)' \
    || bad "W1: our adapter must be named by its GUID"
printf '%s\n' "$um" | grep -qF 'ConvertInterfaceAliasToLuid' && bad "W1: the app path must not look the adapter up by its alias"
has "$facts" 'InetPtonA(AF_INET, kWinAppPathProbeV4, &dst.Ipv4.sin_addr)' \
    && has "$facts" 'GetBestRoute2(nullptr, 0, nullptr, &dst, 0, &best, &src)' \
    && has "$facts" 'f.routeIntoAdapter = best.InterfaceLuid.Value == luid.Value;' \
    && has "$facts" 'f.sourcePreferred = a.DadState == IpDadStatePreferred;' \
    && has "$facts" 'f.dnsOnAdapter = adapterHasDns(luid.Value);' \
    || bad "W1: the facts must be the system's own route decision for this app"
start="$(body "$UM" 'void UplinkMonitor::startAppPath()' | tr -s ' \n' ' ')"
has "$start" 'NotifyIpInterfaceChange(AF_INET, onAppPathInterface' \
    && has "$start" 'NotifyUnicastIpAddressChange(AF_INET, onAppPathAddress' \
    && has "$start" 'NotifyRouteChange2(AF_INET, onAppPathRoute' \
    || bad "W1: the fact must be read again on the system's interface, address and route changes"
has "$(body "$UM" 'VOID WINAPI onAppPathRoute(PVOID, PMIB_IPFORWARD_ROW2 row, MIB_NOTIFICATION_TYPE)' | tr -s ' \n' ' ')" \
    'winRouteChangeMatters(row->DestinationPrefix.PrefixLength, row->InterfaceLuid.Value' \
    || bad "W1: the ~8.6k exclusion routes of a connect must not each post a reading"
has "$(body "$UM" 'UplinkMonitor::~UplinkMonitor()' | tr -s ' \n' ' ')" 'CancelMibChangeNotify2(static_cast<HANDLE>(h));' \
    || bad "W1: the registrations must be cancelled with the monitor"
has "$(body "$UM" 'int UplinkMonitor::refreshVpnDefault()' | tr -s ' \n' ' ')" 'emit vpnDefaultChanged(m_vpnDefault == 1);' \
    || bad "W1: a change must be told"
has "$(body "$UM" 'void UplinkMonitor::start()' | tr -s ' \n' ' ')" 'startAppPath();' || bad "W1: the source must start with the monitor"
has "$(code "$UMH" | tr -s ' \n' ' ')" 'int refreshVpnDefault() { return m_vpnDefault; }' \
    || bad "W1: off Windows refreshVpnDefault must be the last report, unchanged"

# ---- W2 ----
sw="$(body "$FACADE" 'void AvpnEngineQml::startWhoamiVerification()' | tr -s ' \n' ' ')"
has "$sw" '#if defined(Q_OS_ANDROID) || defined(Q_OS_WIN)' \
    && has "$sw" 'uplink->refreshVpnDefault();' \
    && has "$sw" 'if ((uplink->vpnDefault() == 0 || uplink->vpnDefault() == -1) && waitMs > 0) {' \
    && has "$sw" 'QTimer::singleShot(waitMs, hold, [go]() { go("bound"); });' \
    || bad "W2: on Windows the first request must wait for the app path, on the Android bound"

# ---- W3 ----
wa="$(body "$FACADE" 'void AvpnEngineQml::whoamiAttempt(int epoch)' | tr -s ' \n' ' ')"
has "$wa" '#elif defined(Q_OS_WIN)' \
    && has "$wa" 'const int vd = uplink->refreshVpnDefault(); sentBeforeUsable = vd == 0 || vd == -1;' \
    && has "$wa" 'usable=%2").arg(t0).arg(sentBeforeUsable ? 0 : 1) + pathNote;' \
    || bad "W3: a try sent before the app path was ours must be 'not yet', and the journal must name why"

# ---- W4 ----
has "$(body "$FACADE" 'void AvpnEngineQml::startDataPathVerification()' | tr -s ' \n' ' ')" 'm_verifyAppPath = -1;' \
    || bad "W4: every check starts unjudged"
has "$sw" 'm_verifyAppPath = uplink->vpnDefault() == 1 ? 1 : 0;' || bad "W4: the whoami check on Windows is judged"
has "$wa" 'if (vd == 1 && m_verifyAppPath == 0) m_verifyAppPath = 1;' || bad "W4: a try on the app path counts"
has "$(body "$FACADE" 'void AvpnEngineQml::verifyAttempt(int epoch)' | tr -s ' \n' ' ')" \
    'if (m_verifyAppPath == 0 && avpn::UplinkMonitor::instance()->refreshVpnDefault() == 1) m_verifyAppPath = 1;' \
    || bad "W4: the tiebreak on the app path counts"
has "$(body "$FACADE" 'void AvpnEngineQml::finishVerify(int epoch, bool ok, const QString &failReason)' | tr -s ' \n' ' ')" \
    '/*appPathEntered=*/m_verifyAppPath != 0);' \
    || bad "W4: the attribution gate must hear whether a request reached our adapter"

[ "$fail" -eq 0 ] && echo "windows check usable wiring: OK"
exit "$fail"

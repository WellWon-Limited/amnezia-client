#!/bin/bash
# AVPN (release 159, H-16): with the VPN on, an IPv6 connect() on macOS must fail honestly. A pf block alone returns a
# positive number with errno 0, and a Go program takes the dead socket for a connected one (owner's Mac 25-31.12.2026:
# 277 broken runs of one program). Each line below fails if its call site is reverted.
#   V1  the AmneziaWG session's two IPv6 halves are placed with RTF_REJECT;
#   V2  the Xray session's: RouterMac places both halves on the session's own tun with -reject and removes them at its end;
#   V3  Router sends both calls to RouterMac on macOS (upstream: "return true;// todo fixme");
#   V4  the Xray session asks for it after its tun exists, and ends it in the stop and in the lost-client teardown;
#   V6  a session whose server has an IPv6 address keeps the pf block alone (the refusal would stop the service's own dial);
#   V5  ::/0 stays captured: without it the real IPv6 address would leave past the VPN (CONNECT-INVARIANTS section 24).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../../.." && pwd)"
fail=0; bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
body() { code "$1" | awk -v sig="$2" 'index($0, sig) == 1 { on = 1 } on { print } on && /^}/ { exit }'; }
has() { printf '%s\n' "$1" | grep -F -- "$2" > /dev/null; }
at() { printf '%s\n' "$1" | grep -nF -- "$2" | head -1 | cut -d: -f1 | sed 's/^$/0/'; }
wg="$(body "$ROOT/client/platforms/macos/daemon/wireguardutilsmacos.cpp" 'bool WireguardUtilsMacos::updateRoutePrefix(')"
has "$wg" 'insertRoute(IPAddress("::/1"), RTF_REJECT)' && has "$wg" 'insertRoute(IPAddress("8000::/1"), RTF_REJECT)' || bad "V1: the AmneziaWG IPv6 routes do not refuse"
rm="$ROOT/service/server/router_mac.cpp"
r="$(body "$rm" 'static bool avpnIpv6Refusal(')"
has "$r" '{ "::/1", "8000::/1" }' && has "$r" '"-interface", tun, "-reject"' || bad "V2: the Xray refusal is not both halves on the tun"
has "$(body "$rm" 'bool RouterMac::createTun(')" 'm_sessionTun = dev;' || bad "V2: the session's tun is not remembered"
has "$(body "$rm" 'bool RouterMac::StopRoutingIpv6(')" 'avpnIpv6Refusal("add", m_sessionTun)' || bad "V2: the refusal is not placed"
has "$(body "$rm" 'bool RouterMac::StopRoutingIpv6(')" '"inet6", "fd58:baa6:dead::1"' || bad "V2: the tun gets no IPv6 address, the kernel refuses its routes"
has "$(body "$rm" 'static bool avpnRunQuiet(')" 'contains("writing to routing socket")' || bad "V2: route's exit code alone is believed"
has "$(body "$rm" 'bool RouterMac::StartRoutingIpv6(')" 'avpnIpv6Refusal("delete", m_sessionTun)' || bad "V2: the refusal is not removed"
has "$(body "$ROOT/service/server/router.cpp" 'bool Router::StopRoutingIpv6(')" 'RouterMac::Instance().StopRoutingIpv6()' || bad "V3: stop does not reach RouterMac"
has "$(body "$ROOT/service/server/router.cpp" 'bool Router::StartRoutingIpv6(')" 'RouterMac::Instance().StartRoutingIpv6()' || bad "V3: start does not reach RouterMac"
xp="$(body "$ROOT/client/core/protocols/xrayProtocol.cpp" 'ErrorCode XrayProtocol::setupRouting(')"
t=$(at "$xp" 'iface->createTun(tunName'); s=$(at "$xp" 'iface->StopRoutingIpv6()')
[ "${t:-0}" -gt 0 ] && [ "${s:-0}" -gt "${t:-0}" ] || bad "V4: the refusal is asked for before the tun exists"
code "$ROOT/client/core/protocols/xrayProtocol.cpp" | grep -F 'iface->StartRoutingIpv6()' > /dev/null || bad "V4: the stop leaves the refusal"
has "$(body "$ROOT/ipc/ipcserver.cpp" 'void IpcServer::onProcessControllerLost(')" 'StartRoutingIpv6();' || bad "V4: a lost client leaves the refusal"
has "$(body "$ROOT/ipc/ipcserver.cpp" 'bool IpcServer::xrayStart(')" 'setSessionDialsIpv6(avpn::xrayDialsIpv6Address(cfg));' || bad "V6: the session's server is not looked at"
has "$(body "$rm" 'bool RouterMac::StopRoutingIpv6(')" 'if (m_dialsIpv6) {' || bad "V6: a server with an IPv6 address becomes unreachable for the service"
code "$ROOT/client/mozilla/localsocketcontroller.cpp" | grep -F 'range_ipv6.insert("address", "::");' > /dev/null || bad "V5: ::/0 is not captured"
[ "$fail" = 0 ] && echo "check_mac_ipv6_refused_wiring: OK"
exit "$fail"

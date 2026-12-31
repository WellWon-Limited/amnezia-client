#!/bin/bash
# 31.12.2026: what brings a live desktop session back (or closes it) without the person - wiring only; the behaviour is
# measured by the walk on clean machines (fork branch rel157/final-check, check/walk.sh and check/walk.ps1).
set -u
C="$(cd "$(dirname "$0")/../../.." && pwd)"; M="$C/platforms/macos/daemon"; FAILED=0
bad() { echo "FAIL: $1"; FAILED=1; }
code() { sed -E 's,//.*$,,' "$1"; }
body() { code "$1" | awk -v s="$2" 'index($0, s) == 1 { on = 1 } on { print } on && /^}/ { exit }'; }
has() { printf '%s\n' "$1" | grep -qF -- "$2" || bad "$3"; }
no() { ! printf '%s\n' "$1" | grep -qF -- "$2" || bad "$3"; }

# the route monitor: hears "the default route is back", and a flap does not take the server's own route away
R="$M/macosroutemonitor.cpp"
no  "$(body "$R" 'void MacosRouteMonitor::handleRtmDelete')" 'rtmSendRoute' "a lost default route must not delete the exclusion routes"
has "$(body "$R" 'MacosRouteMonitor::MacosRouteMonitor')" 'setOwnEcho(false);' "the monitor reads the echo of its own writes: it overflows its buffer and misses the network's return"
has "$(body "$R" 'bool MacosRouteMonitor::rtmFetchRoutes')" 'setOwnEcho(true);' "the answer to RTM_GET is an echo: without it the default route is never known"
U="$(body "$R" 'void MacosRouteMonitor::handleRtmUpdate')"
has "$U" 'crbegin()' "the server's own route is moved first"; has "$U" 'rtmSendRoute(RTM_ADD, *prefix' "a route the kernel dropped is added again"
has "$U" 'emit uplinkChanged();' "the session is not told of a new uplink"

# the AmneziaWG session: a new flow begins with a handshake; a dead process ends the session, whoever ends it
W="$M/wireguardutilsmacos.cpp"
has "$(body "$W" 'bool WireguardUtilsMacos::rebindEndpointSocket')" 'set=1\nreplace_peers=true\nlisten_port=0\n' "a new flow must begin with a handshake: the old peer goes before the socket opens"
D="$(body "$W" 'bool WireguardUtilsMacos::deleteInterface')"
no "$D" 'return false;' "deleteInterface gives up on a dead process and leaves the kill switch behind"
has "$D" 'disableKillSwitch();' "deleteInterface must end the kill switch session"
has "$(code "$M/macosdaemon.cpp")" '&WireguardUtilsMacos::backendFailure' "nobody hears that amneziawg-go died"
has "$(code "$C/../service/server/localserver.cpp")" 'avpn::tribeDaemonNetworkMoved();' "the service does not tell its session that the network moved"

# Xray on macOS: the resolvers come after their way into the tunnel; Windows: the tunnel's adapter is asked first
X="$(code "$C/core/protocols/xrayProtocol.cpp" | awk '/^ErrorCode XrayProtocol::setupRouting/ { on = 1 } on { print } on && /^}/ { exit }')"
MACDNS="$(printf '%s\n' "$X" | grep -n 'setResolvers()' | tail -1 | cut -d: -f1)"; V6="$(printf '%s\n' "$X" | grep -n 'StopRoutingIpv6()' | head -1 | cut -d: -f1)"
[ "${MACDNS:-0}" -gt "${V6:-999999}" ] || bad "macOS Xray: the resolvers must be set after the routes and the IPv6 refusal"
[ "$(printf '%s\n' "$X" | grep -c 'dns = setResolvers()')" = 2 ] || bad "the resolvers are set once per platform"
has "$(body "$C/platforms/windows/daemon/dnsutilswindows.cpp" 'bool DnsUtilsWindows::updateResolvers(')" 'preferInterface();' "Windows: a network card with the tunnel's metric is asked for every name beside it (8-12 s)"
[ "$FAILED" = 0 ] && echo "check_session_recovery_wiring: OK"; exit "$FAILED"

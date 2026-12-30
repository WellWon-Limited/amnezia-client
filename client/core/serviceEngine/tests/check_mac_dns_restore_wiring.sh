#!/bin/bash
# AVPN (release 157, Mac mini 30.12: VPN off, every service still had the session's resolvers). The rule itself is
# tested in mac_dns_restore_check.cpp; each line below fails if its call site is reverted.
#   D1  restoreResolvers touches only our own entry, asks the rule and gives back what macOS has on record;
#   D2  the service start gives leftovers back before the daemon exists (no session can own an entry yet);
#   D3  on macOS the app flushes the name cache after the session's routes are gone, as the service's teardown does.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../../.." && pwd)"
fail=0; bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
at() { printf '%s\n' "$1" | grep -nF -- "$2" | head -1 | cut -d: -f1 | sed 's/^$/0/'; }
dns="$(code "$ROOT/client/platforms/macos/daemon/dnsutilsmacos.cpp" | awk '/^bool DnsUtilsMacos::restoreResolvers\(\)/{on=1} on{print} on&&/^}$/{exit}')"
printf '%s\n' "$dns" | grep -F 'avpn::macDnsGiveBack(' > /dev/null || bad "D1: the rule is not asked"
printf '%s\n' "$dns" | grep -F 'if (!dnsInStore(m_scStore, path).marked)' > /dev/null || bad "D1: an entry that is not ours is replaced"
grep -F 'CFDictionarySetValue(dnsConfig, sessionMark(), kCFBooleanTrue);' "$ROOT/client/platforms/macos/daemon/dnsutilsmacos.cpp" > /dev/null || bad "D1: a session's entry carries no mark"
printf '%s\n' "$dns" | grep -F 'giveBackRecorded(m_scStore, path, recorded);' > /dev/null || bad "D1: the recorded DNS is not given back"
srv="$(code "$ROOT/service/server/localserver.cpp")"
l=$(at "$srv" 'DnsUtilsMacos::clearLeftovers();'); i=$(at "$srv" 'if (!server.initialize())')
[ "${l:-0}" -gt 0 ] && [ "${i:-0}" -gt "${l:-0}" ] || bad "D2: leftovers are not given back before the daemon starts"
off="$(code "$ROOT/client/vpnConnection.cpp" | awk '/case Vpn::ConnectionState::Error: \{/{on=1} on{print} on&&/\} break;/{exit}')"
r=$(at "$off" 'iface->clearSavedRoutes()'); m=$(at "$off" '#ifdef Q_OS_MACOS'); f=$(printf '%s\n' "$off" | grep -nF 'flushNames();' | tail -1 | cut -d: -f1)
[ "${r:-0}" -gt 0 ] && [ "${m:-0}" -gt "${r:-0}" ] && [ "${f:-0}" -gt "${m:-0}" ] || bad "D3: on macOS the flush must follow the routes"
[ "$fail" = 0 ] && echo "check_mac_dns_restore_wiring: OK"
exit "$fail"

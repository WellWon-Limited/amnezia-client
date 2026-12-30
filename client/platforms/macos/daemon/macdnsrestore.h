#ifndef AVPN_MACDNSRESTORE_H
#define AVPN_MACDNSRESTORE_H

// AVPN (release 157): which DNS a macOS network service gets back when a tunnel ends. Pure (QtCore only):
// client/core/serviceEngine/tests/mac_dns_restore_check.cpp (build_mac_dns_restore.sh).
//
// Found on the office Mac mini, 30.12.2026: Tribe VPN off, and every network service of the Mac (Wi-Fi, Ethernet, other
// VPN apps) still had 1.1.1.1 / 1.0.0.1. DnsUtilsMacos (upstream) remembers "what was there before" in its own memory,
// read from the dynamic store when a session sets its resolvers. Once that read finds the resolvers of a session that
// was never restored (the service was replaced or killed under a running tunnel), ours become "the previous ones" and
// every later stop restores ours, until the Mac restarts. Local names stop resolving, and the system resolver keeps one
// encrypted connection to 1.1.1.1 across tunnels: names hang for 10-18 s after a stop or a server change.
//
// The rule: the person's DNS is what macOS itself has on record (SCPreferences, NetworkServices/<uuid>/DNS; configd
// copies it to the store). Memory is used only for a value that is neither ours nor on record (another program's).

#include <QString>
#include <QStringList>

namespace avpn {

struct MacServiceDns
{
    QString domain;
    QStringList search;
    QStringList servers;
    QStringList sortlist;

    bool isEmpty() const { return domain.isEmpty() && search.isEmpty() && servers.isEmpty() && sortlist.isEmpty(); }
    bool operator==(const MacServiceDns &o) const
    {
        return domain == o.domain && search == o.search && servers == o.servers && sortlist == o.sortlist;
    }
};

// The domain DnsUtilsMacos::updateResolvers (upstream) writes with a session's resolvers. System Settings and
// networksetup never write a DomainName into a service's DNS (a DHCP server's one lives in State:, not here).
inline constexpr char kSessionDnsDomain[] = "lan";

// A DNS entry that a session of ours wrote: its domain, servers, nothing else.
inline bool isSessionDns(const MacServiceDns &d)
{
    return d.domain == QLatin1String(kSessionDnsDomain) && !d.servers.isEmpty() && d.search.isEmpty() && d.sortlist.isEmpty();
}

enum class MacDnsGiveBack { Recorded, Remembered };

// `remembered`: what the store held when the session began. `recorded`: what macOS has on record for the service
// (empty: nothing set by hand - the entry is removed and DHCP's resolvers are in force again).
inline MacDnsGiveBack macDnsGiveBack(const MacServiceDns &remembered, const MacServiceDns &recorded)
{
    if (remembered.isEmpty() || isSessionDns(remembered) || remembered == recorded)
        return MacDnsGiveBack::Recorded;
    return MacDnsGiveBack::Remembered;
}

// At the service start no tunnel of ours runs yet: a session's entry that is still in the store is a leftover.
inline bool isLeftoverSessionDns(const MacServiceDns &inStore, const MacServiceDns &recorded)
{
    return isSessionDns(inStore) && !(inStore == recorded);
}

} // namespace avpn

#endif // AVPN_MACDNSRESTORE_H

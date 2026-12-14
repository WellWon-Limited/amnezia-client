#pragma once
// AVPN (F8 + Windows scanner audit 12.12.2026): the subnet part of the path engine's local network key on Windows
// ("eth:<hash>" / "wifi:<hash>", path/NetworkKey.h localNetworkKey; the gateway part is macOS-only, so on Windows the
// subnet IS the key).
//
// Before (AvpnEngineQml physicalSubnet): the FIRST up interface with an IPv4 address whose NAME was not virtual. On
// Windows QNetworkInterface::name() is the LUID name ("ethernet_32769"), never "utun"/"tun", so our own Wintun adapter
// (TribeVPN, a /32 address) and the tun2socks adapter of an Xray / provider leg ("tun2") passed the filter. Each leg
// that brought an adapter up or down moved the key: a new generation, the attempt owner restarted the walk on the "new
// network" and took the same first path again. Prod, Windows 5.1.118.148, 09-12.12: 474 of 501 provider session leases
// of one device replaced on the same profile within 2 s, all with 0 bytes; its crash journal of 11.12 17:05:
// eth:6033.. -> eth:459f.. -> eth:6033.. -> eth:459f.. -> eth:6033.. (provider legs 1-5, the same node each time)
// -> eth:c1d5.. (the AmneziaWG leg) -> eth:6033...
//
// Windows rule (server switch network_identity_windows), by interface type and hardware, not by the LUID name:
//  - never: Qt type Virtual or Loopback (Wintun is IF_TYPE_PROP_VIRTUAL), a TAP-Windows adapter (MAC 00:FF:..), our
//    adapters by their alias (TribeVPN, the tun2socks alias "tun2", the names the macOS filter knows), point-to-point
//    addresses (/31, /32: a tunnel's own address), link-local 169.254/16;
//  - last: virtual-machine host adapters typed Ethernet - Hyper-V vEthernet (MAC 00:15:5D or alias "vEthernet"),
//    VMware, VirtualBox, Parallels - used only when nothing else carries an address (a Hyper-V external switch is the
//    PC's real uplink);
//  - first: an interface of the network kind (Wi-Fi for "wifi", Ethernet for "ethernet"), then any other physical one.
// Our tunnels coming up or going down never change it. The caller logs which adapter named the key.
// Switch off and every other platform: the rule before, unchanged.
// [header-only, QtCore; tests: client/core/serviceEngine/tests/windows_recovery_check.cpp]
#include <QHostAddress>
#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>

namespace avpn {

inline constexpr const char *kNetworkIdentityWindowsFlag = "network_identity_windows";

enum class SubnetIfaceType { Other, Wifi, Ethernet, Virtual, Loopback };

struct SubnetIface {
    QString name;      // QNetworkInterface::name()
    QString alias;     // QNetworkInterface::humanReadableName()
    SubnetIfaceType type = SubnetIfaceType::Other;
    bool upRunning = false;
    bool loopbackFlag = false;
    QString hwAddr;    // QNetworkInterface::hardwareAddress() ("AA:BB:CC:DD:EE:FF"; "" for Wintun)
    QList<QPair<quint32, int>> ipv4; // address (host order), prefix length
};

inline QString hwPrefix(const QString &hw) { return hw.trimmed().toUpper().left(8); }

// A VPN tunnel adapter by its hardware address: TAP-Windows (OpenVPN and others) uses 00:FF:xx.
inline bool subnetHwTunnel(const QString &hw) { return hw.trimmed().toUpper().startsWith(QLatin1String("00:FF:")); }

// A virtual-machine host adapter (typed Ethernet by Windows): kept only as the last resort.
inline bool subnetVmHost(const SubnetIface &i)
{
    static const QStringList ouis{QStringLiteral("00:15:5D"), // Hyper-V
                                  QStringLiteral("00:50:56"), QStringLiteral("00:0C:29"), QStringLiteral("00:05:69"),
                                  QStringLiteral("00:1C:14"), // VMware
                                  QStringLiteral("0A:00:27"), QStringLiteral("08:00:27"), // VirtualBox
                                  QStringLiteral("00:1C:42")}; // Parallels
    return ouis.contains(hwPrefix(i.hwAddr)) || i.alias.trimmed().toLower().startsWith(QLatin1String("vethernet"));
}

inline QString subnetText(quint32 ip, int prefix)
{
    const quint32 mask = prefix >= 32 ? 0xffffffffu : ~(0xffffffffu >> prefix);
    return QHostAddress(ip & mask).toString() + QLatin1Char('/') + QString::number(prefix);
}

// Our own adapters and the name prefixes the macOS name filter knows, matched against the alias (Windows).
inline bool subnetAliasOurs(const QString &alias)
{
    const QString a = alias.trimmed().toLower();
    if (a.isEmpty())
        return false;
    static const QStringList exact{QStringLiteral("tribevpn"), QStringLiteral("amneziavpn"), QStringLiteral("tun2")};
    static const QStringList prefixes{QStringLiteral("wintun"), QStringLiteral("utun"), QStringLiteral("tun"),
                                      QStringLiteral("tap"), QStringLiteral("wg"), QStringLiteral("amneziawg")};
    if (exact.contains(a))
        return true;
    for (const QString &p : prefixes)
        if (a.startsWith(p))
            return true;
    return false;
}

// legacyNameVirtual: the name filter of the rule before (physicalIfaceNameVirtual), passed in so this header stays free
// of DebugSnapshot.h.
// chosen (optional): the index in ifaces of the interface that named the subnet (-1: none) - for the caller's log.
template <typename NameVirtual>
QString pickPhysicalSubnet(const QList<SubnetIface> &ifaces, const QString &kind, bool windowsRule,
                           NameVirtual legacyNameVirtual, int *chosen = nullptr)
{
    if (chosen)
        *chosen = -1;
    if (kind != QLatin1String("wifi") && kind != QLatin1String("ethernet"))
        return QString();
    if (!windowsRule) {
        for (int k = 0; k < ifaces.size(); ++k) {
            const SubnetIface &i = ifaces.at(k);
            if (!i.upRunning || i.loopbackFlag || legacyNameVirtual(i.name))
                continue;
            for (const auto &e : i.ipv4)
                if (e.second > 0) {
                    if (chosen)
                        *chosen = k;
                    return subnetText(e.first, e.second);
                }
        }
        return QString();
    }
    const SubnetIfaceType want = kind == QLatin1String("wifi") ? SubnetIfaceType::Wifi : SubnetIfaceType::Ethernet;
    int bestTier = 3, bestIdx = -1;
    QString best;
    for (int k = 0; k < ifaces.size(); ++k) {
        const SubnetIface &i = ifaces.at(k);
        if (!i.upRunning || i.loopbackFlag || i.type == SubnetIfaceType::Virtual || i.type == SubnetIfaceType::Loopback
            || legacyNameVirtual(i.name) || subnetAliasOurs(i.alias) || subnetHwTunnel(i.hwAddr))
            continue;
        for (const auto &e : i.ipv4) {
            if (e.second <= 0 || e.second >= 31)
                continue; // point-to-point: a tunnel's own address, not a network
            if ((e.first & 0xffff0000u) == 0xa9fe0000u)
                continue; // 169.254/16: no DHCP lease, not a network identity
            const int tier = subnetVmHost(i) ? 2 : i.type == want ? 0 : 1;
            if (tier < bestTier) {
                bestTier = tier;
                bestIdx = k;
                best = subnetText(e.first, e.second);
            }
            break;
        }
    }
    if (chosen)
        *chosen = bestIdx;
    return best;
}

} // namespace avpn

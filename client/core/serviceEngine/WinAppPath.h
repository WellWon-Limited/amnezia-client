#pragma once
// AVPN (Windows 5.1.113 (143), PC 30.11.2026): is this app's traffic entering our VPN adapter yet - the Windows
// source of UplinkMonitor::vpnDefault() (the same fact Android reports as "the app's default network is the VPN").
//
// Before (ring of 143, 28.11 cold start and 30.11 re-up): the service says connected on the first handshake (the
// handshake is the tunnel service's own socket, which the kill switch always lets out), the data check sent its
// first whoami ~13 ms later, and for the next ~1-3 s every request of the app was refused on this machine (Qt 99
// in ~20 ms, 0 bytes; DNS lookups hung): Windows did not yet route the app's sockets into the TribeVPN adapter
// with a usable source address, and the kill switch (WFP) permits the app's traffic only on that adapter. The
// check ran out and the node was written as "no data".
//
// The decision asks the system what it would do with an ordinary socket of this app: the best route to a public
// address (kWinAppPathProbeV4 - the API edges are carved out of every bypass, so they follow the default route
// like it) goes out OUR adapter, the source address Windows picks is that adapter's and no longer tentative, the
// adapter is up and carries the tunnel's DNS. Our adapter is named by its GUID, not by the alias "TribeVPN":
// tunnel.dll (amneziawg-windows main.go) runs with UseFixedGUIDInsteadOfDeterministic = true, so the adapter's
// GUID is the first 16 bytes of BLAKE2s-256(label || le32(len(name)) || name) (deterministicguid.go) - the same
// on every start. Pure: the facts are gathered by UplinkMonitor.cpp (Windows only).

#include <QByteArray>
#include <QCryptographicHash>
#include <QString>
#include <QtGlobal>

namespace avpn {

// The adapter name tunnel.dll is started with (WireguardUtilsWindows::s_interfaceName) and the label of
// amneziawg-windows deterministicguid.go (fixedGUIDLabel).
inline constexpr char kWinTunnelAdapterName[] = "TribeVPN";
inline constexpr char kWinFixedGuidLabel[] = "Fixed WireGuard Windows GUID v1 jason@zx2c4.com";
// A public IPv4 address no bypass list covers; the question is "where does this app's default route go".
inline constexpr char kWinAppPathProbeV4[] = "1.1.1.1";

// The 16 bytes of the adapter's GUID in memory order (a Windows GUID struct on a little-endian machine is these
// bytes as they are - what Go's (*windows.GUID)(unsafe.Pointer(&sum[0])) reads). Empty for an empty name.
inline QByteArray winTunnelAdapterGuidBytes(const QString &name)
{
    const QByteArray n = name.normalized(QString::NormalizationForm_C).toUtf8();
    if (n.isEmpty())
        return QByteArray();
    QByteArray in(kWinFixedGuidLabel);
    const quint32 len = quint32(n.size());
    for (int i = 0; i < 4; ++i)
        in.append(char((len >> (8 * i)) & 0xff));
    in.append(n);
    return QCryptographicHash::hash(in, QCryptographicHash::Blake2s_256).left(16);
}

// The same GUID as Windows prints it ({7AA8797B-...}), for the journal and for checking it on a PC
// (Get-NetAdapter -Name TribeVPN | fl InterfaceGuid).
inline QString winGuidText(const QByteArray &b)
{
    if (b.size() != 16)
        return QString();
    const auto le = [&b](int at, int bytes) {
        quint32 v = 0;
        for (int i = bytes - 1; i >= 0; --i)
            v = (v << 8) | quint8(b.at(at + i));
        return v;
    };
    return QStringLiteral("{%1-%2-%3-%4-%5}")
        .arg(le(0, 4), 8, 16, QLatin1Char('0'))
        .arg(le(4, 2), 4, 16, QLatin1Char('0'))
        .arg(le(6, 2), 4, 16, QLatin1Char('0'))
        .arg(QString::fromLatin1(b.mid(8, 2).toHex()))
        .arg(QString::fromLatin1(b.mid(10, 6).toHex()))
        .toUpper();
}

// What the system said, read in this order (each needs the one before it).
struct WinAppPathFacts {
    bool adapterFound = false;     // an interface with our GUID exists
    bool adapterUp = false;        // it is operationally up and its media is connected
    bool routeFound = false;       // the system answered "best route" for the probe address
    bool routeIntoAdapter = false; // ... and that route goes out our adapter
    bool sourcePreferred = false;  // the source address it picked is our adapter's and Preferred (not tentative)
    bool dnsOnAdapter = false;     // our adapter carries DNS servers (the daemon sets the tunnel's DNS on it)
};

enum class WinAppPath { NoAdapter, AdapterDown, NoRoute, RouteElsewhere, AddressNotReady, NoDns, Usable };

inline const char *winAppPathName(WinAppPath p)
{
    switch (p) {
    case WinAppPath::NoAdapter: return "no_adapter";
    case WinAppPath::AdapterDown: return "adapter_down";
    case WinAppPath::NoRoute: return "no_route";
    case WinAppPath::RouteElsewhere: return "route_elsewhere";
    case WinAppPath::AddressNotReady: return "address_not_ready";
    case WinAppPath::NoDns: return "no_dns";
    case WinAppPath::Usable: return "usable";
    }
    return "";
}

// Usable only when every fact holds; otherwise the first fact that does not (the journal names it).
inline WinAppPath decideWinAppPath(const WinAppPathFacts &f)
{
    if (!f.adapterFound)
        return WinAppPath::NoAdapter;
    if (!f.adapterUp)
        return WinAppPath::AdapterDown;
    if (!f.routeFound)
        return WinAppPath::NoRoute;
    if (!f.routeIntoAdapter)
        return WinAppPath::RouteElsewhere;
    if (!f.sourcePreferred)
        return WinAppPath::AddressNotReady;
    if (!f.dnsOnAdapter)
        return WinAppPath::NoDns;
    return WinAppPath::Usable;
}

// UplinkMonitor::vpnDefault() encoding: 1 = the app's traffic enters our adapter, 0 = it does not.
inline int winVpnDefault(WinAppPath p)
{
    return p == WinAppPath::Usable ? 1 : 0;
}

// A route change worth a new reading: a default route (ours or the physical one) or any route on our adapter.
// The ~8.6k exclusion routes seeded after a connect (CONNECT-INVARIANTS §15) are host/prefix routes on the physical
// interface - skipped here, on the notification thread, before anything is posted. ourLuid 0 = not known yet.
inline bool winRouteChangeMatters(quint8 prefixLength, quint64 routeLuid, quint64 ourLuid)
{
    return prefixLength == 0 || (ourLuid != 0 && routeLuid == ourLuid);
}

} // namespace avpn

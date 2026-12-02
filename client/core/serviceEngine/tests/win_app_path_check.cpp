// Windows (5.1.113 (143), PC 30.11.2026): the pure half of the Windows "app path" fact (WinAppPath.h) - the adapter's
// GUID, the decision over the system's facts, its vpnDefault encoding and the route-notification filter - and the
// attribution rule it feeds (DebugSnapshot.h checkFailureBlame NotRouted). QtCore only; runs on the Mac.
#include "WinAppPath.h"
#include "DebugSnapshot.h"

#include <cstdio>

static int g_fail = 0;
#define CHECK(c)                                                                \
    do {                                                                        \
        if (!(c)) {                                                             \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c);            \
            ++g_fail;                                                           \
        }                                                                       \
    } while (0)

using avpn::WinAppPath;
using avpn::WinAppPathFacts;

static WinAppPathFacts all()
{
    WinAppPathFacts f;
    f.adapterFound = f.adapterUp = f.routeFound = f.routeIntoAdapter = f.sourcePreferred = f.dnsOnAdapter = true;
    return f;
}

static void adapterGuid()
{
    // amneziawg-windows v3.1.20260814 deterministicguid.go with UseFixedGUIDInsteadOfDeterministic = true (main.go):
    // BLAKE2s-256("Fixed WireGuard Windows GUID v1 jason@zx2c4.com" || le32(8) || "TribeVPN"), first 16 bytes -
    // computed independently with Python hashlib.blake2s on 02.12.2026.
    const QByteArray b = avpn::winTunnelAdapterGuidBytes(QString::fromLatin1(avpn::kWinTunnelAdapterName));
    CHECK(b.toHex() == QByteArray("7b79a87a586b09538174990dd5e3cd50"));
    CHECK(avpn::winGuidText(b) == QStringLiteral("{7AA8797B-6B58-5309-8174-990DD5E3CD50}"));
    // another name is another adapter (the official Amnezia app's "AmneziaVPN" never matches ours)
    CHECK(avpn::winTunnelAdapterGuidBytes(QStringLiteral("AmneziaVPN")) != b);
    CHECK(avpn::winTunnelAdapterGuidBytes(QString()).isEmpty());
    CHECK(avpn::winGuidText(QByteArray(15, 'x')).isEmpty());
}

static void decision()
{
    CHECK(avpn::decideWinAppPath(all()) == WinAppPath::Usable);
    CHECK(avpn::decideWinAppPath(WinAppPathFacts{}) == WinAppPath::NoAdapter); // no tunnel at all
    WinAppPathFacts f = all();
    f.adapterUp = false;
    CHECK(avpn::decideWinAppPath(f) == WinAppPath::AdapterDown);
    f = all();
    f.routeFound = false;
    f.routeIntoAdapter = false;
    CHECK(avpn::decideWinAppPath(f) == WinAppPath::NoRoute);
    // 143 field case, cause 1: the best route for the app is still the Wi-Fi one - the kill switch refuses it
    f = all();
    f.routeIntoAdapter = false;
    f.sourcePreferred = false;
    CHECK(avpn::decideWinAppPath(f) == WinAppPath::RouteElsewhere);
    // the route is ours, but its source address is still tentative / not there
    f = all();
    f.sourcePreferred = false;
    CHECK(avpn::decideWinAppPath(f) == WinAppPath::AddressNotReady);
    f = all();
    f.dnsOnAdapter = false;
    CHECK(avpn::decideWinAppPath(f) == WinAppPath::NoDns);
    // the first fact that does not hold is the one named, whatever comes after it
    f = WinAppPathFacts{};
    f.adapterFound = true;
    f.dnsOnAdapter = true;
    CHECK(avpn::decideWinAppPath(f) == WinAppPath::AdapterDown);

    CHECK(avpn::winVpnDefault(WinAppPath::Usable) == 1);
    for (WinAppPath p : {WinAppPath::NoAdapter, WinAppPath::AdapterDown, WinAppPath::NoRoute, WinAppPath::RouteElsewhere,
                         WinAppPath::AddressNotReady, WinAppPath::NoDns})
        CHECK(avpn::winVpnDefault(p) == 0);
    CHECK(QByteArray(avpn::winAppPathName(WinAppPath::RouteElsewhere)) == "route_elsewhere");
    CHECK(QByteArray(avpn::winAppPathName(WinAppPath::AddressNotReady)) == "address_not_ready");
    CHECK(QByteArray(avpn::winAppPathName(WinAppPath::Usable)) == "usable");
}

static void routeFilter()
{
    const quint64 ours = 0x0035000000001234ull;
    const quint64 wifi = 0x0047000000000007ull;
    CHECK(avpn::winRouteChangeMatters(0, wifi, ours));    // the physical default route
    CHECK(avpn::winRouteChangeMatters(0, ours, ours));    // our default route
    CHECK(avpn::winRouteChangeMatters(24, ours, ours));   // a route on our adapter (captured route)
    CHECK(!avpn::winRouteChangeMatters(24, wifi, ours));  // an exclusion route of the RU split: ~8.6k of them
    CHECK(!avpn::winRouteChangeMatters(32, wifi, ours));
    CHECK(!avpn::winRouteChangeMatters(24, wifi, 0));     // our adapter not known yet: only default routes
    CHECK(avpn::winRouteChangeMatters(0, wifi, 0));
    CHECK(!avpn::winRouteChangeMatters(24, 0, 0));        // "not known" is never taken as "ours"
}

static void blame()
{
    using avpn::CheckBlame;
    // 143 field case (30.11 15:09): every request of the check refused before it reached the tunnel -> not the node
    CHECK(avpn::checkFailureBlame(true, 4100, 4000, true, 0, true, /*appPathEntered=*/false) == CheckBlame::NotRouted);
    // one request reached the tunnel and no data came: the path's own outcome, as before
    CHECK(avpn::checkFailureBlame(true, 4100, 4000, true, 0, true, true) == CheckBlame::Path);
    // the default (every platform without the fact) is the rule as it was
    CHECK(avpn::checkFailureBlame(true, 4100, 4000, true, 0, true) == CheckBlame::Path);
    // the stronger reasons keep their order
    CHECK(avpn::checkFailureBlame(false, 4100, 4000, true, 0, true, false) == CheckBlame::NoNetwork);
    CHECK(avpn::checkFailureBlame(true, 4100, 4000, true, 0, false, false) == CheckBlame::NetworkChanged);
    CHECK(avpn::checkFailureBlame(true, 13800, 4000, true, 0, true, false) == CheckBlame::Suspended);
    CHECK(QByteArray(avpn::checkBlameName(CheckBlame::NotRouted)) == "not_routed");
}

int main()
{
    adapterGuid();
    decision();
    routeFilter();
    blame();
    if (g_fail) {
        std::printf("win_app_path_check: %d FAILED\n", g_fail);
        return 1;
    }
    std::printf("win_app_path_check: OK\n");
    return 0;
}

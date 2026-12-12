#pragma once
// Release 147 (plan rel-147/plans/ru-split-all-transports.md, CONNECT-INVARIANTS §22 item 9, §31, §33): the one
// decision "does the RU split hold for this start, and by which mechanism" - for own AmneziaWG, own Xray and provider
// (upstream) Xray alike. Before 147 a provider session forced the split off on every platform and own Xray forced it
// off on the macOS / Windows service: the user saw "Подключено", foreign sites worked, RU sites that refuse foreign
// addresses hung (diagnosis 09.12, zakupki.gov.ru).
//
// The split is in force when (RU sites on || Li Auto on) && the exit is not Russian - the predicate up() already used
// for own AmneziaWG. The ONLY mechanism is the operating system's: the RU ranges never enter the tunnel (iOS
// excludedRoutes, Android budgeted routes + the apps layer, macOS service routes on the physical gateway). The provider
// profile's own Xray routing is never edited (review round 1 of the plan: an in-core rule inside a provider profile
// meets its domain-first routing, DNS rules, bridge re-entry, geoip:private and tag names - F3/F4/F5/F7/F13).
// Release 148 (plan rel-148/plans/win-ru-split.md): Windows Xray takes the routes too - the service seeds the RU ranges
// after the tunnel is up in chunks (WFP permit, then the exclusion route), the way Windows AmneziaWG does since BUG-12
// (core/protocols/xrayWinRuSplit.h, service/server/xrayrusplit_win.cpp). Only an "other desktop" (Linux: no Xray client)
// has no route mechanism for Xray.
// Android userspace split (features.android_userspace_split, DirectSplitList.h): an OWN start on Android (Xray or
// AmneziaWG) whose list file is written takes the mechanism Core - the RU ranges go direct inside the tunnel process
// (Xray: a freedom outbound of the core; AmneziaWG: libwg-go's userspace stack) and the OS gets no route of the split
// (Android 13+ has a route budget of 0). Without the input (coreList false) every decision is the one before, byte for
// byte (P6).
// Pure, header-only; unit tests/ru_split_policy_check.cpp.

#include <QHostAddress>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

#include <utility>

namespace avpn {

enum class RuSplitPlatform { AppleNe, Android, MacService, WindowsService, OtherDesktop };
enum class RuSplitMech { Off, SystemRoutes, Core };
// Why the split is off: Switches = neither "Доступ к сайтам РФ" (with its right and route budget) nor Li Auto;
// RuExit = the exit is Russian (full tunnel through Russia reaches RU sites anyway); Platform = this platform has no
// route mechanism for this transport (Xray on an other desktop; Windows has one since 148); ApiHost = a provider session's tunnel API host is
// not known to be outside the ranges about to be installed (review round 2, F1: ruSplitApiHostsCheck).
enum class RuSplitOff { None, Switches, RuExit, Platform, ApiHost };

struct RuSplitInputs {
    bool sitesOn = false;  // BypassMaster.h bypassSitesOn: the switch, the Premium/trial right, the Android route budget
    bool liAutoOn = false; // AvpnBypass/liAutoOn
    bool ruExit = false;   // ruExitOf(node.countryCode)
    bool xray = false;     // own or provider Xray
    bool provider = false; // provider (upstream) session - same rule, only reported
    RuSplitPlatform platform = RuSplitPlatform::OtherDesktop;
    // Review round 2, F1: the session's tunnel API hosts are resolved and none of their addresses is inside the seeded
    // ranges (ruSplitApiHostsCheck == Clear). Own sessions have none: true.
    bool apiHostsClear = true;
    // Android userspace split (DirectSplitList.h directSplitCoreApplies): this own start carries the list inside the
    // tunnel (Xray: the core's rule; AmneziaWG: libwg-go's userspace split). Honoured only for an own start on Android;
    // false = the decision before.
    bool coreList = false;
};

struct RuSplitDecision {
    RuSplitMech mech = RuSplitMech::Off;
    RuSplitOff off = RuSplitOff::Switches;
    bool sitesDirect = false;  // the RU sites list goes direct (Premium "Доступ к сайтам РФ" in force)
    bool liAutoDirect = false; // the Li Auto ranges go direct
    bool on() const { return mech != RuSplitMech::Off; }
};

inline RuSplitPlatform ruSplitPlatformHere()
{
#if defined(Q_OS_IOS) || defined(MACOS_NE)
    return RuSplitPlatform::AppleNe;
#elif defined(Q_OS_ANDROID)
    return RuSplitPlatform::Android;
#elif defined(Q_OS_MACOS)
    return RuSplitPlatform::MacService;
#elif defined(Q_OS_WIN)
    return RuSplitPlatform::WindowsService;
#else
    return RuSplitPlatform::OtherDesktop;
#endif
}

// The exit is Russian only when the node says so. A provider stub carries a country only for a `country` row; a
// `whitelist` or `auto` row has none (backend display_country) - its exit is unknown and is treated as foreign: the
// split then sends RU sites direct from the device, which reaches them on an RU exit too, while treating an unknown
// foreign exit as Russian would hang every RU site that refuses foreign addresses (review round 1, F2).
inline bool ruExitOf(const QString &countryCode)
{
    return countryCode.compare(QLatin1String("RU"), Qt::CaseInsensitive) == 0;
}

inline RuSplitDecision ruSplitDecide(const RuSplitInputs &in)
{
    RuSplitDecision d;
    if (!(in.sitesOn || in.liAutoOn)) {
        d.off = RuSplitOff::Switches;
        return d;
    }
    if (in.ruExit) {
        d.off = RuSplitOff::RuExit;
        return d;
    }
    if (in.xray && in.platform == RuSplitPlatform::OtherDesktop) {
        d.off = RuSplitOff::Platform;
        return d;
    }
    if (!in.apiHostsClear) {
        d.off = RuSplitOff::ApiHost;
        return d;
    }
    d.mech = (in.coreList && !in.provider && in.platform == RuSplitPlatform::Android) ? RuSplitMech::Core
                                                                                     : RuSplitMech::SystemRoutes;
    d.off = RuSplitOff::None;
    d.sitesDirect = in.sitesOn;
    d.liAutoDirect = in.liAutoOn;
    return d;
}

inline QString ruSplitMechName(RuSplitMech m)
{
    switch (m) {
    case RuSplitMech::SystemRoutes: return QStringLiteral("routes");
    case RuSplitMech::Core: return QStringLiteral("core");
    case RuSplitMech::Off: break;
    }
    return QStringLiteral("off");
}

inline QString ruSplitOffName(RuSplitOff o)
{
    switch (o) {
    case RuSplitOff::None: return QString();
    case RuSplitOff::Switches: return QStringLiteral("switches");
    case RuSplitOff::RuExit: return QStringLiteral("ru_exit");
    case RuSplitOff::Platform: return QStringLiteral("platform");
    case RuSplitOff::ApiHost: return QStringLiteral("api_host");
    }
    return QString();
}

// Review round 2, F1: a provider session's lease renewals (macOS) and the seat's data check /v1/probe (every platform)
// are app sockets to the lease's tunnel_api_base, so they meet the OS routes. The carve of that host
// (AvpnEngineQml::carveTunnelApiHost) is asynchronous and is applied by a seed; a lease whose host differs from the
// standby pack's, or a pack whose lookup is still in flight, would reach the start with an address inside an installed
// RU range - its first probe or renewal would leave outside the tunnel. So the start checks the facts it will install:
// every host has at least one known address (Unresolved otherwise) and no address lies inside any range of the seed
// (InRanges otherwise). Anything but Clear starts that session as a full tunnel (RuSplitOff::ApiHost).
enum class RuSplitApiHosts { Clear, Unresolved, InRanges };

// ipsPerHost: one entry per tunnel API host of the session (its known addresses); ranges: the seeded split list exactly
// as the store holds it (CIDRs or single addresses, IPv4 and IPv6). An entry that does not parse is ignored.
inline RuSplitApiHosts ruSplitApiHostsCheck(const QList<QStringList> &ipsPerHost, const QStringList &ranges)
{
    QList<QHostAddress> ips;
    for (const QStringList &host : ipsPerHost) {
        int known = 0;
        for (const QString &s : host) {
            const QHostAddress a(s.trimmed());
            if (a.isNull())
                continue;
            ips << a;
            ++known;
        }
        if (known == 0)
            return RuSplitApiHosts::Unresolved;
    }
    if (ips.isEmpty())
        return RuSplitApiHosts::Clear;
    for (const QString &r : ranges) {
        const QString t = r.trimmed();
        const QPair<QHostAddress, int> subnet = t.contains(QLatin1Char('/'))
                ? QHostAddress::parseSubnet(t)
                : qMakePair(QHostAddress(t), QHostAddress(t).protocol() == QAbstractSocket::IPv6Protocol ? 128 : 32);
        if (subnet.first.isNull() || subnet.second < 0)
            continue;
        for (const QHostAddress &a : std::as_const(ips)) {
            if (a.isInSubnet(subnet))
                return RuSplitApiHosts::InRanges;
        }
    }
    return RuSplitApiHosts::Clear;
}

inline QString ruSplitApiHostsName(RuSplitApiHosts s)
{
    switch (s) {
    case RuSplitApiHosts::Clear: return QStringLiteral("clear");
    case RuSplitApiHosts::Unresolved: return QStringLiteral("unresolved");
    case RuSplitApiHosts::InRanges: return QStringLiteral("in_ranges");
    }
    return QString();
}

// Review of PR #27 (F4): do the RU sites go direct in this start, for the RU resolver mask (VpnConnectionTunnelControl::up,
// «RU-DNS маскировка»)? The OS routes (routeSitesOn = bypassSitesOn: the switch and a non-zero route budget), or the core
// rule of the Android userspace split (Core, the sites in its list). Without Core this is routeSitesOn - as before.
inline bool ruSitesDirectForDns(bool routeSitesOn, const RuSplitDecision &d)
{
    return routeSitesOn || (d.mech == RuSplitMech::Core && d.sitesDirect);
}

// Follow-up review of PR #27 (R2): the mask stands ONLY on the core rule (no OS site route) - then the start carries the
// resolvers of a plain start too (envelope key directSplitDns), and the tunnel side keeps the RU pair only while the list
// it really loaded sends that pair direct (XrayDirectSplit.kt settleDns). A replayed envelope after the switch went off
// (no list on disk) gets the plain resolvers, as a fresh start would.
// Final review of PR #28 (Neon F3): Core writes no OS site route on ANY Android (ruSplitStoreWrite: setExceptSites and
// splitEnabled only for SystemRoutes), so on Android <= 12 too - where the route budget would allow the routes
// (routeSitesOn) - the mask stands on the core rule alone; the fallback key follows Core, not the SDK. routeSitesOn is
// kept for the callers' clarity.
inline bool ruDnsMaskOnlyByCore(bool /*routeSitesOn*/, const RuSplitDecision &d)
{
    return d.mech == RuSplitMech::Core && d.sitesDirect;
}

// The store write of a decision (VpnConnectionTunnelControl::applyRuSplit): the split mode and the flag
// appendSplitTunnelingConfig reads. A function of the decision alone - own and provider sessions with the same
// decision write the same, so the connect path hands them the same seeded routes and the same apps layer. Core (Android
// userspace split): no site route at all - the list goes in the core's rule; the apps layer is a separate store key.
struct RuSplitStoreWrite {
    bool setExceptSites = false; // setRouteMode(VpnAllExceptSites)
    bool splitEnabled = false;   // setSitesSplitTunnelingEnabled(...)
};

inline RuSplitStoreWrite ruSplitStoreWrite(const RuSplitDecision &d)
{
    RuSplitStoreWrite w;
    w.setExceptSites = d.mech == RuSplitMech::SystemRoutes;
    w.splitEnabled = d.mech == RuSplitMech::SystemRoutes;
    return w;
}

// The facts of the decision in the session's config report (bench tunnel.config, the RU-sites check's session facts).
// split_on keeps its old meaning (a mechanism is active); sites_direct tells Premium RU sites apart from Li Auto only
// (review round 1, F14: a Basic user with Li Auto has split_on=true and sites_direct=false).
inline void insertRuSplitReport(QJsonObject &report, const RuSplitDecision &d)
{
    report.insert(QStringLiteral("split_on"), d.on());
    report.insert(QStringLiteral("split_mech"), ruSplitMechName(d.mech));
    if (d.off != RuSplitOff::None)
        report.insert(QStringLiteral("split_off"), ruSplitOffName(d.off));
    else
        report.remove(QStringLiteral("split_off"));
    report.insert(QStringLiteral("sites_direct"), d.sitesDirect);
    report.insert(QStringLiteral("liauto_direct"), d.liAutoDirect);
}

} // namespace avpn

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
// Windows Xray stays full tunnel (its kill switch would need the chunked WFP permits of BUG-12 for ~8,700 ranges).
// Pure, header-only; unit tests/ru_split_policy_check.cpp.

#include <QJsonObject>
#include <QString>

namespace avpn {

enum class RuSplitPlatform { AppleNe, Android, MacService, WindowsService, OtherDesktop };
enum class RuSplitMech { Off, SystemRoutes };
// Why the split is off: Switches = neither "Доступ к сайтам РФ" (with its right and route budget) nor Li Auto;
// RuExit = the exit is Russian (full tunnel through Russia reaches RU sites anyway); Platform = this platform has no
// route mechanism for this transport (Windows / other desktop Xray).
enum class RuSplitOff { None, Switches, RuExit, Platform };

struct RuSplitInputs {
    bool sitesOn = false;  // BypassMaster.h bypassSitesOn: the switch, the Premium/trial right, the Android route budget
    bool liAutoOn = false; // AvpnBypass/liAutoOn
    bool ruExit = false;   // ruExitOf(node.countryCode)
    bool xray = false;     // own or provider Xray
    bool provider = false; // provider (upstream) session - same rule, only reported
    RuSplitPlatform platform = RuSplitPlatform::OtherDesktop;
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
    if (in.xray && (in.platform == RuSplitPlatform::WindowsService || in.platform == RuSplitPlatform::OtherDesktop)) {
        d.off = RuSplitOff::Platform;
        return d;
    }
    d.mech = RuSplitMech::SystemRoutes;
    d.off = RuSplitOff::None;
    d.sitesDirect = in.sitesOn;
    d.liAutoDirect = in.liAutoOn;
    return d;
}

inline QString ruSplitMechName(RuSplitMech m)
{
    return m == RuSplitMech::SystemRoutes ? QStringLiteral("routes") : QStringLiteral("off");
}

inline QString ruSplitOffName(RuSplitOff o)
{
    switch (o) {
    case RuSplitOff::None: return QString();
    case RuSplitOff::Switches: return QStringLiteral("switches");
    case RuSplitOff::RuExit: return QStringLiteral("ru_exit");
    case RuSplitOff::Platform: return QStringLiteral("platform");
    }
    return QString();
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

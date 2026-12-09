// Release 147 (plan rel-147/plans/ru-split-all-transports.md, review round 1): RuSplitPolicy.h - the one RU-split
// decision of a start for own AmneziaWG, own Xray and provider Xray on every platform.
//   P1  the full table: RU sites x Li Auto x RU exit x transport x own/provider x API hosts clear x platform (240 cases: a provider session is Xray) against the rule
//       written out here independently: on <=> (sites || Li Auto) && !RU exit && !(Xray on an other desktop);
//   P2  the named cases of the diagnosis and the review (provider sessions no longer forced off, desktop Xray on the
//       macOS service, Basic with Li Auto only = F14, whitelist/auto stubs without a country = F2, Windows Xray - routes
//       since release 148, plan rel-148/plans/win-ru-split.md; only Linux Xray has none);
//   P3  the report facts (split_on keeps its meaning; split_mech, split_off, sites_direct, liauto_direct).
// Review round 2:
//   P4  (F1) a provider session's tunnel API hosts against the seeded ranges (ruSplitApiHostsCheck): unresolved or inside
//       a range -> that start is a full tunnel (split_off=api_host); the table of P1 holds for both values;
//   P5  (F4) Android: the inputs come from the real predicate (BypassMaster.h bypassSitesOn with the route budget, not a
//       literal) and the store write of a provider Xray start equals the own AmneziaWG start's for every budget and
//       switch - the connect path (appendSplitTunnelingConfig) then hands both the same seeded routes and apps layer
//       (the path itself: check_ru_split_wiring.sh R8).
// Run: tests/build_ru_split_policy.sh (QtCore only).
#include "RuSplitPolicy.h"
#include "BypassMaster.h"

#include <cstdio>

static int g_checks = 0;
static int g_failed = 0;
#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        ++g_checks;                                                                                                    \
        if (!(cond)) {                                                                                                 \
            ++g_failed;                                                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                       \
        }                                                                                                              \
    } while (0)

using namespace avpn;

static RuSplitDecision decide(bool sites, bool li, bool ru, bool xray, bool provider, RuSplitPlatform p,
                              bool apiHostsClear = true)
{
    RuSplitInputs in;
    in.apiHostsClear = apiHostsClear;
    in.sitesOn = sites;
    in.liAutoOn = li;
    in.ruExit = ru;
    in.xray = xray;
    in.provider = provider;
    in.platform = p;
    return ruSplitDecide(in);
}

static void fullTable()
{
    const RuSplitPlatform platforms[] = { RuSplitPlatform::AppleNe, RuSplitPlatform::Android, RuSplitPlatform::MacService,
                                          RuSplitPlatform::WindowsService, RuSplitPlatform::OtherDesktop };
    int cases = 0;
    for (int bits = 0; bits < 64; ++bits) {
        const bool sites = bits & 1, li = bits & 2, ru = bits & 4, xray = bits & 8, provider = bits & 16;
        const bool apiClear = !(bits & 32);
        if (provider && !xray)
            continue; // a provider session is always Xray - still decided as the table says below
        for (RuSplitPlatform p : platforms) {
            ++cases;
            const RuSplitDecision d = decide(sites, li, ru, xray, provider, p, apiClear);
            const bool noRoutesForXray = xray && p == RuSplitPlatform::OtherDesktop; // Windows: routes since 148
            const bool expectOn = (sites || li) && !ru && !noRoutesForXray && apiClear;
            CHECK(d.on() == expectOn);
            CHECK((d.mech == RuSplitMech::SystemRoutes) == expectOn); // the OS routes are the only mechanism
            CHECK(d.sitesDirect == (expectOn && sites));
            CHECK(d.liAutoDirect == (expectOn && li));
            // own and provider sessions take the SAME decision (before 147 a provider session was always off)
            const RuSplitDecision own = decide(sites, li, ru, xray, false, p, apiClear);
            CHECK(own.mech == d.mech && own.off == d.off && own.sitesDirect == d.sitesDirect);
            // the reason names the first rule that turned it off
            const RuSplitOff why = !(sites || li) ? RuSplitOff::Switches
                                 : ru             ? RuSplitOff::RuExit
                                 : noRoutesForXray ? RuSplitOff::Platform
                                 : !apiClear       ? RuSplitOff::ApiHost
                                                   : RuSplitOff::None;
            CHECK(d.off == why);
            // the store write follows the decision alone (P5)
            const RuSplitStoreWrite w = ruSplitStoreWrite(d);
            CHECK(w.splitEnabled == expectOn && w.setExceptSites == expectOn);
        }
    }
    CHECK(cases == 240);
    std::fprintf(stderr, "P1 full table: %d cases\n", cases);
}

static void namedCases()
{
    // the 02.12 field failure: provider Xray on iPhone, Premium, foreign exit -> the routes (was type=0 routes=0)
    RuSplitDecision d = decide(true, true, false, true, true, RuSplitPlatform::AppleNe);
    CHECK(d.mech == RuSplitMech::SystemRoutes && d.sitesDirect);
    // own Xray on the macOS service (CONNECT-INVARIANTS §22 item 9 before 147: forced full tunnel) -> the routes
    d = decide(true, true, false, true, false, RuSplitPlatform::MacService);
    CHECK(d.mech == RuSplitMech::SystemRoutes);
    // provider Xray on the macOS service -> the routes
    CHECK(decide(true, false, false, true, true, RuSplitPlatform::MacService).on());
    // Android provider Xray -> the same decision as AmneziaWG (the routes/apps envelope: P5 + wiring R8)
    CHECK(decide(true, true, false, true, true, RuSplitPlatform::Android).on());
    // Android 13+ budget 0: the real predicate gives no sites, Li Auto still on -> Li Auto ranges only
    d = decide(bypassSitesOn(true, 0), true, false, true, true, RuSplitPlatform::Android);
    CHECK(d.on() && !d.sitesDirect && d.liAutoDirect);
    // F14: Basic (no RU-sites right) with Li Auto -> a mechanism, but RU sites NOT direct
    d = decide(false, true, false, false, false, RuSplitPlatform::AppleNe);
    CHECK(d.on() && !d.sitesDirect && d.liAutoDirect);
    // Basic without Li Auto -> off by the switches
    d = decide(false, false, false, true, true, RuSplitPlatform::AppleNe);
    CHECK(!d.on() && d.off == RuSplitOff::Switches);
    // RU exit (own RU node or a provider country row "RU") -> off on every transport
    d = decide(true, true, true, true, true, RuSplitPlatform::MacService);
    CHECK(!d.on() && d.off == RuSplitOff::RuExit);
    CHECK(!decide(true, true, true, false, false, RuSplitPlatform::Android).on());
    // Windows (release 148): provider and own Xray take the routes like AmneziaWG (the service's chunked seeding,
    // xrayWinRuSplit.h); before 148 they were full tunnel (split_off=platform) and zakupki.gov.ru hung there
    d = decide(true, true, false, true, true, RuSplitPlatform::WindowsService);
    CHECK(d.mech == RuSplitMech::SystemRoutes && d.off == RuSplitOff::None && d.sitesDirect);
    d = decide(true, true, false, true, false, RuSplitPlatform::WindowsService);
    CHECK(d.mech == RuSplitMech::SystemRoutes && d.sitesDirect);
    CHECK(decide(true, true, false, false, false, RuSplitPlatform::WindowsService).on());
    // Windows Basic with Li Auto only, RU exit, and the API host gate hold there as everywhere
    d = decide(false, true, false, true, true, RuSplitPlatform::WindowsService);
    CHECK(d.on() && !d.sitesDirect && d.liAutoDirect);
    CHECK(decide(true, true, true, true, true, RuSplitPlatform::WindowsService).off == RuSplitOff::RuExit);
    CHECK(decide(true, true, false, true, true, RuSplitPlatform::WindowsService, false).off == RuSplitOff::ApiHost);
    // only an other desktop (Linux, no Xray client) has no route mechanism for Xray
    d = decide(true, true, false, true, true, RuSplitPlatform::OtherDesktop);
    CHECK(!d.on() && d.off == RuSplitOff::Platform);

    // F2: the exit is Russian only when the node says "RU" (any case); a whitelist / auto stub has no country
    CHECK(ruExitOf(QStringLiteral("RU")) && ruExitOf(QStringLiteral("ru")) && ruExitOf(QStringLiteral("Ru")));
    CHECK(!ruExitOf(QString()));               // whitelist / auto provider row: unknown exit -> the split holds
    CHECK(!ruExitOf(QStringLiteral("EE")));
    CHECK(!ruExitOf(QStringLiteral("RUS")));   // not ISO alpha-2 RU
    d = decide(true, true, ruExitOf(QString()), true, true, RuSplitPlatform::AppleNe);
    CHECK(d.on() && d.sitesDirect);

    CHECK(ruSplitMechName(RuSplitMech::Off) == QLatin1String("off"));
    CHECK(ruSplitMechName(RuSplitMech::SystemRoutes) == QLatin1String("routes"));
    CHECK(ruSplitOffName(RuSplitOff::RuExit) == QLatin1String("ru_exit"));
    CHECK(ruSplitOffName(RuSplitOff::Platform) == QLatin1String("platform"));
    CHECK(ruSplitOffName(RuSplitOff::Switches) == QLatin1String("switches"));
    CHECK(ruSplitOffName(RuSplitOff::None).isEmpty());
}

// P4 (review round 2, F1): the tunnel API hosts of a provider start against the ranges it installs.
static void apiHosts()
{
    const QStringList ranges = { "95.167.0.0/16", "77.88.8.0/24", "2a02:6b8::/32", "5.255.255.5", "not a range" };
    // the 02.12-class case: the lease's tunnel API host sits on a Russian-hosted edge inside an RU range
    CHECK(ruSplitApiHostsCheck({ { "95.167.245.92" } }, ranges) == RuSplitApiHosts::InRanges);
    CHECK(ruSplitApiHostsCheck({ { "5.255.255.5" } }, ranges) == RuSplitApiHosts::InRanges); // a single address entry
    CHECK(ruSplitApiHostsCheck({ { "2a02:6b8:a::a" } }, ranges) == RuSplitApiHosts::InRanges); // IPv6 too
    // carved (outside every range) -> clear
    CHECK(ruSplitApiHostsCheck({ { "201.34.134.103" } }, ranges) == RuSplitApiHosts::Clear);
    CHECK(ruSplitApiHostsCheck({ { "201.34.134.103", "2001:db8::1" } }, ranges) == RuSplitApiHosts::Clear);
    // the pack's host is clear, the lease's other host has no address yet (a lookup in flight) -> unresolved
    CHECK(ruSplitApiHostsCheck({ { "201.34.134.103" }, {} }, ranges) == RuSplitApiHosts::Unresolved);
    CHECK(ruSplitApiHostsCheck({ { "garbage" } }, ranges) == RuSplitApiHosts::Unresolved);
    // one of several addresses inside -> in ranges
    CHECK(ruSplitApiHostsCheck({ { "201.34.134.103" }, { "198.51.100.7", "77.88.8.8" } }, ranges) == RuSplitApiHosts::InRanges);
    // no host at all (own session, or a lease without tunnel_api_base) -> clear
    CHECK(ruSplitApiHostsCheck({}, ranges) == RuSplitApiHosts::Clear);
    // empty seed -> clear
    CHECK(ruSplitApiHostsCheck({ { "95.167.245.92" } }, {}) == RuSplitApiHosts::Clear);

    // the decision: anything but Clear starts the provider session as a full tunnel, on every platform with routes
    for (RuSplitPlatform p : { RuSplitPlatform::AppleNe, RuSplitPlatform::Android, RuSplitPlatform::MacService,
                               RuSplitPlatform::WindowsService }) {
        const RuSplitDecision d = decide(true, true, false, true, true, p, /*apiHostsClear=*/false);
        CHECK(!d.on() && d.off == RuSplitOff::ApiHost && !d.sitesDirect && !d.liAutoDirect);
        CHECK(!ruSplitStoreWrite(d).splitEnabled);
    }
    CHECK(ruSplitOffName(RuSplitOff::ApiHost) == QLatin1String("api_host"));
    CHECK(ruSplitApiHostsName(RuSplitApiHosts::Clear) == QLatin1String("clear"));
    CHECK(ruSplitApiHostsName(RuSplitApiHosts::Unresolved) == QLatin1String("unresolved"));
    CHECK(ruSplitApiHostsName(RuSplitApiHosts::InRanges) == QLatin1String("in_ranges"));
    QJsonObject r;
    insertRuSplitReport(r, decide(true, true, false, true, true, RuSplitPlatform::AppleNe, false));
    CHECK(!r.value(QStringLiteral("split_on")).toBool());
    CHECK(r.value(QStringLiteral("split_off")).toString() == QLatin1String("api_host"));
}

// P5 (review round 2, F4): Android provider Xray against own AmneziaWG through the real inputs.
static void androidEnvelope()
{
    int cases = 0;
    for (int budget : { -1, 0, 1, 300, 5000 }) { // unlimited (Android <= 12), 0 (Android 13+ owner 27.11), server values
        for (int bits = 0; bits < 4; ++bits) {
            const bool mode = bits & 1, li = bits & 2;
            const bool sites = bypassSitesOn(mode, budget); // BypassMaster.h - the seed's and applyRuSplit's predicate
            CHECK(sites == (mode && budget != 0));
            const RuSplitDecision awg = decide(sites, li, false, false, false, RuSplitPlatform::Android);
            const RuSplitDecision prov = decide(sites, li, false, true, true, RuSplitPlatform::Android);
            const RuSplitStoreWrite wa = ruSplitStoreWrite(awg), wp = ruSplitStoreWrite(prov);
            CHECK(wa.splitEnabled == wp.splitEnabled && wa.setExceptSites == wp.setExceptSites);
            CHECK(awg.sitesDirect == prov.sitesDirect && awg.liAutoDirect == prov.liAutoDirect);
            CHECK(prov.on() == (sites || li));
            // budget 0: RU sites never direct on either, Li Auto alone keeps the mechanism
            if (budget == 0)
                CHECK(!prov.sitesDirect && prov.on() == li);
            ++cases;
        }
    }
    CHECK(cases == 20);
}

static void reportFacts()
{
    QJsonObject r{ { QStringLiteral("proto"), QStringLiteral("xray") }, { QStringLiteral("split_off"), QStringLiteral("x") } };
    insertRuSplitReport(r, decide(false, true, false, true, true, RuSplitPlatform::AppleNe));
    CHECK(r.value(QStringLiteral("split_on")).toBool());
    CHECK(r.value(QStringLiteral("split_mech")).toString() == QLatin1String("routes"));
    CHECK(!r.contains(QStringLiteral("split_off"))); // a stale reason never survives an active split
    CHECK(!r.value(QStringLiteral("sites_direct")).toBool());
    CHECK(r.value(QStringLiteral("liauto_direct")).toBool());
    CHECK(r.value(QStringLiteral("proto")).toString() == QLatin1String("xray")); // the rest of the report is kept

    insertRuSplitReport(r, decide(true, true, false, true, true, RuSplitPlatform::OtherDesktop));
    CHECK(!r.value(QStringLiteral("split_on")).toBool());
    CHECK(r.value(QStringLiteral("split_mech")).toString() == QLatin1String("off"));
    CHECK(r.value(QStringLiteral("split_off")).toString() == QLatin1String("platform"));
    CHECK(!r.value(QStringLiteral("sites_direct")).toBool() && !r.value(QStringLiteral("liauto_direct")).toBool());
}

int main()
{
    fullTable();
    namedCases();
    apiHosts();
    androidEnvelope();
    reportFacts();
    if (g_failed) {
        std::fprintf(stderr, "ru_split_policy_check: %d of %d checks FAILED\n", g_failed, g_checks);
        return 1;
    }
    std::printf("ru_split_policy_check: all %d checks passed\n", g_checks);
    return 0;
}

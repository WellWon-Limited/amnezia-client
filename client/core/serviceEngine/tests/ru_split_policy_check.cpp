// Release 147 (plan rel-147/plans/ru-split-all-transports.md, review round 1): RuSplitPolicy.h - the one RU-split
// decision of a start for own AmneziaWG, own Xray and provider Xray on every platform.
//   P1  the full table: RU sites x Li Auto x RU exit x transport x own/provider x platform (120 cases: a provider session is Xray) against the rule
//       written out here independently: on <=> (sites || Li Auto) && !RU exit && !(Xray on Windows / other desktop);
//   P2  the named cases of the diagnosis and the review (provider sessions no longer forced off, desktop Xray on the
//       macOS service, Basic with Li Auto only = F14, whitelist/auto stubs without a country = F2, Windows Xray);
//   P3  the report facts (split_on keeps its meaning; split_mech, split_off, sites_direct, liauto_direct).
// Run: tests/build_ru_split_policy.sh (QtCore only).
#include "RuSplitPolicy.h"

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

static RuSplitDecision decide(bool sites, bool li, bool ru, bool xray, bool provider, RuSplitPlatform p)
{
    RuSplitInputs in;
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
    for (int bits = 0; bits < 32; ++bits) {
        const bool sites = bits & 1, li = bits & 2, ru = bits & 4, xray = bits & 8, provider = bits & 16;
        if (provider && !xray)
            continue; // a provider session is always Xray - still decided as the table says below
        for (RuSplitPlatform p : platforms) {
            ++cases;
            const RuSplitDecision d = decide(sites, li, ru, xray, provider, p);
            const bool noRoutesForXray =
                    xray && (p == RuSplitPlatform::WindowsService || p == RuSplitPlatform::OtherDesktop);
            const bool expectOn = (sites || li) && !ru && !noRoutesForXray;
            CHECK(d.on() == expectOn);
            CHECK((d.mech == RuSplitMech::SystemRoutes) == expectOn); // the OS routes are the only mechanism
            CHECK(d.sitesDirect == (expectOn && sites));
            CHECK(d.liAutoDirect == (expectOn && li));
            // own and provider sessions take the SAME decision (before 147 a provider session was always off)
            const RuSplitDecision own = decide(sites, li, ru, xray, false, p);
            CHECK(own.mech == d.mech && own.off == d.off && own.sitesDirect == d.sitesDirect);
            // the reason names the first rule that turned it off
            const RuSplitOff why = !(sites || li) ? RuSplitOff::Switches
                                 : ru             ? RuSplitOff::RuExit
                                 : noRoutesForXray ? RuSplitOff::Platform
                                                   : RuSplitOff::None;
            CHECK(d.off == why);
        }
    }
    CHECK(cases == 120);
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
    // Android provider Xray -> the same budgeted routes + apps as AmneziaWG
    CHECK(decide(true, true, false, true, true, RuSplitPlatform::Android).on());
    // Android 13+ budget 0: bypassSitesOn is false (the caller), Li Auto still on -> Li Auto ranges only
    d = decide(false, true, false, true, true, RuSplitPlatform::Android);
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
    // Windows: provider Xray stays full tunnel (no route mechanism for Xray there); AmneziaWG keeps its split
    d = decide(true, true, false, true, true, RuSplitPlatform::WindowsService);
    CHECK(!d.on() && d.off == RuSplitOff::Platform);
    CHECK(decide(true, true, false, false, false, RuSplitPlatform::WindowsService).on());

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

    insertRuSplitReport(r, decide(true, true, false, true, true, RuSplitPlatform::WindowsService));
    CHECK(!r.value(QStringLiteral("split_on")).toBool());
    CHECK(r.value(QStringLiteral("split_mech")).toString() == QLatin1String("off"));
    CHECK(r.value(QStringLiteral("split_off")).toString() == QLatin1String("platform"));
    CHECK(!r.value(QStringLiteral("sites_direct")).toBool() && !r.value(QStringLiteral("liauto_direct")).toBool());
}

int main()
{
    fullTable();
    namedCases();
    reportFacts();
    if (g_failed) {
        std::fprintf(stderr, "ru_split_policy_check: %d of %d checks FAILED\n", g_failed, g_checks);
        return 1;
    }
    std::printf("ru_split_policy_check: all %d checks passed\n", g_checks);
    return 0;
}

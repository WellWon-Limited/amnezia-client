// Android userspace RU split (CONNECT-INVARIANTS §28 on Android; DirectSplitList.h + RuSplitPolicy.h RuSplitMech::Core):
//   D1  the list file's text: one range per line, trailing newline, the order given, blanks dropped - the iOS format
//       (ios_controller.mm writeDirectSplitList), and the line count the state records;
//   D2  the atomic write lands exactly that text (QSaveFile) and a write into a missing directory reports false;
//   D3  the gate of the core mechanism (directSplitCoreApplies): only Android, the server switch on, an OWN start of
//       either transport (own Xray - lane A, own AmneziaWG - lane B; never a provider session), a written non-empty list
//       that matches the switches of this start; every other combination of the 2^7 inputs is false;
//   D4  flag gate + switch-off parity end to end: with the server switch off (or off Android) the decision of every start
//       (RuSplitPolicy.h) and its store write are byte-identical to the decision without the input; with it on, an own
//       Android start - Xray or AmneziaWG - takes Core (split_mech "core", sites_direct by the mode itself, NO site route
//       in the store) while a provider start on the same device keeps its routes;
//   D5  the live fact (sessionSitesDirect): split on AND sites direct; Li Auto alone, an empty report, the mode off - false;
//   D6  (review of PR #27, F1) the APPLIED result: the applied file's text, NotApplied turns any session false (the
//       Android core rule not loaded, the iOS extension's -1, the macOS/Windows ranges not placed), a list handed to the
//       tunnel as a file (userspace_split) counts only once confirmed, a routes session without a report keeps the
//       decision (the system applies its routes itself).
//   D7  (F4) the RU resolver mask follows the sites that really go direct; D8 (F3) the Doctor's probe predicate;
//   D9  (follow-up F2) the revocation: the file removed, or - the removal refused - emptied (no range readable);
//   D10 (follow-up R1) a refresh outside a start writes only once the signed list is loaded; the removal always runs;
//   D11 (follow-up F3) the live fact of an adopted session (no start in this process): the applied file + the mode;
//   D13 (final follow-up R3) the applied result is read, never remembered: an Always-on replay rewrites the file and the
//       adopted session's fact follows it (Applied -> -1 -> false), a missing file never keeps an old answer;
//   D14 (final follow-up F1) Windows: the service's seeding status moves the result both ways once the session has one.
//   D15 (reliability audit 12.12, F10) an adopted own session whose split differs from what a start now would do is
//       restarted once (adoptedSplitNeedsReapply): both directions, only with the switch, only an own known session, never
//       an own start of this process, never twice, never on an unknown applied result.
//   D12 (follow-up R2) the mask that stands only on the core rule (the envelope then carries the plain resolvers) -
//       never with the switch off or on OS routes.
// Run: tests/build_direct_split_list.sh (QtCore + QtNetwork, no network).
#include "DirectSplitList.h"
#include "RuSplitPolicy.h"
#include "BypassMaster.h"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>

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

static void listText()
{
    const QStringList ranges{QStringLiteral("5.8.0.0/16"), QStringLiteral(" 2a00:1fa0::/29 "), QString(),
                             QStringLiteral("1.2.3.4")};
    const QByteArray text = directSplitListText(ranges);
    CHECK(text == QByteArray("5.8.0.0/16\n2a00:1fa0::/29\n1.2.3.4\n"));
    CHECK(directSplitListLines(text) == 3);
    CHECK(directSplitListText({}).isEmpty());
    CHECK(directSplitListLines(QByteArray()) == 0);
    CHECK(QString::fromLatin1(kDirectSplitListFile) == QLatin1String("direct-split.txt")); // Xray.kt LIST_FILE
    CHECK(kAndroidUserspaceSplitFlag == QLatin1String("android_userspace_split"));
}

static void atomicWrite()
{
    QTemporaryDir dir;
    CHECK(dir.isValid());
    const QString path = dir.path() + QStringLiteral("/direct-split.txt");
    QStringList big;
    for (int i = 0; i < 10850; ++i)
        big << QStringLiteral("10.%1.%2.0/24").arg(i / 256).arg(i % 256);
    const QByteArray text = directSplitListText(big);
    CHECK(writeDirectSplitListFile(path, text));
    QFile f(path);
    CHECK(f.open(QIODevice::ReadOnly));
    CHECK(f.readAll() == text);
    f.close();
    CHECK(directSplitListLines(text) == 10850);
    // rewritten with a shorter list: exactly the new text (no tail of the old one)
    CHECK(writeDirectSplitListFile(path, QByteArray("1.2.3.4\n")));
    QFile g(path);
    CHECK(g.open(QIODevice::ReadOnly) && g.readAll() == QByteArray("1.2.3.4\n"));
    CHECK(!writeDirectSplitListFile(dir.path() + QStringLiteral("/no/such/dir/direct-split.txt"), text));
}

static DirectSplitListState listOf(bool written, int ranges, bool sites, bool liAuto)
{
    DirectSplitListState s;
    s.written = written;
    s.ranges = ranges;
    s.sites = sites;
    s.liAuto = liAuto;
    return s;
}

static void gate()
{
    int truths = 0;
    for (int bits = 0; bits < 128; ++bits) {
        const bool android = bits & 1, flag = bits & 2, xray = bits & 4, provider = bits & 8, written = bits & 16;
        const bool sitesMode = bits & 32, liAuto = bits & 64;
        const DirectSplitListState list = listOf(written, written ? 10850 : 0, sitesMode, liAuto);
        const bool got = directSplitCoreApplies(android, flag, xray, provider, list, sitesMode, liAuto);
        // either own transport (lane B: AmneziaWG too); a provider session never
        const bool want = android && flag && !provider && written && (sitesMode || liAuto);
        CHECK(got == want);
        truths += got ? 1 : 0;
    }
    CHECK(truths == 6); // (sites only, Li Auto only, both) x (own Xray, own AmneziaWG)
    CHECK(directSplitCoreApplies(true, true, /*xray=*/false, false, listOf(true, 10858, true, true), true, true));
    // a list written for other switches is never used (it would send a range direct the user did not ask for)
    CHECK(!directSplitCoreApplies(true, true, true, false, listOf(true, 10850, true, true), false, true));
    CHECK(!directSplitCoreApplies(true, true, true, false, listOf(true, 8, false, true), true, true));
    CHECK(!directSplitCoreApplies(true, true, true, false, listOf(true, 0, true, true), true, true)); // empty list
    CHECK(directSplitCoreApplies(true, true, true, false, listOf(true, 10858, true, true), true, true));
}

static RuSplitInputs inputs(bool sites, bool li, bool ru, bool xray, bool provider, RuSplitPlatform p)
{
    RuSplitInputs in;
    in.sitesOn = sites;
    in.liAutoOn = li;
    in.ruExit = ru;
    in.xray = xray;
    in.provider = provider;
    in.platform = p;
    return in;
}

static bool same(const RuSplitDecision &a, const RuSplitDecision &b)
{
    return a.mech == b.mech && a.off == b.off && a.sitesDirect == b.sitesDirect && a.liAutoDirect == b.liAutoDirect;
}

// What applyRuSplit does (VpnConnectionTunnelControl.cpp): the inputs as before, then - on Android only - the core
// mechanism when the gate holds, with the sites following the mode itself.
static RuSplitDecision applied(bool android, bool flag, bool modeOn, int budget, bool li, bool ru, bool xray, bool provider,
                               const DirectSplitListState &list)
{
    RuSplitInputs in = inputs(bypassSitesOn(modeOn, budget), li, ru, xray, provider,
                              android ? RuSplitPlatform::Android : RuSplitPlatform::AppleNe);
    if (android && directSplitCoreApplies(true, flag, xray, provider, list, modeOn, li)) {
        in.sitesOn = modeOn;
        in.coreList = true;
    }
    return ruSplitDecide(in);
}

static void parity()
{
    // D4a: switch off (and every platform but Android): byte-identical to the decision without the input
    const int budgets[] = {0, 500, kRouteBudgetUnlimited};
    for (int bits = 0; bits < 64; ++bits) {
        const bool mode = bits & 1, li = bits & 2, ru = bits & 4, xray = bits & 8, provider = bits & 16, android = bits & 32;
        if (provider && !xray)
            continue;
        for (int b : budgets) {
            const RuSplitPlatform p = android ? RuSplitPlatform::Android : RuSplitPlatform::AppleNe;
            const RuSplitDecision before = ruSplitDecide(inputs(bypassSitesOn(mode, b), li, ru, xray, provider, p));
            const DirectSplitListState written = listOf(true, 10850, mode, li);
            const RuSplitDecision off = applied(android, /*flag=*/false, mode, b, li, ru, xray, provider, written);
            CHECK(same(off, before));
            const RuSplitStoreWrite w0 = ruSplitStoreWrite(before), w1 = ruSplitStoreWrite(off);
            CHECK(w0.setExceptSites == w1.setExceptSites && w0.splitEnabled == w1.splitEnabled);
            // flag on but no list (seed not run / write failed): also the decision before
            CHECK(same(applied(android, true, mode, b, li, ru, xray, provider, DirectSplitListState{}), before));
            // flag on off Android: the decision before
            if (!android)
                CHECK(same(applied(false, true, mode, b, li, ru, xray, provider, written), before));
            // a provider session on Android with the flag: the decision before (routes / apps layer)
            if (android && provider)
                CHECK(same(applied(true, true, mode, b, li, ru, xray, provider, written), before));
            // an own start of either transport on Android with the flag and its list: Core, unless the split is off
            // anyway (RU exit, no switch) - then exactly the decision before
            if (android && !provider) {
                const RuSplitDecision on = applied(true, true, mode, b, li, ru, xray, provider, written);
                if (!ru && (mode || li)) {
                    CHECK(on.mech == RuSplitMech::Core && on.sitesDirect == mode && on.liAutoDirect == li);
                    const RuSplitStoreWrite wc = ruSplitStoreWrite(on);
                    CHECK(!wc.splitEnabled && !wc.setExceptSites);
                } else {
                    // off either way; only the reason may name the RU exit where the budget hid the mode before
                    CHECK(!on.on() && !on.sitesDirect && !on.liAutoDirect && on.mech == before.mech);
                    CHECK(on.off == before.off || (ru && on.off == RuSplitOff::RuExit));
                }
            }
        }
    }

    // D4b: Android 13+ (budget 0), the mode on, Li Auto on, own Xray, flag on, the list written for these switches
    const DirectSplitListState list = listOf(true, 10858, true, true);
    const RuSplitDecision core = applied(true, true, true, 0, true, false, true, false, list);
    CHECK(core.mech == RuSplitMech::Core && core.on() && core.sitesDirect && core.liAutoDirect);
    const RuSplitStoreWrite w = ruSplitStoreWrite(core);
    CHECK(!w.splitEnabled && !w.setExceptSites); // no site route reaches the VpnService builder
    QJsonObject r;
    insertRuSplitReport(r, core);
    CHECK(r.value(QStringLiteral("split_mech")).toString() == QLatin1String("core"));
    CHECK(r.value(QStringLiteral("sites_direct")).toBool() && r.value(QStringLiteral("split_on")).toBool());
    CHECK(!r.contains(QStringLiteral("split_off")));
    // the same switches without the flag: Android 13+ today - sites through the VPN, Li Auto routes
    const RuSplitDecision today = applied(true, false, true, 0, true, false, true, false, list);
    CHECK(today.mech == RuSplitMech::SystemRoutes && !today.sitesDirect && today.liAutoDirect);
    // an RU exit: off whatever the flag (full tunnel through Russia)
    const RuSplitDecision ruExit = applied(true, true, true, 0, true, true, true, false, list);
    CHECK(!ruExit.on() && ruExit.off == RuSplitOff::RuExit && !ruExit.sitesDirect);
    // the provider session on the same device keeps the OS routes
    const RuSplitDecision prov = applied(true, true, true, 0, true, false, true, true, list);
    CHECK(prov.mech == RuSplitMech::SystemRoutes);
    // D4c (lane B): own AmneziaWG on Android 13+ with the flag and the list - Core, as own Xray; without the flag the
    // decision of today (sites through the VPN at budget 0, Li Auto routes)
    const RuSplitDecision awg = applied(true, true, true, 0, true, false, /*xray=*/false, false, list);
    CHECK(awg.mech == RuSplitMech::Core && awg.on() && awg.sitesDirect && awg.liAutoDirect);
    CHECK(!ruSplitStoreWrite(awg).splitEnabled && !ruSplitStoreWrite(awg).setExceptSites);
    QJsonObject ra;
    insertRuSplitReport(ra, awg);
    CHECK(ra.value(QStringLiteral("split_mech")).toString() == QLatin1String("core"));
    const RuSplitDecision awgToday = applied(true, false, true, 0, true, false, /*xray=*/false, false, list);
    CHECK(awgToday.mech == RuSplitMech::SystemRoutes && !awgToday.sitesDirect && awgToday.liAutoDirect);
    CHECK(same(awgToday, ruSplitDecide(inputs(bypassSitesOn(true, 0), true, false, false, false, RuSplitPlatform::Android))));
    // coreList set by hand for a non-Android platform or a provider: ignored by the policy
    RuSplitInputs bad = inputs(true, false, false, true, false, RuSplitPlatform::AppleNe);
    bad.coreList = true;
    CHECK(ruSplitDecide(bad).mech == RuSplitMech::SystemRoutes);
    bad.platform = RuSplitPlatform::Android;
    bad.provider = true;
    CHECK(ruSplitDecide(bad).mech == RuSplitMech::SystemRoutes);
    CHECK(ruSplitMechName(RuSplitMech::Core) == QLatin1String("core"));
}

static void liveFact()
{
    QJsonObject r;
    CHECK(!sessionSitesDirect(r, RuSplitApplied::Unknown)); // no start of this process
    insertRuSplitReport(r, ruSplitDecide(inputs(true, true, false, false, false, RuSplitPlatform::AppleNe)));
    CHECK(sessionSitesDirect(r, RuSplitApplied::Unknown)); // iPhone, AmneziaWG, routes
    QJsonObject x;
    insertRuSplitReport(x, ruSplitDecide(inputs(true, false, false, true, false, RuSplitPlatform::AppleNe)));
    CHECK(sessionSitesDirect(x, RuSplitApplied::Unknown)); // iPhone, own Xray
    QJsonObject li;
    insertRuSplitReport(li, ruSplitDecide(inputs(false, true, false, false, false, RuSplitPlatform::Android)));
    CHECK(!sessionSitesDirect(li, RuSplitApplied::Unknown)); // Li Auto alone (Basic) is not «sites»
    QJsonObject ru;
    insertRuSplitReport(ru, ruSplitDecide(inputs(true, true, true, false, false, RuSplitPlatform::AppleNe)));
    CHECK(!sessionSitesDirect(ru, RuSplitApplied::Unknown)); // RU exit: no split
    QJsonObject a13;
    insertRuSplitReport(a13, ruSplitDecide(inputs(bypassSitesOn(true, 0), true, false, false, false,
                                                  RuSplitPlatform::Android)));
    CHECK(!sessionSitesDirect(a13, RuSplitApplied::Unknown)); // Android 13+ AmneziaWG at budget 0: the apps layer only
    QJsonObject core;
    insertRuSplitReport(core, applied(true, true, true, 0, true, false, true, false, listOf(true, 10858, true, true)));
    CHECK(sessionSitesDirect(core, RuSplitApplied::Unknown)); // Android 13+ own Xray with the userspace split
    QJsonObject awgCore;
    insertRuSplitReport(awgCore, applied(true, true, true, 0, true, false, /*xray=*/false, false,
                                         listOf(true, 10858, true, true)));
    CHECK(sessionSitesDirect(awgCore, RuSplitApplied::Unknown)); // Android 13+ own AmneziaWG, the decision (lane B)
}

static void applied()
{
    // the file's text
    CHECK(!directSplitAppliedFrom(QByteArray()).has_value());
    CHECK(!directSplitAppliedFrom(QByteArray("\n")).has_value());
    CHECK(!directSplitAppliedFrom(QByteArray("garbage")).has_value());
    CHECK(directSplitAppliedFrom(QByteArray("10808\n")) == RuSplitApplied::Applied);
    CHECK(directSplitAppliedFrom(QByteArray("-1\n")) == RuSplitApplied::NotApplied);
    CHECK(directSplitAppliedFrom(QByteArray("0\n")) == RuSplitApplied::NotApplied);
    CHECK(directSplitAppliedFrom(QByteArray("routes\n")) == RuSplitApplied::Applied);
    CHECK(QString::fromLatin1(kDirectSplitAppliedFile) == QLatin1String("direct-split-applied.txt")); // Kotlin, Swift

    // the store
    RuSplitAppliedStore::set(RuSplitApplied::Applied);
    RuSplitAppliedStore::reset();
    CHECK(RuSplitAppliedStore::get() == RuSplitApplied::Unknown);
    RuSplitAppliedStore::set(RuSplitApplied::NotApplied);
    CHECK(RuSplitAppliedStore::get() == RuSplitApplied::NotApplied);
    RuSplitAppliedStore::reset();

    // Android 13+ own Xray, core rule: the decision says direct, but only a confirmed rule counts
    QJsonObject core;
    insertRuSplitReport(core, applied(true, true, true, 0, true, false, true, false, listOf(true, 10858, true, true)));
    core.insert(QStringLiteral("userspace_split"), true);
    CHECK(!sessionSitesDirect(core, RuSplitApplied::Unknown));    // the service has not reported yet
    CHECK(!sessionSitesDirect(core, RuSplitApplied::NotApplied)); // Xray.kt NO_RANGES: everything through the VPN
    CHECK(sessionSitesDirect(core, RuSplitApplied::Applied));
    // lane B: Android 13+ own AmneziaWG - the same: only libwg-go's confirmed count (Wireguard.kt writes the applied
    // file after awgSetDirectSplit) counts; -1 (no usable list, no protector) = everything through the VPN
    QJsonObject awg;
    insertRuSplitReport(awg, applied(true, true, true, 0, true, false, /*xray=*/false, false, listOf(true, 10858, true, true)));
    awg.insert(QStringLiteral("userspace_split"), true);
    CHECK(!sessionSitesDirect(awg, RuSplitApplied::Unknown));
    CHECK(!sessionSitesDirect(awg, *directSplitAppliedFrom(QByteArray("-1\n"))));
    CHECK(sessionSitesDirect(awg, *directSplitAppliedFrom(QByteArray("10808\n"))));
    // iPhone with ios_userspace_split: the extension's -1 = everything through the tunnel; "routes" fallback = direct
    QJsonObject ios;
    insertRuSplitReport(ios, ruSplitDecide(inputs(true, true, false, true, false, RuSplitPlatform::AppleNe)));
    ios.insert(QStringLiteral("userspace_split"), true);
    CHECK(!sessionSitesDirect(ios, *directSplitAppliedFrom(QByteArray("-1\n"))));
    CHECK(sessionSitesDirect(ios, *directSplitAppliedFrom(QByteArray("routes\n"))));
    // routes sessions (iOS default, Android <= 12): no report = the decision; a reported failure (macOS/Windows ranges
    // not placed: resolvers' routes failed, no gateway yet) = false; placed = true
    QJsonObject routes;
    insertRuSplitReport(routes, ruSplitDecide(inputs(true, true, false, true, false, RuSplitPlatform::WindowsService)));
    routes.insert(QStringLiteral("userspace_split"), false);
    CHECK(sessionSitesDirect(routes, RuSplitApplied::Unknown));
    CHECK(!sessionSitesDirect(routes, RuSplitApplied::NotApplied));
    CHECK(sessionSitesDirect(routes, RuSplitApplied::Applied));
    // never true without the decision, whatever was applied
    QJsonObject off;
    insertRuSplitReport(off, ruSplitDecide(inputs(false, true, false, true, false, RuSplitPlatform::Android)));
    CHECK(!sessionSitesDirect(off, RuSplitApplied::Applied));
    CHECK(!sessionSitesDirect(QJsonObject(), RuSplitApplied::Applied));
}

// D7 (review of PR #27, F4): the RU resolver mask follows the sites that really go direct - with the switch off it is the
// route predicate exactly (parity), with Core (Android 13+, budget 0) it is on although no route is applied.
static void dnsMask()
{
    const int budgets[] = {0, 500, kRouteBudgetUnlimited};
    for (int bits = 0; bits < 64; ++bits) {
        const bool mode = bits & 1, li = bits & 2, ru = bits & 4, xray = bits & 8, provider = bits & 16, android = bits & 32;
        if (provider && !xray)
            continue;
        for (int b : budgets) {
            const DirectSplitListState written = listOf(true, 10850, mode, li);
            const RuSplitDecision off = applied(android, false, mode, b, li, ru, xray, provider, written);
            CHECK(ruSitesDirectForDns(bypassSitesOn(mode, b), off) == bypassSitesOn(mode, b));
        }
    }
    const RuSplitDecision core = applied(true, true, true, 0, true, false, true, false, listOf(true, 10858, true, true));
    CHECK(!bypassSitesOn(true, 0) && ruSitesDirectForDns(bypassSitesOn(true, 0), core));
    // lane B (PR #28 review F6): own AmneziaWG at budget 0 with the core split - the RU resolver mask holds too
    const RuSplitDecision awgCoreDns = applied(true, true, true, 0, true, false, /*xray=*/false, false,
                                               listOf(true, 10858, true, true));
    CHECK(awgCoreDns.mech == RuSplitMech::Core && ruSitesDirectForDns(bypassSitesOn(true, 0), awgCoreDns));
    // Li Auto alone in the core: no RU sites, no RU resolver
    const RuSplitDecision li = applied(true, true, false, 0, true, false, true, false, listOf(true, 8, false, true));
    CHECK(li.mech == RuSplitMech::Core && !ruSitesDirectForDns(false, li));
}

// D8 (review of PR #27, F3): the Doctor's RU stages and the RU-sites check probe the sites where they go direct - at route
// budget 0 with a working core split too; without it, exactly the route predicate.
static void probeDirect()
{
    CHECK(!ruSitesProbeDirect(bypassSitesOn(true, 0), false)); // Android 13+, no core split: apps only, as before
    CHECK(ruSitesProbeDirect(bypassSitesOn(true, 0), true));   // Android 13+, the core rule confirmed for this session
    CHECK(ruSitesProbeDirect(bypassSitesOn(true, kRouteBudgetUnlimited), false));
    CHECK(!ruSitesProbeDirect(bypassSitesOn(false, kRouteBudgetUnlimited), false));
    QJsonObject core;
    insertRuSplitReport(core, applied(true, true, true, 0, true, false, true, false, listOf(true, 10858, true, true)));
    core.insert(QStringLiteral("userspace_split"), true);
    CHECK(ruSitesProbeDirect(bypassSitesOn(true, 0), sessionSitesDirect(core, RuSplitApplied::Applied)));
    CHECK(!ruSitesProbeDirect(bypassSitesOn(true, 0), sessionSitesDirect(core, RuSplitApplied::NotApplied)));
}

// D9 (follow-up review F2): revoking the list leaves no readable range - removed, or emptied when the directory refuses
// the removal (a still-readable list would authorize an Always-on replay).
static void revoke()
{
    QTemporaryDir tmp;
    CHECK(tmp.isValid());
    const QString path = tmp.path() + QStringLiteral("/direct-split.txt");
    CHECK(revokeDirectSplitListFile(path)); // nothing there: nothing to revoke
    CHECK(writeDirectSplitListFile(path, directSplitListText({QStringLiteral("5.8.0.0/16")})));
    CHECK(revokeDirectSplitListFile(path) && !QFile::exists(path));
    // the removal refused (a read-only directory), the file itself writable: emptied
    const QString ro = tmp.path() + QStringLiteral("/ro");
    CHECK(QDir().mkpath(ro));
    const QString roPath = ro + QStringLiteral("/direct-split.txt");
    CHECK(writeDirectSplitListFile(roPath, directSplitListText({QStringLiteral("5.8.0.0/16"), QStringLiteral("2a00::/29")})));
    CHECK(QFile::setPermissions(ro, QFileDevice::ReadOwner | QFileDevice::ExeOwner));
    CHECK(revokeDirectSplitListFile(roPath));
    CHECK(QFile::exists(roPath) && QFileInfo(roPath).size() == 0); // still there, but no range in it
    QFile::setPermissions(ro, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
}

// D10 (follow-up review R1): before the signed list is loaded a refresh only removes.
static void refreshGate()
{
    for (int bits = 0; bits < 8; ++bits) {
        const bool flag = bits & 1, mode = bits & 2, li = bits & 4;
        CHECK(directSplitWanted(flag, mode, li) == (flag && (mode || li)));
        CHECK(directSplitRefreshMayRun(true, directSplitWanted(flag, mode, li)));            // loaded: always
        CHECK(directSplitRefreshMayRun(false, directSplitWanted(flag, mode, li)) == !directSplitWanted(flag, mode, li));
    }
}

// D11 (follow-up review F3): an adopted Android session (empty report) - the applied file of the running session and the
// mode decide; a started session keeps sessionSitesDirect.
static void adopted()
{
    CHECK(adoptedSitesDirect(RuSplitApplied::Applied, true));
    CHECK(!adoptedSitesDirect(RuSplitApplied::Applied, false));    // Li Auto alone in the list
    CHECK(!adoptedSitesDirect(RuSplitApplied::NotApplied, true));  // the list was not loaded: all through the VPN
    CHECK(!adoptedSitesDirect(RuSplitApplied::Unknown, true));     // no file: not a core-split session / other platforms
    CHECK(liveSitesDirect(QJsonObject(), RuSplitApplied::Applied, true));
    CHECK(!liveSitesDirect(QJsonObject(), RuSplitApplied::Unknown, true));
    QJsonObject core;
    insertRuSplitReport(core, applied(true, true, true, 0, true, false, true, false, listOf(true, 10858, true, true)));
    core.insert(QStringLiteral("userspace_split"), true);
    for (int a = 0; a < 3; ++a) {
        for (bool mode : {false, true}) {
            const RuSplitApplied ap = RuSplitApplied(a);
            CHECK(liveSitesDirect(core, ap, mode) == sessionSitesDirect(core, ap)); // a started session: as before
        }
    }
}

// D12 (follow-up review R2): the plain resolvers ride with a start only when the RU mask stands on the core rule alone.
static void dnsMaskOnlyByCore()
{
    const int budgets[] = {0, 500, kRouteBudgetUnlimited};
    for (int bits = 0; bits < 64; ++bits) {
        const bool mode = bits & 1, li = bits & 2, ru = bits & 4, xray = bits & 8, provider = bits & 16, android = bits & 32;
        if (provider && !xray)
            continue;
        for (int b : budgets) {
            const DirectSplitListState written = listOf(true, 10850, mode, li);
            const RuSplitDecision off = applied(android, false, mode, b, li, ru, xray, provider, written);
            CHECK(!ruDnsMaskOnlyByCore(bypassSitesOn(mode, b), off)); // switch off: the envelope as before
            const RuSplitDecision on = applied(android, true, mode, b, li, ru, xray, provider, written);
            // Core writes no OS site route on any budget (Android <= 12 included): the key follows Core (Neon F3)
            CHECK(ruDnsMaskOnlyByCore(bypassSitesOn(mode, b), on) == (on.mech == RuSplitMech::Core && on.sitesDirect));
            if (on.mech == RuSplitMech::Core)
                CHECK(!ruSplitStoreWrite(on).setExceptSites && !ruSplitStoreWrite(on).splitEnabled);
            if (ruDnsMaskOnlyByCore(bypassSitesOn(mode, b), on))
                CHECK(ruSitesDirectForDns(bypassSitesOn(mode, b), on)); // only where the mask is on at all
        }
    }
    const RuSplitDecision core = applied(true, true, true, 0, true, false, true, false, listOf(true, 10858, true, true));
    CHECK(ruDnsMaskOnlyByCore(false, core));
    CHECK(ruDnsMaskOnlyByCore(true, core)); // Android <= 12 (a route budget): Core still writes no route - the key too
    CHECK(!ruDnsMaskOnlyByCore(true, applied(true, false, true, kRouteBudgetUnlimited, true, false, true, false,
                                              listOf(true, 10858, true, true)))); // switch off: OS routes, no key
    // lane B: an own AmneziaWG Core start carries the plain resolvers the same way (Wireguard.kt settles them)
    const RuSplitDecision awgCore = applied(true, true, true, 0, true, false, false, false, listOf(true, 10858, true, true));
    CHECK(awgCore.mech == RuSplitMech::Core);
    CHECK(ruDnsMaskOnlyByCore(false, awgCore));
    CHECK(QString::fromLatin1(kDirectSplitDnsKey) == QLatin1String("directSplitDns")); // XrayDirectSplit.kt
}

// D13 (final follow-up review R3): what the engine computes on every change / tick from the applied file.
static void appliedReadEveryTime()
{
    const auto file = [](const char *t) { return std::optional<QByteArray>(QByteArray(t)); };
    const std::optional<QByteArray> none;
    // an adopted Android session (the UI process restarted): the working split, then an Always-on restart of the tunnel
    // after the server switched the split off (the list revoked: Xray.kt writes -1 for the replay)
    RuSplitApplied a = appliedFromFile(file("10808\n"), true);
    CHECK(a == RuSplitApplied::Applied && liveSitesDirect(QJsonObject(), a, true));
    a = appliedFromFile(file("-1\n"), true);
    CHECK(a == RuSplitApplied::NotApplied && !liveSitesDirect(QJsonObject(), a, true)); // the old cache kept Applied
    // the replay of a start that did not ask (the app removed the file at that start): no file - not direct
    a = appliedFromFile(none, true);
    CHECK(a == RuSplitApplied::NotApplied && !liveSitesDirect(QJsonObject(), a, true));
    a = appliedFromFile(file("garbage"), true);
    CHECK(a == RuSplitApplied::NotApplied);
    // a start of this process: no file yet = the tunnel has not reported (Unknown, a core start is not direct yet)
    QJsonObject core;
    insertRuSplitReport(core, applied(true, true, true, 0, true, false, true, false, listOf(true, 10858, true, true)));
    core.insert(QStringLiteral("userspace_split"), true);
    CHECK(appliedFromFile(none, false) == RuSplitApplied::Unknown);
    CHECK(!liveSitesDirect(core, appliedFromFile(none, false), true));
    CHECK(liveSitesDirect(core, appliedFromFile(file("10808\n"), false), true));
    // ... and the same running start replayed by the system with the list gone: false at the next read
    CHECK(!liveSitesDirect(core, appliedFromFile(file("-1\n"), false), true));
    CHECK(appliedFromFile(file("routes\n"), false) == RuSplitApplied::Applied); // iOS routes fallback
}

// D14 (final follow-up review F1): the Windows poll moves the result with the service's seeding, both ways.
static void followSeeding()
{
    CHECK(followServiceSeeding(RuSplitApplied::Unknown, true) == RuSplitApplied::Unknown);   // no split handed
    CHECK(followServiceSeeding(RuSplitApplied::NotApplied, true) == RuSplitApplied::Applied); // routes now placed
    CHECK(followServiceSeeding(RuSplitApplied::Applied, false) == RuSplitApplied::NotApplied); // refused / ended
    CHECK(followServiceSeeding(RuSplitApplied::NotApplied, false) == RuSplitApplied::NotApplied);
}

// D15 (reliability audit 12.12, F10): the adopted session follows the switches once.
static void adoptedReapply()
{
    using A = RuSplitApplied;
    const auto oldList = directSplitRevision("77.88.8.0/24\n95.0.0.0/8\n");
    CHECK(oldList == "f76486117cb8e5f1355d2e469b204eb2f54793f5a27dd77f19c9c27cca2e373f");
    const auto newList = directSplitRevision("77.88.8.0/24\n96.0.0.0/8\n");
    const QByteArray report = QByteArray("2\n") + oldList + "\n";
    const auto running = directSplitAppliedRevision(report);
    CHECK(running == oldList);
    CHECK(directSplitAppliedFrom(report) == A::Applied);
    CHECK(adoptedSplitNeedsReapply(true, true, true, true, A::Applied, true, false, running, newList));
    CHECK(!adoptedSplitNeedsReapply(true, true, true, true, A::Applied, true, false, running, oldList));
    CHECK(!adoptedSplitNeedsReapply(true, true, true, true, A::Applied, true, true, running, newList));
    CHECK(!adoptedSplitNeedsReapply(false, true, true, true, A::Applied, true, false, running, newList));
    CHECK(!adoptedSplitNeedsReapply(true, true, true, false, A::Applied, true, false, running, newList));
    CHECK(!adoptedSplitNeedsReapply(true, true, true, true, A::Applied, true, false, running, {}));
    for (const auto &legacy : {QByteArray("2\n"), report.left(64), QByteArray("2\n") + QByteArray(64, 'z')}) {
        const auto unknown = directSplitAppliedRevision(legacy);
        CHECK(unknown.isEmpty());
        CHECK(!adoptedSplitNeedsReapply(true, true, true, true, A::Applied, true, false, unknown, newList));
    }
    const bool core = directSplitCoreApplies(true, true, false, false, listOf(true, 10, true, true), true, true);
    CHECK(!adoptedSplitNeedsReapply(true, true, true, true, A::NotApplied, core && !ruExitOf(QStringLiteral("ru")), false));
    CHECK(adoptedSplitNeedsReapply(true, true, true, true, A::NotApplied, core && !ruExitOf(QStringLiteral("EE")), false));
    CHECK(!adoptedSplitNeedsReapply(true, true, true, false, A::Applied, false, false));
    // Sol F1: a drained node (not in the pool) whose switches now say "no split" is known: the applied split goes once
    CHECK(adoptedSplitNeedsReapply(true, true, true, true, A::Applied, false, false));
    // the ROUND-1212 case: an Always-on replay without the split, the app opens with the switch on and the list written
    CHECK(adoptedSplitNeedsReapply(true, true, true, true, A::NotApplied, true, false));
    // the other direction: the replay still splits, the switch (or the mode) went off meanwhile
    CHECK(adoptedSplitNeedsReapply(true, true, true, true, A::Applied, false, false));
    // the session already does what a start would do
    CHECK(!adoptedSplitNeedsReapply(true, true, true, true, A::Applied, true, false));
    CHECK(!adoptedSplitNeedsReapply(true, true, true, true, A::NotApplied, false, false));
    // the switch off: never (byte-identical behaviour before)
    for (int i = 0; i < 64; ++i) {
        const bool connected = i & 1, adopted = i & 2, own = i & 4, would = i & 8, asked = i & 16;
        const A applied = (i & 32) ? A::Applied : A::NotApplied;
        CHECK(!adoptedSplitNeedsReapply(false, connected, adopted, own, applied, would, asked));
    }
    CHECK(!adoptedSplitNeedsReapply(true, false, true, true, A::NotApplied, true, false)); // not connected
    CHECK(!adoptedSplitNeedsReapply(true, true, false, true, A::NotApplied, true, false)); // an own start of this process
    CHECK(!adoptedSplitNeedsReapply(true, true, true, false, A::NotApplied, true, false)); // provider / imported / unnamed
    CHECK(!adoptedSplitNeedsReapply(true, true, true, true, A::NotApplied, true, true));   // asked once already
    CHECK(!adoptedSplitNeedsReapply(true, true, true, true, A::Unknown, true, false));     // nothing known
    // with the applied file as the engine reads it for an adopted session: no file = NotApplied
    CHECK(adoptedSplitNeedsReapply(true, true, true, true, appliedFromFile(std::nullopt, true), true, false));
    CHECK(!adoptedSplitNeedsReapply(true, true, true, true, appliedFromFile(QByteArray("10841\n"), true), true, false));
}

int main()
{
    listText();
    atomicWrite();
    gate();
    parity();
    liveFact();
    applied();
    dnsMask();
    probeDirect();
    revoke();
    refreshGate();
    adopted();
    dnsMaskOnlyByCore();
    appliedReadEveryTime();
    followSeeding();
    adoptedReapply();
    std::printf("direct_split_list_check: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}

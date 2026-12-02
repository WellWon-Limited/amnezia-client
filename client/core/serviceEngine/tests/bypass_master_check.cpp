// AVPN «Доступ к сайтам РФ» (owner 26.11.2026): the switch's value (BypassMaster.h) - the stored AvpnBypass/masterOn, on
// when absent, on every platform - and the store reading in a scratch settings file. Where the mode's sites go directly is
// the route budget's business (RouteBudget.h, tests/route_budget_check.cpp). Build/run: tests/build_bypass_master.sh
#include "../BypassMaster.h"

#include <QCoreApplication>
#include <QSettings>
#include <QTemporaryDir>
#include <cstdio>

using namespace avpn;

static int g_fail = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                            \
            ++g_fail;                                                                              \
        }                                                                                          \
    } while (0)

static void value()
{
    CHECK(bypassMasterValue(std::nullopt));  // never stored (new install): on, as on every platform
    CHECK(bypassMasterValue(true));          // stored on - also 141's Qt-written default or its toggle: on
    CHECK(!bypassMasterValue(false));        // stored off: off
    CHECK(kBypassMasterKey == QStringLiteral("AvpnBypass/masterOn"));
}

// Round 59 review, finding 2: the one predicate of the site routes (seed, up(), RU-sites check, Doctor)
static void sitesOn()
{
    CHECK(bypassSitesOn(true, kRouteBudgetUnlimited));   // off Android, Android 12 and lower: the switch itself
    CHECK(!bypassSitesOn(false, kRouteBudgetUnlimited));
    CHECK(!bypassSitesOn(true, 0));                      // Android 13+ at N = 0: no site routes, the apps alone
    CHECK(!bypassSitesOn(false, 0));
    CHECK(bypassSitesOn(true, 500));                     // a budget: the switch
    CHECK(!bypassSitesOn(false, 500));
}

static void store()
{
    QTemporaryDir dir;
    CHECK(dir.isValid());
    QSettings s(dir.filePath(QStringLiteral("t.ini")), QSettings::IniFormat);
    CHECK(!storedBool(s, kBypassMasterKey).has_value());
    CHECK(bypassMasterOn(s));
    s.setValue(kBypassMasterKey, false);
    CHECK(!bypassMasterOn(s));
    s.setValue(kBypassMasterKey, true);
    CHECK(bypassMasterOn(s));
    // a test build of 15210ecdf..e8a24fa0a left AvpnBypass/masterOnChoice: ignored (the switch mirrored it into masterOn)
    s.setValue(QStringLiteral("AvpnBypass/masterOnChoice"), false);
    CHECK(bypassMasterOn(s));
    CHECK(bypassSitesOn(s)); // the host: unlimited budget, the switch is on
    s.setValue(kBypassMasterKey, false);
    CHECK(!bypassSitesOn(s));
    s.sync();
    QSettings again(dir.filePath(QStringLiteral("t.ini")), QSettings::IniFormat); // survives a restart (a new store)
    CHECK(storedBool(again, kBypassMasterKey) == std::optional<bool>(false));
    CHECK(!bypassMasterOn(again));
}

// AVPN two tiers (plan 2026-12-02-premium-tiers.md 18.12): «Доступ к сайтам РФ» is a Premium right. The mode in force is
// the switch AND the right; the right absent (an older server) = allowed; the switch is never touched by the right.
static void tierRight()
{
    CHECK(ruDirectAllowedValue(std::nullopt));
    CHECK(ruDirectAllowedValue(true));
    CHECK(!ruDirectAllowedValue(false));
    CHECK(bypassModeValue(true, true));
    CHECK(!bypassModeValue(true, false));   // Basic with the switch on: the whole tunnel
    CHECK(!bypassModeValue(false, true));
    CHECK(kRuDirectKey == QStringLiteral("AvpnTier/ruDirect"));

    QTemporaryDir dir;
    CHECK(dir.isValid());
    QSettings s(dir.filePath(QStringLiteral("t.ini")), QSettings::IniFormat);
    CHECK(ruDirectAllowed(s) && bypassModeOn(s) && bypassSitesOn(s)); // nothing stored: as before the tiers
    s.setValue(kRuDirectKey, false);
    CHECK(!ruDirectAllowed(s));
    CHECK(bypassMasterOn(s));     // the switch is kept (masterOn preserved)
    CHECK(!bypassModeOn(s));
    CHECK(!bypassSitesOn(s));     // every consumer of the site routes follows the right
    s.setValue(kRuDirectKey, true);
    CHECK(bypassModeOn(s) && bypassSitesOn(s)); // after a payment the mode comes back by itself
    s.remove(kRuDirectKey);
    CHECK(bypassModeOn(s));

    // a fresh right: re-apply only when the mode in force changes with the switch on; one notice per downgrade
    RuDirectChange c = decideRuDirectChange(true, false, true, false);
    CHECK(c.reapply && c.notify && !c.clearNotice);
    c = decideRuDirectChange(true, false, true, true);           // already told: no second notice
    CHECK(c.reapply && !c.notify);
    c = decideRuDirectChange(true, false, false, false);         // the switch off: nothing to change, nothing to say
    CHECK(!c.reapply && !c.notify);
    c = decideRuDirectChange(false, true, true, true);           // paid again: the split comes back, the notice re-arms
    CHECK(c.reapply && !c.notify && c.clearNotice);
    c = decideRuDirectChange(true, true, true, false);           // no change
    CHECK(!c.reapply && !c.notify && !c.clearNotice);
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    value();
    sitesOn();
    store();
    tierRight();
    if (g_fail == 0)
        std::printf("bypass_master_check: OK\n");
    return g_fail == 0 ? 0 : 1;
}

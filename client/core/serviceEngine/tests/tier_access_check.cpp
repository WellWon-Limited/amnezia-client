// AVPN two tiers (plan docs/plans/2026-12-02-premium-tiers.md 7, 3.4-3.5, 15.9, 18; contract 1.23.0): parsing of the tier,
// the access block and the locked nodes (TierAccess.h). The key property: a body of an older server (no field at all)
// reads as "nothing known", so the app keeps today's screens. Build/run: tests/build_tier_access.sh
#include "../TierAccess.h"

#include <QJsonDocument>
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

static QJsonObject obj(const char *json)
{
    return QJsonDocument::fromJson(QByteArray(json)).object();
}

static void olderServer()
{
    const TierAccess t = parseTierAccess(obj(R"({"version":1,"expires_at":"2027-01-14T00:00:00Z","nodes":[]})"));
    CHECK(t.tier == Tier::Unknown);
    CHECK(!t.hasAccess && t.state.isEmpty());
    CHECK(!t.ruDirect.has_value());
    CHECK(!t.cta.present && !t.promisedDay.present);
    CHECK(t.lockedNodes.isEmpty());
    CHECK(!t.hasStats);
    CHECK(!dropNodeForTier(t.tier, true)); // nothing is dropped for an older server
}

static void tiers()
{
    CHECK(tierFromWire(QJsonValue(QStringLiteral("premium"))) == Tier::Premium);
    CHECK(tierFromWire(QJsonValue(QStringLiteral("base"))) == Tier::Basic);
    CHECK(tierFromWire(QJsonValue(QStringLiteral("Base"))) == Tier::Basic);
    // contract 1.23.0: premium | base only (trial = premium); anything else reads as absent
    CHECK(tierFromWire(QJsonValue(QStringLiteral("basic"))) == Tier::Unknown);
    CHECK(tierFromWire(QJsonValue(QStringLiteral("trial"))) == Tier::Unknown);
    CHECK(tierFromWire(QJsonValue(QStringLiteral("gold"))) == Tier::Unknown);
    CHECK(tierFromWire(QJsonValue(3)) == Tier::Unknown);
    CHECK(QString::fromLatin1(tierName(Tier::Basic)) == QStringLiteral("basic"));
    // access.tier wins over the root's
    CHECK(parseTierAccess(obj(R"({"tier":"premium","access":{"tier":"base"}})")).tier == Tier::Basic);
    CHECK(parseTierAccess(obj(R"({"tier":"premium","access":{"state":"active"}})")).tier == Tier::Premium);
}

static void accessBlock()
{
    const TierAccess t = parseTierAccess(obj(R"({
        "tier":"base",
        "access":{"state":"Expired","ends_at":"2026-12-03T14:05:00+03:00","grace_until":"2026-12-03T15:05:00+03:00",
          "features":{"ru_direct":false,"ru_direct_reason":"tier_basic"},
          "cta":{"label":"Как продлить доступ","note":"Тарифы и оплата — на сайте tribevpn.com","kind":"web_link"},
          "promised_day":{"available":true,"reason":null,"next_available_at":null,"active_until":null,"debt_days":0,
                          "label":"Обещанный платёж — ещё 1 день","note":"Следующая оплата будет на 1 день короче"},
          "stats":{"servers":231,"countries":20,"own_servers":8}},
        "locked_nodes":[{"host_id":7,"location":"de","label":"Германия 1","country_code":"de","region":"eu","proto":"awg","tier_required":"premium"},
                        {"host_id":0,"label":"","country_code":""},
                        "junk"]})"));
    CHECK(t.tier == Tier::Basic);
    CHECK(t.hasAccess && t.state == QStringLiteral("expired"));
    CHECK(t.endsAt == QStringLiteral("2026-12-03T14:05:00+03:00"));
    CHECK(t.ruDirect == std::optional<bool>(false));
    CHECK(t.ruDirectReason == QStringLiteral("tier_basic"));
    CHECK(t.cta.present && t.cta.kind == QStringLiteral("web_link"));
    CHECK(t.cta.label == QStringLiteral("Как продлить доступ"));
    CHECK(t.promisedDay.present && t.promisedDay.available && t.promisedDay.debtDays == 0);
    CHECK(t.promisedDay.label == QStringLiteral("Обещанный платёж — ещё 1 день"));
    CHECK(t.promisedDay.note == QStringLiteral("Следующая оплата будет на 1 день короче"));
    CHECK(t.hasStats && t.statsServers == 231 && t.statsCountries == 20 && t.statsOwnServers == 8);
    CHECK(t.lockedNodes.size() == 1);                       // the empty row and the junk entry are skipped
    CHECK(t.lockedNodes.first().countryCode == QStringLiteral("DE"));
    CHECK(t.lockedNodes.first().hostId == 7);
    CHECK(dropNodeForTier(t.tier, true) && !dropNodeForTier(t.tier, false));
    CHECK(!dropNodeForTier(Tier::Premium, true) && !dropNodeForTier(Tier::Unknown, true));

    // the App Store fallback: the same words, no action; an unknown kind is the owner's button
    CHECK(parseTierAccess(obj(R"({"access":{"cta":{"label":"x","kind":"info"}}})")).cta.kind == QStringLiteral("info"));
    CHECK(parseTierAccess(obj(R"({"access":{"cta":{"label":"x","kind":"store"}}})")).cta.kind == QStringLiteral("web_link"));
    // a wrong type reads as absent
    const TierAccess w = parseTierAccess(obj(R"({"access":{"features":{"ru_direct":"no"},"stats":{"servers":-3}}})"));
    CHECK(!w.ruDirect.has_value() && !w.hasStats);
    CHECK(!parseTierAccess(obj(R"({"access":{"stats":{"servers":12}}})")).hasStats); // countries missing: no figures
}

// contract 1.23.1: the trial mark, its end and the server's tier-line text; absent = not on trial, no server text
static void trialMark()
{
    const TierAccess t = parseTierAccess(obj(R"({"tier":"premium","access":{"state":"active","tier":"premium",
        "trial":true,"trial_ends_at":"2027-01-17T12:00:00Z","plan_label":"Пробный Premium"}})"));
    CHECK(t.tier == Tier::Premium && t.trial);
    CHECK(t.trialEndsAt == QStringLiteral("2027-01-17T12:00:00Z"));
    CHECK(t.planLabel == QStringLiteral("Пробный Premium"));
    const TierAccess paid = parseTierAccess(obj(R"({"access":{"tier":"premium","trial":false,"trial_ends_at":null,"plan_label":"Premium"}})"));
    CHECK(!paid.trial && paid.trialEndsAt.isEmpty() && paid.planLabel == QStringLiteral("Premium"));
    const TierAccess older = parseTierAccess(obj(R"({"access":{"tier":"premium"}})"));
    CHECK(!older.trial && older.trialEndsAt.isEmpty() && older.planLabel.isEmpty());
    CHECK(!parseTierAccess(obj(R"({"access":{"trial":"yes"}})")).trial); // a wrong type reads as absent
}

static void nodeTier()
{
    CHECK(nodeTierIsPremium(obj(R"({"tier":"premium"})")));
    CHECK(nodeTierIsPremium(obj(R"({"tier":"PREMIUM"})")));
    CHECK(!nodeTierIsPremium(obj(R"({"tier":"base"})")));
    CHECK(!nodeTierIsPremium(obj(R"({"premium":true})")));  // not a contract field
    CHECK(!nodeTierIsPremium(obj(R"({"node_id":"n1"})")));   // an older server: no badge
}

static void promisedDay()
{
    CHECK(promisedDayOutcome(200, {}) == QStringLiteral("ok"));
    CHECK(promisedDayOutcome(409, obj(R"({"code":"cooldown","next_available_at":"x"})")) == QStringLiteral("cooldown"));
    CHECK(promisedDayOutcome(409, obj(R"({"detail":{"code":"debt_unpaid"}})")) == QStringLiteral("debt_unpaid"));
    CHECK(promisedDayOutcome(409, {}) == QStringLiteral("unavailable"));
    CHECK(promisedDayOutcome(403, obj(R"({"code":"brand"})")) == QStringLiteral("brand"));
    CHECK(promisedDayOutcome(403, {}) == QStringLiteral("blocked"));
    CHECK(promisedDayOutcome(409, obj(R"({"code":"ip_limit"})")) == QStringLiteral("ip_limit"));
    CHECK(promisedDayOutcome(409, obj(R"({"detail":{"code":"capacity","next_available_at":null}})")) == QStringLiteral("capacity"));
    CHECK(promisedDayOutcome(404, obj(R"({"code":"disabled"})")) == QStringLiteral("disabled"));
    CHECK(promisedDayOutcome(404, {}) == QStringLiteral("disabled"));
    CHECK(promisedDayOutcome(0, {}) == QStringLiteral("network"));
    CHECK(promisedDayOutcome(502, {}) == QStringLiteral("network"));
    CHECK(promisedDayTerminal(QStringLiteral("ok")) && promisedDayTerminal(QStringLiteral("cooldown")));
    CHECK(!promisedDayTerminal(QStringLiteral("network")));   // a retry keeps the same operation id
    // the id is reused for 10 minutes, never across a clock jump back, never when empty
    CHECK(reusePromisedOpId(QStringLiteral("u"), 1000, 1000 + 9 * 60 * 1000));
    CHECK(!reusePromisedOpId(QStringLiteral("u"), 1000, 1000 + 10 * 60 * 1000));
    CHECK(!reusePromisedOpId(QStringLiteral("u"), 5000, 4000));
    CHECK(!reusePromisedOpId(QString(), 1000, 1001));
}

static void channel()
{
#if !defined(Q_OS_ANDROID)
    CHECK(distributionChannel().isEmpty()); // the field is Android-only
#endif
}

int main()
{
    channel();
    olderServer();
    tiers();
    accessBlock();
    nodeTier();
    trialMark();
    promisedDay();
    if (g_fail == 0)
        std::printf("tier_access_check: OK\n");
    return g_fail == 0 ? 0 : 1;
}

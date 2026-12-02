#pragma once

// AVPN two tiers (plan docs/plans/2026-12-02-premium-tiers.md sections 7, 15.9, 18; contract 1.23.0): the device's
// tier and its access block in GET /v1/subscription. Every field is optional and only ADDS: a server before 1.23.0
// sends none of them and the app behaves exactly as before - no tier line, no Premium badge, no locked rows, the old
// expired CTA, «Доступ к сайтам РФ» follows the switch alone. Pure parsing and decisions (QtCore only), covered by
// tests/tier_access_check.cpp (tests/build_tier_access.sh).
//
// Wire shape read here (unknown keys are ignored, a wrong type reads as absent):
// (tribe-backend api/openapi.yaml 1.23.0: Subscription.tier, LockedNode, SubscriptionAccess, AccessCta, AccessFeatures,
// PromisedDayState, LockSheetStats; handoff docs/handoffs/2026-12-02-premium-tiers-client.md):
//   tier                       "premium" | "base" (trial = premium)            (root; access.tier wins when both come)
//   access.state               "active" | "expiring" | "grace" | "promised" | "expired"
//   access.ends_at, access.grace_until                                         ISO-8601
//   access.features.ru_direct  bool, access.features.ru_direct_reason          "tier_basic" | null
//   access.cta                 { label, note, kind: "web_link" | "info" }
//   access.promised_day        { available, reason, next_available_at, active_until, debt_days, label, note }
//   access.stats               { servers, countries, own_servers }             the lock sheet's tiles
//   access.trial, access.trial_ends_at, access.plan_label                      1.23.1: the free trial (on Premium),
//                                                                              its end, the server's tier-line text
//   locked_nodes[]             { host_id, location, label, country_code, region, proto, tier_required }
//   nodes[].tier               "premium" | "base"

#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QList>
#include <QString>
#include <optional>

namespace avpn {

enum class Tier { Unknown, Premium, Basic };

inline Tier tierFromWire(const QJsonValue &v)
{
    if (!v.isString())
        return Tier::Unknown;
    const QString t = v.toString().trimmed().toLower();
    if (t == QLatin1String("premium"))
        return Tier::Premium;
    if (t == QLatin1String("base"))
        return Tier::Basic;
    return Tier::Unknown; // a value this build does not know: as if absent (no tier line, no locks)
}

inline const char *tierName(Tier t)
{
    switch (t) {
    case Tier::Premium: return "premium";
    case Tier::Basic: return "basic"; // the UI's name; the wire value is "base"
    case Tier::Unknown: break;
    }
    return "";
}

// A server the device's tier does not open (Basic sees our servers locked). No endpoint, key or credential by contract.
struct LockedNode {
    int hostId = 0;
    QString location;
    QString label;
    QString countryCode;
    QString region;
    QString proto;
    QString tierRequired;
};

// The one renewal button (owner 02.12: the same on every platform, the cabinet through the one-time web link).
struct AccessCta {
    bool present = false;
    QString label;
    QString note;
    QString kind;   // "web_link" (POST /v1/cabinet/web-link { intent: renew }) | "info" (the same words, no action)
};

struct PromisedDayInfo {
    bool present = false;
    bool available = false;
    QString reason;
    QString nextAvailableAt;
    QString activeUntil;
    int debtDays = 0;
    QString label;  // the button's words from the server (the same on every platform)
    QString note;   // the condition under them
};

struct TierAccess {
    Tier tier = Tier::Unknown;
    bool hasAccess = false;            // the access object came
    QString state;                     // "" = no access block
    QString endsAt;
    QString graceUntil;
    std::optional<bool> ruDirect;      // absent = the right is not sent (an older server): allowed
    QString ruDirectReason;
    AccessCta cta;
    PromisedDayInfo promisedDay;
    bool hasStats = false;             // access.stats came (else the sheet shows no figures)
    int statsServers = 0;
    int statsCountries = 0;
    int statsOwnServers = 0;
    bool trial = false;                // 1.23.1: the key is on its free trial (tier is premium then)
    QString trialEndsAt;               // 1.23.1: the trial's end (empty when not on trial)
    QString planLabel;                 // 1.23.1: the server's text of the tier line («Пробный Premium» / «Premium» / «Basic»)
    QList<LockedNode> lockedNodes;
};

namespace tierdetail {
inline QString str(const QJsonObject &o, const char *key)
{
    const QJsonValue v = o.value(QLatin1String(key));
    return v.isString() ? v.toString().trimmed() : QString();
}
inline int nonNegInt(const QJsonObject &o, const char *key, int fallback)
{
    const QJsonValue v = o.value(QLatin1String(key));
    if (!v.isDouble())
        return fallback;
    const double d = v.toDouble();
    return (d >= 0 && d < 1e9) ? int(d) : fallback;
}
} // namespace tierdetail

inline TierAccess parseTierAccess(const QJsonObject &root)
{
    using namespace tierdetail;
    TierAccess out;
    out.tier = tierFromWire(root.value(QStringLiteral("tier")));
    const QJsonValue av = root.value(QStringLiteral("access"));
    if (av.isObject()) {
        const QJsonObject a = av.toObject();
        out.hasAccess = true;
        const Tier inner = tierFromWire(a.value(QStringLiteral("tier")));
        if (inner != Tier::Unknown)
            out.tier = inner;
        out.state = str(a, "state").toLower();
        out.endsAt = str(a, "ends_at");
        out.graceUntil = str(a, "grace_until");
        const QJsonObject f = a.value(QStringLiteral("features")).toObject();
        const QJsonValue rd = f.value(QStringLiteral("ru_direct"));
        if (rd.isBool())
            out.ruDirect = rd.toBool();
        out.ruDirectReason = str(f, "ru_direct_reason");
        const QJsonValue cv = a.value(QStringLiteral("cta"));
        if (cv.isObject()) {
            const QJsonObject c = cv.toObject();
            out.cta.label = str(c, "label");
            out.cta.note = str(c, "note");
            out.cta.kind = str(c, "kind").toLower();
            if (out.cta.kind != QLatin1String("info"))
                out.cta.kind = QStringLiteral("web_link"); // unknown kind: the button the owner chose for every platform
            out.cta.present = true;
        }
        const QJsonValue pv = a.value(QStringLiteral("promised_day"));
        if (pv.isObject()) {
            const QJsonObject p = pv.toObject();
            out.promisedDay.present = true;
            out.promisedDay.available = p.value(QStringLiteral("available")).toBool(false);
            out.promisedDay.reason = str(p, "reason");
            out.promisedDay.nextAvailableAt = str(p, "next_available_at");
            out.promisedDay.activeUntil = str(p, "active_until");
            out.promisedDay.debtDays = nonNegInt(p, "debt_days", 0);
            out.promisedDay.label = str(p, "label");
            out.promisedDay.note = str(p, "note");
        }
        out.trial = a.value(QStringLiteral("trial")).toBool(false);
        out.trialEndsAt = out.trial ? str(a, "trial_ends_at") : QString();
        out.planLabel = str(a, "plan_label");
        const QJsonValue sv = a.value(QStringLiteral("stats"));
        if (sv.isObject()) {
            const QJsonObject st = sv.toObject();
            const int servers = nonNegInt(st, "servers", -1);
            const int countries = nonNegInt(st, "countries", -1);
            if (servers >= 0 && countries >= 0) { // LockSheetStats requires both (and own_servers)
                out.hasStats = true;
                out.statsServers = servers;
                out.statsCountries = countries;
                out.statsOwnServers = nonNegInt(st, "own_servers", 0);
            }
        }
    }
    for (const QJsonValue &v : root.value(QStringLiteral("locked_nodes")).toArray()) {
        if (!v.isObject())
            continue;
        const QJsonObject o = v.toObject();
        LockedNode n;
        n.hostId = nonNegInt(o, "host_id", 0);
        n.location = str(o, "location");
        n.label = str(o, "label");
        n.countryCode = str(o, "country_code").toUpper();
        n.region = str(o, "region");
        n.proto = str(o, "proto").toLower();
        n.tierRequired = str(o, "tier_required").toLower();
        if (n.label.isEmpty() && n.countryCode.isEmpty())
            continue; // nothing to show
        out.lockedNodes.append(n);
    }
    return out;
}

// A subscription node of our own Premium servers (nodes[].tier "premium"): the Premium badge. A provider stub is "base".
inline bool nodeTierIsPremium(const QJsonObject &node)
{
    const QJsonValue t = node.value(QStringLiteral("tier"));
    return t.isString() && t.toString().trimmed().toLower() == QLatin1String("premium");
}

// Section 15.9: a Basic device never keeps our nodes in its pool, even if a server sent one by mistake.
inline bool dropNodeForTier(Tier tier, bool nodePremium)
{
    return tier == Tier::Basic && nodePremium;
}

// ---- «Обещанный платёж» (section 3.4): one operation id per press, kept for retries up to 10 minutes ----
inline const QString kPromisedOpIdKey = QStringLiteral("AvpnTier/promisedOpId");
inline const QString kPromisedOpAtKey = QStringLiteral("AvpnTier/promisedOpAtMs");
constexpr qint64 kPromisedOpReuseMs = 10 * 60 * 1000;

inline bool reusePromisedOpId(const QString &storedId, qint64 storedAtMs, qint64 nowMs)
{
    return !storedId.isEmpty() && storedAtMs > 0 && nowMs >= storedAtMs && nowMs - storedAtMs < kPromisedOpReuseMs;
}

// The outcome of POST /v1/subscription/promised-day for the button: "ok", the server's TierError code, or "network".
// 200 - ok; 409 (not_expired | debt_unpaid | cooldown | fingerprint_cooldown | no_fingerprint | traffic_exhausted |
// ip_limit | capacity | already_granted), 403 (blocked | brand) and 404 (disabled) carry { code } (also inside
// FastAPI's { detail: { code } }); anything else - network.
inline QString promisedDayOutcome(int httpCode, const QJsonObject &body)
{
    if (httpCode >= 200 && httpCode < 300)
        return QStringLiteral("ok");
    if (httpCode == 404) {
        QJsonObject o = body.value(QStringLiteral("detail")).isObject() ? body.value(QStringLiteral("detail")).toObject() : body;
        const QString code = tierdetail::str(o, "code");
        return code.isEmpty() ? QStringLiteral("disabled") : code;
    }
    if (httpCode == 409 || httpCode == 403) {
        QJsonObject o = body;
        if (o.value(QStringLiteral("detail")).isObject())
            o = o.value(QStringLiteral("detail")).toObject();
        const QString code = tierdetail::str(o, "code");
        return code.isEmpty() ? (httpCode == 403 ? QStringLiteral("blocked") : QStringLiteral("unavailable")) : code;
    }
    return QStringLiteral("network");
}

// The Android distribution channel the contract asks for (GET /v1/subscription, POST /v1/cabinet/web-link): "play" for a
// store build, "apk" for the site's APK; "" elsewhere (the field is Android-only; a build without it counts as APK).
inline QString distributionChannel()
{
#if defined(Q_OS_ANDROID)
#  ifdef TRIBE_STORE_BUILD
    return QStringLiteral("play");
#  else
    return QStringLiteral("apk");
#  endif
#else
    return QString();
#endif
}

// A terminal answer: the stored operation id is dropped (a retry after it is a new press).
inline bool promisedDayTerminal(const QString &outcome) { return outcome != QLatin1String("network"); }

} // namespace avpn

// AVPN (Доктор D-3 п.26): юнит чистой логики RU-split-дозорного — классификация проб,
// правило «отчёт только на смене состояния + 1/сутки», клампы, парс вахт-листа.
// Запуск: tests/build_rusentinel_check.sh (только QtCore; QObject-часть класса не собирается —
// подключается только namespace rusentinel через сам заголовок при собранных Qt-хедерах).
#include "../RuSplitSentinel.h"

#include <cstdio>

static int g_fail = 0;
#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) { std::printf("FAIL: %s\n", msg); ++g_fail; }           \
        else         { std::printf("ok:   %s\n", msg); }                     \
    } while (0)

int main()
{
    using namespace avpn::rusentinel;

    // классификация
    CHECK(classifyProbe(0, 200) == QLatin1String("ok"), "classify: 200 -> ok");
    CHECK(classifyProbe(0, 301) == QLatin1String("ok"), "classify: 301 -> ok (редирект = довели)");
    CHECK(classifyProbe(0, 503) == QLatin1String("http_5xx"), "classify: 503 -> http_5xx");
    CHECK(classifyProbe(3, 0) == QLatin1String("dns"), "classify: HostNotFound -> dns");
    CHECK(classifyProbe(4, 0) == QLatin1String("timeout"), "classify: Timeout -> timeout");
    CHECK(classifyProbe(6, 0) == QLatin1String("tls"), "classify: SslHandshake -> tls");
    CHECK(classifyProbe(99, 0) == QLatin1String("net"), "classify: прочее -> net");
    CHECK(probeOk(QStringLiteral("http_5xx")), "probeOk: 5xx = сайт болеет, маршрут довёл");
    CHECK(!probeOk(QStringLiteral("timeout")), "probeOk: timeout = недоступен");

    // правило отчёта: только переходы, суточный троттлинг
    CHECK(shouldReport(1, false, -1, 100), "report: был ok -> стал fail = слать");
    CHECK(shouldReport(0, true, -1, 100), "report: был fail -> восстановился = слать");
    CHECK(!shouldReport(1, true, -1, 100), "report: ok -> ok = молчим");
    CHECK(!shouldReport(0, false, -1, 100), "report: fail -> fail = молчим (уже слали)");
    CHECK(!shouldReport(-1, true, -1, 100), "report: первый раз и всё ок = молчим");
    CHECK(shouldReport(-1, false, -1, 100), "report: первый раз и сразу fail = слать");
    CHECK(!shouldReport(1, false, 100, 100), "report: переход, но сегодня уже слали = троттлинг");
    CHECK(shouldReport(1, false, 99, 100), "report: переход, слали вчера = слать");

    // кламп интервала
    CHECK(clampIntervalHours(0) == 6, "interval: нет ключа -> 6ч");
    CHECK(clampIntervalHours(0.5) == 1, "interval: низ -> 1ч");
    CHECK(clampIntervalHours(100) == 48, "interval: верх -> 48ч");
    CHECK(clampIntervalHours(12) == 12, "interval: валидный проходит");

    CHECK(reportType(true) == QLatin1String("rusplit_fail"), "failure/mixed round keeps failure type");
    CHECK(reportType(false) == QLatin1String("rusplit_recovered"), "recovery round has a distinct type");

    // парс вахт-листа
    QString n, u;
    CHECK(parseWatchEntry(QStringLiteral("Аэрофлот|https://www.aeroflot.ru/"), n, u)
              && n == QStringLiteral("Аэрофлот") && u == QLatin1String("https://www.aeroflot.ru/"),
          "parse: Имя|URL");
    CHECK(parseWatchEntry(QStringLiteral("https://ya.ru/x"), n, u) && n == QLatin1String("ya.ru"),
          "parse: голый URL -> имя = хост");
    CHECK(!parseWatchEntry(QStringLiteral("мусор"), n, u), "parse: не-URL отбрасывается");

    // Release 147 (diagnosis 09.12): a round that crossed a sleep or a suspension is dropped (wall-clock span > budget)
    CHECK(kRoundBudgetMs == 20000, "span: budget = 8 s probes + 6 s tunnel check + 6 s slack");
    CHECK(!roundSpanTooLong(1000000, 1000000 + 14000), "span: a normal round (14 s) is kept");
    CHECK(!roundSpanTooLong(1000000, 1000000 + 20000), "span: exactly the budget is kept");
    CHECK(roundSpanTooLong(1000000, 1000000 + 20001), "span: over the budget is dropped");
    CHECK(roundSpanTooLong(1000000, 1000000 + 6 * 3600 * 1000LL), "span: a round across a 6 h sleep is dropped");
    CHECK(roundSpanTooLong(1000000, 999000), "span: the wall clock went back -> dropped (no verdict on a broken clock)");
    CHECK(!roundSpanTooLong(0, 5000000), "span: no recorded start -> nothing to judge");

    // Release 147, review round 2 (F5): the mobile app states -> suspend / resume of the check
    CHECK(appStateEdge(Qt::ApplicationActive) == AppStateEdge::Resume, "app state: Active -> resume");
    CHECK(appStateEdge(Qt::ApplicationSuspended) == AppStateEdge::Suspend, "app state: Suspended -> suspend");
    CHECK(appStateEdge(Qt::ApplicationHidden) == AppStateEdge::Suspend, "app state: Hidden -> suspend");
    CHECK(appStateEdge(Qt::ApplicationInactive) == AppStateEdge::None, "app state: Inactive (switcher) -> nothing");

    // Release 147: the session facts of a report (transport, node kind, the split's mechanism)
    const QJsonObject provider{{QStringLiteral("proto"), QStringLiteral("xray")}, {QStringLiteral("upstream"), true},
                               {QStringLiteral("split_on"), true}, {QStringLiteral("split_mech"), QStringLiteral("routes")},
                               {QStringLiteral("sites_direct"), true}, {QStringLiteral("liauto_direct"), true},
                               {QStringLiteral("ru_node"), false}, {QStringLiteral("profile_id"), QStringLiteral("p-secret")}};
    QJsonObject f = sessionFactsFrom(provider);
    CHECK(f.value(QStringLiteral("transport")).toString() == QLatin1String("xray"), "facts: provider -> transport xray");
    CHECK(f.value(QStringLiteral("node_kind")).toString() == QLatin1String("provider"), "facts: upstream -> node_kind provider");
    CHECK(f.value(QStringLiteral("split_mech")).toString() == QLatin1String("routes") && f.value(QStringLiteral("split_on")).toBool(),
          "facts: the split's mechanism is carried");
    CHECK(f.value(QStringLiteral("sites_direct")).toBool(), "facts: RU sites direct is carried (F14)");
    CHECK(!f.contains(QStringLiteral("profile_id")), "facts: nothing beyond the listed keys (no profile id)");
    const QJsonObject ownAwg{{QStringLiteral("proto"), QStringLiteral("awg")}, {QStringLiteral("split_on"), false},
                             {QStringLiteral("split_mech"), QStringLiteral("off")}, {QStringLiteral("split_off"), QStringLiteral("ru_exit")}};
    f = sessionFactsFrom(ownAwg);
    CHECK(f.value(QStringLiteral("transport")).toString() == QLatin1String("awg")
              && f.value(QStringLiteral("node_kind")).toString() == QLatin1String("own")
              && f.value(QStringLiteral("split_off")).toString() == QLatin1String("ru_exit"),
          "facts: own AmneziaWG on an RU node");
    f = sessionFactsFrom({});
    CHECK(f.value(QStringLiteral("transport")).toString() == QLatin1String("unknown")
              && f.value(QStringLiteral("node_kind")).toString() == QLatin1String("unknown") && !f.contains(QStringLiteral("split_on")),
          "facts: no start of this process (adopted session) -> unknown, never a guess");
    const QJsonObject rep{{QStringLiteral("type"), QStringLiteral("rusplit_fail")}, {QStringLiteral("schema"), 1},
                          {QStringLiteral("tunnel_alive"), true}};
    const QJsonObject out = withSessionFacts(rep, sessionFactsFrom(provider));
    CHECK(out.value(QStringLiteral("schema")).toInt() == 2, "report: schema 2");
    CHECK(out.value(QStringLiteral("type")).toString() == QLatin1String("rusplit_fail")
              && out.value(QStringLiteral("tunnel_alive")).toBool(), "report: its own keys are kept");
    CHECK(out.value(QStringLiteral("transport")).toString() == QLatin1String("xray")
              && out.value(QStringLiteral("node_kind")).toString() == QLatin1String("provider")
              && out.value(QStringLiteral("split_mech")).toString() == QLatin1String("routes"),
          "report: carries transport, node kind and the split's mechanism");
    const QJsonObject clash = withSessionFacts(QJsonObject{{QStringLiteral("transport"), QStringLiteral("mine")}},
                                               sessionFactsFrom(provider));
    CHECK(clash.value(QStringLiteral("transport")).toString() == QLatin1String("mine"), "report: its own key wins over a fact");

    if (g_fail) { std::printf(">>> ПРОВАЛОВ: %d\n", g_fail); return 1; }
    std::printf(">>> ВСЕ ПРОВЕРКИ ЗЕЛЁНЫЕ\n");
    return 0;
}

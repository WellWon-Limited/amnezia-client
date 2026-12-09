#pragma once
// AVPN (Доктор D-3 п.26, 2026-07-17): RU-split-дозорный — приложение САМО замечает
// «сайт РФ не открывается у клиента» и шлёт телеметрию БЕЗ участия юзера (кейс Аэрофлота).
// Механика: server-driven вахт-лист lists.rusplit_watch (фолбэк вкомпилен), фоновая проба
// после коннекта при включённом «Доступе к РФ» + раз в numbers.rusplit_watch_interval_h.
// Анти-шум: отчёт ТОЛЬКО на смене состояния ok<->fail (+ не чаще 1/сутки на target).
// Kill-switch features.rusplit_sentinel. ПРИВАТНОСТЬ: пробуем только НАШ вахт-лист —
// реальный браузинг пользователя не отслеживается никогда (философия анонимности).
// Спека: tribe-front docs/superpowers/specs/2026-07-17-doctor-v2-roadmap.md п.26.

#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <functional>

class QNetworkAccessManager;

namespace avpn {

// ── чистая логика (юнит tests/rusplit_sentinel_check.cpp) ─────────────────────────────────

namespace rusentinel {

inline QString reportType(bool hasFailureTransition)
{
    return hasFailureTransition ? QStringLiteral("rusplit_fail") : QStringLiteral("rusplit_recovered");
}


// Класс ошибки пробы по (QNetworkReply::NetworkError, httpCode). Категории обезличены.
//   qtError: значение enum как int (0 = NoError); httpCode: 0 = ответа не было.
inline QString classifyProbe(int qtError, int httpCode)
{
    if (httpCode > 0 && httpCode < 500)
        return QStringLiteral("ok");         // любой осмысленный ответ = сайт доступен
    if (httpCode >= 500)
        return QStringLiteral("http_5xx");   // дошли, но сайту плохо (не наша маршрутизация)
    switch (qtError) {                        // ответа не было — по транспортной причине
    case 3:  return QStringLiteral("dns");            // HostNotFoundError
    case 1:  return QStringLiteral("refused");        // ConnectionRefusedError
    case 4:  return QStringLiteral("timeout");        // TimeoutError
    case 2:  return QStringLiteral("closed");         // RemoteHostClosedError
    case 6:  return QStringLiteral("tls");            // SslHandshakeFailedError
    case 0:  return QStringLiteral("ok");             // NoError без кода (редко) — не пугаем
    default: return QStringLiteral("net");
    }
}

inline bool probeOk(const QString &cls)
{
    // http_5xx = сайт сам болеет, маршрут ДОВЁЛ до него — для дозорного это «доступен»
    return cls == QLatin1String("ok") || cls == QLatin1String("http_5xx");
}

// Надо ли слать отчёт: ТОЛЬКО переходы состояния (ok->fail и fail->ok), троттлинг 1/сутки.
//   prevState: -1 = target ещё не видели; 0 = был fail; 1 = был ok.
//   lastReportDay/todayDay — дни с эпохи (для суточного троттлинга).
inline bool shouldReport(int prevState, bool nowOk, qint64 lastReportDay, qint64 todayDay)
{
    const int nowState = nowOk ? 1 : 0;
    if (prevState == nowState)
        return false;                        // состояние не менялось — молчим
    if (prevState == -1 && nowOk)
        return false;                        // первый раз увидели и всё ок — не о чем
    if (lastReportDay == todayDay)
        return false;                        // суточный троттлинг per-target
    return true;
}

// Кламп интервала фоновой пробы: 1..48 часов, дефолт 6.
inline int clampIntervalHours(double v)
{
    if (v != v || v <= 0) return 6;
    if (v < 1)  return 1;
    if (v > 48) return 48;
    return int(v);
}

// Фолбэк вахт-листа (ЕДИНЫЙ для дозорного и стадии «Сайты РФ» Доктора; server-driven
// lists.rusplit_watch, формат "Имя|URL"). Пересмотр 2026-07-22 (BUG-5): VK и Аэрофлот убраны —
// их бот-защита отвечает 418/403 и давала вечное ложное «Не открылись» в каждом отчёте;
// вместо них реальные маркеры рунета, которыми пользуются (Ozon/Wildberries/Госуслуги).
inline const QStringList &defaultWatch()
{
    static const QStringList w{
        QStringLiteral("Яндекс|https://ya.ru/"),
        QStringLiteral("Ozon|https://www.ozon.ru/"),
        QStringLiteral("Wildberries|https://www.wildberries.ru/"),
        QStringLiteral("Госуслуги|https://www.gosuslugi.ru/"),
    };
    return w;
}

// Парс элемента вахт-листа "Имя|https://url" -> (name, url); без '|' -> (host, url).
inline bool parseWatchEntry(const QString &entry, QString &name, QString &url)
{
    const int sep = entry.indexOf(QLatin1Char('|'));
    if (sep > 0) {
        name = entry.left(sep).trimmed();
        url = entry.mid(sep + 1).trimmed();
    } else {
        url = entry.trimmed();
        name = url;
        name.remove(QStringLiteral("https://")).remove(QStringLiteral("http://"));
        const int slash = name.indexOf(QLatin1Char('/'));
        if (slash > 0) name.truncate(slash);
    }
    return !url.startsWith(QStringLiteral("http")) ? false : !name.isEmpty();
}

// Release 147 (diagnosis 09.12: the owner's reports came at wake and at app resume): a round whose wall-clock span
// exceeds its budget crossed a sleep or a suspension - its timeouts say nothing about the RU sites. Budget: the
// parallel site probes (8 s transfer timeout) + the tunnel check (6 s) + 6 s slack. The wall clock (not a monotonic
// one) runs during sleep on every platform.
constexpr qint64 kRoundBudgetMs = 8000 + 6000 + 6000;

inline bool roundSpanTooLong(qint64 startWallMs, qint64 nowWallMs)
{
    return startWallMs > 0 && (nowWallMs - startWallMs > kRoundBudgetMs || nowWallMs < startWallMs);
}

// Release 147 (review round 2, F5): what an application state means for the check on iOS / Android - the app leaves the
// foreground (Suspended, Hidden) -> suspend; it comes back (Active) -> resume; Inactive (the app switcher, a system
// sheet) changes nothing. The engine's applicationStateChanged hook (mobile only; a hidden desktop window is normal).
enum class AppStateEdge { None, Suspend, Resume };

inline AppStateEdge appStateEdge(Qt::ApplicationState st)
{
    switch (st) {
    case Qt::ApplicationActive: return AppStateEdge::Resume;
    case Qt::ApplicationSuspended:
    case Qt::ApplicationHidden: return AppStateEdge::Suspend;
    default: return AppStateEdge::None;
    }
}

// The session a report is about (release 147): transport, own or provider node, and the RU split's mechanism - from the
// tunnel control's config report of the running start (VpnConnectionTunnelControl::lastConfigReport). Empty report
// (no start of this process yet, e.g. an adopted session) -> "unknown" facts, never a guess.
inline QJsonObject sessionFactsFrom(const QJsonObject &configReport)
{
    QJsonObject f;
    if (configReport.isEmpty()) {
        f.insert(QStringLiteral("transport"), QStringLiteral("unknown"));
        f.insert(QStringLiteral("node_kind"), QStringLiteral("unknown"));
        return f;
    }
    const QString proto = configReport.value(QStringLiteral("proto")).toString().toLower();
    f.insert(QStringLiteral("transport"), proto.contains(QLatin1String("xray")) ? QStringLiteral("xray")
                                                                                 : QStringLiteral("awg"));
    f.insert(QStringLiteral("node_kind"), configReport.value(QStringLiteral("upstream")).toBool()
                                                  ? QStringLiteral("provider") : QStringLiteral("own"));
    for (const char *k : {"split_on", "split_mech", "split_off", "sites_direct", "liauto_direct", "ru_node"}) {
        const QString key = QString::fromLatin1(k);
        if (configReport.contains(key))
            f.insert(key, configReport.value(key));
    }
    return f;
}

// The report with the session's facts (schema 2). The report's own keys win over a fact of the same name.
inline QJsonObject withSessionFacts(QJsonObject report, const QJsonObject &facts)
{
    for (auto it = facts.constBegin(); it != facts.constEnd(); ++it) {
        if (!report.contains(it.key()))
            report.insert(it.key(), it.value());
    }
    report.insert(QStringLiteral("schema"), 2);
    return report;
}

} // namespace rusentinel

// ── оркестрация (движок владеет, зовёт onTunnelStateChanged из changed()) ─────────────────

class RuSplitSentinel : public QObject {
    Q_OBJECT
public:
    // submit — отправка готового JSON-отчёта (движок: uploadReport quiet);
    // netType — контекст для отчёта ("cellular"/"wifi"/...);
    // masterOn — фактическое положение тумблера «Доступ к сайтам РФ».
    RuSplitSentinel(QNetworkAccessManager *nam,
                    std::function<void(const QJsonObject &)> submit,
                    std::function<QString()> netType,
                    std::function<bool()> masterOn,
                    QObject *parent = nullptr);

    // Дёргается из движка на каждом changed(): сам детектит фронт connected/idle.
    void onTunnelStateChanged(const QString &state);

    // Release 147: the facts of the running session for every report (sessionFactsFrom) and a journal line sink.
    void setSessionFacts(std::function<QJsonObject()> facts) { m_sessionFacts = std::move(facts); }
    void setJournal(std::function<void(const QString &)> journal) { m_journal = std::move(journal); }
    // Release 147: the app is suspended (iOS / Android background) or the system goes to sleep (macOS) - a round in
    // flight is void (its callbacks are dropped by the generation, as at a disconnect) and no round starts until
    // noteResumed(); resumed with the tunnel connected -> the interval restarts from now (an overdue tick does not fire
    // at the wake) and the next round runs after the same 20 s as at the connect edge.
    void noteSuspended();
    void noteResumed();

    // Scanner variant B (18.11): the last round's answer for the home banner - "ok" (the watched RU sites open),
    // "bad" (at least half of them do not open while the tunnel itself is alive: «Сайты РФ сейчас не открываются»),
    // "unknown" (no round yet, the internet itself was down, or the RU-sites switch is off).
    QString sitesState() const { return m_masterOn && !m_masterOn() ? QStringLiteral("unknown") : m_sitesState; }

signals:
    void sitesStateChanged();

private:
    void scheduleRun(int delayMs);
    void runProbes();
    void finishRound();

    QNetworkAccessManager *m_nam = nullptr;
    std::function<void(const QJsonObject &)> m_submit;
    std::function<QString()> m_netType;
    std::function<bool()> m_masterOn;

    QTimer m_kick;       // одноразовый прогон после коннекта (20с — дать сплиту посеяться)
    QTimer m_interval;   // фоновые прогоны раз в rusplit_watch_interval_h
    bool m_wasConnected = false;
    bool m_inFlight = false;
    int  m_gen = 0;      // инвалидация колбэков отменённого раунда
    bool m_suspended = false;      // release 147: between noteSuspended() and noteResumed()
    qint64 m_roundStartWallMs = 0; // release 147: the wall-clock start of the round in flight (roundSpanTooLong)
    std::function<QJsonObject()> m_sessionFacts;
    std::function<void(const QString &)> m_journal;

    struct Probe { QString name; QString cls; };
    QList<Probe> m_round;
    int m_pending = 0;
    bool m_tunnelAlive = false;
    QString m_sitesState = QStringLiteral("unknown");
};

} // namespace avpn

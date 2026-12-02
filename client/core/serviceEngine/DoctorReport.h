#pragma once
// AVPN (Доктор, 2026-07-17): чистая логика диагностики — вердикты стадий, сборка JSON-отчёта
// и человеческое резюме. БЕЗ I/O и Qt-сети: всё тестируется юнитом (tests/doctor_report_check.cpp).
// Оркестрация (фазы/таймеры/пробы/подъём туннеля) — в AvpnEngineQml.
//
// АКТИВНАЯ модель (v2): Доктор САМ поднимает VPN и тестирует РЕАЛЬНУЮ работу через туннель
// (не пассивно смотрит на выключенный VPN). Стадии: подключение (поднять+проверить данные) →
// серверы (где/качество) → сервисы (WhatsApp/TG/YT/IG через туннель) → скорость (бенч через туннель).
// Спека: tribe-front docs/superpowers/specs/2026-07-17-doctor-v1-design.md.

#include "CountryNames.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <QMap>
#include <QRegularExpression>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>

#include <algorithm>
#include <cmath>

namespace doctor {

// Статус стадии для UI и отчёта.
enum StageStatus { Skip = -1, Ok = 0, Warn = 1, Bad = 2 };

// AVPN (02.12.2026, Doctor in the person's language): one piece of a stage's note - its Russian source template (marked
// for lupdate with QT_TRANSLATE_NOOP, context "TribeDoctor") and the arguments that fill %1, %2, ... in order.
struct NotePart {
    QString tpl;
    QStringList args;
};

struct StageResult {
    QString id;              // connect|servers|services|speed
    int status = Ok;         // StageStatus
    QString note;            // короткая человеческая строка: по-русски (отчёт поддержке, тесты)
    QJsonObject data;        // сырые факты стадии (в отчёт)
    QList<NotePart> noteParts; // the same note, piece by piece, for the screen in the person's language (shownNote)
};

inline QString fillNote(const QString &tpl, const QStringList &args)
{
    QString s = tpl;
    for (const QString &a : args)
        s = s.arg(a);
    return s;
}
// The note of a stage: the Russian text goes to the report (support reads it), the template to the screen.
inline void setNote(StageResult &r, const char *tpl, const QStringList &args = {})
{
    r.noteParts = {NotePart{QString::fromUtf8(tpl), args}};
    r.note = fillNote(r.noteParts.first().tpl, args);
}
inline void addNote(StageResult &r, const char *tpl, const QStringList &args = {})
{
    r.noteParts.append(NotePart{QString::fromUtf8(tpl), args});
    r.note += fillNote(r.noteParts.last().tpl, args);
}
// What the screen shows: every piece translated (the app's translator; without one - the Russian source), then filled.
// A note set directly (no pieces) is shown as it is.
inline QString shownNote(const StageResult &r)
{
    if (r.noteParts.isEmpty())
        return r.note;
    QString out;
    for (const NotePart &p : r.noteParts)
        out += fillNote(QCoreApplication::translate("TribeDoctor", p.tpl.toUtf8().constData()), p.args);
    return out;
}

// numbers.diag_stage_timeout_ms: кламп 5с..60с (сторож фазы; стадия дольше — гасится с честным
// вердиктом, диагностика продолжается).
// Возврат выбора после перебора альтернатив и переключения Доктором: VPN остаётся включённым, если
// он был включён на старте Доктора или поднят сейчас. Правило пикера «туннель не поднят → только
// цель, намерение OFF» здесь неверно: туннель лежит, потому что его только что остановил сам Доктор
// (разбор журнала 26.09: полный Доктор оставлял VPN выключенным после неудачной последней
// альтернативы — «сам выключается»).
inline bool restoreKeepsConnected(bool connectedAtStart, bool tunnelUpNow)
{
    return connectedAtStart || tunnelUpNow;
}

inline int clampStageTimeoutMs(double v)
{
    if (v != v || v <= 0)      // NaN/нет ключа
        return 25000;
    if (v < 5000)  return 5000;
    if (v > 60000) return 60000;
    return int(v);
}

// Стадия 0 (D-3): СЕТЬ КЛИЕНТА — до подъёма туннеля. Captive-портал (отель/аэропорт),
// тип сети + поколение сотовой (3G сам по себе медленный — не вина VPN), metered/roaming,
// форс-прогон дифф-проб «белых списков» (валиден ТОЛЬКО при опущенном туннеле — пробы через
// туннель врут, тогда wlForced = -1).
//   captive: -1 не проверялось | 0 нет | 1 портал (generate_204 вернул редирект/чужое тело);
//   cellGen: "5g"/"lte"/"3g"/"2g"/"" (пусто = неизвестно/не сотовая);
//   metered/roaming: -1 неизвестно | 0 | 1;
//   wlForced: -1 не гонялись | 0 сеть нормальная | 1 сигнатура «белых списков»;
//   lanIpv6:  -1 не проверяли | 0 у сети нет глобального v6 | 1 есть (Ipv6Presence.h).
//
// IPv6 (волна 2026-09-08): туннель v4-only забирает `::/0` и роняет его без v6-источника
// (CONNECT-INVARIANTS §24) — адресат ТОЛЬКО с IPv6 при включённом VPN недостижим, и системная
// ошибка («Operation not permitted») об этом не говорит НИЧЕГО. Доктор — то место, куда человек
// приходит за причиной, поэтому строку произносим здесь. Правила: (а) только когда у сети
// реально есть глобальный v6 — иначе фраза пугает без повода; (б) статус стадии НЕ портим,
// это осознанная политика, а не поломка; (в) вердикты captive/«белые списки» важнее — там note
// занят настоящей проблемой.
inline StageResult networkStage(int captive, const QString &netType, const QString &cellGen,
                                int metered, int roaming, int wlForced,
                                const QString &carrier = QString(), int lanIpv6 = -1)
{
    StageResult r; r.id = QStringLiteral("network");
    if (captive >= 0) r.data.insert(QStringLiteral("captive"), captive == 1);
    if (!netType.isEmpty()) r.data.insert(QStringLiteral("net_type"), netType);
    if (!cellGen.isEmpty()) r.data.insert(QStringLiteral("cellular_gen"), cellGen);
    if (!carrier.isEmpty()) r.data.insert(QStringLiteral("carrier"), carrier); // MCC-MNC / ручной
    if (metered >= 0) r.data.insert(QStringLiteral("metered"), metered == 1);
    if (roaming >= 0) r.data.insert(QStringLiteral("roaming"), roaming == 1);
    if (wlForced >= 0) r.data.insert(QStringLiteral("wl_forced"), wlForced == 1);
    if (lanIpv6 >= 0)  r.data.insert(QStringLiteral("ipv6_lan"), lanIpv6 == 1);

    if (captive == 1) {
        r.status = Bad;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сеть требует входа — откройте браузер и залогиньтесь"));
        return r;
    }
    if (wlForced == 1) {
        r.status = Bad;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Оператор ограничивает интернет («белые списки»)"));
        return r;
    }
    const bool slowGen = cellGen == QLatin1String("2g") || cellGen == QLatin1String("3g");
    if (slowGen) {
        r.status = Warn;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сеть %1 — медленно само по себе, не из-за VPN"), {cellGen.toUpper()});
        return r;
    }
    r.status = Ok;
    if (netType == QLatin1String("cellular"))
        cellGen.isEmpty() ? setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сеть: сотовая"))
                          : setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сеть: сотовая %1"), {cellGen.toUpper()});
    else if (netType == QLatin1String("wifi"))
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сеть: Wi-Fi"));
    else if (netType == QLatin1String("ethernet"))
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сеть: проводная"));
    else
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сеть доступна"));
    if (roaming == 1)
        addNote(r, QT_TRANSLATE_NOOP("TribeDoctor", " (роуминг)"));
    if (lanIpv6 == 1)
        addNote(r, QT_TRANSLATE_NOOP("TribeDoctor", " · IPv6 отключён на время VPN"));
    return r;
}

// Стадия 1: ПОДКЛЮЧЕНИЕ (активная). Доктор поднял VPN (или он уже был поднят) и проверил,
// идут ли данные через туннель (проба + рост rx). Ловит «зелёный, но мёртвый» (S4-blackhole).
//   couldConnect — туннель поднялся до connected (или уже был);
//   dataFlows    — проба через туннель дошла (первый байт получен) ИЛИ rx подрос;
//   handshakeAgeSec — возраст последнего WG-handshake (для отчёта).
inline StageResult connectStage(bool couldConnect, bool dataFlows, qint64 handshakeAgeSec)
{
    StageResult r; r.id = QStringLiteral("connect");
    r.data.insert(QStringLiteral("could_connect"), couldConnect);
    r.data.insert(QStringLiteral("data_flows"), dataFlows);
    r.data.insert(QStringLiteral("handshake_age_sec"), double(handshakeAgeSec));
    if (!couldConnect) {
        r.status = Bad;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Не удалось подключиться к VPN"));
    } else if (!dataFlows) {
        r.status = Bad;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Подключено, но данные не проходят"));
    } else {
        r.status = Ok;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "VPN подключён — интернет работает"));
    }
    return r;
}

// ISO-3166 alpha-2 → русское название страны (наш пул нод). Фолбэк — код заглавными.
inline QString countryNameRu(const QString &code)
{
    const QString cc = code.trimmed().toUpper();
    static const QHash<QString, QString> t{
        {QStringLiteral("LV"), QStringLiteral("Латвия")},
        {QStringLiteral("FI"), QStringLiteral("Финляндия")},
        {QStringLiteral("NL"), QStringLiteral("Нидерланды")},
        {QStringLiteral("DE"), QStringLiteral("Германия")},
        {QStringLiteral("US"), QStringLiteral("США")},
        {QStringLiteral("GB"), QStringLiteral("Великобритания")},
        {QStringLiteral("FR"), QStringLiteral("Франция")},
        {QStringLiteral("SE"), QStringLiteral("Швеция")},
        {QStringLiteral("PL"), QStringLiteral("Польша")},
        {QStringLiteral("RU"), QStringLiteral("Россия")},
        {QStringLiteral("TR"), QStringLiteral("Турция")},
        {QStringLiteral("CH"), QStringLiteral("Швейцария")},
        {QStringLiteral("AT"), QStringLiteral("Австрия")},
        {QStringLiteral("CA"), QStringLiteral("Канада")},
        {QStringLiteral("JP"), QStringLiteral("Япония")},
        {QStringLiteral("SG"), QStringLiteral("Сингапур")},
        {QStringLiteral("HK"), QStringLiteral("Гонконг")},
        {QStringLiteral("ES"), QStringLiteral("Испания")},
        {QStringLiteral("IT"), QStringLiteral("Италия")},
        {QStringLiteral("EE"), QStringLiteral("Эстония")},
        {QStringLiteral("LT"), QStringLiteral("Литва")},
        {QStringLiteral("NO"), QStringLiteral("Норвегия")},
        {QStringLiteral("DK"), QStringLiteral("Дания")},
        {QStringLiteral("CZ"), QStringLiteral("Чехия")},
    };
    const auto it = t.constFind(cc);
    if (it != t.constEnd())
        return it.value();
    // every other ISO code (device test of 142: «Israel 1», «India 1», «Serbia 1» stayed English) - CountryNames.h
    const QString gen = avpn::countrynames::name(cc, QStringLiteral("ru"));
    return gen.isEmpty() ? cc : gen;
}

// 5.1.108: Spanish names for the same countries (QLocale::territoryToString is English only, so an
// es UI showed "Estonia"/"Finland"/"Germany" next to Spanish text). Fallback - the code in capitals.
inline QString countryNameEs(const QString &code)
{
    const QString cc = code.trimmed().toUpper();
    static const QHash<QString, QString> t{
        {QStringLiteral("LV"), QStringLiteral("Letonia")},
        {QStringLiteral("FI"), QStringLiteral("Finlandia")},
        {QStringLiteral("NL"), QStringLiteral("Países Bajos")},
        {QStringLiteral("DE"), QStringLiteral("Alemania")},
        {QStringLiteral("US"), QStringLiteral("EE. UU.")},
        {QStringLiteral("GB"), QStringLiteral("Reino Unido")},
        {QStringLiteral("FR"), QStringLiteral("Francia")},
        {QStringLiteral("SE"), QStringLiteral("Suecia")},
        {QStringLiteral("PL"), QStringLiteral("Polonia")},
        {QStringLiteral("RU"), QStringLiteral("Rusia")},
        {QStringLiteral("TR"), QStringLiteral("Turquía")},
        {QStringLiteral("CH"), QStringLiteral("Suiza")},
        {QStringLiteral("AT"), QStringLiteral("Austria")},
        {QStringLiteral("CA"), QStringLiteral("Canadá")},
        {QStringLiteral("JP"), QStringLiteral("Japón")},
        {QStringLiteral("SG"), QStringLiteral("Singapur")},
        {QStringLiteral("HK"), QStringLiteral("Hong Kong")},
        {QStringLiteral("ES"), QStringLiteral("España")},
        {QStringLiteral("IT"), QStringLiteral("Italia")},
        {QStringLiteral("EE"), QStringLiteral("Estonia")},
        {QStringLiteral("LT"), QStringLiteral("Lituania")},
        {QStringLiteral("NO"), QStringLiteral("Noruega")},
        {QStringLiteral("DK"), QStringLiteral("Dinamarca")},
        {QStringLiteral("CZ"), QStringLiteral("Chequia")},
    };
    const auto it = t.constFind(cc);
    if (it != t.constEnd())
        return it.value();
    const QString gen = avpn::countrynames::name(cc, QStringLiteral("es"));
    return gen.isEmpty() ? cc : gen;
}

// Name of a server that came without a label (owner test of 5.1.102, 2026-11-05: Xray listeners
// showed their region code "ee"/"fi"). Russian and Spanish UI - the tables above (5.1.108: es);
// other languages and codes missing from them - the English name from QLocale; an unknown code -
// the code in capitals. Never the region code.
inline QString countryDisplayName(const QString &code, const QString &lang)
{
    const QString cc = code.trimmed().toUpper();
    if (cc.isEmpty())
        return QString();
    if (lang.startsWith(QLatin1String("ru"))) {
        const QString ru = countryNameRu(cc);
        if (ru != cc)
            return ru;
    }
    if (lang.startsWith(QLatin1String("es"))) {
        const QString es = countryNameEs(cc);
        if (es != cc)
            return es;
    }
    const QLocale::Territory t = QLocale::codeToTerritory(cc);
    return t != QLocale::AnyTerritory ? QLocale::territoryToString(t) : cc;
}

// An own node's label in the app's language (device test of 142, iPhone Air: own rows read "Finland 1",
// "Germany", "USA" next to provider rows «Польша 3»). The server's Node.label is the admin's free text; when it
// only names the node's own country - in English (QLocale), Russian, Spanish, as the code or a common short
// form - optionally followed by a number, the row shows OUR form, as provider rows do
// (UpstreamNode.h::upstreamDisplayName): the localized country name plus that number. Any other label (the
// admin's own name) and a label without a country code stay as they are; an empty label stays empty (the
// caller's fallback, NodeRanking.h::pickerDisplay). Pure.
inline QString localizedNodeLabel(const QString &label, const QString &code, const QString &lang)
{
    const QString cc = code.trimmed().toUpper();
    const QString text = label.simplified();
    if (cc.isEmpty() || text.isEmpty())
        return label;
    static const QRegularExpression re(QStringLiteral("^(.*?)\\s*(?:#|№)?\\s*(\\d{1,4})?$"));
    const QRegularExpressionMatch m = re.match(text);
    if (!m.hasMatch())
        return label;
    const QString word = m.captured(1).trimmed().toCaseFolded();
    const QString number = m.captured(2);
    if (word.isEmpty())
        return label;
    QStringList names{cc, countryNameRu(cc), countryNameEs(cc)};
    const QLocale::Territory t = QLocale::codeToTerritory(cc);
    if (t != QLocale::AnyTerritory)
        names << QLocale::territoryToString(t);
    static const QHash<QString, QStringList> aliases{
        {QStringLiteral("US"), {QStringLiteral("USA"), QStringLiteral("U.S."), QStringLiteral("U.S.A."),
                                QStringLiteral("United States of America"), QStringLiteral("America")}},
        {QStringLiteral("GB"), {QStringLiteral("UK"), QStringLiteral("U.K."), QStringLiteral("Great Britain"),
                                QStringLiteral("Britain"), QStringLiteral("England")}},
        {QStringLiteral("NL"), {QStringLiteral("Holland"), QStringLiteral("The Netherlands")}},
        {QStringLiteral("CZ"), {QStringLiteral("Czech Republic")}},
    };
    names << aliases.value(cc);
    bool known = false;
    for (const QString &n : std::as_const(names))
        if (n.toCaseFolded() == word) {
            known = true;
            break;
        }
    if (!known)
        return label;
    const QString country = countryDisplayName(cc, lang);
    return number.isEmpty() ? country : country + QLatin1Char(' ') + QString::number(number.toInt());
}

// Result line of one alternative while the Doctor's alternatives stage runs (owner test of
// 5.1.102): "ok" - both probes passed; "no_data" - the tunnel came up but data did not pass both
// probes (verdict 1 = dropped after connecting, 0 = none); "unreachable" - the tunnel never came up.
inline QString altNodeResult(int verdict, bool up)
{
    if (verdict >= 2)
        return QStringLiteral("ok");
    return up ? QStringLiteral("no_data") : QStringLiteral("unreachable");
}

// Стадия 2: СЕРВЕРЫ. На каком сервере сидим и его отклик (live RTT через туннель / app-layer).
//   displayName — человекочитаемое имя («Латвия»); countryCode — ISO для флага в UI;
//   rttMs — отклик текущего сервера (<0 = не измерен);
//   warnMs — порог жёлтого (server-driven numbers.doctor_rtt_warn_ms; пересмотр владельца
//   2026-07-21: 470 мс до Латвии — не повод желтить, «до секунды можно зелёную»).
inline StageResult serverStage(const QString &displayName, const QString &countryCode, int rttMs,
                               int warnMs = 800)
{
    StageResult r; r.id = QStringLiteral("servers");
    if (!displayName.isEmpty()) r.data.insert(QStringLiteral("region"), displayName);
    if (!countryCode.isEmpty()) r.data.insert(QStringLiteral("country_code"), countryCode.toUpper());
    r.data.insert(QStringLiteral("rtt_ms"), rttMs);
    const bool named = !displayName.isEmpty();
    const QString ms = QString::number(rttMs);
    if (rttMs < 0) {
        r.status = Ok;
        named ? setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сервер: %1"), {displayName}) : setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сервер"));
    } else if (rttMs >= warnMs) {
        r.status = Warn;
        named ? setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сервер: %1 — далеко (~%2 мс)"), {displayName, ms})
              : setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сервер — далеко (~%1 мс)"), {ms});
    } else {
        r.status = Ok;
        named ? setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сервер: %1 · ~%2 мс"), {displayName, ms})
              : setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сервер · ~%1 мс"), {ms});
    }
    return r;
}

// Стадия 3: СЕРВИСЫ через туннель. works/total + список недоступных (blocked). Плюс опц.
// whitelist-факт (на сотовой): whitelistActive поднимает вердикт до Bad с понятной причиной.
inline StageResult servicesStage(int works, int total, const QStringList &blocked,
                                 bool whitelistApplicable, bool whitelistActive)
{
    StageResult r; r.id = QStringLiteral("services");
    r.data.insert(QStringLiteral("works"), works);
    r.data.insert(QStringLiteral("total"), total);
    if (!blocked.isEmpty())
        r.data.insert(QStringLiteral("blocked"), QJsonArray::fromStringList(blocked));
    if (whitelistApplicable)
        r.data.insert(QStringLiteral("whitelist_active"), whitelistActive);

    if (whitelistActive) {
        r.status = Bad;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Оператор ограничивает интернет («белые списки»)"));
        return r;
    }
    if (total <= 0) {
        r.status = Skip;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сервисы не проверены"));
    } else if (!blocked.isEmpty()) {
        r.status = Bad;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Недоступно: %1"), {blocked.join(QStringLiteral(", "))});
    } else {
        r.status = Ok;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Мессенджеры и видео работают"));
    }
    return r;
}

// D-3 п.18: вердикт «коллапс» по посекундному профилю download — сигнатура ТСПУ-троттлинга
// «первые секунды летит, потом душат». Среднее за замер это маскирует. Правило: пик первых
// 3 секунд >= 8 Мбит/с, дальше (без последней, возможно неполной, корзины) в среднем <= 25%
// пика И < 5 Мбит/с; профиль не короче 6 секунд.
inline bool speedCollapsed(const QList<double> &mbitPerSec)
{
    if (mbitPerSec.size() < 6) return false;
    double head = 0;
    for (int i = 0; i < 3; ++i) head = std::max(head, mbitPerSec.at(i));
    if (head < 8.0) return false;
    double tailSum = 0; int tailN = 0;
    for (int i = 3; i < mbitPerSec.size() - 1; ++i) { tailSum += mbitPerSec.at(i); ++tailN; }
    if (tailN < 2) return false;
    const double tailAvg = tailSum / tailN;
    return tailAvg <= head * 0.25 && tailAvg < 5.0;
}

// Стадия 4: СКОРОСТЬ (бенч через туннель). Пороги согласованы с BenchAnalysis
// (kLowGoodputMbit=5, bufferbloat = loaded/idle > 2.5 при idle>0).
// D-3: collapsed — вердикт speedCollapsed() по посекундному профилю (ТСПУ-сигнатура);
// directMbit — контрольный замер МИМО туннеля к RU-endpoint (<0 = не мерялся): различает
// «душат VPN» (напрямую быстро, через туннель коллапс) от «сеть сама слабая».
inline StageResult speedStage(double downMbit, int idleRttMs, int loadedRttMs,
                              bool collapsed = false, double directMbit = -1)
{
    StageResult r; r.id = QStringLiteral("speed");
    r.data.insert(QStringLiteral("down_mbit"), downMbit);
    r.data.insert(QStringLiteral("idle_rtt_ms"), idleRttMs);
    r.data.insert(QStringLiteral("loaded_rtt_ms"), loadedRttMs);
    if (collapsed) r.data.insert(QStringLiteral("collapsed"), true);
    if (directMbit >= 0) r.data.insert(QStringLiteral("direct_mbit"), directMbit);
    if (downMbit < 0) {         // стадия не мерялась (обрыв/таймаут)
        r.status = Skip;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Замер скорости не выполнен"));
        return r;
    }
    if (collapsed) {
        r.status = Bad;
        directMbit >= 8.0
            ? setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Скорость VPN обрезается после первых секунд (напрямую сеть быстрая)"))
            : setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Скорость обрывается после первых секунд — похоже на ограничение оператора"));
        return r;
    }
    const bool slow = downMbit < 5.0;
    if (slow && directMbit >= 0 && directMbit < 5.0) {
        r.status = Warn;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сеть медленная и без VPN (%1 Мбит/с) — дело не в VPN"),
                {QString::number(directMbit, 'f', 1)});
        return r;
    }
    // «Пухнет» — только при БОЛИ в абсолюте: loaded RTT >= 400мс (звонок разваливается)
    // И росте от покоя. Относительный порог сам по себе ложно ругал сотовые сети
    // (idle 40 -> loaded 120 = ratio 3 при отличных 30+ Мбит — это норма LTE, не проблема).
    const bool bloat = idleRttMs > 0 && loadedRttMs >= 400
                       && double(loadedRttMs) / double(idleRttMs) > 2.5;
    if (slow && bloat) {
        r.status = Bad;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Скорость низкая, задержка под нагрузкой растёт"));
    } else if (slow) {
        r.status = Warn;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Скорость ниже комфортной (%1 Мбит/с)"), {QString::number(downMbit, 'f', 1)});
    } else if (bloat) {
        r.status = Warn;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Канал «пухнет» под нагрузкой (%1 Мбит/с)"), {QString::number(downMbit, 'f', 1)});
    } else {
        r.status = Ok;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Скорость в порядке: %1 Мбит/с"), {QString::number(downMbit, 'f', 1)});
    }
    return r;
}

// Plan v3 step 5: the speed stage runs only over a working connection. The connect stage failed
// (Bad: could not connect, or connected without data) or the tunnel is not up now -> the bench
// would measure the path past the tunnel or wait out its guard for nothing: Skip with a reason.
inline bool speedStageApplicable(const QList<StageResult> &stagesSoFar, bool tunnelUp)
{
    if (!tunnelUp)
        return false;
    for (const StageResult &s : stagesSoFar)
        if (s.id == QLatin1String("connect") && s.status == Bad)
            return false;
    return true;
}

inline StageResult speedStageSkippedNoConnection()
{
    StageResult r = speedStage(-1, 0, 0);
    r.data.insert(QStringLiteral("skipped"), QStringLiteral("no_connection"));
    setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Скорость не проверялась — нет рабочего подключения"));
    return r;
}

// Стадия 4a (опциональная): ДОСТУП К САЙТАМ РФ (РФ-сплит). Пробы RU-корпуса (server-driven
// lists.rusplit_watch, фолбэк rusentinel::defaultWatch — Яндекс/Ozon/WB/Госуслуги) текущим
// путём — сплит обязан вести их напрямую. names/oks — параллельные списки проверенных сайтов.
// enabled=false — тумблер «Доступ к сайтам РФ» выключен: честный Skip с причиной (раньше фаза
// молча пропускалась и поддержка не видела, что сплит у клиента не включён вовсе).
// AVPN (02.12.2026): enabled=true, sitesDirect=false - the switch is on, but this device sends no site routes directly
// (Android 13+ at route budget 0: only the listed Russian apps leave the tunnel - CONNECT-INVARIANTS §36 p. 6). Nothing
// to check, and the switch is NOT off: Skip with the same words as the switch card (round 59: «Российские приложения —
// напрямую, сайты РФ — через VPN.»). Was (owner 02.12): «"Доступ к сайтам РФ" выключен» while the switch was on.
inline StageResult ruSplitStage(const QStringList &names, const QList<bool> &oks,
                                bool enabled = true, bool sitesDirect = true)
{
    StageResult r; r.id = QStringLiteral("rusplit");
    if (!enabled) {
        r.status = Skip;
        r.data.insert(QStringLiteral("enabled"), false);
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "«Доступ к сайтам РФ» выключен — не проверялся"));
        return r;
    }
    if (!sitesDirect) {
        r.status = Skip;
        r.data.insert(QStringLiteral("enabled"), true);
        r.data.insert(QStringLiteral("sites_direct"), false);
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Российские приложения — напрямую, сайты РФ — через VPN"));
        return r;
    }
    QStringList bad;
    int ok = 0;
    for (int i = 0; i < names.size() && i < oks.size(); ++i) {
        if (oks.at(i)) ++ok;
        else bad.append(names.at(i));
    }
    r.data.insert(QStringLiteral("ok"), ok);
    r.data.insert(QStringLiteral("total"), names.size());
    if (!bad.isEmpty()) r.data.insert(QStringLiteral("failed"), QJsonArray::fromStringList(bad));
    if (names.isEmpty()) {
        r.status = Skip;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сайты РФ не проверялись"));
    } else if (bad.isEmpty()) {
        r.status = Ok;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сайты РФ открываются напрямую"));
    } else if (ok > 0) {
        r.status = Warn;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Не открылись: %1"), {bad.join(QStringLiteral(", "))});
    } else {
        r.status = Bad;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Сайты РФ недоступны — проблема с «Доступом к сайтам РФ»"));
    }
    return r;
}

// Стадия 5 (опциональная): ДРУГИЕ СЕРВЕРЫ. Запускается только при проблеме на текущей ноде —
// различает «нода сломана» (альтернатива работает → переключаем) от «сеть/оператор»
// (все недоступны). names/oks — параллельные списки проверенных альтернатив; details —
// per-нода факты (обе пробы/handshake/rx/RTT) для честного разбора «там работает» постфактум.
// verdict per-нода: 0=мертва (обе пробы мимо), 1=нестабильна (одна проба, задержанный blackhole),
// 2=жива (обе пробы прошли). good = verdict>=2 (стабильная), иначе в bad.
inline StageResult altNodesStage(const QStringList &names, const QList<bool> &oks,
                                 const QString &switchedTo,
                                 const QJsonArray &details = {})
{
    StageResult r; r.id = QStringLiteral("altnodes");
    QStringList good, bad, shaky;
    for (int i = 0; i < names.size() && i < oks.size(); ++i)
        (oks.at(i) ? good : bad).append(names.at(i));
    // details несут per-нода verdict — из них вытаскиваем «нестабильные» (одна проба из двух).
    for (const QJsonValue &v : details) {
        const QJsonObject d = v.toObject();
        if (d.value(QStringLiteral("verdict")).toInt() == 1) {
            const QString nm = d.value(QStringLiteral("name")).toString();
            if (!nm.isEmpty()) shaky.append(nm);
        }
    }
    r.data.insert(QStringLiteral("checked"), names.size());
    if (!good.isEmpty()) r.data.insert(QStringLiteral("good"), QJsonArray::fromStringList(good));
    if (!bad.isEmpty())  r.data.insert(QStringLiteral("bad"), QJsonArray::fromStringList(bad));
    if (!shaky.isEmpty()) r.data.insert(QStringLiteral("unstable"), QJsonArray::fromStringList(shaky));
    if (!details.isEmpty()) r.data.insert(QStringLiteral("details"), details);
    if (!switchedTo.isEmpty()) r.data.insert(QStringLiteral("switched_to"), switchedTo);
    if (names.isEmpty()) {
        r.status = Skip;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Другие серверы не проверялись"));
    } else if (!switchedTo.isEmpty()) {
        r.status = Ok;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Переключил на %1 — там работает"), {switchedTo});
    } else if (!good.isEmpty()) {
        r.status = Ok;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Работает: %1"), {good.join(QStringLiteral(", "))});
    } else if (!shaky.isEmpty()) {
        r.status = Warn;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Нестабильно: %1 — данные пропадают через ~%2 c после подключения"),
                {shaky.join(QStringLiteral(", ")), QString::number(20)});
    } else {
        r.status = Bad;
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Другие серверы тоже недоступны — похоже, дело в вашей сети"));
    }
    return r;
}

// Есть ли реальная проблема (Bad/Warn). Skip — не проблема, но и не «всё ок».
inline bool hasProblem(const QList<StageResult> &stages)
{
    for (const auto &s : stages)
        if (s.status == Warn || s.status == Bad) return true;
    return false;
}

// Главная человеческая строка для финала попапа: худшая стадия; при отсутствии проблем —
// с оговоркой, если часть проверок пропущена (Skip) — не врём «всё работает» вслепую.
// AVPN (02.12.2026): shown=true - the same line in the person's language (the popup's doctorSummary); false - Russian
// (the report and the support thread).
inline QString humanSummary(const QList<StageResult> &stages, bool shown = false)
{
    const StageResult *worst = nullptr;
    bool anySkip = false, anyOk = false;
    for (const auto &s : stages) {
        if (s.status == Skip) {
            // AVPN (02.12.2026): the RU-sites stage skipped by the person's choice or by this device's design (switch
            // off, or apps-only) is not a check that "did not finish"
            const bool byDesign = s.id == QLatin1String("rusplit")
                                  && (!s.data.value(QStringLiteral("enabled")).toBool(true)
                                      || !s.data.value(QStringLiteral("sites_direct")).toBool(true));
            if (!byDesign)
                anySkip = true;
            continue;
        }
        if (s.status == Ok) anyOk = true;
        if (!worst || s.status > worst->status) worst = &s;
    }
    if (worst && (worst->status == Warn || worst->status == Bad))
        return shown ? shownNote(*worst) : worst->note;
    const char *line = !anyOk  ? QT_TRANSLATE_NOOP("TribeDoctor", "Диагностика выполнена")
                       : anySkip ? QT_TRANSLATE_NOOP("TribeDoctor", "Основное работает — часть проверок не завершилась")
                                 : QT_TRANSLATE_NOOP("TribeDoctor", "Всё работает — VPN подключён, интернет доступен");
    return shown ? QCoreApplication::translate("TribeDoctor", line) : QString::fromUtf8(line);
}

// Человекочитаемое резюме для МЕНЕДЖЕРА поддержки (текст-сообщение в тред: сырой diag.log
// оператору бесполезен — ему нужны выводы). Маркеры статуса словами, без эмодзи (правило проекта).
inline QString humanReport(const QList<StageResult> &stages, const QString &netType,
                           const QString &tz)
{
    auto mark = [](int st) -> QString {
        switch (st) {
        case Ok:   return QStringLiteral("[ok]");
        case Warn: return QStringLiteral("[!]");
        case Bad:  return QStringLiteral("[x]");
        default:   return QStringLiteral("[-]");
        }
    };
    QString out = QStringLiteral("Диагностика Tribe VPN\n");
    for (const auto &s : stages)
        out += mark(s.status) + QStringLiteral(" ") + s.note + QStringLiteral("\n");
    out += QStringLiteral("Итог: ") + humanSummary(stages) + QStringLiteral("\n");
    QStringList ctx;
    if (!netType.isEmpty() && netType != QLatin1String("unknown"))
        ctx << (netType == QLatin1String("cellular") ? QStringLiteral("сеть: сотовая")
              : netType == QLatin1String("wifi")     ? QStringLiteral("сеть: Wi-Fi")
                                                     : QStringLiteral("сеть: ") + netType);
    if (!tz.isEmpty())
        ctx << QStringLiteral("tz: ") + tz;
    if (!ctx.isEmpty())
        out += ctx.join(QStringLiteral(" · "));
    return out.trimmed();
}

// Итоговый JSON-отчёт (уходит в /v1/bench/report и в секцию diag.log).
// PII нет by construction: стадии кладут только агрегаты (loc/colo, регион, статусы).
inline QJsonObject buildReport(const QList<StageResult> &stages, const QJsonObject &extra)
{
    QJsonObject o;
    o.insert(QStringLiteral("type"), QStringLiteral("doctor"));
    o.insert(QStringLiteral("schema"), 4);   // v4 (волна UX 07-22): RU-корпус GET<500, full-режим,
                                             // порог RTT server-driven, ручной net_type/оператор
    QJsonArray arr;
    for (const auto &s : stages) {
        QJsonObject so = s.data;
        so.insert(QStringLiteral("id"), s.id);
        so.insert(QStringLiteral("status"), s.status);
        so.insert(QStringLiteral("note"), s.note);
        arr.append(so);
    }
    o.insert(QStringLiteral("stages"), arr);
    o.insert(QStringLiteral("summary"), humanSummary(stages));
    if (!extra.isEmpty())
        o.insert(QStringLiteral("extra"), extra);
    return o;
}

// ==== AVPN Scanner: the Doctor merged into «Ваше подключение» (plan scanner-client-plan.md v2.2 §3, §3.1;
// REQ S8; openapi 1.5.0 DoctorCheckReport / DoctorScanSummary) ===============================================
// The full check of «Проверить и отправить отчёт» runs the stages above with three differences, all
// decided here: it never raises the VPN (with the VPN off the connect stage is skipped), it has no
// alternatives stage, and its report is schema 5 with the Scanner's summary as `scan`. The report goes to
// the support thread ALWAYS (the on-disk queue of TribeSupportChat); its bench copy only when it passes the
// server's strict rules below (a malformed one is never sent: the server answers 400 and drops it).

// Connect stage of a check with the VPN off: the Scanner never starts the VPN for a report (§32 п. 1).
inline StageResult connectStageNoVpn()
{
    StageResult r; r.id = QStringLiteral("connect");
    r.status = Skip;
    r.data.insert(QStringLiteral("could_connect"), false);
    r.data.insert(QStringLiteral("skipped"), QStringLiteral("vpn_off"));
    setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "VPN не подключён — подключение не проверялось"));
    return r;
}

// A stage that needs the live connection, in a check with the VPN off.
inline StageResult stageSkippedNoVpn(const QString &id)
{
    StageResult r; r.id = id;
    r.status = Skip;
    r.data.insert(QStringLiteral("skipped"), QStringLiteral("vpn_off"));
    setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Не проверялось — VPN не подключён"));
    return r;
}

// Speed of the check = ONE sized /v1/probe through the live tunnel (TribeScanner::sampleSpeed, scan_check_speed_bytes,
// plan §3: the bench host is cut by provider profiles). A full body with the device-verified digest gives
// down_mbit = bytes * 8 / ms / 1000 through speedStage (no loaded-RTT pair: no bufferbloat verdict); the sample's
// errors become stages the schema allows (status -1..2, a note, a stable code in data):
//  no_tunnel -> skipped (no working connection), busy / no_base / no_token -> skipped, budget -> skipped (the
//  cellular hour cannot cover it), transport (no 200) -> Warn, a body that is short or fails its digest -> Warn.
inline StageResult speedStageFromSample(bool ok, qint64 bytes, qint64 ms, bool digestOk, const QString &error)
{
    if (!ok) {
        if (error == QLatin1String("no_tunnel"))
            return speedStageSkippedNoConnection();
        StageResult r = speedStage(-1, 0, 0);
        r.data.insert(QStringLiteral("method"), QStringLiteral("probe"));
        if (error == QLatin1String("transport")) {
            r.status = Warn;
            r.data.insert(QStringLiteral("error"), QStringLiteral("transport"));
            setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Замер скорости не удался — сервер не ответил на загрузку"));
            return r;
        }
        const QString code = (error == QLatin1String("busy") || error == QLatin1String("no_base") || error == QLatin1String("no_token")
                              || error == QLatin1String("budget"))
                                 ? error : QStringLiteral("other");
        r.data.insert(QStringLiteral("skipped"), code);
        code == QLatin1String("budget") ? setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Скорость не проверялась — лимит трафика в мобильной сети"))
                                        : setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Скорость не проверялась"));
        return r;
    }
    if (!digestOk || bytes <= 0 || ms <= 0) {
        StageResult r = speedStage(-1, 0, 0);
        r.status = Warn;
        r.data.insert(QStringLiteral("method"), QStringLiteral("probe"));
        r.data.insert(QStringLiteral("error"), QStringLiteral("digest"));
        r.data.insert(QStringLiteral("bytes"), double(qMax<qint64>(0, bytes)));
        setNote(r, QT_TRANSLATE_NOOP("TribeDoctor", "Замер скорости прервался — данные пришли не полностью"));
        return r;
    }
    const double mbit = double(bytes) * 8.0 / double(ms) / 1000.0;
    StageResult r = speedStage(mbit, 0, 0);
    r.data.insert(QStringLiteral("method"), QStringLiteral("probe"));
    r.data.insert(QStringLiteral("bytes"), double(bytes));
    r.data.insert(QStringLiteral("ms"), double(ms));
    return r;
}

inline constexpr int kCheckReportMaxBytes = 256 * 1024; // BENCH_DOCTOR_REPORT_MAX_BYTES (413 above)
inline constexpr int kCheckStageMax = 12;
inline constexpr int kCheckNoteMax = 500;
inline constexpr int kCheckSummaryMax = 4000;

inline const QSet<QString> &checkStageIds()
{
    static const QSet<QString> ids{QStringLiteral("network"), QStringLiteral("connect"), QStringLiteral("servers"),
                                   QStringLiteral("services"), QStringLiteral("rusplit"), QStringLiteral("speed")};
    return ids;
}

// Schema 5 (DoctorCheckReport): {type:"doctor", schema:5, mode:"check", stages[<=12], summary, scan, extra}.
// Only the six check stages go in (no `altnodes`); note <= 500, summary <= 4000; `scan` only when the
// Scanner has a summary (the schema has no null for it).
inline QJsonObject buildCheckReport(const QList<StageResult> &stages, const QJsonObject &extra, const QJsonObject &scan)
{
    QJsonObject o;
    o.insert(QStringLiteral("type"), QStringLiteral("doctor"));
    o.insert(QStringLiteral("schema"), 5);
    o.insert(QStringLiteral("mode"), QStringLiteral("check"));
    QJsonArray arr;
    QList<StageResult> kept;
    QSet<QString> seen;
    for (const StageResult &s : stages) {
        if (!checkStageIds().contains(s.id) || seen.contains(s.id) || arr.size() >= kCheckStageMax)
            continue;
        seen.insert(s.id);
        kept << s;
        QJsonObject so = s.data;
        so.insert(QStringLiteral("id"), s.id);
        so.insert(QStringLiteral("status"), qBound(int(Skip), s.status, int(Bad)));
        so.insert(QStringLiteral("note"), s.note.left(kCheckNoteMax));
        arr.append(so);
    }
    o.insert(QStringLiteral("stages"), arr);
    o.insert(QStringLiteral("summary"), humanSummary(kept).left(kCheckSummaryMax));
    if (!scan.isEmpty())
        o.insert(QStringLiteral("scan"), scan);
    if (!extra.isEmpty())
        o.insert(QStringLiteral("extra"), extra);
    return o;
}

inline int checkReportBytes(const QJsonObject &o)
{
    return int(QJsonDocument(o).toJson(QJsonDocument::Compact).size());
}

// Over the cap: the free-form `extra` gives way first (the full bench, then its biggest keys, then all of
// it); stages, summary and scan are never cut here.
inline QJsonObject fitCheckReport(QJsonObject o, int capBytes = kCheckReportMaxBytes)
{
    if (checkReportBytes(o) <= capBytes || !o.contains(QStringLiteral("extra")))
        return o;
    QJsonObject extra = o.value(QStringLiteral("extra")).toObject();
    for (const QString &k : {QStringLiteral("bench"), QStringLiteral("reliability_ring"), QStringLiteral("switch_log"),
                             QStringLiteral("services")}) {
        extra.remove(k);
        o.insert(QStringLiteral("extra"), extra);
        if (checkReportBytes(o) <= capBytes)
            return o;
    }
    while (!extra.isEmpty()) {
        QString biggest;
        int size = -1;
        for (auto it = extra.constBegin(); it != extra.constEnd(); ++it) {
            const int n = int(QJsonDocument(QJsonArray{it.value()}).toJson(QJsonDocument::Compact).size());
            if (n > size) { size = n; biggest = it.key(); }
        }
        extra.remove(biggest);
        o.insert(QStringLiteral("extra"), extra);
        if (checkReportBytes(o) <= capBytes)
            return o;
    }
    o.remove(QStringLiteral("extra"));
    return o;
}

namespace detail {
inline bool jsonIntIn(const QJsonValue &v, double lo, double hi)
{
    if (!v.isDouble())
        return false;
    const double d = v.toDouble();
    return std::isfinite(d) && d == std::floor(d) && d >= lo && d <= hi;
}
inline bool matches(const QString &pattern, const QString &s)
{
    return QRegularExpression(QRegularExpression::anchoredPattern(pattern)).match(s).hasMatch();
}
inline bool fail(QString *why, const QString &w)
{
    if (why)
        *why = w;
    return false;
}
// As the server's scan.py _NETWORK_KEY_RE: an ASN never starts with 0.
inline const char *kNetworkKeyPattern =
    "cell:[0-9]{3}-[0-9]{2,3}:(2g|3g|4g|5g|unknown)|cell:asn:[1-9][0-9]{0,9}:(2g|3g|4g|5g|unknown)|wifi:asn:[1-9][0-9]{0,9}|wifi|unknown";
inline const char *kCodePattern = "[a-z][a-z0-9_]{0,31}";
} // namespace detail

// openapi NetworkKey: the operator-level key in full (a bare class such as "cellular" or "cell" is refused).
inline bool checkNetworkKeyValid(const QString &k)
{
    if (k.size() > 48 || !detail::matches(QLatin1String(detail::kNetworkKeyPattern), k))
        return false;
    // ASN 1..4294967295 (the pattern allows up to 10 digits).
    const QRegularExpressionMatch m = QRegularExpression(QStringLiteral("asn:([0-9]{1,10})")).match(k);
    if (m.hasMatch()) {
        const qint64 asn = m.captured(1).toLongLong();
        if (asn < 1 || asn > 4294967295LL)
            return false;
    }
    return true;
}

// openapi DoctorScanSummary (additionalProperties false at every level): aggregates and candidate ids only.
// Contract 1.7.0 added `seats_requested` (0..48) and the row's `evidence` (direct | exclusion); ScanMachine.h
// buildSummary writes both, so the key lists here must follow the server's schema exactly - a key missing here
// costs every report its `scan` block (scanCheckSubmit drops a summary this validator refuses). The contract
// between the two files is tests/scan_summary_contract_check.cpp (the real machine's summaries through this).
inline bool scanSummaryValid(const QJsonObject &s, QString *why = nullptr)
{
    using namespace detail;
    static const QSet<QString> keys{QStringLiteral("schema"), QStringLiteral("network_key"), QStringLiteral("manifest_revision"),
                                    QStringLiteral("candidates"), QStringLiteral("counts"), QStringLiteral("top"),
                                    QStringLiteral("not_verified_reasons"), QStringLiteral("stop_reason"),
                                    QStringLiteral("duration_ms"), QStringLiteral("bytes_spent"), QStringLiteral("caps"),
                                    QStringLiteral("seats_requested")};
    static const QSet<QString> classes{QStringLiteral("works"), QStringLiteral("slow"), QStringLiteral("no_data"),
                                       QStringLiteral("unreachable"), QStringLiteral("leak"), QStringLiteral("not_verified")};
    static const QSet<QString> rowKeys{QStringLiteral("kind"), QStringLiteral("id"), QStringLiteral("class"),
                                       QStringLiteral("ms"), QStringLiteral("probe"), QStringLiteral("evidence")};
    static const QSet<QString> probes{QStringLiteral("tunnel"), QStringLiteral("full"), QStringLiteral("leg"),
                                      QStringLiteral("awg_mini")};
    static const QSet<QString> evidences{QStringLiteral("direct"), QStringLiteral("exclusion")};
    for (auto it = s.constBegin(); it != s.constEnd(); ++it)
        if (!keys.contains(it.key()))
            return fail(why, QStringLiteral("scan.unknown_key:") + it.key().left(32));
    if (!jsonIntIn(s.value(QStringLiteral("schema")), 1, 1))
        return fail(why, QStringLiteral("scan.schema"));
    if (!s.value(QStringLiteral("network_key")).isString()
        || !checkNetworkKeyValid(s.value(QStringLiteral("network_key")).toString()))
        return fail(why, QStringLiteral("scan.network_key"));
    if (s.contains(QStringLiteral("manifest_revision")) && !jsonIntIn(s.value(QStringLiteral("manifest_revision")), 0, 9007199254740991.0))
        return fail(why, QStringLiteral("scan.manifest_revision"));
    if (!jsonIntIn(s.value(QStringLiteral("candidates")), 0, 1024))
        return fail(why, QStringLiteral("scan.candidates"));
    if (!s.value(QStringLiteral("counts")).isObject())
        return fail(why, QStringLiteral("scan.counts"));
    const QJsonObject counts = s.value(QStringLiteral("counts")).toObject();
    for (auto it = counts.constBegin(); it != counts.constEnd(); ++it)
        if (!classes.contains(it.key()) || !jsonIntIn(it.value(), 0, 1024))
            return fail(why, QStringLiteral("scan.counts.") + it.key().left(32));
    if (s.contains(QStringLiteral("top"))) {
        if (!s.value(QStringLiteral("top")).isArray() || s.value(QStringLiteral("top")).toArray().size() > 20)
            return fail(why, QStringLiteral("scan.top"));
        for (const QJsonValue &v : s.value(QStringLiteral("top")).toArray()) {
            if (!v.isObject())
                return fail(why, QStringLiteral("scan.top.row"));
            const QJsonObject r = v.toObject();
            for (auto it = r.constBegin(); it != r.constEnd(); ++it)
                if (!rowKeys.contains(it.key()))
                    return fail(why, QStringLiteral("scan.top.unknown_key:") + it.key().left(32));
            const QString kind = r.value(QStringLiteral("kind")).toString();
            const QString id = r.value(QStringLiteral("id")).toString();
            if (kind != QLatin1String("node") && kind != QLatin1String("upstream"))
                return fail(why, QStringLiteral("scan.top.kind"));
            const bool idOk = id.size() <= 48
                && (kind == QLatin1String("node") ? matches(QStringLiteral("[0-9]{1,10}(:[a-z0-9_]{1,16}){0,2}"), id)
                                                  : matches(QStringLiteral("[0-9a-f]{16}"), id));
            if (!r.value(QStringLiteral("id")).isString() || !idOk)
                return fail(why, QStringLiteral("scan.top.id"));
            if (!classes.contains(r.value(QStringLiteral("class")).toString()))
                return fail(why, QStringLiteral("scan.top.class"));
            if (r.contains(QStringLiteral("ms")) && !jsonIntIn(r.value(QStringLiteral("ms")), 0, 600000))
                return fail(why, QStringLiteral("scan.top.ms"));
            if (r.contains(QStringLiteral("probe"))
                && (!r.value(QStringLiteral("probe")).isString() || !probes.contains(r.value(QStringLiteral("probe")).toString())))
                return fail(why, QStringLiteral("scan.top.probe"));
            if (r.contains(QStringLiteral("evidence"))
                && (!r.value(QStringLiteral("evidence")).isString() || !evidences.contains(r.value(QStringLiteral("evidence")).toString())))
                return fail(why, QStringLiteral("scan.top.evidence"));
        }
    }
    if (s.contains(QStringLiteral("not_verified_reasons"))) {
        if (!s.value(QStringLiteral("not_verified_reasons")).isObject())
            return fail(why, QStringLiteral("scan.not_verified_reasons"));
        const QJsonObject nv = s.value(QStringLiteral("not_verified_reasons")).toObject();
        if (nv.size() > 16)
            return fail(why, QStringLiteral("scan.not_verified_reasons.size"));
        for (auto it = nv.constBegin(); it != nv.constEnd(); ++it)
            if (!matches(QLatin1String(kCodePattern), it.key()) || !jsonIntIn(it.value(), 0, 1024))
                return fail(why, QStringLiteral("scan.not_verified_reasons.") + it.key().left(32));
    }
    if (s.contains(QStringLiteral("stop_reason"))
        && (!s.value(QStringLiteral("stop_reason")).isString()
            || !matches(QLatin1String(kCodePattern), s.value(QStringLiteral("stop_reason")).toString())))
        return fail(why, QStringLiteral("scan.stop_reason"));
    if (s.contains(QStringLiteral("duration_ms")) && !jsonIntIn(s.value(QStringLiteral("duration_ms")), 0, 600000))
        return fail(why, QStringLiteral("scan.duration_ms"));
    if (s.contains(QStringLiteral("bytes_spent")) && !jsonIntIn(s.value(QStringLiteral("bytes_spent")), 0, 1073741824.0))
        return fail(why, QStringLiteral("scan.bytes_spent"));
    if (s.contains(QStringLiteral("seats_requested")) && !jsonIntIn(s.value(QStringLiteral("seats_requested")), 0, 48))
        return fail(why, QStringLiteral("scan.seats_requested"));
    if (s.contains(QStringLiteral("caps"))) {
        if (!s.value(QStringLiteral("caps")).isObject())
            return fail(why, QStringLiteral("scan.caps"));
        const QJsonObject caps = s.value(QStringLiteral("caps")).toObject();
        if (caps.size() > 8)
            return fail(why, QStringLiteral("scan.caps.size"));
        for (auto it = caps.constBegin(); it != caps.constEnd(); ++it)
            if (!matches(QLatin1String(kCodePattern), it.key()) || !it.value().isBool())
                return fail(why, QStringLiteral("scan.caps.") + it.key().left(32));
    }
    return true;
}

// The whole report as the server validates it (type doctor + schema 5): required type/schema/mode/stages,
// stage ids of the check only and unique, status -1..2, note <= 500, summary <= 4000, `scan` strict,
// `extra` an object, <= 256 KiB compact.
inline bool checkReportValid(const QJsonObject &o, QString *why = nullptr)
{
    using namespace detail;
    if (o.value(QStringLiteral("type")).toString() != QLatin1String("doctor"))
        return fail(why, QStringLiteral("type"));
    if (!jsonIntIn(o.value(QStringLiteral("schema")), 5, 5))
        return fail(why, QStringLiteral("schema"));
    if (!o.value(QStringLiteral("mode")).isString() || !matches(QLatin1String(kCodePattern), o.value(QStringLiteral("mode")).toString()))
        return fail(why, QStringLiteral("mode"));
    if (!o.value(QStringLiteral("stages")).isArray())
        return fail(why, QStringLiteral("stages"));
    const QJsonArray stages = o.value(QStringLiteral("stages")).toArray();
    if (stages.size() > kCheckStageMax)
        return fail(why, QStringLiteral("stages.size"));
    QSet<QString> seen;
    for (const QJsonValue &v : stages) {
        if (!v.isObject())
            return fail(why, QStringLiteral("stages.entry"));
        const QJsonObject st = v.toObject();
        const QString id = st.value(QStringLiteral("id")).toString();
        if (!st.value(QStringLiteral("id")).isString() || !matches(QLatin1String(kCodePattern), id)
            || !checkStageIds().contains(id) || seen.contains(id))
            return fail(why, QStringLiteral("stages.id"));
        seen.insert(id);
        if (!jsonIntIn(st.value(QStringLiteral("status")), -1, 2))
            return fail(why, QStringLiteral("stages.status"));
        if (st.contains(QStringLiteral("note"))
            && (!st.value(QStringLiteral("note")).isString() || st.value(QStringLiteral("note")).toString().size() > kCheckNoteMax))
            return fail(why, QStringLiteral("stages.note"));
    }
    if (o.contains(QStringLiteral("summary"))
        && (!o.value(QStringLiteral("summary")).isString() || o.value(QStringLiteral("summary")).toString().size() > kCheckSummaryMax))
        return fail(why, QStringLiteral("summary"));
    if (o.contains(QStringLiteral("scan"))) {
        if (!o.value(QStringLiteral("scan")).isObject())
            return fail(why, QStringLiteral("scan"));
        if (!scanSummaryValid(o.value(QStringLiteral("scan")).toObject(), why))
            return false;
    }
    if (o.contains(QStringLiteral("extra")) && !o.value(QStringLiteral("extra")).isObject())
        return fail(why, QStringLiteral("extra"));
    if (checkReportBytes(o) > kCheckReportMaxBytes)
        return fail(why, QStringLiteral("size"));
    return true;
}

// diag.log of the check for the support thread: the report JSON first (never cut), then the app's
// diagnostics, the whole at most maxBytes of UTF-8 (the attachment cap; 413 above).
inline QString checkDiagText(const QString &reportJson, const QString &diagReport, int maxBytes)
{
    QString head = QStringLiteral("=== SCANNER CHECK (doctor schema 5) ===\n") + reportJson + QStringLiteral("\n\n");
    QByteArray out = head.toUtf8();
    if (out.size() >= maxBytes)
        return QString::fromUtf8(out.left(maxBytes));
    const QByteArray rest = diagReport.toUtf8();
    const QByteArray marker = QByteArrayLiteral("\n[truncated]\n");
    if (out.size() + rest.size() <= maxBytes)
        return QString::fromUtf8(out + rest);
    int room = maxBytes - int(out.size()) - int(marker.size());
    if (room <= 0)
        return QString::fromUtf8(out);
    // Cut on a UTF-8 boundary (never inside a multi-byte sequence).
    while (room > 0 && (uchar(rest.at(room)) & 0xC0) == 0x80)
        --room;
    return QString::fromUtf8(out + rest.left(room) + marker);
}

// The shade of the check follows the SUPPORT-thread result of THIS report (plan §3.1; queue lane F3/F4):
//  Sent     - both support parts (text, log) acknowledged («Отчёт отправлен в поддержку»), also for a report the
//             queue could not write and sent once directly (sent_unsaved) and for one whose bench copy alone was
//             refused; the bench part never decides the shade (a 429 there holds it for an hour);
//  NotSaved - not written to disk and not confirmed: not_saved, or unsaved_sending once the Send bound passed,
//             or an id the queue does not know - never «уйдёт», nothing survives the app (report_check_not_saved);
//  Rejected - the server refused the text or the log terminally; the payload stays in the queue's rejected
//             store and is retried after an app update (report_check_rejected);
//  Queued   - on disk and not yet delivered when the bound passed («Отчёт уйдёт, когда появится связь»);
//  Wait     - otherwise (the queue's next status decides).
enum class CheckDelivery { Wait, Sent, Queued, NotSaved, Rejected };
inline CheckDelivery checkDelivery(const QString &result, const QString &textPart, const QString &logPart,
                                   bool boundPassed)
{
    const bool textDone = textPart.isEmpty() || textPart == QLatin1String("acked");
    const bool logDone = logPart.isEmpty() || logPart == QLatin1String("acked");
    const bool anySupport = !textPart.isEmpty() || !logPart.isEmpty();
    if (anySupport && textDone && logDone)
        return CheckDelivery::Sent;
    if (result == QLatin1String("delivered") || result == QLatin1String("sent_unsaved"))
        return CheckDelivery::Sent;
    if (result == QLatin1String("not_saved") || result == QLatin1String("unknown"))
        return CheckDelivery::NotSaved;
    const bool supportRejected = textPart == QLatin1String("rejected") || logPart == QLatin1String("rejected");
    if (result == QLatin1String("rejected"))
        return CheckDelivery::Rejected; // a refused bench alone with text + log acked was Sent above
    if (!boundPassed)
        return CheckDelivery::Wait;
    if (result == QLatin1String("unsaved_sending"))
        return CheckDelivery::NotSaved;
    if (supportRejected)
        return CheckDelivery::Rejected;
    return CheckDelivery::Queued;
}

} // namespace doctor

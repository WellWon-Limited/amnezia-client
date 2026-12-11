// client/core/serviceEngine/LaunchGuard.h
// AVPN (macOS self-update v2, 2026-09-22): безопасный запуск после обновления + откат.
// Спека: tribe-front docs/superpowers/specs/2026-09-22-macos-self-update-v2-design.md §2-§3.
//
// Инцидент 2026-09-22: 5.1.83 (112) упала через 2 с после старта на ВСЕХ устройствах — апдейтер
// доставил её штатно, а откатить было нечем (приложение падает раньше, чем читает конфиг).
// Теперь финишер апдейтера (SelfUpdate.cpp) СОХРАНЯЕТ предыдущую версию и пишет
// pending.json; новая версия обязана подтвердить «жива» (окно создано + конфиг прочитан или
// 15 с без падения). Нет подтверждения — откат: сторож финишера (≤40 с) или третий старт подряд
// без подтверждения (crash-loop). Откат — только на локальную ПРОВЕРЕННУЮ (codesign) копию,
// сеть не участвует. Восстановленная версия отправляет отчёт update_rollback (type:"crash").
//
// Два уровня, как в CrashGuard: namespace launchguard{} — чистая логика (header-only, только
// QtCore, тест tests/launch_guard_check.cpp); class LaunchGuard — фасад с IO/процессами под
// #ifdef (PLATFORM-SCOPING: реализация только для десктопного macOS, на остальных — no-op).
//
// Каталог состояния: <AppDataLocation>/update/
//   pending.json   {"from","to","app","installed_at","attempts","mode"} — пишет финишер
//   previous.app   сохранённая предыдущая версия (переезжает из transaction/previous.app)
//   previous.json  {"version","path","kept_at"}
//   confirmed      маркер «новая версия жива» (создаёт новая версия)
//   rollback.json  {"from","to","reason","attempts","mode","at"} — отчёт для сервера
//   rollback.sh    скрипт отката (перезаписывается из вкомпиленной константы на каждом старте)
//   failed.kept    версия, с которой откатились (диагностика; чистится следующим обновлением)
//   previous.kept  сохранённая предыдущая версия в незапускаемом виде (11.12.2026, ниже)
//   disarm.sh      перевод старых previous.app / failed.app в *.kept (пишется по требованию)
//
// Kept copies are stored as "<name>.kept" (a folder, not an .app) since 11.12.2026: an .app in the state
// dir is a full signed bundle with our bundle id, Spotlight indexes it as an application and macOS can start
// it; a started kept copy runs its own (old) updater and loops. Copies left as previous.app / failed.app by an
// older finisher are renamed by the installed app once it confirms (LaunchGuard::disarmKeptCopies), together
// with the references that could still start them (LaunchServices record, Dock tiles, login items).
// rollback.sh accepts both forms; mv back to the install path makes the copy an .app again.
#pragma once

#include <QByteArray>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QSettings>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVersionNumber>

namespace avpn {
namespace launchguard {

static constexpr int kMaxStartAttempts = 3;   // третий старт без подтверждения = crash-loop
static constexpr int kConfirmAfterMs = 15000; // окно есть и столько прожили — считаем живой
// Свежий (сетевой) конфиг подтверждает раньше, но не раньше этого срока после окна: падение в
// первые секунды (первый кадр, Loader, первое подключение) обязано успеть до «жива» (ревью 2026-09-22).
static constexpr int kConfirmMinAfterWindowMs = 5000;

struct Pending
{
    QString from;       // версия до обновления
    QString to;         // установленная версия (ожидает подтверждения)
    QString app;        // путь установленного бандла (защита от чужой копии/dev-сборки)
    QString mode;       // "auto" | "manual"
    int     attempts = 0;
    qint64  installedAt = 0; // epoch s
    bool    valid = false;
};

inline Pending parsePending(const QByteArray &json)
{
    Pending p;
    const QJsonObject o = QJsonDocument::fromJson(json).object();
    if (o.isEmpty())
        return p;
    p.from = o.value(QStringLiteral("from")).toString();
    p.to = o.value(QStringLiteral("to")).toString();
    p.app = o.value(QStringLiteral("app")).toString();
    p.mode = o.value(QStringLiteral("mode")).toString(QStringLiteral("manual"));
    p.attempts = o.value(QStringLiteral("attempts")).toInt(0);
    p.installedAt = qint64(o.value(QStringLiteral("installed_at")).toDouble(0));
    p.valid = !p.to.isEmpty();
    return p;
}

inline QByteArray serializePending(const Pending &p)
{
    QJsonObject o;
    o.insert(QStringLiteral("from"), p.from);
    o.insert(QStringLiteral("to"), p.to);
    o.insert(QStringLiteral("app"), p.app);
    o.insert(QStringLiteral("mode"), p.mode);
    o.insert(QStringLiteral("attempts"), p.attempts);
    o.insert(QStringLiteral("installed_at"), double(p.installedAt));
    return QJsonDocument(o).toJson(QJsonDocument::Compact) + '\n';
}

enum class StartVerdict {
    NotPending, // обновления не было (или запись чужая/устаревшая — её надо снять)
    Continue,   // ждём подтверждения этим запуском (attempts уже увеличен)
    Rollback    // лимит запусков без подтверждения исчерпан
};

struct StartDecision
{
    StartVerdict verdict = StartVerdict::NotPending;
    Pending      pending;      // обновлённая запись (attempts+1) для Continue/Rollback
    bool         clearPending = false; // запись устарела — удалить файл
};

// Маркетинговая версия: первые три компонента («5.1.85.114» → «5.1.85»). pending.to пишет
// финишер из CFBundleShortVersionString (три компонента), APP_VERSION — четыре.
inline QString marketingVersion(const QString &v)
{
    const QStringList parts = v.split(QLatin1Char('.'));
    return parts.size() > 3 ? parts.mid(0, 3).join(QLatin1Char('.')) : v;
}

// Решение на старте. appPath пустой = не проверять путь (тесты/платформы без бандла).
inline StartDecision decideOnStart(const Pending &p, const QString &appVersion,
                                   const QString &appPath, int maxAttempts = kMaxStartAttempts)
{
    StartDecision d;
    d.pending = p;
    if (!p.valid)
        return d;
    // Ожидалась другая версия (уже откатились или человек поставил что-то руками) — запись стейл.
    if (marketingVersion(p.to) != marketingVersion(appVersion)
        || (!appPath.isEmpty() && !p.app.isEmpty() && p.app != appPath)) {
        d.clearPending = true;
        return d;
    }
    d.pending.attempts = p.attempts + 1;
    d.verdict = d.pending.attempts >= maxAttempts ? StartVerdict::Rollback : StartVerdict::Continue;
    return d;
}

struct RollbackReport
{
    QString from;     // версия, которая не запустилась
    QString to;       // версия, к которой вернулись
    QString reason;   // watchdog | crash_loop | blocked
    QString mode;     // auto | manual
    int     attempts = 0;
    qint64  at = 0;   // epoch s
    bool    valid = false;
};

inline RollbackReport parseRollbackReport(const QByteArray &json)
{
    RollbackReport r;
    const QJsonObject o = QJsonDocument::fromJson(json).object();
    if (o.isEmpty())
        return r;
    r.from = o.value(QStringLiteral("from")).toString();
    r.to = o.value(QStringLiteral("to")).toString();
    r.reason = o.value(QStringLiteral("reason")).toString();
    r.mode = o.value(QStringLiteral("mode")).toString();
    r.attempts = o.value(QStringLiteral("attempts")).toInt(0);
    r.at = qint64(o.value(QStringLiteral("at")).toDouble(0));
    r.valid = !r.to.isEmpty() && !r.reason.isEmpty();
    return r;
}

// Отчёт для /v1/bench/report — той же схемы, что краш-отчёты CrashGuard (type:"crash", schema 1),
// чтобы карточка Доктора в /panel показала его как «Краш — update_rollback» без правок бэка.
inline QJsonObject rollbackReportJson(const RollbackReport &r, const QString &build,
                                      const QString &platform, const QString &os)
{
    QJsonObject o;
    o.insert(QStringLiteral("type"), QStringLiteral("crash"));
    o.insert(QStringLiteral("schema"), 1);
    o.insert(QStringLiteral("subtype"), QStringLiteral("update_rollback"));
    o.insert(QStringLiteral("build"), build);
    o.insert(QStringLiteral("platform"), platform);
    o.insert(QStringLiteral("os"), os);
    o.insert(QStringLiteral("phase"), QStringLiteral("launch"));
    o.insert(QStringLiteral("from"), r.from);
    o.insert(QStringLiteral("to"), r.to);
    o.insert(QStringLiteral("reason"), r.reason);
    o.insert(QStringLiteral("mode"), r.mode);
    o.insert(QStringLiteral("attempts"), r.attempts);
    o.insert(QStringLiteral("at"), double(r.at));
    return o;
}

// ── A copy started from the state dir (diagnosis 11.12.2026) ─────────────────────────────────
// previous.app / failed.app are full signed bundles with our bundle id, so macOS can start them. A copy
// started from there is not the installed app: updating it "in place" put the update into
// state/previous.app, the finisher cleared that path for the backup and reopened the old version - the
// update downloaded, the app restarted, the banner stayed, every time. Such a copy hands over to the
// installed app: relaunches it when it is already new enough, otherwise updates it (not itself).
static constexpr const char *kDefaultInstalledApp = "/Applications/Tribe VPN.app";

inline bool isKeptCopy(const QString &appPath, const QString &stateDir)
{
    if (appPath.isEmpty() || stateDir.isEmpty())
        return false;
    return (QDir::cleanPath(appPath) + QLatin1Char('/')).startsWith(QDir::cleanPath(stateDir) + QLatin1Char('/'));
}

// Where an update of this running copy goes: the copy itself, unless it is a kept copy - then the installed
// path the finisher recorded in previous.json ("installed"), else the default install location.
inline QString installTargetFor(const QString &runningApp, const QString &stateDir, const QString &recordedInstalled)
{
    if (!isKeptCopy(runningApp, stateDir))
        return runningApp;
    if (!recordedInstalled.isEmpty() && !isKeptCopy(recordedInstalled, stateDir))
        return QDir::cleanPath(recordedInstalled);
    return QString::fromLatin1(kDefaultInstalledApp);
}

enum class KeptCopyStep {
    UpdateSelf,      // not a kept copy: the usual update of the running copy
    OpenInstalled,   // the installed copy already has the target version (or newer): just open it
    UpdateInstalled, // the installed copy is older: update it, then it is the one that opens
    NoInstalled      // nothing of ours at the install location: honest refusal, nothing is replaced
};

// installedVersion - CFBundleShortVersionString of our bundle at the install target, empty when there is no
// such bundle (or it is not ours); targetVersion - the version the server recommends.
inline KeptCopyStep keptCopyStep(bool keptCopy, const QString &installedVersion, const QString &targetVersion)
{
    if (!keptCopy)
        return KeptCopyStep::UpdateSelf;
    const QVersionNumber installed = QVersionNumber::fromString(installedVersion);
    if (installed.isNull())
        return KeptCopyStep::NoInstalled;
    const QVersionNumber target = QVersionNumber::fromString(targetVersion);
    if (target.isNull() || QVersionNumber::compare(installed, target) >= 0)
        return KeptCopyStep::OpenInstalled;
    return KeptCopyStep::UpdateInstalled;
}

// ── Kept copies stored unlaunchable (11.12.2026) ────────────────────────────────────────────────
// "previous" (rollback source) and "failed" (diagnosis copy) - each either in the 151+ form <name>.kept or the
// form older finishers left, <name>.app.
inline QString keptStorePath(const QString &stateDir, const QString &name)
{
    return QDir::cleanPath(stateDir) + QLatin1Char('/') + name + QStringLiteral(".kept");
}

inline QString legacyKeptPath(const QString &stateDir, const QString &name)
{
    return QDir::cleanPath(stateDir) + QLatin1Char('/') + name + QStringLiteral(".app");
}

// THE rule for which previous copy is the rollback source. The UI (readPrevious), the crash-loop check
// (startNeedsRollback), rollback.sh and disarm.sh (select_previous, the same rule in shell) all follow it:
//   1. the copy previous.json names, when it exists - the record counts only if its folder IS the state dir
//      (symlinks and ".." resolved) and its name is previous.kept or previous.app;
//   2. no usable record and both copies exist: the higher CFBundleVersion (build number), a tie -> previous.kept.
//      Versions only grow and every update keeps the version it replaced, so the newer kept copy is the last good
//      one (review F1 follow-up: an interrupted older update can leave both without recording the newer one);
//   3. else whichever exists. Empty = no rollback source.
struct PreviousFacts
{
    QString recordedName;   // "previous.kept" | "previous.app" | "" (no record, or not in the state dir)
    bool    keptExists = false;
    bool    legacyExists = false;
    int     keptBuild = 0;      // CFBundleVersion (leading number), 0 = unreadable
    int     legacyBuild = 0;
};

inline QString selectPreviousCopy(const QString &stateDir, const PreviousFacts &f)
{
    const QString kept = keptStorePath(stateDir, QStringLiteral("previous"));
    const QString legacy = legacyKeptPath(stateDir, QStringLiteral("previous"));
    if (f.recordedName == QLatin1String("previous.kept") && f.keptExists)
        return kept;
    if (f.recordedName == QLatin1String("previous.app") && f.legacyExists)
        return legacy;
    if (f.keptExists && f.legacyExists)
        return f.legacyBuild > f.keptBuild ? legacy : kept;
    if (f.keptExists)
        return kept;
    return f.legacyExists ? legacy : QString();
}

// The name previous.json records, when its folder is the state dir after resolving symlinks and "..".
inline QString recordedNameInState(const QString &recordedPath, const QString &stateDir)
{
    if (recordedPath.isEmpty() || stateDir.isEmpty())
        return {};
    const QFileInfo rec(recordedPath);
    const QString recDir = QFileInfo(rec.absolutePath()).canonicalFilePath();
    const QString state = QFileInfo(stateDir).canonicalFilePath();
    const QString name = rec.fileName();
    if (recDir.isEmpty() || recDir != state)
        return {};
    return (name == QLatin1String("previous.kept") || name == QLatin1String("previous.app")) ? name : QString();
}

inline int bundleBuildNumber(const QString &bundle)
{
    const QSettings info(bundle + QStringLiteral("/Contents/Info.plist"), QSettings::NativeFormat);
    return info.value(QStringLiteral("CFBundleVersion")).toString().section(QLatin1Char('.'), 0, 0).toInt();
}

// The facts on disk for selectPreviousCopy (previous.json "path", what exists, build numbers).
inline PreviousFacts readPreviousFacts(const QString &stateDir)
{
    PreviousFacts f;
    QFile json(stateDir + QStringLiteral("/previous.json"));
    if (json.open(QIODevice::ReadOnly))
        f.recordedName = recordedNameInState(
            QJsonDocument::fromJson(json.readAll()).object().value(QStringLiteral("path")).toString(), stateDir);
    const QString kept = keptStorePath(stateDir, QStringLiteral("previous"));
    const QString legacy = legacyKeptPath(stateDir, QStringLiteral("previous"));
    const QFileInfo k(kept), l(legacy);
    f.keptExists = k.exists() || k.isSymLink();
    f.legacyExists = l.exists() || l.isSymLink();
    if (f.keptExists && f.legacyExists) {
        f.keptBuild = bundleBuildNumber(kept);
        f.legacyBuild = bundleBuildNumber(legacy);
    }
    return f;
}

inline QString selectPreviousCopyOnDisk(const QString &stateDir)
{
    return selectPreviousCopy(stateDir, readPreviousFacts(stateDir));
}

// Only the installed release app disarms kept copies and heals references (review F2, F4):
// - never a kept copy;
// - only our notarized Developer ID build (releaseSigned, launchrefs::selfIsReleaseSigned): a dev build copied to
//   /Applications/TribeVPN.app (BUILD-MACOS.md §4e) must not take over the Dock, login items or LaunchServices;
// - when previous.json records where the finisher installed ("installed", 150+), only that path;
// - without a record (a 147/149 finisher wrote previous.json), any location the updater could install into:
//   the parent folder is writable (not a mounted DMG) and the copy is not App-Translocated.
inline bool shouldDisarmKeptCopies(const QString &appPath, const QString &stateDir, const QString &recordedInstalled,
                                   bool releaseSigned, bool parentWritable)
{
    if (appPath.isEmpty() || stateDir.isEmpty() || isKeptCopy(appPath, stateDir) || !releaseSigned)
        return false;
    const QString app = QDir::cleanPath(appPath);
    if (!recordedInstalled.isEmpty())
        return app == QDir::cleanPath(recordedInstalled);
    return parentWritable && !app.contains(QLatin1String("/AppTranslocation/"));
}

// A Dock tile / login item target (file URL string or plain path) inside the state dir.
inline bool pointsIntoStateDir(const QString &urlOrPath, const QString &stateDir)
{
    QString path = urlOrPath;
    if (urlOrPath.startsWith(QLatin1String("file:"))) {
        const QUrl url(urlOrPath);
        if (!url.isLocalFile())
            return false;
        path = url.toLocalFile();
    }
    if (path.endsWith(QLatin1Char('/')))
        path.chop(1);
    return !path.isEmpty() && isKeptCopy(path, stateDir);
}

// Человеческий текст одноразового уведомления после отката (баннер главного экрана).
inline QString rollbackNoticeText(const RollbackReport &r)
{
    if (!r.valid)
        return {};
    if (r.reason == QLatin1String("blocked"))
        return QStringLiteral("Версия %1 отозвана — вернули %2.").arg(r.from, r.to);
    return QStringLiteral("Версия %1 не запустилась — вернули %2. Мы уже знаем.").arg(r.from, r.to);
}

} // namespace launchguard

#ifndef LAUNCHGUARD_PURE_LOGIC_ONLY

class LaunchGuard : public QObject
{
    Q_OBJECT
public:
    static LaunchGuard &instance();

    // Есть ли реализация на этой платформе (десктопный macOS). На остальных всё — no-op.
    static bool isSupported();
    // <AppDataLocation>/update
    static QString defaultStateDir();
    // Путь установленного бандла (…/Tribe VPN.app) или пусто, если процесс не в бандле.
    static QString installedAppPath();

    // ВЫЗЫВАТЬ ДО app.init()/QML (main.cpp): читает pending.json, увеличивает attempts.
    // true = лимит исчерпан, вызывающий обязан spawnRollback(...) и выйти из main.
    static bool startNeedsRollback(const QString &stateDir, const QString &appVersion,
                                   const QString &appPath);
    // Пишет rollback.sh в stateDir и запускает его отдельным процессом (nohup, ждёт выхода
    // parentPid ≤30 с, затем меняет бандл и открывает прежнюю версию). true = процесс запущен.
    static bool spawnRollback(const QString &stateDir, const QString &appPath, const QString &reason,
                              qint64 parentPid);

    // Штатная инициализация из движка (после старта): перезаписывает rollback.sh (0700),
    // забирает rollback.json прошлого запуска, читает previous.json.
    void install(const QString &stateDir, const QString &appVersion, const QString &appPath);
    // Хуки подтверждения: главное окно создано (objectCreated) + первый применённый конфиг ИЛИ
    // 15 с без падения после создания окна → confirm().
    void onMainWindowCreated();
    void onConfigApplied();
    void confirm();
    bool confirmedThisRun() const { return m_confirmed; }

    // Отчёт об откате прошлого запуска (одноразово; после take файл удалён).
    launchguard::RollbackReport takeRollbackReport();
    bool hasPrevious() const { return !m_previousVersion.isEmpty(); }
    QString previousVersion() const { return m_previousVersion; }
    QString previousAppPath() const { return m_previousPath; }
    // 151+: after the installed app confirms, kept copies left as .app by an older finisher become *.kept and the
    // references that could start them (LaunchServices, Dock, login items) point at this app again.
    // No-op for a kept copy or a dev build (launchguard::shouldDisarmKeptCopies). Called from confirm().
    void disarmKeptCopies();
    // A copy started from the state dir (kept previous.app / failed.app), see launchguard::isKeptCopy.
    bool runningFromKeptCopy() const { return launchguard::isKeptCopy(m_appPath, m_stateDir); }
    // Where an update of this run goes (the installed app when this is a kept copy), see installTargetFor.
    QString installTarget() const { return launchguard::installTargetFor(m_appPath, m_stateDir, m_installedPath); }
    // CFBundleShortVersionString of OUR bundle (bundle id checked) at appPath; empty when there is none.
    static QString bundleVersion(const QString &appPath);
    QString stateDir() const { return m_stateDir; }
    QString rollbackScriptPath() const;

    // Откат по требованию (текущая версия отозвана сервером): запускает rollback.sh с нашим PID,
    // после чего вызывающий обязан завершить приложение. false = нечего/не удалось.
    bool rollbackToPrevious(const QString &reason);

signals:
    void confirmed();

private:
    explicit LaunchGuard(QObject *parent = nullptr);
    static bool writeRollbackScript(const QString &stateDir);
    static bool writeDisarmScript(const QString &stateDir);
    void readPrevious();

    QString m_stateDir;
    QString m_appVersion;
    QString m_appPath;
    QString m_previousVersion;
    QString m_previousPath;
    QString m_installedPath; // previous.json "installed": where the finisher installed the update
    bool    m_windowCreated = false;
    QElapsedTimer m_windowClock;          // с момента создания главного окна
    bool    m_configApplied = false;
    bool    m_confirmed = false;
};

#endif // LAUNCHGUARD_PURE_LOGIC_ONLY

} // namespace avpn

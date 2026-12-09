#pragma once
// AVPN (release 148): Windows silent self-update - the pure decisions shared by the app
// (client/platforms/windows/avpn_selfupdate_win.cpp) and the privileged service
// (service/server/tribe_update_win.cpp). Design: ~/avpn-build/rel-147/plans/windows-selfupdate.md.
// Tests: tests/win_update_policy_check.cpp (build_win_update_policy.sh) - no Windows needed.
//
// Why so strict: the installer is not Authenticode-signed and it runs as LocalSystem. The trust
// anchor is the sha256 in the Ed25519-signed /v1/config body (urls.windows_exe_sha256); the
// service checks the signature itself with the compiled-in production key, hashes ITS OWN copy
// of the file in a SYSTEM-only directory and never takes a path or an argument to execute from
// the caller (the IPC socket is open to any local user).
//
// Invariants (any violation = nothing runs, the old installation is not touched):
//   1. The offer comes only from a body signed by the production config key; a lease-style body
//      (root "type") is refused.
//   2. features.windows_self_update is a strict true; recommended_version.windows is strictly
//      newer than the running version and not in blocked_versions.windows.
//   3. urls.windows_exe_url: https, host exactly tribevpn.com, a versioned /dl/<name>.exe path
//      (never the mutable /dl/TribeVPN.exe); urls.windows_exe_sha256: 64 hex.
//   4. The installed result is accepted only when the new version is really there and its service
//      runs; otherwise the runner puts the previous installation back (tribe-update-runner.ps1).

#include "Ed25519Verify.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include <QUrl>

namespace avpn::WinUpdate {

// The IFW offline installer is ~120 MB; anything far above that is not ours.
constexpr qint64 kMaxInstallerBytes = 300LL * 1024 * 1024;
// A signed /v1/config body is a few KB; the slot refuses anything larger before verifying.
constexpr qsizetype kMaxSignedBodyBytes = 1024 * 1024;
// ipc/ipc_update_interface.rep updateIpcVersion this app speaks.
constexpr int kIpcVersion = 1;
// A stage younger than this is "in progress": a second request is refused (code Busy).
constexpr qint64 kStageBusySecs = 15 * 60;
// The person's connect is carried over the update's relaunch only while this fresh.
constexpr qint64 kReconnectFreshSecs = 15 * 60;

inline constexpr char kFeatureKey[] = "windows_self_update";
inline constexpr char kUrlKey[] = "windows_exe_url";
inline constexpr char kShaKey[] = "windows_exe_sha256";
inline constexpr char kPlatformKey[] = "windows";
// Task Scheduler names (folder TribeVPN). The runner deletes both when it is done.
inline constexpr char kRunnerTaskName[] = "\\TribeVPN\\Update";
inline constexpr char kRelaunchTaskName[] = "\\TribeVPN\\Relaunch";
// IFW installer value that tells componentscript.js it runs unattended as SYSTEM (no app launch,
// no desktop shortcut in the system profile).
inline constexpr char kSilentInstallerValue[] = "TribeSilentUpdate=1";

// ── link, hash, versions ────────────────────────────────────────────────────────────────────

inline bool urlAllowed(const QUrl &url)
{
    if (!url.isValid() || url.scheme() != QLatin1String("https"))
        return false;
    if (!url.userInfo().isEmpty() || (url.port() != -1 && url.port() != 443))
        return false;
    if (url.host().compare(QLatin1String("tribevpn.com"), Qt::CaseInsensitive) != 0)
        return false;
    if (url.hasQuery() || url.hasFragment())
        return false;
    static const QRegularExpression re(QStringLiteral("^/dl/[A-Za-z0-9._-]+\\.exe$"));
    const QString path = url.path(QUrl::FullyEncoded);
    if (!re.match(path).hasMatch())
        return false;
    // The mutable "latest" link changes under a pinned hash; only a versioned file is acceptable.
    return path.compare(QLatin1String("/dl/TribeVPN.exe"), Qt::CaseInsensitive) != 0;
}

inline bool sha256Valid(const QString &hex)
{
    static const QRegularExpression re(QStringLiteral("^[0-9A-Fa-f]{64}$"));
    return re.match(hex).hasMatch();
}

inline bool sha256Equal(const QString &a, const QString &b)
{
    return sha256Valid(a) && sha256Valid(b) && a.compare(b, Qt::CaseInsensitive) == 0;
}

// "5.1.117.147" / "5.1.117" -> "5.1.117"; anything that is not 3+ numeric components -> "".
inline QString marketingVersion(const QString &v)
{
    const QStringList parts = v.trimmed().split(QLatin1Char('.'));
    if (parts.size() < 3)
        return QString();
    QStringList out;
    for (int i = 0; i < 3; ++i) {
        bool ok = false;
        const int n = parts.at(i).toInt(&ok);
        if (!ok || n < 0 || parts.at(i).isEmpty())
            return QString();
        out << QString::number(n);
    }
    return out.join(QLatin1Char('.'));
}

// -1 / 0 / 1 by the three marketing components; 2 = one side is not a version.
inline int compareVersions(const QString &a, const QString &b)
{
    const QString ma = marketingVersion(a), mb = marketingVersion(b);
    if (ma.isEmpty() || mb.isEmpty())
        return 2;
    const QStringList pa = ma.split(QLatin1Char('.')), pb = mb.split(QLatin1Char('.'));
    for (int i = 0; i < 3; ++i) {
        const int x = pa.at(i).toInt(), y = pb.at(i).toInt();
        if (x != y)
            return x < y ? -1 : 1;
    }
    return 0;
}

inline bool strictlyNewer(const QString &candidate, const QString &own)
{
    return compareVersions(candidate, own) == 1;
}

// ── the offer inside the signed /v1/config body ─────────────────────────────────────────────

struct Offer
{
    bool parsed = false;    // the body is a config object (not a lease answer, not garbage)
    bool switchOn = false;  // features.windows_self_update is a strict true
    QString version;        // recommended_version.windows
    QStringList blocked;    // blocked_versions.windows
    QString url;            // urls.windows_exe_url
    QString sha256;         // urls.windows_exe_sha256 (lower-case when valid)
};

inline Offer parseOffer(const QByteArray &body)
{
    Offer o;
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject())
        return o;
    const QJsonObject root = doc.object();
    if (root.contains(QLatin1String("type")))
        return o; // a signed answer of another kind (lease, standby pack) is never a config
    o.parsed = true;
    const QJsonValue sw = root.value(QLatin1String("features")).toObject().value(QLatin1String(kFeatureKey));
    o.switchOn = sw.isBool() && sw.toBool();
    const QJsonValue rec = root.value(QLatin1String("recommended_version")).toObject().value(QLatin1String(kPlatformKey));
    if (rec.isString())
        o.version = rec.toString().trimmed();
    const QJsonValue bl = root.value(QLatin1String("blocked_versions")).toObject().value(QLatin1String(kPlatformKey));
    if (bl.isArray())
        for (const QJsonValue &v : bl.toArray())
            if (v.isString())
                o.blocked << v.toString().trimmed();
    const QJsonObject urls = root.value(QLatin1String("urls")).toObject();
    if (urls.value(QLatin1String(kUrlKey)).isString())
        o.url = urls.value(QLatin1String(kUrlKey)).toString().trimmed();
    if (urls.value(QLatin1String(kShaKey)).isString()) {
        const QString sha = urls.value(QLatin1String(kShaKey)).toString().trimmed();
        o.sha256 = sha256Valid(sha) ? sha.toLower() : sha;
    }
    return o;
}

// ── answers of the service (ipc_update_interface.rep updateStage) ───────────────────────────

enum class Code : int {
    Staged = 0,        // verified, copied, the one-shot SYSTEM task is started
    NoOffer = 1,       // switch off, or the body has no valid Windows offer
    BadSignature = 2,  // the body is not signed by the production config key
    HashMismatch = 3,  // the file is not the one the config names
    NotNewer = 4,      // not strictly newer than the running version, or blocked
    FileError = 5,     // read / copy / directory / ACL failure
    TaskError = 6,     // Task Scheduler refused the task
    Busy = 7,          // another stage is in progress
    BadRequest = 8,    // malformed request (size, path, caller process)
    ServiceOld = 100,  // app side only: the service has no update interface (older build)
    Download = 101,    // app side only: the download failed
};

inline bool versionBlocked(const QStringList &blocked, const QString &version)
{
    const QString m = marketingVersion(version);
    for (const QString &b : blocked)
        if (!m.isEmpty() && marketingVersion(b) == m)
            return true;
    return false;
}

// Is this offer installable over ownVersion? Staged = yes.
inline Code judgeOffer(const Offer &o, const QString &ownVersion)
{
    if (!o.parsed || !o.switchOn)
        return Code::NoOffer;
    if (!urlAllowed(QUrl(o.url)) || !sha256Valid(o.sha256) || marketingVersion(o.version).isEmpty())
        return Code::NoOffer;
    if (!strictlyNewer(o.version, ownVersion) || versionBlocked(o.blocked, o.version))
        return Code::NotNewer;
    return Code::Staged;
}

// The service's whole trust decision on a request: size, signature, offer. out = the offer.
inline Code verifySignedOffer(const QString &pubKeyHex, const QByteArray &body, const QByteArray &sigB64,
                              const QString &ownVersion, Offer *out = nullptr)
{
    if (body.isEmpty() || body.size() > kMaxSignedBodyBytes || sigB64.isEmpty() || sigB64.size() > 256)
        return Code::BadRequest;
    if (!verifyDetached(pubKeyHex, body, sigB64))
        return Code::BadSignature;
    const Offer o = parseOffer(body);
    if (out)
        *out = o;
    return judgeOffer(o, ownVersion);
}

// A stage written at stagedAtSecs blocks a new one while younger than kStageBusySecs (a clock
// that went backwards does not block forever).
inline bool stageBusy(qint64 stagedAtSecs, qint64 nowSecs)
{
    return stagedAtSecs > 0 && nowSecs >= stagedAtSecs && nowSecs - stagedAtSecs < kStageBusySecs;
}

// ── the app's decisions ─────────────────────────────────────────────────────────────────────

// The "Update" button installs by itself only with a FRESH signed config of this run (the cached
// copy is stored without its signature) and an installable offer. Otherwise: the download link.
inline bool appEligible(bool freshSignedBody, const Offer &o, const QString &ownVersion, bool serviceRefusedThisRun)
{
    return freshSignedBody && !serviceRefusedThisRun && judgeOffer(o, ownVersion) == Code::Staged;
}

// The install always stops the tunnel service: a background (not tapped) install runs only while
// the person does not want the VPN and nothing is in transition.
inline bool backgroundInstallAllowed(bool wantConnected, bool tunnelDown, bool inTransition)
{
    return !wantConnected && tunnelDown && !inTransition;
}

// A refusal of the service that will not change within this run (the button falls back to the
// link until the next start).
inline bool permanentRefusal(Code c)
{
    return c == Code::ServiceOld || c == Code::BadSignature || c == Code::NoOffer || c == Code::NotNewer;
}

// The person's connect crosses the relaunch: only to the version that was being installed and
// only while fresh.
inline bool reconnectAfterUpdate(const QString &recordTarget, qint64 writtenSecs, qint64 nowSecs,
                                 const QString &runningVersion)
{
    if (recordTarget.isEmpty() || writtenSecs <= 0 || nowSecs < writtenSecs || nowSecs - writtenSecs > kReconnectFreshSecs)
        return false;
    return compareVersions(recordTarget, runningVersion) == 0;
}

// ── the runner's result (result.txt in the SYSTEM-only stage directory, relayed by the service
//    as ipc_update_interface.rep lastUpdateResult) ─────────────────────────────────────────────
// One line: "<status> <version> <stagedAtSecs> <detail...>". status: ok | rolled_back | failed |
// refused | installing.

enum class RunStatus { None, Ok, RolledBack, Failed, Refused, Installing };

struct RunResult
{
    RunStatus status = RunStatus::None;
    QString version;
    qint64 stagedAt = 0;
    QString detail;
};

inline RunResult parseRunResult(const QString &line)
{
    RunResult r;
    const QStringList p = line.trimmed().split(QLatin1Char(' '), Qt::SkipEmptyParts);
    if (p.size() < 3)
        return r;
    bool ok = false;
    const qint64 at = p.at(2).toLongLong(&ok);
    if (!ok || at <= 0 || marketingVersion(p.at(1)).isEmpty())
        return r;
    const QString s = p.at(0);
    if (s == QLatin1String("ok"))
        r.status = RunStatus::Ok;
    else if (s == QLatin1String("rolled_back"))
        r.status = RunStatus::RolledBack;
    else if (s == QLatin1String("failed"))
        r.status = RunStatus::Failed;
    else if (s == QLatin1String("refused"))
        r.status = RunStatus::Refused;
    else if (s == QLatin1String("installing"))
        r.status = RunStatus::Installing;
    else
        return r;
    r.version = p.at(1);
    r.stagedAt = at;
    r.detail = p.mid(3).join(QLatin1Char(' '));
    return r;
}

// ── Task Scheduler definitions (written by the service, UTF-16 with BOM) ────────────────────

inline QString xmlEscape(const QString &s)
{
    QString o = s;
    o.replace(QLatin1Char('&'), QLatin1String("&amp;"));
    o.replace(QLatin1Char('<'), QLatin1String("&lt;"));
    o.replace(QLatin1Char('>'), QLatin1String("&gt;"));
    o.replace(QLatin1Char('"'), QLatin1String("&quot;"));
    return o;
}

// The one-shot runner as LocalSystem. Started at once with "schtasks /run"; the boot trigger
// brings it back after a reboot in the middle of the install (the runner then finishes or rolls
// back, and deletes the task). On battery too; at most 1 h; never two at once.
inline QString runnerTaskXml(const QString &powershellExe, const QString &runnerPs1, const QString &stageDir)
{
    const QString args = QStringLiteral("-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"%1\" -StageDir \"%2\"")
                             .arg(runnerPs1, stageDir);
    return QStringLiteral(
               "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"
               "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
               "  <RegistrationInfo><Description>Tribe VPN update (one-shot)</Description></RegistrationInfo>\n"
               "  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>\n"
               "  <Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n"
               "  <Settings>\n"
               "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
               "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
               "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
               "    <AllowHardTerminate>true</AllowHardTerminate>\n"
               "    <StartWhenAvailable>true</StartWhenAvailable>\n"
               "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n"
               "    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\n"
               "    <AllowStartOnDemand>true</AllowStartOnDemand>\n"
               "    <Enabled>true</Enabled>\n"
               "    <Hidden>true</Hidden>\n"
               "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n"
               "    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>\n"
               "    <Priority>7</Priority>\n"
               "  </Settings>\n"
               "  <Actions Context=\"Author\"><Exec><Command>%1</Command><Arguments>%2</Arguments></Exec></Actions>\n"
               "</Task>\n")
        .arg(xmlEscape(powershellExe), xmlEscape(args));
}

// Relaunch of the app in the person's own session, as that person (no password: interactive
// token, runs only while they are logged on). The runner registers, runs and deletes it. The
// action is explorer.exe with the app's path: the person's shell starts the app and this explorer
// instance exits at once, so the app never lives inside the task (deleting the task cannot end it).
inline QString relaunchTaskXml(const QString &userSid, const QString &explorerExe, const QString &appExe,
                               const QString &workDir)
{
    return QStringLiteral(
               "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"
               "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
               "  <RegistrationInfo><Description>Tribe VPN relaunch after update</Description></RegistrationInfo>\n"
               "  <Principals><Principal id=\"Author\"><UserId>%1</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\n"
               "  <Settings>\n"
               "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
               "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
               "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
               "    <AllowStartOnDemand>true</AllowStartOnDemand>\n"
               "    <Enabled>true</Enabled>\n"
               "    <Hidden>true</Hidden>\n"
               "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n"
               "  </Settings>\n"
               "  <Actions Context=\"Author\"><Exec><Command>%2</Command><Arguments>%3</Arguments><WorkingDirectory>%4</WorkingDirectory></Exec></Actions>\n"
               "</Task>\n")
        .arg(xmlEscape(userSid), xmlEscape(explorerExe), xmlEscape(QLatin1Char('"') + appExe + QLatin1Char('"')),
             xmlEscape(workDir));
}

// A string SID of a person (S-1-5-21-...), never a service or system account.
inline bool interactiveUserSid(const QString &sid)
{
    static const QRegularExpression re(QStringLiteral("^S-1-5-21(-[0-9]{1,10}){3,5}$"));
    return re.match(sid).hasMatch();
}

// ── human texts ─────────────────────────────────────────────────────────────────────────────

inline QString codeText(Code c)
{
    switch (c) {
    case Code::Staged:
        return QString();
    case Code::HashMismatch:
        return QCoreApplication::translate("AvpnWinUpdate", "Скачанный файл повреждён — установка отменена.");
    case Code::NotNewer:
        return QCoreApplication::translate("AvpnWinUpdate", "У вас уже последняя версия.");
    case Code::Busy:
        return QCoreApplication::translate("AvpnWinUpdate", "Обновление уже устанавливается. Подождите пару минут.");
    case Code::Download:
        return QCoreApplication::translate("AvpnWinUpdate",
                                           "Не удалось скачать обновление. Открываем страницу загрузки.");
    case Code::FileError:
        return QCoreApplication::translate("AvpnWinUpdate",
                                           "Не хватило места или доступа для обновления. Открываем страницу загрузки.");
    default:
        return QCoreApplication::translate("AvpnWinUpdate",
                                           "Обновить автоматически не получилось. Открываем страницу загрузки.");
    }
}

inline QString runResultNotice(const RunResult &r, const QString &runningVersion)
{
    switch (r.status) {
    case RunStatus::RolledBack:
        return QCoreApplication::translate("AvpnWinUpdate",
                                           "Версия %1 не установилась — вернули %2. Скачайте установщик с сайта.")
            .arg(r.version, marketingVersion(runningVersion));
    case RunStatus::Failed:
    case RunStatus::Refused:
        return QCoreApplication::translate("AvpnWinUpdate",
                                           "Версия %1 не установилась. Скачайте установщик с сайта.")
            .arg(r.version);
    default:
        return QString();
    }
}

} // namespace avpn::WinUpdate

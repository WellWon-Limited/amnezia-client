#pragma once
// AVPN (release 148): Windows silent self-update - the pure decisions shared by the app
// (client/platforms/windows/avpn_selfupdate_win.cpp) and the privileged service
// (service/server/tribe_update_win.cpp). Design: ~/avpn-build/rel-147/plans/windows-selfupdate.md.
// Tests: tests/win_update_policy_check.cpp (build_win_update_policy.sh) - no Windows needed; where the
// rules are applied: tests/check_win_update_wiring.sh.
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
//      The copy of the previous installation is deleted only after a new or restored installation
//      passed the health check - never after a failed restore.
//   5. Authorization is CURRENT at commit time: the signed body carries the server's sign time
//      (numbers.windows_update_issued_at) and the service refuses a body older than
//      kOfferMaxAgeSecs by its own clock, so a switched-off or recalled offer dies within minutes
//      whatever the caller replays. The app asks for the config again right before the hand-off.
//   6. The caller is whoever is on the other end of the pipe (impersonation token of the connected
//      named-pipe client), never a field of the request; the installer file is opened as that
//      caller, without following a reparse point, and copied by handle.
//   7. Every request has an id and a durable status in the SYSTEM-only stage directory; the app
//      offers the manual download only after the service said this id was NOT committed.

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
#include <QUuid>
#include <QtEndian>

namespace avpn::WinUpdate {

// The IFW offline installer is ~120 MB; anything far above that is not ours.
constexpr qint64 kMaxInstallerBytes = 300LL * 1024 * 1024;
// A signed /v1/config body is a few KB; the slot refuses anything larger before verifying.
constexpr qsizetype kMaxSignedBodyBytes = 1024 * 1024;
// The update endpoint of Tribe-service: its own named pipe (\\.\pipe\<name>), one request per
// connection (the wire section below). Not QtRO: the service must know WHO is connected, and only
// a pipe of its own gives it the client's token (ImpersonateNamedPipeClient).
inline constexpr char kPipeName[] = "TribeUpdateV1";
// One request or answer: 4 bytes big-endian length + compact JSON. The signed body travels as
// base64 (<= 4/3 MB), so 2 MB bounds a frame.
constexpr qsizetype kMaxFrameBytes = 2 * 1024 * 1024;
// The signed body is an authorization only while this fresh by the SERVICE's clock (invariant 5).
// A clock that runs behind may see the sign time in the future by at most kOfferFutureSkewSecs;
// a recalled offer therefore dies at most kOfferMaxAgeSecs + kOfferFutureSkewSecs after the recall.
constexpr qint64 kOfferMaxAgeSecs = 10 * 60;
constexpr qint64 kOfferFutureSkewSecs = 5 * 60;
// The runner refuses a stage older than this (tribe-update-runner.ps1: never install unasked long
// after the tap); a stage this old with no result means the task never ran.
constexpr qint64 kRunnerStartLimitSecs = 30 * 60;
// The app's durable record of a handed-off update is dropped unanswered after this: the runner
// refuses to start after kRunnerStartLimitSecs and Task Scheduler ends it after 1 h, so by then no
// install of that request can still be running.
constexpr qint64 kPendingKeepSecs = 2 * 60 * 60;
// A stage younger than this is "in progress": a second request is refused (code Busy).
constexpr qint64 kStageBusySecs = 15 * 60;
// The person's connect is carried over the update's relaunch only while this fresh.
constexpr qint64 kReconnectFreshSecs = 15 * 60;

inline constexpr char kFeatureKey[] = "windows_self_update";
inline constexpr char kUrlKey[] = "windows_exe_url";
inline constexpr char kShaKey[] = "windows_exe_sha256";
// numbers.<key>: unix seconds at which the server signed this body (present only while the switch
// is on; backend routers/config.py). No sign time = no offer.
inline constexpr char kIssuedAtKey[] = "windows_update_issued_at";
// The page the person downloads the installer from when the silent path gives up.
inline constexpr char kStoreUrlKey[] = "store_windows";
inline constexpr char kStoreUrlDefault[] = "https://tribevpn.com/dl/TribeVPN.exe";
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
    qint64 issuedAt = 0;    // numbers.windows_update_issued_at (unix seconds; 0 = absent or not a time)
    QString storeUrl;       // urls.store_windows when it is an https page of ours, else the default
};

// The download page: https on tribevpn.com only (it is opened in the person's browser by a task
// the service writes - never an arbitrary link).
inline bool storeUrlAllowed(const QUrl &url)
{
    if (!url.isValid() || url.scheme() != QLatin1String("https") || !url.userInfo().isEmpty())
        return false;
    if (url.port() != -1 && url.port() != 443)
        return false;
    if (url.host().compare(QLatin1String("tribevpn.com"), Qt::CaseInsensitive) != 0)
        return false;
    static const QRegularExpression re(QStringLiteral("^/[A-Za-z0-9._/-]*$"));
    return !url.hasQuery() && !url.hasFragment() && re.match(url.path(QUrl::FullyEncoded)).hasMatch();
}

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
    const QString store = urls.value(QLatin1String(kStoreUrlKey)).toString().trimmed();
    o.storeUrl = storeUrlAllowed(QUrl(store)) ? store : QString::fromLatin1(kStoreUrlDefault);
    // A JSON number that is a whole count of seconds after 2020 and before 2100; anything else = none.
    const QJsonValue at = root.value(QLatin1String("numbers")).toObject().value(QLatin1String(kIssuedAtKey));
    if (at.isDouble()) {
        const double d = at.toDouble();
        if (d >= 1577836800.0 && d <= 4102444800.0 && d == double(qint64(d)))
            o.issuedAt = qint64(d);
    }
    return o;
}

// Is a body signed at issuedAtSecs still an authorization at nowSecs (invariant 5)?
inline bool offerFresh(qint64 issuedAtSecs, qint64 nowSecs)
{
    if (issuedAtSecs <= 0 || nowSecs <= 0)
        return false;
    if (issuedAtSecs > nowSecs)
        return issuedAtSecs - nowSecs <= kOfferFutureSkewSecs;
    return nowSecs - issuedAtSecs <= kOfferMaxAgeSecs;
}

// Two offers name the same installer (the app downloaded one and re-asked the config before the
// hand-off: a changed target means the downloaded file is not what the server offers now).
inline bool sameInstaller(const Offer &a, const Offer &b)
{
    return a.parsed && b.parsed && a.url == b.url && sha256Equal(a.sha256, b.sha256)
        && compareVersions(a.version, b.version) == 0;
}

// ── answers of the service to a stage request (the wire section below) ──────────────────────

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
    Stale = 9,         // the signed body is not a current authorization (too old, or no sign time)
    Unconfirmed = 102, // app side only: the service did not say whether the request was committed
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
    if (o.issuedAt <= 0)
        return Code::NoOffer; // a server that does not stamp its answers cannot authorize an install
    if (!strictlyNewer(o.version, ownVersion) || versionBlocked(o.blocked, o.version))
        return Code::NotNewer;
    return Code::Staged;
}

// ... and is it an authorization NOW (the service's clock; the app uses it before the hand-off)?
inline Code judgeOfferNow(const Offer &o, const QString &ownVersion, qint64 nowSecs)
{
    const Code c = judgeOffer(o, ownVersion);
    if (c != Code::Staged)
        return c;
    return offerFresh(o.issuedAt, nowSecs) ? Code::Staged : Code::Stale;
}

// The service's whole trust decision on a request: size, signature, offer, freshness. out = the
// offer. A genuine body recorded earlier (switch still on, target not yet recalled) is Stale.
inline Code verifySignedOffer(const QString &pubKeyHex, const QByteArray &body, const QByteArray &sigB64,
                              const QString &ownVersion, qint64 nowSecs, Offer *out = nullptr)
{
    if (body.isEmpty() || body.size() > kMaxSignedBodyBytes || sigB64.isEmpty() || sigB64.size() > 256)
        return Code::BadRequest;
    if (!verifyDetached(pubKeyHex, body, sigB64))
        return Code::BadSignature;
    const Offer o = parseOffer(body);
    if (out)
        *out = o;
    return judgeOfferNow(o, ownVersion, nowSecs);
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

// ── the runner's result (result.txt in the SYSTEM-only stage directory) ─────────────────────────
// One line: "<status> <version> <stagedAtSecs> <requestId> <detail...>". status: ok | rolled_back |
// failed | refused | installing.

inline bool requestIdValid(const QString &id)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{32}$"));
    return re.match(id).hasMatch();
}

// 128 random bits, 32 lower-case hex. Made by the app for every hand-off.
inline QString newRequestId()
{
    return QUuid::createUuid().toString(QUuid::Id128);
}

enum class RunStatus { None, Ok, RolledBack, Failed, Refused, Installing };

struct RunResult
{
    RunStatus status = RunStatus::None;
    QString version;
    qint64 stagedAt = 0;
    QString requestId;
    QString detail;
};

inline RunResult parseRunResult(const QString &line)
{
    RunResult r;
    const QStringList p = line.trimmed().split(QLatin1Char(' '), Qt::SkipEmptyParts);
    if (p.size() < 4)
        return r;
    bool ok = false;
    const qint64 at = p.at(2).toLongLong(&ok);
    if (!ok || at <= 0 || marketingVersion(p.at(1)).isEmpty() || !requestIdValid(p.at(3)))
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
    r.requestId = p.at(3);
    r.detail = p.mid(4).join(QLatin1Char(' '));
    return r;
}

// ── the durable status of a request (invariant 7) ───────────────────────────────────────────
// stage.json is written by the service right before it starts the task: from then on the request
// is COMMITTED. The service answers a status question from these two files at the moment it is
// asked (never from a copy taken earlier: the runner writes its verdict after it restarted the
// service).

struct StageRecord
{
    bool valid = false;
    QString requestId;
    QString version;
    qint64 stagedAt = 0;
};

inline StageRecord parseStageRecord(const QByteArray &json)
{
    StageRecord r;
    const QJsonObject o = QJsonDocument::fromJson(json).object();
    r.requestId = o.value(QLatin1String("requestId")).toString();
    r.version = o.value(QLatin1String("version")).toString();
    r.stagedAt = o.value(QLatin1String("stagedAt")).toVariant().toLongLong();
    r.valid = requestIdValid(r.requestId) && !marketingVersion(r.version).isEmpty() && r.stagedAt > 0;
    return r;
}

enum class State {
    Unknown,    // the service has NOT committed this id (and, once asked, never will)
    Staged,     // committed, the runner has not reported yet
    Installing, // the runner holds the rollback copy and runs the installer
    Ok,         // the new version is installed and healthy
    RolledBack, // the new version failed, the previous one is back and healthy
    Failed,     // neither is healthy; the rollback copy is KEPT in the stage directory
    Refused,    // the runner changed nothing (old stage, no space, backup failed, task never ran)
};

struct Status
{
    State state = State::Unknown;
    QString requestId;
    QString version;
    qint64 stagedAt = 0;
    QString detail;
};

inline bool stateTerminal(State s)
{
    return s == State::Ok || s == State::RolledBack || s == State::Failed || s == State::Refused;
}

inline QString stateName(State s)
{
    switch (s) {
    case State::Staged: return QStringLiteral("staged");
    case State::Installing: return QStringLiteral("installing");
    case State::Ok: return QStringLiteral("ok");
    case State::RolledBack: return QStringLiteral("rolled_back");
    case State::Failed: return QStringLiteral("failed");
    case State::Refused: return QStringLiteral("refused");
    case State::Unknown: break;
    }
    return QStringLiteral("unknown");
}

inline State stateFromName(const QString &n)
{
    for (State s : {State::Staged, State::Installing, State::Ok, State::RolledBack, State::Failed, State::Refused})
        if (n == stateName(s))
            return s;
    return State::Unknown;
}

// askedId empty = "the last request, whoever made it" (never used to decide a fallback).
inline Status durableStatus(const StageRecord &stage, const RunResult &result, const QString &askedId, qint64 nowSecs)
{
    Status st;
    st.requestId = askedId;
    if (!stage.valid || (!askedId.isEmpty() && askedId != stage.requestId))
        return st;
    st.requestId = stage.requestId;
    st.version = stage.version;
    st.stagedAt = stage.stagedAt;
    const bool mine = result.status != RunStatus::None && result.requestId == stage.requestId
                      && result.stagedAt == stage.stagedAt;
    if (!mine) {
        // Committed, no word from the runner. It refuses a stage older than kRunnerStartLimitSecs,
        // so silence past that is final: the task never ran and nothing was touched.
        if (nowSecs - stage.stagedAt > kRunnerStartLimitSecs) {
            st.state = State::Refused;
            st.detail = QStringLiteral("the update task never ran");
        } else {
            st.state = State::Staged;
        }
        return st;
    }
    st.detail = result.detail;
    switch (result.status) {
    case RunStatus::Ok: st.state = State::Ok; break;
    case RunStatus::RolledBack: st.state = State::RolledBack; break;
    case RunStatus::Failed: st.state = State::Failed; break;
    case RunStatus::Refused: st.state = State::Refused; break;
    case RunStatus::Installing: st.state = State::Installing; break;
    case RunStatus::None: break;
    }
    return st;
}

// A new stage may replace the files of the last one except while the runner installs: then the
// rollback copy is in use and only the runner (or its boot trigger) may end that state.
inline bool stageReplaceable(RunStatus last)
{
    return last != RunStatus::Installing;
}

// The names in the stage directory a new stage never deletes: the rollback copy of the previous
// installation and what belongs to it (previous, previous-reg, previous-version.txt, ...). Only the
// runner removes them: after a health check passed, or when a newer complete copy replaced them.
inline bool stageEntryKept(const QString &name)
{
    return name.startsWith(QLatin1String("previous"), Qt::CaseInsensitive);
}

// ── the wire (one request per connection on \\.\pipe\TribeUpdateV1) ──────────────────────────
// request: {"op":"stage","id":<32 hex>,"path":<installer>,"body":<base64>,"sig":<X-Tribe-Sig>}
//          {"op":"status","id":<32 hex or "">}
// answer:  {"code":<Code>,"state":..,"id":..,"version":..,"stagedAt":..,"detail":..}
// A status question about an id the service has not committed BURNS the id: a stage request with
// it that arrives later is refused. So "unknown" is a final answer the app can act on.

inline QByteArray frameOf(const QJsonObject &o)
{
    const QByteArray payload = QJsonDocument(o).toJson(QJsonDocument::Compact);
    QByteArray out(4, '\0');
    qToBigEndian<quint32>(quint32(payload.size()), out.data());
    return out + payload;
}

// 1 = *out holds the next message and its bytes left the buffer; 0 = more bytes needed;
// -1 = not ours (oversized or not a JSON object): drop the connection.
inline int takeFrame(QByteArray &buffer, QJsonObject *out)
{
    if (buffer.size() < 4)
        return 0;
    const quint32 len = qFromBigEndian<quint32>(buffer.constData());
    if (len == 0 || len > quint32(kMaxFrameBytes))
        return -1;
    if (buffer.size() < qsizetype(4 + len))
        return 0;
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(buffer.mid(4, qsizetype(len)), &err);
    buffer.remove(0, qsizetype(4 + len));
    if (err.error != QJsonParseError::NoError || !doc.isObject())
        return -1;
    *out = doc.object();
    return 1;
}

enum class Op { Invalid, Stage, Status };

struct Request
{
    Op op = Op::Invalid;
    QString id;
    QString path;
    QByteArray body;
    QByteArray sig;
};

inline QJsonObject stageRequest(const QString &id, const QString &path, const QByteArray &body, const QByteArray &sig)
{
    return QJsonObject{{QStringLiteral("op"), QStringLiteral("stage")},
                       {QStringLiteral("id"), id},
                       {QStringLiteral("path"), path},
                       {QStringLiteral("body"), QString::fromLatin1(body.toBase64())},
                       {QStringLiteral("sig"), QString::fromLatin1(sig)}};
}

inline QJsonObject statusRequest(const QString &id)
{
    return QJsonObject{{QStringLiteral("op"), QStringLiteral("status")}, {QStringLiteral("id"), id}};
}

// Nothing here names the caller: no pid, no user, no session (invariant 6).
inline Request parseRequest(const QJsonObject &o)
{
    Request r;
    const QString op = o.value(QLatin1String("op")).toString();
    r.id = o.value(QLatin1String("id")).toString();
    if (op == QLatin1String("status")) {
        if (r.id.isEmpty() || requestIdValid(r.id))
            r.op = Op::Status;
        return r;
    }
    if (op != QLatin1String("stage") || !requestIdValid(r.id))
        return r;
    r.path = o.value(QLatin1String("path")).toString();
    const QByteArray b64 = o.value(QLatin1String("body")).toString().toLatin1();
    const auto decoded = QByteArray::fromBase64Encoding(b64, QByteArray::AbortOnBase64DecodingErrors);
    r.sig = o.value(QLatin1String("sig")).toString().toLatin1();
    if (decoded.decodingStatus != QByteArray::Base64DecodingStatus::Ok || r.path.isEmpty())
        return r;
    r.body = decoded.decoded;
    r.op = Op::Stage;
    return r;
}

inline QJsonObject answerOf(Code code, const Status &st)
{
    return QJsonObject{{QStringLiteral("code"), int(code)},
                       {QStringLiteral("state"), stateName(st.state)},
                       {QStringLiteral("id"), st.requestId},
                       {QStringLiteral("version"), st.version},
                       {QStringLiteral("stagedAt"), st.stagedAt},
                       {QStringLiteral("detail"), st.detail.left(300)}};
}

struct Answer
{
    bool valid = false;
    Code code = Code::BadRequest;
    Status status;
};

inline Answer parseAnswer(const QJsonObject &o)
{
    Answer a;
    if (!o.value(QLatin1String("code")).isDouble())
        return a;
    a.valid = true;
    a.code = Code(o.value(QLatin1String("code")).toInt(int(Code::BadRequest)));
    a.status.state = stateFromName(o.value(QLatin1String("state")).toString());
    a.status.requestId = o.value(QLatin1String("id")).toString();
    a.status.version = o.value(QLatin1String("version")).toString();
    a.status.stagedAt = o.value(QLatin1String("stagedAt")).toVariant().toLongLong();
    a.status.detail = o.value(QLatin1String("detail")).toString();
    return a;
}

// A local absolute file path ("C:\..."), never UNC, a device path or one with "..": the text
// check before the open. What the open really reached is checked on the handle (finalPathLocal).
inline bool installerPathText(const QString &path)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z]:[\\\\/][^\\x00-\\x1f<>\"|?*:]*\\.[Ee][Xx][Ee]$"));
    return path.size() <= 1024 && re.match(path).hasMatch() && !path.contains(QLatin1String(".."));
}

// The name GetFinalPathNameByHandle(VOLUME_NAME_DOS) gives for the opened handle: a file on a
// local drive letter ("\\?\C:\..."), never "\\?\UNC\..." or a volume without a letter - whatever
// links the path text went through.
inline bool finalPathLocal(const QString &finalPath)
{
    static const QRegularExpression re(QStringLiteral("^\\\\\\\\\\?\\\\[A-Za-z]:\\\\[^\\x00-\\x1f]+$"));
    return re.match(finalPath).hasMatch();
}

// ── the app's side of invariant 7 ───────────────────────────────────────────────────────────

// The stage request got no answer in time. The app asks the status of its id (which burns an
// uncommitted id) and acts on the answer; it never guesses.
enum class Reconcile {
    Committed,    // the service has it: behave as "staged" (quit, the runner relaunches the app)
    NotCommitted, // the service will never run it: nothing changed, the download link is safe
    Unconfirmed,  // no answer at all: maybe committed - no link, no second installer, ask at next start
};

inline Reconcile reconcileUnanswered(bool statusAnswered, const Status &st)
{
    if (!statusAnswered)
        return Reconcile::Unconfirmed;
    return st.state == State::Unknown ? Reconcile::NotCommitted : Reconcile::Committed;
}

// The manual download is offered for a failure code only when nothing can be running as SYSTEM.
inline bool fallbackLinkAfter(Code c)
{
    return c != Code::Staged && c != Code::Unconfirmed && c != Code::NotNewer && c != Code::Busy;
}

// The app's durable record of a hand-off (QSettings AvpnWinUpdate/pending*). It is written right
// before the request leaves and removed when the outcome is known. No record = the launch
// recovery does not run at all (with the switch off the app never writes one).
struct PendingRecord
{
    QString id;
    QString target;
    qint64 at = 0;
    bool background = false;
};

enum class LaunchAction {
    None,          // no record: nothing to do, no service question
    Wait,          // not decided yet: ask again, keep the record
    Done,          // the target is installed: forget the record
    NoticeAndLink, // it did not install: tell the person and (tapped update) open the download page
    Forget,        // nothing can be learned any more: drop the record silently
};

inline LaunchAction afterLaunch(const PendingRecord &rec, bool answered, const Status &st, const QString &runningVersion,
                                qint64 nowSecs)
{
    if (!requestIdValid(rec.id))
        return LaunchAction::None;
    const bool expired = rec.at <= 0 || nowSecs < rec.at || nowSecs - rec.at > kPendingKeepSecs;
    if (!answered)
        return expired ? LaunchAction::Forget : LaunchAction::Wait;
    switch (st.state) {
    case State::Ok:
        return LaunchAction::Done;
    case State::RolledBack:
    case State::Failed:
    case State::Refused:
        return LaunchAction::NoticeAndLink;
    case State::Staged:
    case State::Installing:
        return expired ? LaunchAction::Forget : LaunchAction::Wait;
    case State::Unknown:
        break;
    }
    // The service knows nothing of this id (and now never will run it). Either the target got
    // installed another way, or the update did not happen.
    if (compareVersions(rec.target, runningVersion) == 0)
        return LaunchAction::Done;
    return expired ? LaunchAction::Forget : LaunchAction::NoticeAndLink;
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

// The download page in the person's browser, for the one case the app itself cannot say it: the
// restore failed and there is no working app to relaunch. Same principal and shape as the relaunch.
inline QString downloadTaskXml(const QString &userSid, const QString &explorerExe, const QString &storeUrl)
{
    return QStringLiteral(
               "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"
               "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
               "  <RegistrationInfo><Description>Tribe VPN download page after a failed update</Description></RegistrationInfo>\n"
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
               "  <Actions Context=\"Author\"><Exec><Command>%2</Command><Arguments>%3</Arguments></Exec></Actions>\n"
               "</Task>\n")
        .arg(xmlEscape(userSid), xmlEscape(explorerExe),
             xmlEscape(QLatin1Char('"') + (storeUrlAllowed(QUrl(storeUrl)) ? storeUrl : QString::fromLatin1(kStoreUrlDefault))
                       + QLatin1Char('"')));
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
    case Code::Unconfirmed:
        return QCoreApplication::translate(
            "AvpnWinUpdate",
            "Служба Tribe не ответила — возможно, обновление уже устанавливается. Подождите пару минут и не запускайте установщик вручную.");
    default:
        return QCoreApplication::translate("AvpnWinUpdate",
                                           "Обновить автоматически не получилось. Открываем страницу загрузки.");
    }
}

// What the person reads after an update that did not install (state from the service's durable
// status; Unknown = the service has no trace of the request).
inline QString statusNotice(const Status &st, const QString &target, const QString &runningVersion)
{
    const QString version = marketingVersion(st.version).isEmpty() ? marketingVersion(target) : marketingVersion(st.version);
    switch (st.state) {
    case State::Ok:
    case State::Staged:
    case State::Installing:
        return QString();
    case State::RolledBack:
        return QCoreApplication::translate("AvpnWinUpdate",
                                           "Версия %1 не установилась — вернули %2. Скачайте установщик с сайта.")
            .arg(version, marketingVersion(runningVersion));
    case State::Failed:
    case State::Refused:
    case State::Unknown:
        break;
    }
    return QCoreApplication::translate("AvpnWinUpdate", "Версия %1 не установилась. Скачайте установщик с сайта.")
        .arg(version);
}

} // namespace avpn::WinUpdate

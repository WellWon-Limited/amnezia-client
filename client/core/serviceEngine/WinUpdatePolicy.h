#pragma once
// AVPN (release 148): Windows silent self-update - the pure decisions shared by the app
// (client/platforms/windows/avpn_selfupdate_win.cpp) and the privileged service
// (service/server/tribe_update_win.cpp). Design: ~/avpn-build/rel-147/plans/windows-selfupdate.md.
// Tests: tests/win_update_policy_check.cpp (build_win_update_policy.sh) - no Windows needed; where the
// rules are applied: tests/check_win_update_wiring.sh.
//
// Why so strict: the installer runs as LocalSystem. Two independent anchors, both checked by the
// service on ITS OWN copy of the file in a SYSTEM-only directory: the sha256 in the Ed25519-signed
// /v1/config body (urls.windows_exe_sha256; the compiled-in production key) and the Authenticode
// signature of our company (publisherTrusted). It never takes a path or an argument to execute from
// the caller (the update pipe accepts every interactive user of the PC).
//
// Not in the Windows 7 line (AVPN_WIN7): its installer is another file with another server key
// (windows7) and its PowerShell cannot run the runner. That build has neither half of this code.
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
//      The copy of the previous installation is deleted only after a restored installation passed the
//      health check or the new app started and asked about this update - never after a failed restore. An update starts only over an
//      installation proven healthy (stageGate here, the runner's own check before its copy), so a
//      copy is never taken of a damaged installation; a newer copy takes the place of a kept one by
//      rename and the kept one stays beside it until a health check passed.
//   5. Authorization is the SERVER'S WORD AT COMMIT TIME, not a clock reading: after its copy is
//      verified the service makes a one-time challenge (128 random bits), the app asks
//      /v1/config?windows_update_nonce=<challenge> and the service starts the task only on a body
//      signed by the production key that repeats the challenge, still offers the same file, and
//      arrives within kChallengeMaxAgeMs of MONOTONIC time. A body recorded earlier - a second
//      before a recall or a year - repeats no challenge of this service: it cannot be replayed, and
//      the PC's wall clock (which a rollback could bend) plays no part in the acceptance.
//   6. The caller is whoever is on the other end of the pipe (impersonation token of the connected
//      named-pipe client), never a field of the request; the installer file is opened as that
//      caller, without following a reparse point, and copied by handle.
//   7. Every request has an id and a durable status in the SYSTEM-only stage directory; the app
//      offers the manual download only after the service said this id was NOT committed. That
//      answer is final by construction: a commit needs the one pending challenge the service
//      holds, and a status question about its id (like a service restart) ends that challenge -
//      there is no list of given-up ids to overflow or to lose. A stage record that is there but
//      cannot be read is "indeterminate", never "not committed".
//   8. The pipe is the service's own: created with FILE_FLAG_FIRST_PIPE_INSTANCE (a name somebody
//      else holds = no update endpoint), its DACL lets SYSTEM do everything and interactive users
//      only connect, read and write - not create instances (kPipeSddl). The app checks, before it
//      writes a byte, that the process serving its connection is the Tribe service the service
//      manager runs from this installation (serverIsTribeService) and that every answer names the
//      request it asked about (answerFor).
//   9. An unsigned installer, or one signed by anybody but our company, is refused even when the
//      signed config names its hash (publisherTrusted): a stolen config key alone installs nothing.
//  10. The service refuses a background commit while a tunnel is up, whatever the app believes
//      (vpnForbidsCommit); only the person's own tap installs over a running VPN.
//  11. "Committed" is said only after the runner CLAIMED the request (kGoFile -> kStartedFile, one
//      rename). A PC that does not let the runner start (a policy against scripts, a broken Task
//      Scheduler) ends in a refusal with the app still open - the app never quits for a runner that
//      is not there. The service takes the permission back by renaming the same file, so exactly one
//      side wins.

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
inline QString pipePath()
{
    return QStringLiteral("\\\\.\\pipe\\") + QLatin1String(kPipeName);
}
// One request or answer: 4 bytes big-endian length + compact JSON. The signed body travels as
// base64 (<= 4/3 MB), so 2 MB bounds a frame.
constexpr qsizetype kMaxFrameBytes = 2 * 1024 * 1024;
// The service's challenge is answered within this much MONOTONIC time or not at all (invariant 5):
// one request to /v1/config and the way back over the pipe. This, not minutes of wall clock, is
// how long after the server's word the task may still start.
constexpr qint64 kChallengeMaxAgeMs = 120 * 1000;
// The update pipe's security descriptor (invariant 8): owner SYSTEM; SYSTEM - everything;
// interactive users (S-1-5-4) - 0x12019b = FILE_GENERIC_READ | FILE_GENERIC_WRITE without
// FILE_APPEND_DATA (0x4), which on a pipe is FILE_CREATE_PIPE_INSTANCE: they talk to the service's
// instances and cannot add one of their own. Nobody else - no service account, no network logon.
inline constexpr char kPipeSddl[] = "O:SYG:SYD:P(A;;GA;;;SY)(A;;0x12019b;;;IU)";
constexpr quint32 kPipeCreateInstanceRight = 0x0004;
// What the app asks for when it opens the pipe: GENERIC_READ | FILE_WRITE_DATA. Never GENERIC_WRITE:
// that includes the create-instance right the DACL withholds. (Windows lets such an open through all the
// same; what the DACL stops is creating an instance, and that is what windows-update-e2e.ps1 checks.)
// The service as the service manager knows it, and the files a healthy installation has.
inline constexpr char kServiceName[] = "Tribe-service";
inline constexpr char kServiceExe[] = "Tribe-service.exe";
inline constexpr char kAppExe[] = "AmneziaVPN.exe";
inline constexpr char kMaintenanceExe[] = "maintenancetool.exe";
// The claim (invariant 11): the service writes kGoFile, starts the task and waits for the runner to
// rename it to kStartedFile; after kRunnerClaimMs it renames it to kRevokedFile itself.
inline constexpr char kGoFile[] = "go";
inline constexpr char kStartedFile[] = "started";
inline constexpr char kRevokedFile[] = "revoked";
// Between the claim and the installer the same file decides again, between the runner and a VPN session:
// before it stops anything the runner renames kStartedFile to kInstallingFile; before the
// service starts any tunnel it renames it to kYieldedFile. One rename wins: either the session starts and
// the update is put off, or the installer runs and no tunnel starts under it.
inline constexpr char kInstallingFile[] = "installing";
inline constexpr char kYieldedFile[] = "yielded";
// The runner's detail of a refusal that means "not now" (tribe-update-runner.ps1): nothing is wrong with
// the update, it is tried again later.
inline constexpr char kLaterDetail[] = "later:";
constexpr int kRunnerClaimMs = 45 * 1000;
// Held open by a running runner (no sharing) until its process ends: a new stage waits for it.
inline constexpr char kRunnerLockFile[] = "runner.lock";
// A stage this old with no result means the runner died without a word. (It claims only stages
// younger than its own, shorter limit - $StageMaxAgeSecs in tribe-update-runner.ps1.)
constexpr qint64 kRunnerStartLimitSecs = 30 * 60;
// The app's durable record of a handed-off update is dropped unanswered after this: the runner
// refuses to start after kRunnerStartLimitSecs and Task Scheduler ends it after 1 h, so by then no
// install of that request can still be running.
constexpr qint64 kPendingKeepSecs = 2 * 60 * 60;
// A stage younger than this is "in progress": a second request is refused (code Busy).
constexpr qint64 kStageBusySecs = 15 * 60;
// A start this soon after a hand-off is the update's relaunch: the person's connection comes back
// (RestoreAfterUpdate.h), also when the previous version was put back.
constexpr qint64 kRelaunchFreshSecs = 30 * 60;

inline constexpr char kFeatureKey[] = "windows_self_update";
inline constexpr char kUrlKey[] = "windows_exe_url";
inline constexpr char kShaKey[] = "windows_exe_sha256";
// numbers.<key>: unix seconds at which the server signed this body (present only while the switch
// is on; backend routers/config.py). No sign time = no offer (a server that knows nothing of the
// update authorization). It is recorded, never compared with the PC's clock.
inline constexpr char kIssuedAtKey[] = "windows_update_issued_at";
// Root key of a body asked with ?windows_update_nonce=<challenge>: the challenge repeated back.
inline constexpr char kNonceKey[] = "windows_update_nonce";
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
    QString nonce;          // windows_update_nonce: the challenge this body answers ("" = none, or malformed)
    QString storeUrl;       // urls.store_windows when it is an https page of ours, else the default
};

// The id the app gives every hand-off: 128 random bits, 32 lower-case hex (newRequestId).
inline bool requestIdValid(const QString &id)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{32}$"));
    return re.match(id).hasMatch();
}

// A challenge of the service, as it travels: 128 random bits, 32 lower-case hex.
inline bool nonceValid(const QString &nonce)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{32}$"));
    return re.match(nonce).hasMatch();
}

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
    const QJsonValue nonce = root.value(QLatin1String(kNonceKey));
    if (nonce.isString() && nonceValid(nonce.toString()))
        o.nonce = nonce.toString();
    return o;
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
    Stale = 9,         // the body is not the server's answer to the pending challenge (or came too late)
    Unhealthy = 10,    // the installation is not proven healthy: nothing is installed over it
    Challenged = 11,   // verified and copied; the answer carries the challenge and a commit must follow
    Publisher = 12,    // the installer does not carry a valid Authenticode signature of our company
    VpnUp = 13,        // a background install while a tunnel is up: later, not now
    OtherPerson = 14,  // the app is open in another person's session: it is never closed for an update
    Unconfirmed = 102, // app side only: the service did not say whether the request was committed
    ServiceOld = 100,  // app side only: the service has no update interface (older build)
    Download = 101,    // app side only: the download failed
    NoAnswer = 103,    // app side only: no answer to the STAGE request - nothing is committed without our commit
};

// The signer of the installer, read from a signature the system has already verified (WinVerifyTrust
// over the service's copy). The organisation, not one certificate: ours is reissued every year.
struct Publisher
{
    bool verified = false; // WinVerifyTrust accepted the file and its chain
    QString commonName;    // CN
    QString organization;  // O
    QString country;       // C
};
inline constexpr char kPublisherName[] = "Wellwon Limited";
inline constexpr char kPublisherCountry[] = "HK";

inline bool publisherTrusted(const Publisher &p)
{
    return p.verified && p.commonName == QLatin1String(kPublisherName) && p.organization == QLatin1String(kPublisherName)
        && p.country == QLatin1String(kPublisherCountry);
}

// Invariant 10. asked = the person tapped "Update" (the app says so; it can only ever be one of our
// own apps, and the person at it can press the button anyway).
inline bool vpnForbidsCommit(bool asked, bool vpnUp)
{
    return vpnUp && !asked;
}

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

// Is a signed body an installable offer: size, signature of the production key, the offer in it.
// out = the offer. This says WHAT may be installed; whether it may be installed NOW is the
// challenge's business (judgeCommit) - no clock is read here.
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

// ── the challenge (invariant 5) ─────────────────────────────────────────────────────────────
// The service holds at most ONE: made after the installer copy was verified, taken (ended) by the
// first commit that names its id - accepted or not -, by a status question about its id, by the
// next stage request, and gone with the service's memory at a restart.

// Who is on the other end of the pipe (service side; token and pipe, never the request).
struct Caller
{
    QString sid;
    quint32 session = 0;
    quint32 pid = 0;
    QString image;
};

inline bool sameCaller(const Caller &a, const Caller &b)
{
    return !a.sid.isEmpty() && a.sid == b.sid && a.session == b.session && a.pid != 0 && a.pid == b.pid
        && a.image.compare(b.image, Qt::CaseInsensitive) == 0;
}

struct Challenge
{
    QString id;          // the request it belongs to
    QString nonce;       // what the server must repeat
    qint64 madeAtMs = 0; // monotonic (GetTickCount64 in the service)
    Offer offer;         // what the stage request's signed body offered: the file that was copied
    Caller caller;       // who staged it
    bool live() const { return !id.isEmpty() && nonceValid(nonce); }
};

// Only a commit that names the pending request reaches its challenge: a commit with any other id
// (somebody else's guess) changes nothing.
inline bool commitTakes(const Challenge &slot, const QString &id)
{
    return slot.live() && requestIdValid(id) && id == slot.id;
}

// Taking ends it: whatever the commit's verdict, the same challenge never serves a second one.
inline Challenge takeChallenge(Challenge &slot)
{
    const Challenge taken = slot;
    slot = Challenge();
    return taken;
}

// A status question about the pending request's id ends its challenge, so "not committed" stays
// true after it was said (invariant 7). The empty id ("the last request") ends nothing.
inline bool statusQuestionEnds(const Challenge &slot, const QString &askedId)
{
    return slot.live() && !askedId.isEmpty() && askedId == slot.id;
}

// The service's decision on a commit request. taken = takeChallenge(slot); nowMs = the same
// monotonic clock as taken.madeAtMs. Staged = write the stage record and start the task.
inline Code judgeCommit(const Challenge &taken, const QString &id, const Caller &caller, const QString &pubKeyHex,
                        const QByteArray &body, const QByteArray &sigB64, const QString &ownVersion, qint64 nowMs)
{
    // Never staged, ended by a status question or another stage, used once, or lost in a restart.
    if (!taken.live() || id != taken.id)
        return Code::BadRequest;
    if (!sameCaller(taken.caller, caller))
        return Code::BadRequest;
    if (nowMs < taken.madeAtMs || nowMs - taken.madeAtMs > kChallengeMaxAgeMs)
        return Code::Stale;
    Offer now;
    const Code c = verifySignedOffer(pubKeyHex, body, sigB64, ownVersion, &now);
    if (c != Code::Staged)
        return c; // the switch is off now, the version is recalled, or this is not our server's body
    if (now.nonce != taken.nonce)
        return Code::Stale; // a genuine body, but not the answer to THIS challenge: recorded earlier
    if (!sameInstaller(now, taken.offer))
        return Code::Stale; // the server offers another file now than the one that was copied
    return Code::Staged;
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
    return c == Code::ServiceOld || c == Code::BadSignature || c == Code::NoOffer || c == Code::NotNewer
        || c == Code::Unhealthy || c == Code::Publisher;
}

// Not a failed attempt but "later": the background install is tried again without a pause.
inline bool deferral(Code c)
{
    return c == Code::Stale || c == Code::VpnUp || c == Code::OtherPerson;
}

// ── the runner's result (result.txt in the SYSTEM-only stage directory) ─────────────────────────
// One line: "<status> <version> <stagedAtSecs> <requestId> <detail...>". status: ok | rolled_back |
// failed | refused | installing.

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

// May the service start a tunnel now. yielded = it has just taken the runner's permission away (the rename
// started -> yielded worked); pastReturn = the runner's kInstallingFile is there.
inline bool tunnelMayStart(bool yielded, bool pastReturn, RunStatus last, bool runnerAlive)
{
    if (yielded || !pastReturn)
        return true;
    return !runnerAlive || (last != RunStatus::None && last != RunStatus::Installing);
}

// A running app of this installation (service side).
struct RunningApp
{
    QString image;
    quint32 session = 0;
};

// Is the app open for somebody else than the person of this session.
inline bool openForAnotherPerson(const QList<RunningApp> &running, const QString &appExe, quint32 session)
{
    for (const RunningApp &a : running)
        if (a.session != 0 && a.session != session && a.image.compare(appExe, Qt::CaseInsensitive) == 0)
            return true;
    return false;
}

// ── the durable status of a request (invariant 7) ───────────────────────────────────────────
// stage.json is written by the service right before it starts the task: from then on the request
// is COMMITTED. The service answers a status question from these two files at the moment it is
// asked (never from a copy taken earlier: the runner writes its verdict after it restarted the
// service).

struct StageRecord
{
    bool present = false; // there is a stage.json (readable or not)
    bool valid = false;
    QString requestId;
    QString version;
    qint64 stagedAt = 0;
};

// What the service found: no file at all = StageRecord(); a file it could not open =
// unreadableStageRecord(); otherwise parseStageRecord(its bytes).
inline StageRecord unreadableStageRecord()
{
    StageRecord r;
    r.present = true;
    return r;
}

inline StageRecord parseStageRecord(const QByteArray &json)
{
    StageRecord r;
    r.present = true;
    const QJsonObject o = QJsonDocument::fromJson(json).object();
    r.requestId = o.value(QLatin1String("requestId")).toString();
    r.version = o.value(QLatin1String("version")).toString();
    r.stagedAt = o.value(QLatin1String("stagedAt")).toVariant().toLongLong();
    r.valid = requestIdValid(r.requestId) && !marketingVersion(r.version).isEmpty() && r.stagedAt > 0;
    return r;
}

enum class State {
    Unknown,    // the service has NOT committed this id (and, once asked, never will)
    Indeterminate, // there is a stage record the service cannot read: maybe this id, maybe committed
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
    case State::Indeterminate: return QStringLiteral("indeterminate");
    case State::Unknown: break;
    }
    return QStringLiteral("unknown");
}

// A name this build does not know (a newer service) is "indeterminate", never "not committed":
// only the literal "unknown" lets the app offer the manual download.
inline State stateFromName(const QString &n)
{
    for (State s : {State::Staged, State::Installing, State::Ok, State::RolledBack, State::Failed, State::Refused})
        if (n == stateName(s))
            return s;
    return n == stateName(State::Unknown) ? State::Unknown : State::Indeterminate;
}

// askedId empty = "the last request, whoever made it" (never used to decide a fallback).
inline Status durableStatus(const StageRecord &stage, const RunResult &result, const QString &askedId, qint64 nowSecs)
{
    Status st;
    st.requestId = askedId;
    if (stage.present && !stage.valid) {
        // Something was committed and its record cannot be read: whose it is cannot be told, so
        // nobody is told "not committed" - no download link next to a possible SYSTEM install.
        st.state = State::Indeterminate;
        st.detail = QStringLiteral("the stage record cannot be read");
        return st;
    }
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

// ── may a new stage start (invariant 4) ─────────────────────────────────────────────────────
// What the service sees of its own installation, read natively at the moment of the request.
struct InstallFacts
{
    bool standardDir = false;     // <Program Files>\TribeVPN: the one folder the installer updates, and
                                  // one that only administrators can write to
    bool appExe = false;          // <install dir>\AmneziaVPN.exe is there
    bool serviceExe = false;      // ... Tribe-service.exe
    bool maintenanceTool = false; // ... maintenancetool.exe
    QString appVersion;           // the version resource of AmneziaVPN.exe
    QString serviceVersion;       // APP_VERSION of the running service
};

// Complete, and the app on disk is the very build of the service that runs from this folder. (That
// the service is registered from here and runs is given: it is the process asking. The caller is
// this installation's running app - step 1 of the stage request.)
inline bool installationHealthy(const InstallFacts &f)
{
    return f.standardDir && f.appExe && f.serviceExe && f.maintenanceTool && !marketingVersion(f.appVersion).isEmpty()
        && compareVersions(f.appVersion, f.serviceVersion) == 0;
}

enum class StageGate {
    Open,       // a new stage may replace the files of the last one
    Installing, // the runner holds the rollback copy: only it (or its boot trigger) may end that state
    Unhealthy,  // nothing is installed over an installation that is not proven healthy
};

// last = the runner's last word; retainedBackup = a copy of a previous installation is still kept
// (a restore failed, or a run was cut). A failed or rolled-back update, or a kept copy, blocks every
// new update until the installation is proven healthy - and so does an unhealthy installation with
// no history at all: the runner would take its rollback copy of damaged files.
inline StageGate stageGate(RunStatus last, bool retainedBackup, bool healthy)
{
    Q_UNUSED(retainedBackup); // named for the reader and the tests: no history lifts the health condition
    if (last == RunStatus::Installing)
        return StageGate::Installing;
    return healthy ? StageGate::Open : StageGate::Unhealthy;
}

// The names in the stage directory a new stage never deletes: the rollback copy of the previous
// installation the runner uses (previous), the one it is building (previous.new), the one kept from
// before (previous.old) and what belongs to them (previous-restore-attempts.txt). Only the runner
// removes or renames them: after a health check passed.
inline bool stageEntryKept(const QString &name)
{
    return name.startsWith(QLatin1String("previous"), Qt::CaseInsensitive);
}

// ... and the durable record of the LAST request stays until a commit replaces it: a stage request
// commits nothing, so if its commit never comes (the server said no, the app gave up) everything
// that was known - the last result, a failed restore waiting for its boot retry - is as it was.
inline bool stageEntryKeptUntilCommit(const QString &name)
{
    return name.compare(QLatin1String("stage.json"), Qt::CaseInsensitive) == 0
        || name.compare(QLatin1String("result.txt"), Qt::CaseInsensitive) == 0;
}

// ── the wire (one request per connection on \\.\pipe\TribeUpdateV1) ──────────────────────────
// request: {"op":"stage","id":<32 hex>,"path":<installer>,"body":<base64>,"sig":<X-Tribe-Sig>}
//          {"op":"commit","id":<32 hex>,"body":<base64>,"sig":<X-Tribe-Sig>,"asked":<bool>}
//          {"op":"status","id":<32 hex or "">}
// answer:  {"code":<Code>,"state":..,"id":..,"version":..,"stagedAt":..,"detail":..,"nonce":..}
// stage  -> Challenged + nonce: the file is copied and verified, NOTHING is committed.
// commit -> Staged: body = /v1/config asked with that nonce; the task is started.
// A status question about the id of the pending challenge ends the challenge, so a commit that
// arrives later is refused: "unknown" is a final answer the app can act on.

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

enum class Op { Invalid, Stage, Commit, Status };

struct Request
{
    Op op = Op::Invalid;
    QString id;
    QString path;
    QByteArray body;
    QByteArray sig;
    bool asked = false; // commit: the person tapped "Update"; absent = a background install
};

inline QJsonObject stageRequest(const QString &id, const QString &path, const QByteArray &body, const QByteArray &sig)
{
    return QJsonObject{{QStringLiteral("op"), QStringLiteral("stage")},
                       {QStringLiteral("id"), id},
                       {QStringLiteral("path"), path},
                       {QStringLiteral("body"), QString::fromLatin1(body.toBase64())},
                       {QStringLiteral("sig"), QString::fromLatin1(sig)}};
}

inline QJsonObject commitRequest(const QString &id, const QByteArray &body, const QByteArray &sig, bool asked)
{
    return QJsonObject{{QStringLiteral("op"), QStringLiteral("commit")},
                       {QStringLiteral("id"), id},
                       {QStringLiteral("body"), QString::fromLatin1(body.toBase64())},
                       {QStringLiteral("sig"), QString::fromLatin1(sig)},
                       {QStringLiteral("asked"), asked}};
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
    const bool stage = op == QLatin1String("stage"), commit = op == QLatin1String("commit");
    if ((!stage && !commit) || !requestIdValid(r.id))
        return r;
    r.path = o.value(QLatin1String("path")).toString();
    const QByteArray b64 = o.value(QLatin1String("body")).toString().toLatin1();
    const auto decoded = QByteArray::fromBase64Encoding(b64, QByteArray::AbortOnBase64DecodingErrors);
    r.sig = o.value(QLatin1String("sig")).toString().toLatin1();
    if (decoded.decodingStatus != QByteArray::Base64DecodingStatus::Ok || (stage && r.path.isEmpty()))
        return r;
    r.body = decoded.decoded;
    r.asked = commit && o.value(QLatin1String("asked")).toBool(false);
    r.op = stage ? Op::Stage : Op::Commit;
    return r;
}

inline QJsonObject answerOf(Code code, const Status &st, const QString &nonce = QString())
{
    return QJsonObject{{QStringLiteral("code"), int(code)},
                       {QStringLiteral("state"), stateName(st.state)},
                       {QStringLiteral("id"), st.requestId},
                       {QStringLiteral("version"), st.version},
                       {QStringLiteral("stagedAt"), st.stagedAt},
                       {QStringLiteral("detail"), st.detail.left(300)},
                       {QStringLiteral("nonce"), nonce}};
}

struct Answer
{
    bool valid = false;
    Code code = Code::BadRequest;
    Status status;
    QString nonce; // with Code::Challenged: what /v1/config must repeat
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
    const QString nonce = o.value(QLatin1String("nonce")).toString();
    if (nonceValid(nonce))
        a.nonce = nonce;
    return a;
}

// An answer counts only when it names the request that was asked about (invariant 8): whatever
// else arrives on the connection is no answer. askedId empty = the probe for "the last request".
inline bool answerFor(const Answer &a, const QString &askedId)
{
    return a.valid && (askedId.isEmpty() || a.status.requestId == askedId);
}

// ── who serves the pipe (invariant 8, app side) ─────────────────────────────────────────────
// What the app reads before it writes its request: the process id of the pipe's server end and
// what the service manager says of Tribe-service. The service manager's database can be changed
// by administrators only, and asking it needs no rights an ordinary app lacks.
struct ServerFacts
{
    quint32 pipeServerPid = 0;  // GetNamedPipeServerProcessId
    bool serviceRunning = false; // QueryServiceStatusEx: SERVICE_RUNNING
    quint32 servicePid = 0;      // ... its process id
    QString serviceBinary;       // QueryServiceConfig lpBinaryPathName, as registered (may be quoted)
    QString serviceAccount;      // ... lpServiceStartName
    QString expectedBinary;      // <this app's folder>\Tribe-service.exe
    bool imageKnown = false;     // the server process could be opened (not required: it is SYSTEM's)
    QString image;               // ... its image path
};

// The executable of a service's registered command line: the quoted part, or up to the first
// argument; native separators.
inline QString serviceBinaryPath(const QString &commandLine)
{
    QString s = commandLine.trimmed();
    if (s.startsWith(QLatin1Char('"'))) {
        const qsizetype end = s.indexOf(QLatin1Char('"'), 1);
        s = end > 0 ? s.mid(1, end - 1) : QString();
    } else {
        const qsizetype exe = s.indexOf(QLatin1String(".exe"), 0, Qt::CaseInsensitive);
        s = exe > 0 ? s.left(exe + 4) : QString();
    }
    return s.replace(QLatin1Char('/'), QLatin1Char('\\'));
}

inline bool serverIsTribeService(const ServerFacts &f)
{
    if (f.pipeServerPid == 0 || !f.serviceRunning || f.servicePid != f.pipeServerPid)
        return false; // the pipe is served by some other process than the running Tribe-service
    const QString expected = QString(f.expectedBinary).replace(QLatin1Char('/'), QLatin1Char('\\'));
    if (expected.isEmpty() || serviceBinaryPath(f.serviceBinary).compare(expected, Qt::CaseInsensitive) != 0)
        return false; // a Tribe-service of another installation
    if (f.serviceAccount.compare(QLatin1String("LocalSystem"), Qt::CaseInsensitive) != 0)
        return false;
    if (f.imageKnown && QString(f.image).replace(QLatin1Char('/'), QLatin1Char('\\')).compare(expected, Qt::CaseInsensitive) != 0)
        return false;
    return true;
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

// The commit request got no answer in time. The app asks the status of its id (which ends the
// pending challenge of an uncommitted id) and acts on the answer; it never guesses. Every state has
// its own outcome: the app quits only while the runner still has the update to do.
enum class Reconcile {
    InProgress,   // committed, the runner is at work: quit so it can install; it relaunches the app
    Installed,    // the runner is done and the new version is on disk
    RolledBack,   // the runner is done: the new version failed, the previous one is back
    Refused,      // the runner is done: it changed nothing
    Failed,       // the runner is done: neither version is healthy, the copy is kept
    NotCommitted, // the service will never run it: nothing changed, the download link is safe
    Unconfirmed,  // no usable answer: maybe committed - no link, no second installer, ask at next start
};

inline Reconcile reconcileUnanswered(bool statusAnswered, const Status &st)
{
    if (!statusAnswered)
        return Reconcile::Unconfirmed;
    switch (st.state) {
    case State::Unknown: return Reconcile::NotCommitted;
    case State::Indeterminate: return Reconcile::Unconfirmed;
    case State::Staged:
    case State::Installing: return Reconcile::InProgress;
    case State::Ok: return Reconcile::Installed;
    case State::RolledBack: return Reconcile::RolledBack;
    case State::Refused: return Reconcile::Refused;
    case State::Failed: return Reconcile::Failed;
    }
    return Reconcile::Unconfirmed;
}

// The app quits "for the runner" only while the runner still has work that needs it closed and
// will start it again. A finished run already had its relaunch: quitting then leaves no app.
inline bool quitForRunner(Reconcile r)
{
    return r == Reconcile::InProgress;
}

// The runner's last word reached this very process (no relaunch in between): the same outcome the
// next start would show.
inline bool settledInProcess(Reconcile r)
{
    return r == Reconcile::Installed || r == Reconcile::RolledBack || r == Reconcile::Refused || r == Reconcile::Failed;
}

// The manual download is offered for a failure code only when nothing can be running as SYSTEM.
inline bool fallbackLinkAfter(Code c)
{
    return c != Code::Staged && c != Code::Challenged && c != Code::Unconfirmed && c != Code::NotNewer
        && c != Code::Busy && c != Code::VpnUp && c != Code::OtherPerson;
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

// This start is the relaunch of an update that was handed over a moment ago (any outcome).
inline bool relaunchedByUpdate(const PendingRecord &rec, qint64 nowSecs)
{
    return requestIdValid(rec.id) && rec.at > 0 && nowSecs >= rec.at && nowSecs - rec.at <= kRelaunchFreshSecs;
}

enum class LaunchAction {
    None,          // no record: nothing to do, no service question
    Wait,          // not decided yet: ask again, keep the record
    Done,          // the target is installed: forget the record
    Later,         // a background update gave way to a VPN session or another person: forget it, try later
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
        return rec.background && st.state == State::Refused && st.detail.startsWith(QLatin1String(kLaterDetail))
            ? LaunchAction::Later : LaunchAction::NoticeAndLink;
    case State::Staged:
    case State::Installing:
    case State::Indeterminate:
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

// A string SID of a person - a local or domain account (S-1-5-21-...) or a Microsoft Entra one
// (S-1-12-1-...) -, never a service or system account.
inline bool interactiveUserSid(const QString &sid)
{
    static const QRegularExpression re(QStringLiteral("^S-1-(5-21|12-1)(-[0-9]{1,10}){3,5}$"));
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
    case Code::OtherPerson:
        return QCoreApplication::translate(
            "AvpnWinUpdate", "Tribe открыт у другого пользователя этого компьютера. Закройте его там и обновите ещё раз.");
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
    case State::Indeterminate:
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

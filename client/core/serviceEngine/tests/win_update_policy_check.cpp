// Unit check for avpn::WinUpdate (Windows silent self-update, release 148): link guard, hash text,
// versions, the offer in the signed config body, the service's trust decision (signature with a
// key generated here - never a real key), the one-time challenge that makes the server's word
// current at commit time (no clock), the wire of the update pipe, who may serve and use the pipe,
// the durable status of a request and each state's own outcome in the app, the gate of a new stage
// (health of the installation), the runner result line and the Task Scheduler XML.
// Standalone (QtCore + libcrypto), no Windows, no network.
// Run: build_win_update_policy.sh
#include "../ConfigPubKey.h"
#include "../WinUpdatePolicy.h"

#include <QCryptographicHash>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QUrl>
#include <cstdio>

#include <openssl/evp.h>

static int g_fail = 0;
#define CHECK_QUIET(cond)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::printf("FAIL %s\n", #cond);                                                       \
            ++g_fail;                                                                              \
        }                                                                                          \
    } while (0)
#define CHECK(cond, name)                                                                          \
    do {                                                                                           \
        if (cond) {                                                                                \
            std::printf("OK   %s\n", name);                                                        \
        } else {                                                                                   \
            std::printf("FAIL %s\n", name);                                                        \
            ++g_fail;                                                                              \
        }                                                                                          \
    } while (0)

// --- test key (a public seed, never a real key) ---
struct TestKey {
    EVP_PKEY *k = nullptr;
    explicit TestKey(const char *seedText)
    {
        const QByteArray seed = QCryptographicHash::hash(QByteArray(seedText), QCryptographicHash::Sha256);
        k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, reinterpret_cast<const unsigned char *>(seed.constData()),
                                         size_t(seed.size()));
    }
    ~TestKey() { EVP_PKEY_free(k); }
    QString pubHex() const
    {
        unsigned char raw[32];
        size_t len = sizeof raw;
        EVP_PKEY_get_raw_public_key(k, raw, &len);
        return QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(raw), int(len)).toHex());
    }
    QByteArray sign(const QByteArray &msg) const
    {
        unsigned char sig[64];
        size_t len = sizeof sig;
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, k);
        EVP_DigestSign(ctx, sig, &len, reinterpret_cast<const unsigned char *>(msg.constData()), size_t(msg.size()));
        EVP_MD_CTX_free(ctx);
        return QByteArray(reinterpret_cast<const char *>(sig), int(len)).toBase64();
    }
};

static const QString kSha = QStringLiteral("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
// The moment the test server "signs" its answers, and the service's clock a minute later.
static const qint64 kIssued = 1796840000;
static const qint64 kNow = kIssued + 60;
static const QString kId = QStringLiteral("0123456789abcdef0123456789abcdef");
static const QString kOtherId = QStringLiteral("ffffffffffffffffffffffffffffffff");
static const QString kNonce = QStringLiteral("a1b2c3d4e5f60718293a4b5c6d7e8f90");
static const QString kOtherNonce = QStringLiteral("00112233445566778899aabbccddeeff");

static QByteArray configBody(bool switchOn = true, const QString &version = QStringLiteral("5.1.118"),
                             const QString &url = QStringLiteral("https://tribevpn.com/dl/TribeVPN-5.1.118-148.exe"),
                             const QString &sha = kSha, const QStringList &blocked = {}, bool asLease = false,
                             qint64 issuedAt = kIssued, const QString &nonce = QString())
{
    QJsonObject features{{QStringLiteral("windows_self_update"), switchOn}, {QStringLiteral("xray_client"), true}};
    QJsonObject urls{{QStringLiteral("store_windows"), QStringLiteral("https://tribevpn.com/dl/TribeVPN.exe")},
                     {QStringLiteral("windows_exe_url"), url},
                     {QStringLiteral("windows_exe_sha256"), sha}};
    QJsonObject rec{{QStringLiteral("windows"), version}, {QStringLiteral("macos"), QStringLiteral("5.1.200")}};
    QJsonArray bl;
    for (const QString &b : blocked)
        bl.append(b);
    QJsonObject numbers{{QStringLiteral("probe_timeout_ms"), 2500.0}};
    if (issuedAt != 0)
        numbers.insert(QStringLiteral("windows_update_issued_at"), double(issuedAt));
    QJsonObject root{{QStringLiteral("features"), features},
                     {QStringLiteral("numbers"), numbers},
                     {QStringLiteral("urls"), urls},
                     {QStringLiteral("recommended_version"), rec},
                     {QStringLiteral("blocked_versions"), QJsonObject{{QStringLiteral("windows"), bl}}}};
    if (asLease)
        root.insert(QStringLiteral("type"), QStringLiteral("upstream_lease"));
    if (!nonce.isEmpty())
        root.insert(QStringLiteral("windows_update_nonce"), nonce);
    return QJsonDocument(root).toJson(QJsonDocument::Compact);
}

int main()
{
    using namespace avpn::WinUpdate;

    // --- link guard: https, exactly tribevpn.com, a versioned /dl/*.exe ---
    CHECK(urlAllowed(QUrl("https://tribevpn.com/dl/TribeVPN-5.1.118-148.exe")), "versioned link allowed");
    CHECK(urlAllowed(QUrl("https://TRIBEVPN.com/dl/TribeVPN-Setup-5.1.118.exe")), "host is case-insensitive");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com/dl/TribeVPN.exe")), "mutable latest link refused");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com/dl/tribevpn.EXE")), "mutable latest link refused in any case");
    CHECK(!urlAllowed(QUrl("http://tribevpn.com/dl/TribeVPN-5.1.118-148.exe")), "plain http refused");
    CHECK(!urlAllowed(QUrl("https://cdn.tribevpn.com/dl/TribeVPN-5.1.118-148.exe")), "subdomain refused");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com.evil.example/dl/a.exe")), "suffix trick refused");
    CHECK(!urlAllowed(QUrl("https://user@tribevpn.com/dl/a-1.exe")), "userinfo refused");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com:8443/dl/a-1.exe")), "non-default port refused");
    CHECK(urlAllowed(QUrl("https://tribevpn.com:443/dl/a-1.exe")), "explicit 443 allowed");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com/dl/a-1.exe?x=1")), "query refused");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com/dl/a-1.exe#f")), "fragment refused");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com/files/a-1.exe")), "path outside /dl/ refused");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com/dl/sub/a-1.exe")), "nested path refused");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com/dl/../a-1.exe")), "dot-dot path refused");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com/dl/a%20b.exe")), "encoded characters refused");
    CHECK(!urlAllowed(QUrl("https://tribevpn.com/dl/TribeVPN-5.1.118.apk")), "non-exe refused");
    CHECK(!urlAllowed(QUrl()), "empty link refused");

    // --- hash text ---
    CHECK(sha256Valid(kSha), "64 hex valid");
    CHECK(sha256Valid(kSha.toUpper()), "upper-case hex valid");
    CHECK(!sha256Valid(kSha.left(63)), "63 chars invalid");
    CHECK(!sha256Valid(kSha + QLatin1Char('0')), "65 chars invalid");
    CHECK(!sha256Valid(QString(kSha).replace(0, 1, QLatin1Char('g'))), "non-hex invalid");
    CHECK(sha256Equal(kSha, kSha.toUpper()), "hash compare ignores case");
    CHECK(!sha256Equal(QString(), QString()), "two empty hashes never equal");

    // --- versions ---
    CHECK(marketingVersion(QStringLiteral("5.1.117.147")) == QLatin1String("5.1.117"), "marketing of a 4-part version");
    CHECK(marketingVersion(QStringLiteral("5.1")).isEmpty(), "2 parts is not a version");
    CHECK(marketingVersion(QStringLiteral("5.x.1")).isEmpty(), "non-numeric is not a version");
    CHECK(strictlyNewer(QStringLiteral("5.1.118"), QStringLiteral("5.1.117.147")), "118 newer than 117.147");
    CHECK(strictlyNewer(QStringLiteral("5.2.0"), QStringLiteral("5.1.999")), "minor wins over patch");
    CHECK(strictlyNewer(QStringLiteral("5.1.10"), QStringLiteral("5.1.9")), "numeric, not text, compare");
    CHECK(!strictlyNewer(QStringLiteral("5.1.117"), QStringLiteral("5.1.117.147")), "same version is not newer");
    CHECK(!strictlyNewer(QStringLiteral("5.1.116"), QStringLiteral("5.1.117")), "older is not newer");
    CHECK(!strictlyNewer(QStringLiteral("junk"), QStringLiteral("5.1.117")), "junk is not newer");

    // --- the offer in the body ---
    {
        const Offer o = parseOffer(configBody());
        CHECK(o.parsed && o.switchOn, "offer parsed, switch on");
        CHECK(o.version == QLatin1String("5.1.118"), "offer version from recommended_version.windows");
        CHECK(o.url == QLatin1String("https://tribevpn.com/dl/TribeVPN-5.1.118-148.exe"), "offer url");
        CHECK(o.sha256 == kSha, "offer sha");
        CHECK(judgeOffer(o, QStringLiteral("5.1.117.147")) == Code::Staged, "valid offer is installable");
    }
    CHECK(parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/x-1.exe", kSha.toUpper())).sha256 == kSha,
          "upper-case sha normalized");
    CHECK(judgeOffer(parseOffer(configBody(false)), "5.1.117") == Code::NoOffer, "switch off -> no offer");
    {
        QByteArray body = configBody();
        body.replace("\"windows_self_update\":true", "\"windows_self_update\":\"true\"");
        CHECK(judgeOffer(parseOffer(body), "5.1.117") == Code::NoOffer, "string \"true\" is not a switch");
        QByteArray noFeature = configBody();
        noFeature.replace("\"windows_self_update\":true,", "");
        CHECK(judgeOffer(parseOffer(noFeature), "5.1.117") == Code::NoOffer, "absent switch reads off");
    }
    CHECK(!parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/x-1.exe", kSha, {}, /*asLease=*/true)).parsed,
          "a lease-style body (root type) is never a config");
    CHECK(!parseOffer("not json").parsed, "garbage body not parsed");
    CHECK(!parseOffer("[1,2]").parsed, "array body not parsed");
    CHECK(judgeOffer(parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/TribeVPN.exe")), "5.1.117")
              == Code::NoOffer, "offer with the mutable link refused");
    CHECK(judgeOffer(parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/x-1.exe", "abc")), "5.1.117")
              == Code::NoOffer, "offer with a broken sha refused");
    CHECK(judgeOffer(parseOffer(configBody(true, "")), "5.1.117") == Code::NoOffer, "offer without a version refused");
    CHECK(judgeOffer(parseOffer(configBody(true, "5.1.117")), "5.1.117.147") == Code::NotNewer, "same version refused");
    CHECK(judgeOffer(parseOffer(configBody(true, "5.1.110")), "5.1.117.147") == Code::NotNewer,
          "older offer (downgrade / replay onto a newer install) refused");
    CHECK(judgeOffer(parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/x-1.exe", kSha, {"5.1.118"})),
                     "5.1.117") == Code::NotNewer, "blocked target refused");
    CHECK(judgeOffer(parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/x-1.exe", kSha, {"5.1.118.148"})),
                     "5.1.117") == Code::NotNewer, "blocked target refused by its marketing part");

    // --- the service's trust decision ---
    {
        TestKey key("tribe-win-update-test-key");
        TestKey other("some-other-key");
        const QByteArray body = configBody();
        const QByteArray sig = key.sign(body);
        Offer out;
        CHECK(verifySignedOffer(key.pubHex(), body, sig, "5.1.117.147", &out) == Code::Staged, "signed valid offer staged");
        CHECK(out.sha256 == kSha, "verified offer handed out");
        CHECK(out.issuedAt == kIssued, "verified offer carries the server's sign time");
        CHECK(verifySignedOffer(key.pubHex(), body, other.sign(body), "5.1.117.147") == Code::BadSignature,
              "foreign key refused");
        QByteArray tampered = body;
        tampered.replace(kSha.toLatin1(), QByteArray(64, 'f'));
        CHECK(verifySignedOffer(key.pubHex(), tampered, sig, "5.1.117.147") == Code::BadSignature,
              "tampered sha refused (signature over exact bytes)");
        CHECK(verifySignedOffer(key.pubHex(), body, QByteArray(), "5.1.117.147") == Code::BadRequest, "no signature refused");
        CHECK(verifySignedOffer(key.pubHex(), QByteArray(), sig, "5.1.117.147") == Code::BadRequest, "empty body refused");
        CHECK(verifySignedOffer(key.pubHex(), QByteArray(kMaxSignedBodyBytes + 1, ' '), sig, "5.1.117") == Code::BadRequest,
              "oversized body refused before verifying");
        const QByteArray lease = configBody(true, "5.1.118", "https://tribevpn.com/dl/x-1.exe", kSha, {}, true);
        CHECK(verifySignedOffer(key.pubHex(), lease, key.sign(lease), "5.1.117") == Code::NoOffer,
              "genuinely signed lease body is not an offer");
        const QByteArray old = configBody(true, "5.1.116");
        CHECK(verifySignedOffer(key.pubHex(), old, key.sign(old), "5.1.117.147") == Code::NotNewer,
              "replay of an older genuine offer refused");
        CHECK(verifySignedOffer(QString::fromLatin1(avpn::kConfigProdPubKeyHex), body, sig, "5.1.117") == Code::BadSignature,
              "production key does not accept a test signature");

        // F2: no clock decides. The same genuine body is an offer whatever time it is - WHEN it may be
        // installed is the challenge's business (the block below), never a reading of the PC's clock.
        CHECK(verifySignedOffer(key.pubHex(), body, sig, "5.1.117.147") == Code::Staged,
              "a genuine offer is an offer: no wall clock is asked (it could be set back)");
        const QByteArray unstamped = configBody(true, "5.1.118", "https://tribevpn.com/dl/TribeVPN-5.1.118-148.exe", kSha, {}, false, 0);
        CHECK(verifySignedOffer(key.pubHex(), unstamped, key.sign(unstamped), "5.1.117.147") == Code::NoOffer,
              "a genuine body without a sign time never authorizes an install");
        // the current answer of the server after a recall / switch-off, fresh and genuine:
        const QByteArray recalled = configBody(true, "5.1.118", "https://tribevpn.com/dl/TribeVPN-5.1.118-148.exe", kSha, {"5.1.118"});
        CHECK(verifySignedOffer(key.pubHex(), recalled, key.sign(recalled), "5.1.117.147") == Code::NotNewer,
              "the current body of a recalled version is refused");
        const QByteArray off = configBody(false);
        CHECK(verifySignedOffer(key.pubHex(), off, key.sign(off), "5.1.117.147") == Code::NoOffer,
              "the current body with the switch off is refused");
        CHECK(QString::fromLatin1(avpn::kConfigProdPubKeyHex) != QString::fromLatin1(avpn::kConfigDevPubKeyHex),
              "dev and prod keys differ");
    }

    // --- F2: the server's word at commit time - the one-time challenge, monotonic time, no wall clock ---
    {
        TestKey key("tribe-win-update-test-key");
        const QString url = QStringLiteral("https://tribevpn.com/dl/TribeVPN-5.1.118-148.exe");
        const auto answerTo = [&](const QString &nonce, bool switchOn = true, const QStringList &blocked = {},
                                  const QString &version = QStringLiteral("5.1.118"), const QString &sha = kSha,
                                  qint64 issuedAt = kIssued) {
            return configBody(switchOn, version, version == QLatin1String("5.1.118") ? url : QStringLiteral("https://tribevpn.com/dl/TribeVPN-5.1.119-149.exe"),
                              sha, blocked, false, issuedAt, nonce);
        };
        const Caller app{QStringLiteral("S-1-5-21-1-2-3-1001"), 2, 4242, QStringLiteral("C:\\Program Files\\TribeVPN\\AmneziaVPN.exe")};
        const qint64 t0 = 5000000; // monotonic milliseconds, unrelated to any date
        Challenge made;
        made.id = kId;
        made.nonce = kNonce;
        made.madeAtMs = t0;
        made.offer = parseOffer(configBody());
        made.caller = app;
        const auto commit = [&](const Challenge &taken, const QByteArray &body, qint64 nowMs, const QString &id = kId,
                                const Caller &caller = Caller{QStringLiteral("S-1-5-21-1-2-3-1001"), 2, 4242,
                                                              QStringLiteral("c:\\program files\\tribevpn\\amneziavpn.exe")}) {
            return judgeCommit(taken, id, caller, key.pubHex(), body, key.sign(body), "5.1.117.147", nowMs);
        };
        CHECK(parseOffer(answerTo(kNonce)).nonce == kNonce, "the challenge is read back from the signed body");
        CHECK(parseOffer(configBody()).nonce.isEmpty(), "an ordinary config body repeats no challenge");
        QByteArray upper = answerTo(kNonce);
        upper.replace(kNonce.toLatin1(), kNonce.toUpper().toLatin1());
        CHECK(parseOffer(upper).nonce.isEmpty(), "a malformed challenge in a body is no challenge");
        CHECK(nonceValid(kNonce) && !nonceValid(kNonce.left(31)) && !nonceValid(QString()) && !nonceValid(kNonce.toUpper()),
              "a challenge is 32 lower-case hex");
        CHECK(made.live() && !Challenge().live(), "a made challenge is live, an empty slot is not");

        CHECK(commit(made, answerTo(kNonce), t0 + 3000) == Code::Staged,
              "the server's answer to THIS challenge, seconds later: the task may start");
        // THE recall case of the review: a genuine body signed a moment BEFORE the recall. It answers no
        // challenge of this service, so it authorizes nothing - however fresh its sign time looks.
        CHECK(commit(made, configBody(true, "5.1.118", url, kSha, {}, false, kIssued), t0 + 3000) == Code::Stale,
              "a genuine body issued just before a recall (no challenge in it) does not authorize");
        CHECK(commit(made, answerTo(kOtherNonce), t0 + 3000) == Code::Stale,
              "a genuine answer to ANOTHER challenge (recorded from an earlier attempt) does not authorize");
        // What the server says to our challenge after the recall / the switch-off:
        CHECK(commit(made, answerTo(kNonce, /*switchOn=*/false), t0 + 3000) == Code::NoOffer,
              "switched off meanwhile: the server's answer to the challenge refuses");
        CHECK(commit(made, answerTo(kNonce, true, {QStringLiteral("5.1.118")}), t0 + 3000) == Code::NotNewer,
              "recalled meanwhile: the server's answer to the challenge refuses");
        CHECK(commit(made, answerTo(kNonce, true, {}, QStringLiteral("5.1.119")), t0 + 3000) == Code::Stale,
              "the server offers another version now: the copied file is not installed");
        CHECK(commit(made, answerTo(kNonce, true, {}, QStringLiteral("5.1.118"), QString(64, QLatin1Char('a'))), t0 + 3000) == Code::Stale,
              "the server names another hash now: the copied file is not installed");
        // Monotonic time bounds the answer; the wall clock is not an input at all.
        CHECK(commit(made, answerTo(kNonce), t0 + kChallengeMaxAgeMs) == Code::Staged, "an answer at the limit is in time");
        CHECK(commit(made, answerTo(kNonce), t0 + kChallengeMaxAgeMs + 1) == Code::Stale, "an answer after the limit is too late");
        CHECK(commit(made, answerTo(kNonce), t0 - 1) == Code::Stale, "time that ran backwards refuses");
        CHECK(kChallengeMaxAgeMs <= 5 * 60 * 1000, "the server's word is at most minutes old when the task starts");
        CHECK(commit(made, answerTo(kNonce, true, {}, QStringLiteral("5.1.118"), kSha, kIssued - 86400 * 365), t0 + 3000) == Code::Staged
                  && commit(made, answerTo(kNonce, true, {}, QStringLiteral("5.1.118"), kSha, kIssued + 86400 * 365), t0 + 3000) == Code::Staged,
              "the sign time is not compared with any clock: a PC clock a year off, or set back, changes nothing");
        // Signature and identity.
        const QByteArray good = answerTo(kNonce);
        TestKey other("some-other-key");
        CHECK(judgeCommit(made, kId, app, key.pubHex(), good, other.sign(good), "5.1.117.147", t0 + 3000) == Code::BadSignature,
              "an answer signed by another key does not authorize");
        CHECK(commit(made, good, t0 + 3000, kOtherId) == Code::BadRequest, "a commit for another id finds no challenge");
        CHECK(commit(made, good, t0 + 3000, kId, Caller{QStringLiteral("S-1-5-21-1-2-3-1002"), 2, 4242, app.image}) == Code::BadRequest,
              "a commit from another person than the one who staged is refused");
        CHECK(commit(made, good, t0 + 3000, kId, Caller{app.sid, 3, 4242, app.image}) == Code::BadRequest, "... from another session");
        CHECK(commit(made, good, t0 + 3000, kId, Caller{app.sid, 2, 4243, app.image}) == Code::BadRequest, "... from another process");
        CHECK(commit(made, good, t0 + 3000, kId, Caller{app.sid, 2, 4242, QStringLiteral("C:\\Temp\\AmneziaVPN.exe")}) == Code::BadRequest,
              "... from another program");
        // One challenge, used once.
        Challenge slot = made;
        CHECK(!commitTakes(slot, kOtherId) && slot.live(), "a commit with another id (a guess) does not touch the pending challenge");
        CHECK(commitTakes(slot, kId), "the commit that names the pending request reaches its challenge");
        const Challenge taken = takeChallenge(slot);
        CHECK(taken.live() && !slot.live(), "taking the challenge empties the slot");
        CHECK(commit(taken, good, t0 + 3000) == Code::Staged && !commitTakes(slot, kId)
                  && commit(takeChallenge(slot), good, t0 + 3000) == Code::BadRequest,
              "the same answer cannot commit twice: the challenge is used once");
        CHECK(commit(Challenge(), good, t0 + 3000) == Code::BadRequest,
              "no pending challenge (never staged, or the service restarted): nothing commits");
        // F4: cancellation is the end of the challenge - no list, nothing to evict, nothing a restart loses.
        slot = made;
        CHECK(!statusQuestionEnds(slot, QString()) && !statusQuestionEnds(slot, kOtherId),
              "a status question about another id, or 'the last one', ends nothing");
        CHECK(statusQuestionEnds(slot, kId), "a status question about the pending id ends its challenge");
        slot = Challenge(); // what the service does then
        CHECK(commit(takeChallenge(slot), good, t0 + 3000) == Code::BadRequest,
              "after 'not committed' was said, a commit of that id that arrives later is refused");
        for (int i = 0; i < 1000; ++i)
            CHECK_QUIET(!statusQuestionEnds(slot, newRequestId()) && !slot.live());
        CHECK(commit(takeChallenge(slot), good, t0 + 3000) == Code::BadRequest,
              "a thousand questions about other ids later the given-up request is still refused (no list to overflow)");
        CHECK(!fallbackLinkAfter(Code::Challenged) && fallbackLinkAfter(Code::NoAnswer) && fallbackLinkAfter(Code::Unhealthy),
              "no link while only prepared; a link when the stage got no answer or the installation is not healthy");
    }

    // --- the server's sign time and the app's re-check before the hand-off ---
    {
        CHECK(parseOffer(configBody()).issuedAt == kIssued, "sign time read from numbers.windows_update_issued_at");
        CHECK(parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/x-1.exe", kSha, {}, false, 0)).issuedAt == 0,
              "absent sign time reads 0");
        QByteArray text = configBody();
        text.replace("\"windows_update_issued_at\":1796840000", "\"windows_update_issued_at\":\"1796840000\"");
        CHECK(parseOffer(text).issuedAt == 0, "a sign time given as text is not a time");
        QByteArray frac = configBody();
        frac.replace("\"windows_update_issued_at\":1796840000", "\"windows_update_issued_at\":1796840000.5");
        CHECK(parseOffer(frac).issuedAt == 0, "a fractional sign time is not a time");
        CHECK(parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/x-1.exe", kSha, {}, false, 12345)).issuedAt == 0,
              "a sign time before 2020 is not a time");
        CHECK(judgeOffer(parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/x-1.exe", kSha, {}, false, 0)), "5.1.117")
                  == Code::NoOffer, "no sign time: the app does not even start a download");
        const Offer a = parseOffer(configBody());
        CHECK(sameInstaller(a, parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/TribeVPN-5.1.118-148.exe", kSha, {},
                                                     false, kIssued + 500))),
              "the config asked again names the same installer");
        CHECK(!sameInstaller(a, parseOffer(configBody(true, "5.1.119", "https://tribevpn.com/dl/TribeVPN-5.1.119-149.exe"))),
              "another version now: the downloaded file is not handed over");
        CHECK(!sameInstaller(a, parseOffer(configBody(true, "5.1.118", "https://tribevpn.com/dl/TribeVPN-5.1.118-148.exe",
                                                      QString(64, QLatin1Char('a'))))),
              "another hash now: the downloaded file is not handed over");
        CHECK(!sameInstaller(a, Offer()), "no config: nothing to compare");
        CHECK(!permanentRefusal(Code::Stale) && !permanentRefusal(Code::Unconfirmed), "stale / unconfirmed are not final for the run");
    }

    // --- busy window ---
    CHECK(stageBusy(1000, 1000 + 60), "stage of a minute ago is busy");
    CHECK(!stageBusy(1000, 1000 + kStageBusySecs), "stage older than the window is free");
    CHECK(!stageBusy(1000, 900), "clock went back: not busy forever");
    CHECK(!stageBusy(0, 1000), "no stage: free");

    // --- the app's decisions ---
    {
        const Offer o = parseOffer(configBody());
        CHECK(appEligible(true, o, "5.1.117", false), "fresh signed body + valid offer -> self-install");
        CHECK(!appEligible(false, o, "5.1.117", false), "cached (unsigned) config -> link");
        CHECK(!appEligible(true, o, "5.1.117", true), "service refused this run -> link");
        CHECK(!appEligible(true, parseOffer(configBody(false)), "5.1.117", false), "switch off -> link");
    }
    CHECK(backgroundInstallAllowed(false, true, false), "background install while VPN off");
    CHECK(!backgroundInstallAllowed(true, true, false), "no background install while the person wants VPN");
    CHECK(!backgroundInstallAllowed(false, false, false), "no background install while a tunnel is up");
    CHECK(!backgroundInstallAllowed(false, true, true), "no background install in a transition");
    CHECK(permanentRefusal(Code::ServiceOld) && permanentRefusal(Code::BadSignature), "old service / bad signature are final");
    CHECK(!permanentRefusal(Code::Busy) && !permanentRefusal(Code::Download) && !permanentRefusal(Code::HashMismatch),
          "busy / download / hash are retryable");
    CHECK(permanentRefusal(Code::Publisher), "a file that is not signed by us will not be tried again in this run");
    // The server says nothing about the silent update: the body api.tribevpn.com served on 30.12.2026, before
    // the contract of the silent update reached it. Release 157 ships into exactly this.
    {
        QFile f(QStringLiteral(TRIBE_SILENT_CONFIG));
        CHECK(f.open(QIODevice::ReadOnly), "the recorded server answer is there");
        const QByteArray body = f.readAll();
        const Offer o = parseOffer(body);
        CHECK(o.parsed && !o.switchOn && o.url.isEmpty() && o.sha256.isEmpty() && o.issuedAt == 0 && o.nonce.isEmpty(),
              "server silent: nothing of the silent update is in the body");
        CHECK(!o.version.isEmpty() && compareVersions(QStringLiteral("5.1.100"), o.version) != 0, "... while it does recommend a newer version");
        for (const char *own : {"5.1.100.1", "5.1.156.156", "5.1.157.157"})
            CHECK(!appEligible(true, o, QLatin1String(own), false), "server silent: no self-install, the card opens the link");
        CHECK(judgeOffer(o, "5.1.100.1") == Code::NoOffer, "server silent: the service refuses too");
        QJsonObject root = QJsonDocument::fromJson(body).object();
        QJsonObject features = root.value(QStringLiteral("features")).toObject();
        features.insert(QStringLiteral("windows_self_update"), true);
        root.insert(QStringLiteral("features"), features);
        CHECK(!appEligible(true, parseOffer(QJsonDocument(root).toJson()), "5.1.100.1", false), "the switch alone, without a file: still the link");
        CHECK(afterLaunch(PendingRecord(), true, Status(), "5.1.157.157", kNow) == LaunchAction::None, "server silent: nothing was handed over, nothing is asked");
    }
    // A VPN session against an update that is being prepared: one rename decides.
    CHECK(tunnelMayStart(true, false, RunStatus::None, true), "the update has not begun to install: it gives way");
    CHECK(tunnelMayStart(false, false, RunStatus::None, false), "no update at all: the tunnel starts");
    CHECK(!tunnelMayStart(false, true, RunStatus::None, true) && !tunnelMayStart(false, true, RunStatus::Installing, true),
          "the installer is at work: no tunnel starts under it");
    CHECK(tunnelMayStart(false, true, RunStatus::Ok, true) && tunnelMayStart(false, true, RunStatus::RolledBack, true),
          "the verdict is written: the relaunched app connects at once");
    CHECK(tunnelMayStart(false, true, RunStatus::Installing, false), "the runner is dead: the VPN is not held hostage");
    {
        const QString app = QStringLiteral("C:\\Program Files\\TribeVPN\\AmneziaVPN.exe");
        CHECK(!openForAnotherPerson({{app, 1}}, app, 1) && !openForAnotherPerson({}, app, 1), "only the person who asks has the app open");
        CHECK(openForAnotherPerson({{app, 1}, {app.toUpper(), 2}}, app, 1), "another session has it open");
        CHECK(!openForAnotherPerson({{QStringLiteral("C:\\Program Files\\AmneziaVPN\\AmneziaVPN.exe"), 2}, {app, 0}}, app, 1),
              "the original Amnezia and a session-0 leftover are nobody's open Tribe");
        CHECK(deferral(Code::OtherPerson) && !fallbackLinkAfter(Code::OtherPerson) && !permanentRefusal(Code::OtherPerson), "another person: later, no page");
    }
    {
        PendingRecord rec;
        rec.id = kId; rec.target = QStringLiteral("5.1.118"); rec.at = kIssued; rec.background = true;
        Status st;
        st.state = State::Refused;
        st.detail = QStringLiteral("later: a VPN session started");
        CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::Later, "a background update gave way: no notice, tried again");
        rec.background = false;
        CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::NoticeAndLink, "a tapped one is explained");
    }

    CHECK(deferral(Code::VpnUp) && deferral(Code::Stale) && !deferral(Code::Publisher) && !deferral(Code::TaskError),
          "a tunnel that is up is 'later', a refusal is not");
    {
        PendingRecord rec;
        rec.id = kId;
        rec.at = 1000;
        CHECK(relaunchedByUpdate(rec, 1000 + 120), "a start two minutes after the hand-off is the update's relaunch");
        CHECK(!relaunchedByUpdate(rec, 1000 + kRelaunchFreshSecs + 1), "... a start much later is not");
        CHECK(!relaunchedByUpdate(rec, 999), "... nor one before it (the clock was set back)");
        CHECK(!relaunchedByUpdate(PendingRecord(), 1000), "... nor one without a hand-off");
    }

    // --- the second anchor: our Authenticode signature, on top of the signed hash ---
    {
        Publisher ours{true, QStringLiteral("Wellwon Limited"), QStringLiteral("Wellwon Limited"), QStringLiteral("HK")};
        CHECK(publisherTrusted(ours), "our certificate, verified by the system");
        Publisher p = ours;
        p.verified = false;
        CHECK(!publisherTrusted(p), "our name without a verified signature is nothing");
        p = ours;
        p.organization = QStringLiteral("Some Other Company");
        CHECK(!publisherTrusted(p), "another organisation");
        p = ours;
        p.commonName = QStringLiteral("Wellwon Limited ");
        CHECK(!publisherTrusted(p), "a look-alike name");
        p = ours;
        p.country = QStringLiteral("US");
        CHECK(!publisherTrusted(p), "a company of the same name elsewhere");
        CHECK(!publisherTrusted(Publisher()), "an unsigned installer");
        CHECK(fallbackLinkAfter(Code::Publisher), "refused for its signature: the download page is the way");
    }

    // --- a tunnel that is up ---
    CHECK(vpnForbidsCommit(false, true), "nobody asked and a tunnel is up: the service refuses");
    CHECK(!vpnForbidsCommit(true, true) && !vpnForbidsCommit(false, false) && !vpnForbidsCommit(true, false),
          "the person's own tap, or no tunnel: allowed");
    CHECK(!fallbackLinkAfter(Code::VpnUp), "waiting for the VPN to go down opens no page");

    // --- runner result line (now with the request id) ---
    {
        const RunResult ok = parseRunResult(QStringLiteral("ok 5.1.118 1765300000 ") + kId + QStringLiteral("\n"));
        CHECK(ok.status == RunStatus::Ok && ok.version == QLatin1String("5.1.118") && ok.stagedAt == 1765300000, "ok line");
        CHECK(ok.requestId == kId, "result line carries the request id");
        const RunResult rb = parseRunResult(QStringLiteral("rolled_back 5.1.118 1765300000 %1 installer exit 1").arg(kId));
        CHECK(rb.status == RunStatus::RolledBack && rb.detail == QLatin1String("installer exit 1"), "rolled_back line with detail");
        CHECK(parseRunResult(QStringLiteral("failed 5.1.118 1765300000 %1 restore").arg(kId)).status == RunStatus::Failed, "failed line");
        CHECK(parseRunResult(QStringLiteral("installing 5.1.118 1765300000 %1").arg(kId)).status == RunStatus::Installing, "installing line");
        CHECK(parseRunResult(QStringLiteral("weird 5.1.118 1765300000 %1").arg(kId)).status == RunStatus::None, "unknown status ignored");
        CHECK(parseRunResult(QStringLiteral("ok junk 1765300000 %1").arg(kId)).status == RunStatus::None, "bad version ignored");
        CHECK(parseRunResult(QStringLiteral("ok 5.1.118")).status == RunStatus::None, "missing stamp ignored");
        CHECK(parseRunResult(QStringLiteral("ok 5.1.118 1765300000")).status == RunStatus::None, "a line without a request id is ignored");
        CHECK(parseRunResult(QStringLiteral("ok 5.1.118 1765300000 not-an-id")).status == RunStatus::None, "a bad request id is ignored");
        CHECK(parseRunResult(QString()).status == RunStatus::None, "empty file ignored");
    }

    // --- request ids ---
    {
        const QString a = newRequestId(), b = newRequestId();
        CHECK(requestIdValid(a) && requestIdValid(b) && a != b, "a new request id is 32 hex and unique");
        CHECK(requestIdValid(kId), "32 lower-case hex is an id");
        CHECK(!requestIdValid(kId.toUpper().replace(QLatin1Char('0'), QLatin1Char('A'))), "upper-case is not an id");
        CHECK(!requestIdValid(kId.left(31)) && !requestIdValid(kId + QLatin1Char('0')), "wrong length is not an id");
        CHECK(!requestIdValid(QStringLiteral("0123456789abcdef0123456789abcde\n")), "an id with a line break is not an id");
        CHECK(!requestIdValid(QString()), "empty is not an id");
    }

    // --- F3 / F4: the durable status of a request, answered from the files at the moment of the question ---
    {
        const QByteArray stageJson = QJsonDocument(QJsonObject{{QStringLiteral("requestId"), kId},
                                                               {QStringLiteral("version"), QStringLiteral("5.1.118")},
                                                               {QStringLiteral("stagedAt"), double(kIssued)},
                                                               {QStringLiteral("guiPid"), 4242}})
                                         .toJson(QJsonDocument::Compact);
        const StageRecord stage = parseStageRecord(stageJson);
        CHECK(stage.valid && stage.requestId == kId && stage.stagedAt == kIssued, "stage record parsed");
        CHECK(!parseStageRecord("{}").valid && !parseStageRecord("junk").valid, "a broken stage record is no record");
        // F4: a record that is THERE but cannot be read is not "nothing committed".
        CHECK(stage.present && parseStageRecord("junk").present && unreadableStageRecord().present && !StageRecord().present,
              "a stage file that exists is present, readable or not");
        for (const StageRecord &broken : {parseStageRecord("junk"), parseStageRecord("{}"), unreadableStageRecord()}) {
            const Status st = durableStatus(broken, RunResult(), kId, kNow);
            CHECK(st.state == State::Indeterminate, "an unreadable stage record: indeterminate, never 'unknown'");
            CHECK(reconcileUnanswered(true, st) == Reconcile::Unconfirmed, "... so the app offers no download link next to a possible install");
            CHECK(durableStatus(broken, RunResult(), QString(), kNow).state == State::Indeterminate, "... also for 'the last request'");
        }
        const auto line = [](const char *status, const QString &id = kId, qint64 at = kIssued) {
            return parseRunResult(QStringLiteral("%1 5.1.118 %2 %3 why").arg(QLatin1String(status)).arg(at).arg(id));
        };
        CHECK(durableStatus(StageRecord(), RunResult(), kId, kNow).state == State::Unknown, "nothing staged: unknown");
        CHECK(durableStatus(stage, RunResult(), kId, kNow).state == State::Staged, "committed, the runner has not spoken: staged");
        CHECK(durableStatus(stage, RunResult(), kOtherId, kNow).state == State::Unknown,
              "another id than the committed one: unknown (never 'staged' for a request the service does not hold)");
        CHECK(durableStatus(stage, line("installing"), kId, kNow).state == State::Installing, "installing");
        // F3: the runner writes rolled_back AFTER it restarted the service. A status read once at
        // service start said "installing"; read at the moment of the question it is the verdict.
        CHECK(durableStatus(stage, line("rolled_back"), kId, kNow).state == State::RolledBack, "rolled_back is seen once it is written");
        CHECK(durableStatus(stage, line("rolled_back"), kId, kNow).detail == QLatin1String("why"), "the runner's reason is passed on");
        CHECK(durableStatus(stage, line("ok"), kId, kNow).state == State::Ok, "ok");
        CHECK(durableStatus(stage, line("failed"), kId, kNow).state == State::Failed, "failed");
        CHECK(durableStatus(stage, line("refused"), kId, kNow).state == State::Refused, "refused");
        CHECK(durableStatus(stage, line("ok", kOtherId), kId, kNow).state == State::Staged,
              "a result of another request is not this request's result");
        CHECK(durableStatus(stage, line("ok", kId, kIssued - 5), kId, kNow).state == State::Staged,
              "a result of another stage time is not this request's result");
        CHECK(durableStatus(stage, RunResult(), kId, kIssued + kRunnerStartLimitSecs + 1).state == State::Refused,
              "committed but the task never ran: refused once the runner would refuse it itself");
        CHECK(durableStatus(stage, RunResult(), QString(), kNow).requestId == kId, "an empty id asks for the last request");
        CHECK(stateTerminal(State::Ok) && stateTerminal(State::RolledBack) && stateTerminal(State::Failed)
                  && stateTerminal(State::Refused), "final states");
        CHECK(!stateTerminal(State::Staged) && !stateTerminal(State::Installing) && !stateTerminal(State::Unknown)
                  && !stateTerminal(State::Indeterminate), "states that are not final");
        for (State st : {State::Unknown, State::Indeterminate, State::Staged, State::Installing, State::Ok, State::RolledBack,
                         State::Failed, State::Refused})
            CHECK(stateFromName(stateName(st)) == st, "state name round trip");
        CHECK(stateFromName(QStringLiteral("whatever")) == State::Indeterminate && stateFromName(QString()) == State::Indeterminate,
              "a state name this build does not know is indeterminate - never 'not committed'");

        // F3 / F4: the commit request got no answer. Only a status answer decides; silence is not a
        // refusal - and every state has its OWN outcome: the app quits only while the runner still works.
        Status committed;
        committed.state = State::Staged;
        CHECK(reconcileUnanswered(true, committed) == Reconcile::InProgress, "the service holds the id: in progress (no fallback)");
        committed.state = State::Installing;
        CHECK(reconcileUnanswered(true, committed) == Reconcile::InProgress, "installing: in progress");
        CHECK(quitForRunner(Reconcile::InProgress), "in progress: the app quits so the runner can install and relaunch it");
        const auto outcome = [](State state) {
            Status st;
            st.state = state;
            return reconcileUnanswered(true, st);
        };
        CHECK(outcome(State::Ok) == Reconcile::Installed && outcome(State::RolledBack) == Reconcile::RolledBack
                  && outcome(State::Refused) == Reconcile::Refused && outcome(State::Failed) == Reconcile::Failed,
              "every final state of the runner has its own outcome");
        for (State finalState : {State::Ok, State::RolledBack, State::Refused, State::Failed}) {
            CHECK(!quitForRunner(outcome(finalState)),
                  "a finished run never makes the app quit: its relaunch is behind us, quitting would leave no app");
            CHECK(settledInProcess(outcome(finalState)), "a finished run is settled in this process");
        }
        CHECK(!quitForRunner(Reconcile::NotCommitted) && !quitForRunner(Reconcile::Unconfirmed) && !settledInProcess(Reconcile::InProgress)
                  && !settledInProcess(Reconcile::NotCommitted) && !settledInProcess(Reconcile::Unconfirmed),
              "not committed / unconfirmed neither quit nor settle");
        // ... and what the engine then shows is what the next start would show for that state:
        {
            PendingRecord rec;
            rec.id = kId;
            rec.target = QStringLiteral("5.1.118");
            rec.at = kIssued;
            Status st;
            st.state = State::Refused;
            CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::NoticeAndLink, "refused in this process: notice and link, no quit");
            st.state = State::RolledBack;
            CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::NoticeAndLink, "rolled back in this process: notice and link");
            st.state = State::Ok;
            CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::Done, "installed: the record is settled");
            st.state = State::Indeterminate;
            CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::Wait, "indeterminate: the record stays, asked again");
            CHECK(afterLaunch(rec, true, st, "5.1.117.147", kIssued + kPendingKeepSecs + 1) == LaunchAction::Forget, "... until nothing can run any more");
        }
        CHECK(reconcileUnanswered(true, Status()) == Reconcile::NotCommitted, "the service does not hold the id: not committed");
        CHECK(reconcileUnanswered(false, Status()) == Reconcile::Unconfirmed, "no status answer either: unconfirmed, never 'failed'");
        CHECK(reconcileUnanswered(false, committed) == Reconcile::Unconfirmed, "an unanswered question proves nothing");
        CHECK(!fallbackLinkAfter(Code::Unconfirmed), "no download link while a SYSTEM install may be committed");
        CHECK(!fallbackLinkAfter(Code::Staged) && !fallbackLinkAfter(Code::Busy) && !fallbackLinkAfter(Code::NotNewer),
              "no download link for staged / busy / already latest");
        CHECK(fallbackLinkAfter(Code::TaskError) && fallbackLinkAfter(Code::HashMismatch) && fallbackLinkAfter(Code::Stale)
                  && fallbackLinkAfter(Code::Download) && fallbackLinkAfter(Code::ServiceOld),
              "download link after a refusal that changed nothing");
        CHECK(!codeText(Code::Unconfirmed).isEmpty() && !codeText(Code::Unconfirmed).contains(QStringLiteral("Открываем")),
              "the unconfirmed text does not promise a download page");

        // The launch recovery: nothing without a durable record; with one, the service's answer decides.
        PendingRecord none;
        CHECK(afterLaunch(none, true, committed, "5.1.117.147", kNow) == LaunchAction::None,
              "no durable record: the launch recovery does nothing (switch off = no update code)");
        PendingRecord rec;
        rec.id = kId;
        rec.target = QStringLiteral("5.1.118");
        rec.at = kIssued;
        Status st;
        st.state = State::Ok;
        CHECK(afterLaunch(rec, true, st, "5.1.118.148", kNow) == LaunchAction::Done, "installed: done");
        st.state = State::RolledBack;
        CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::NoticeAndLink, "rolled back: notice and download page");
        st.state = State::Refused;
        CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::NoticeAndLink,
              "F5: a runner refusal lands the person on the download page");
        st.state = State::Failed;
        CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::NoticeAndLink, "failed: notice and download page");
        st.state = State::Installing;
        CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::Wait,
              "F3: the runner has not written its verdict yet: asked again, not taken for the result");
        st.state = State::Staged;
        CHECK(afterLaunch(rec, true, st, "5.1.117.147", kNow) == LaunchAction::Wait, "staged: asked again");
        CHECK(afterLaunch(rec, true, st, "5.1.117.147", kIssued + kPendingKeepSecs + 1) == LaunchAction::Forget,
              "an undecided record is dropped once no install of it can still run");
        CHECK(afterLaunch(rec, false, Status(), "5.1.117.147", kNow) == LaunchAction::Wait, "no service answer: asked again");
        CHECK(afterLaunch(rec, false, Status(), "5.1.117.147", kIssued + kPendingKeepSecs + 1) == LaunchAction::Forget,
              "no service answer for too long: record dropped");
        CHECK(afterLaunch(rec, true, Status(), "5.1.118.148", kNow) == LaunchAction::Done,
              "the service forgot the id but the target runs: done");
        CHECK(afterLaunch(rec, true, Status(), "5.1.117.147", kNow) == LaunchAction::NoticeAndLink,
              "the service never committed the id and the old version runs: notice and download page");
        Status rb;
        rb.state = State::RolledBack;
        rb.version = QStringLiteral("5.1.118");
        CHECK(statusNotice(rb, "5.1.118", "5.1.117.147").contains(QLatin1String("5.1.117")), "rollback notice names the version kept");
        st.state = State::Ok;
        CHECK(statusNotice(st, "5.1.118", "5.1.118.148").isEmpty(), "success has no notice");
        CHECK(statusNotice(Status(), "5.1.118", "5.1.117.147").contains(QLatin1String("5.1.118")),
              "the notice names the target even when the service has no record");
    }

    // --- the wire: one request per connection, nothing in it names the caller (F6) ---
    {
        const QByteArray body = configBody();
        const QJsonObject rq = stageRequest(kId, QStringLiteral("C:\\Users\\u\\AppData\\Local\\AVPN\\update\\TribeVPN-Setup-5.1.118.exe"),
                                            body, QByteArrayLiteral("c2ln"));
        for (const char *field : {"guiPid", "pid", "sid", "userSid", "session", "sessionId", "user"})
            CHECK(!rq.contains(QLatin1String(field)), (QByteArray("the request has no caller field ") + field).constData());
        CHECK(rq.keys() == QStringList({QStringLiteral("body"), QStringLiteral("id"), QStringLiteral("op"), QStringLiteral("path"),
                                        QStringLiteral("sig")}), "the stage request is exactly op, id, path, body, sig");
        QByteArray wire = frameOf(rq);
        const QByteArray whole = wire;
        QJsonObject got;
        QByteArray partial = whole.left(whole.size() - 1);
        CHECK(takeFrame(partial, &got) == 0, "an incomplete frame waits for more bytes");
        QByteArray tiny = whole.left(3);
        CHECK(takeFrame(tiny, &got) == 0, "less than a length waits for more bytes");
        CHECK(takeFrame(wire, &got) == 1 && wire.isEmpty(), "a whole frame is taken and leaves the buffer");
        const Request parsed = parseRequest(got);
        CHECK(parsed.op == Op::Stage && parsed.id == kId && parsed.body == body && parsed.sig == QByteArrayLiteral("c2ln"),
              "the stage request survives the wire byte for byte");
        // a hostile caller adds identity fields: they are not read by anything
        QJsonObject forged = rq;
        forged.insert(QStringLiteral("guiPid"), 4);
        forged.insert(QStringLiteral("userSid"), QStringLiteral("S-1-5-18"));
        const Request fromForged = parseRequest(forged);
        CHECK(fromForged.op == Op::Stage && fromForged.id == kId && fromForged.path == parsed.path && fromForged.body == body,
              "identity fields a caller adds change nothing: the parsed request has nowhere to keep them");
        QByteArray huge(4, '\0');
        qToBigEndian<quint32>(quint32(kMaxFrameBytes + 1), huge.data());
        CHECK(takeFrame(huge, &got) == -1, "an oversized frame is refused by its length alone");
        QByteArray zero(4, '\0');
        CHECK(takeFrame(zero, &got) == -1, "an empty frame is refused");
        QByteArray notJson(4, '\0');
        qToBigEndian<quint32>(3, notJson.data());
        notJson += "abc";
        CHECK(takeFrame(notJson, &got) == -1, "a frame that is not a JSON object is refused");
        QJsonObject bad = rq;
        bad.insert(QStringLiteral("id"), QStringLiteral("../../x"));
        CHECK(parseRequest(bad).op == Op::Invalid, "a stage request without a valid id is refused");
        bad = rq;
        bad.insert(QStringLiteral("body"), QStringLiteral("***not base64***"));
        CHECK(parseRequest(bad).op == Op::Invalid, "a body that is not base64 is refused");
        bad = rq;
        bad.remove(QStringLiteral("path"));
        CHECK(parseRequest(bad).op == Op::Invalid, "a stage request without a path is refused");
        // the commit request: id + the server's answer to the challenge, nothing else
        const QJsonObject cq = commitRequest(kId, body, QByteArrayLiteral("c2ln"), /*asked=*/true);
        CHECK(cq.keys() == QStringList({QStringLiteral("asked"), QStringLiteral("body"), QStringLiteral("id"), QStringLiteral("op"), QStringLiteral("sig")}),
              "the commit request is exactly asked, op, id, body, sig");
        CHECK(parseRequest(cq).asked && !parseRequest(commitRequest(kId, body, QByteArrayLiteral("c2ln"), false)).asked, "'asked' survives the wire");
        bad = cq;
        bad.remove(QStringLiteral("asked"));
        CHECK(!parseRequest(bad).asked, "a commit that does not say so was not asked for");
        bad.insert(QStringLiteral("asked"), QStringLiteral("true"));
        CHECK(!parseRequest(bad).asked, "... only a strict true counts");
        const Request commitParsed = parseRequest(cq);
        CHECK(commitParsed.op == Op::Commit && commitParsed.id == kId && commitParsed.body == body && commitParsed.path.isEmpty(),
              "the commit request survives the wire and carries no path");
        bad = cq;
        bad.insert(QStringLiteral("id"), QString());
        CHECK(parseRequest(bad).op == Op::Invalid, "a commit request without an id is refused");
        CHECK(parseRequest(statusRequest(kId)).op == Op::Status, "status request by id");
        CHECK(parseRequest(statusRequest(QString())).op == Op::Status, "status request for the last one");
        CHECK(parseRequest(statusRequest(QStringLiteral("zz"))).op == Op::Invalid, "status request with a bad id is refused");
        CHECK(parseRequest(QJsonObject{{QStringLiteral("op"), QStringLiteral("run")}, {QStringLiteral("id"), kId}}).op == Op::Invalid,
              "an unknown operation is refused");
        Status st;
        st.state = State::RolledBack;
        st.requestId = kId;
        st.version = QStringLiteral("5.1.118");
        st.stagedAt = kIssued;
        st.detail = QStringLiteral("installer exit 1");
        QByteArray answerWire = frameOf(answerOf(Code::Staged, st));
        CHECK(takeFrame(answerWire, &got) == 1, "answer frame");
        const Answer ans = parseAnswer(got);
        CHECK(ans.valid && ans.code == Code::Staged && ans.status.state == State::RolledBack && ans.status.requestId == kId
                  && ans.status.stagedAt == kIssued && ans.status.detail == QLatin1String("installer exit 1"),
              "the answer survives the wire");
        CHECK(!parseAnswer(QJsonObject()).valid, "an answer without a code is no answer");
        CHECK(ans.nonce.isEmpty(), "an ordinary answer carries no challenge");
        Status prepared;
        prepared.requestId = kId;
        const Answer challenged = parseAnswer(answerOf(Code::Challenged, prepared, kNonce));
        CHECK(challenged.valid && challenged.code == Code::Challenged && challenged.nonce == kNonce && challenged.status.state == State::Unknown,
              "the answer to a stage request carries the challenge and commits nothing");
        CHECK(parseAnswer(answerOf(Code::Challenged, prepared, QStringLiteral("not-a-nonce"))).nonce.isEmpty(), "a malformed challenge is none");
        // F5: an answer counts only when it names the request that was asked about.
        CHECK(answerFor(ans, kId) && answerFor(challenged, kId), "an answer about the asked request counts");
        CHECK(!answerFor(ans, kOtherId), "an answer about another request is no answer (whoever sent it)");
        CHECK(answerFor(ans, QString()), "the probe for 'the last request' takes whatever request the service names");
        CHECK(!answerFor(Answer(), kId) && !answerFor(Answer(), QString()), "no answer is no answer");
        CHECK(pipePath() == QLatin1String("\\\\.\\pipe\\TribeUpdateV1"), "the pipe's full name");
        CHECK(QString::fromLatin1(kPipeName) == QLatin1String("TribeUpdateV1"), "pipe name");
    }

    // --- F7: the installer path as text, and what the opened handle must say ---
    {
        CHECK(installerPathText(QStringLiteral("C:\\Users\\u\\AppData\\Local\\AVPN\\update\\TribeVPN-Setup-5.1.118.exe")), "a local exe path");
        CHECK(installerPathText(QStringLiteral("D:/dl/setup.EXE")), "forward slashes and upper-case extension");
        CHECK(!installerPathText(QStringLiteral("\\\\server\\share\\setup.exe")), "UNC refused");
        CHECK(!installerPathText(QStringLiteral("\\\\?\\C:\\x\\setup.exe")), "a device-namespace path refused");
        CHECK(!installerPathText(QStringLiteral("\\\\.\\pipe\\x.exe")), "a pipe refused");
        CHECK(!installerPathText(QStringLiteral("C:\\x\\..\\Windows\\setup.exe")), "dot-dot refused");
        CHECK(!installerPathText(QStringLiteral("C:\\x\\setup.exe:stream.exe")), "an alternate data stream refused");
        CHECK(!installerPathText(QStringLiteral("C:\\x\\setup.txt")), "not an exe refused");
        CHECK(!installerPathText(QStringLiteral("setup.exe")), "a relative path refused");
        CHECK(!installerPathText(QStringLiteral("C:\\x\\a\nb.exe")), "control characters refused");
        CHECK(!installerPathText(QString(2000, QLatin1Char('a')).prepend(QStringLiteral("C:\\")).append(QStringLiteral(".exe"))),
              "an over-long path refused");
        CHECK(finalPathLocal(QStringLiteral("\\\\?\\C:\\Users\\u\\AppData\\Local\\AVPN\\update\\TribeVPN-Setup-5.1.118.exe")),
              "the handle is a file on a local drive");
        CHECK(!finalPathLocal(QStringLiteral("\\\\?\\UNC\\attacker\\share\\setup.exe")),
              "the path text was local but the handle is on a network share (link in the path): refused");
        CHECK(!finalPathLocal(QStringLiteral("\\\\?\\Volume{4c1b02c1-d990-11dc-99ae-806e6f6e6963}\\setup.exe")),
              "a volume without a drive letter refused");
        CHECK(!finalPathLocal(QStringLiteral("\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1\\setup.exe")), "a device path refused");
        CHECK(!finalPathLocal(QStringLiteral("C:\\x\\setup.exe")) && !finalPathLocal(QString()), "anything else refused");
    }

    // --- F1: what a new stage may delete in the stage directory ---
    CHECK(stageEntryKept(QStringLiteral("previous")) && stageEntryKept(QStringLiteral("previous.new"))
              && stageEntryKept(QStringLiteral("previous.old")) && stageEntryKept(QStringLiteral("previous-restore-attempts.txt"))
              && stageEntryKept(QStringLiteral("Previous.new")),
          "a new stage never deletes a copy of the previous installation or what belongs to it");
    CHECK(!stageEntryKept(QStringLiteral("stage.json")) && !stageEntryKept(QStringLiteral("result.txt"))
              && !stageEntryKept(QStringLiteral("TribeVPN-Setup.exe")) && !stageEntryKept(QStringLiteral("runner.ps1")),
          "the files of the last stage are replaced");
    CHECK(stageEntryKeptUntilCommit(QStringLiteral("stage.json")) && stageEntryKeptUntilCommit(QStringLiteral("result.txt"))
              && stageEntryKeptUntilCommit(QStringLiteral("Result.TXT")),
          "a stage request that is never committed leaves the last request's record (and a failed restore's retry) as it was");
    CHECK(!stageEntryKeptUntilCommit(QStringLiteral("TribeVPN-Setup.exe")) && !stageEntryKeptUntilCommit(QStringLiteral("runner.ps1"))
              && !stageEntryKeptUntilCommit(QStringLiteral("previous")), "... and only that record");

    // --- F1: a new stage starts only over an installation proven healthy ---
    {
        InstallFacts good;
        good.standardDir = true;
        good.appExe = good.serviceExe = good.maintenanceTool = true;
        good.appVersion = QStringLiteral("5.1.117.147");
        good.serviceVersion = QStringLiteral("5.1.117.147");
        CHECK(installationHealthy(good), "complete, app and service of one build: healthy");
        InstallFacts f = good;
        f.serviceExe = false;
        CHECK(!installationHealthy(f), "a missing service binary: not healthy");
        f = good;
        f.appExe = false;
        CHECK(!installationHealthy(f), "a missing app: not healthy");
        f = good;
        f.maintenanceTool = false;
        CHECK(!installationHealthy(f), "a missing maintenance tool (no uninstall, no rollback registration): not healthy");
        f = good;
        f.appVersion = QStringLiteral("5.1.118.148");
        CHECK(!installationHealthy(f), "the app on disk is another build than the running service (a half-done install): not healthy");
        f = good;
        f.appVersion = QString();
        CHECK(!installationHealthy(f), "an app whose version cannot be read: not healthy");
        CHECK(!installationHealthy(InstallFacts()), "no facts: not healthy");
        f = good;
        f.standardDir = false;
        CHECK(!installationHealthy(f), "a folder the installer does not update (and others may write to): nothing is staged");

        CHECK(stageGate(RunStatus::Installing, false, true) == StageGate::Installing
                  && stageGate(RunStatus::Installing, true, false) == StageGate::Installing, "no new stage while the runner installs");
        // The review's case: the last restore failed and its copy is kept.
        CHECK(stageGate(RunStatus::Failed, true, false) == StageGate::Unhealthy,
              "after a failed restore, with the installation not healthy: no new update");
        CHECK(stageGate(RunStatus::Failed, true, true) == StageGate::Open,
              "after a failed restore, once the installation is proven healthy: updates may go on");
        CHECK(stageGate(RunStatus::RolledBack, false, false) == StageGate::Unhealthy && stageGate(RunStatus::RolledBack, false, true) == StageGate::Open,
              "after a rollback the same condition");
        CHECK(stageGate(RunStatus::None, true, false) == StageGate::Unhealthy,
              "a kept copy with the result wiped (a newer stage) is still blocked while not healthy");
        for (RunStatus last : {RunStatus::None, RunStatus::Ok, RunStatus::Refused, RunStatus::RolledBack, RunStatus::Failed}) {
            CHECK(stageGate(last, false, false) == StageGate::Unhealthy, "no history lifts the health condition");
            CHECK(stageGate(last, true, true) == StageGate::Open && stageGate(last, false, true) == StageGate::Open,
                  "a healthy installation may be updated after any finished run");
        }
        CHECK(permanentRefusal(Code::Unhealthy), "not healthy: the button opens the link until the next start");
    }

    // --- F5: the pipe - who may use it, who may add instances, who serves it ---
    {
        const QString sddl = QString::fromLatin1(kPipeSddl);
        CHECK(sddl.startsWith(QLatin1String("O:SYG:SYD:P")), "the pipe is owned by SYSTEM and inherits no ACE");
        const QRegularExpression ace(QStringLiteral("\\(A;;([^;]*);;;([A-Z]+)\\)"));
        QStringList who;
        quint32 userMask = 0;
        for (QRegularExpressionMatchIterator it = ace.globalMatch(sddl); it.hasNext();) {
            const QRegularExpressionMatch m = it.next();
            who << m.captured(2);
            if (m.captured(2) == QLatin1String("IU"))
                userMask = m.captured(1).toUInt(nullptr, 16);
        }
        CHECK(who == QStringList({QStringLiteral("SY"), QStringLiteral("IU")}) && sddl.count(QLatin1Char('(')) == 2,
              "exactly two entries: SYSTEM and interactive users - no Everyone, no network, no service accounts");
        CHECK(userMask != 0 && (userMask & kPipeCreateInstanceRight) == 0,
              "interactive users cannot create an instance of the pipe (no FILE_CREATE_PIPE_INSTANCE = FILE_APPEND_DATA)");
        CHECK((userMask & 0x1) && (userMask & 0x2) && (userMask & 0x80) && (userMask & 0x100000),
              "interactive users can read, write, read attributes and wait");
        CHECK((userMask & (0x10000000u | 0x40000000u | 0x00040000u | 0x00080000u | 0x00010000u)) == 0,
              "interactive users get no generic-all / generic-write, cannot change the DACL or the owner, cannot delete");
        CHECK(!sddl.contains(QLatin1String("WD")) && !sddl.contains(QLatin1String("AU")) && !sddl.contains(QLatin1String("GW")),
              "no world, no authenticated users, no generic write");

        ServerFacts ok;
        ok.pipeServerPid = 1234;
        ok.serviceRunning = true;
        ok.servicePid = 1234;
        ok.serviceBinary = QStringLiteral("\"C:\\Program Files\\TribeVPN\\Tribe-service.exe\"");
        ok.serviceAccount = QStringLiteral("LocalSystem");
        ok.expectedBinary = QStringLiteral("C:\\Program Files\\TribeVPN\\Tribe-service.exe");
        CHECK(serverIsTribeService(ok), "the pipe is served by the running Tribe-service of this installation");
        ServerFacts f = ok;
        f.pipeServerPid = 4321;
        CHECK(!serverIsTribeService(f), "a pipe served by another process (it took the name first) is not the service");
        f = ok;
        f.pipeServerPid = 0;
        f.servicePid = 0;
        CHECK(!serverIsTribeService(f), "no server process id: not the service");
        f = ok;
        f.serviceRunning = false;
        CHECK(!serverIsTribeService(f), "the service is not running: whoever serves the pipe is not it");
        f = ok;
        f.serviceBinary = QStringLiteral("\"C:\\Users\\x\\Tribe-service.exe\"");
        CHECK(!serverIsTribeService(f), "a Tribe-service registered from another folder is not this installation's");
        f = ok;
        f.serviceAccount = QStringLiteral(".\\somebody");
        CHECK(!serverIsTribeService(f), "a service that does not run as LocalSystem is not it");
        f = ok;
        f.expectedBinary.clear();
        CHECK(!serverIsTribeService(f), "nothing to compare with: refused");
        f = ok;
        f.imageKnown = true;
        f.image = QStringLiteral("C:\\Users\\x\\fake.exe");
        CHECK(!serverIsTribeService(f), "where the process can be looked at, its image must be the service binary");
        f.image = QStringLiteral("c:/program files/tribevpn/tribe-service.exe");
        CHECK(serverIsTribeService(f), "... compared without case and separator differences");
        f = ok;
        f.serviceBinary = QStringLiteral("C:\\TribeVPN\\Tribe-service.exe -arg");
        f.expectedBinary = QStringLiteral("C:\\TribeVPN\\Tribe-service.exe");
        CHECK(serverIsTribeService(f), "an unquoted command line with arguments is read up to its .exe");
        CHECK(serviceBinaryPath(QStringLiteral("\"C:\\a b\\Tribe-service.exe\" -x")) == QLatin1String("C:\\a b\\Tribe-service.exe")
                  && serviceBinaryPath(QStringLiteral("\"unterminated")).isEmpty() && serviceBinaryPath(QString()).isEmpty(),
              "the service's registered command line: the quoted executable, or nothing");
        CHECK(QString::fromLatin1(kServiceName) == QLatin1String("Tribe-service"), "the service name the app asks the service manager about");
    }

    // --- Task Scheduler XML ---
    {
        const QString x = runnerTaskXml(QStringLiteral("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
                                        QStringLiteral("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\TribeVPN\\update\\runner.ps1"),
                                        QStringLiteral("C:\\x&y\\update"));
        CHECK(x.contains(QLatin1String("<UserId>S-1-5-18</UserId>")), "runner runs as LocalSystem");
        CHECK(x.contains(QLatin1String("<DisallowStartIfOnBatteries>false")), "runner starts on battery");
        CHECK(x.contains(QLatin1String("<StopIfGoingOnBatteries>false")), "runner not stopped on battery");
        CHECK(x.contains(QLatin1String("<BootTrigger>")), "runner comes back after a reboot mid-install");
        CHECK(x.contains(QLatin1String("<ExecutionTimeLimit>PT1H")), "runner bounded to 1 h");
        CHECK(x.contains(QLatin1String("C:\\x&amp;y\\update")) && !x.contains(QLatin1String("x&y")), "paths XML-escaped");
        CHECK(x.contains(QLatin1String("-StageDir &quot;")), "stage dir quoted");
        const QString r = relaunchTaskXml(QStringLiteral("S-1-5-21-1-2-3-1001"), QStringLiteral("C:\\Windows\\explorer.exe"),
                                          QStringLiteral("C:\\Program Files\\TribeVPN\\AmneziaVPN.exe"),
                                          QStringLiteral("C:\\Program Files\\TribeVPN"));
        CHECK(r.contains(QLatin1String("<Command>C:\\Windows\\explorer.exe</Command>")), "relaunch through the person's shell");
        CHECK(r.contains(QLatin1String("<Arguments>&quot;C:\\Program Files\\TribeVPN\\AmneziaVPN.exe&quot;</Arguments>")),
              "app path quoted");
        CHECK(r.contains(QLatin1String("<LogonType>InteractiveToken</LogonType>")), "relaunch as the person, no password");
        CHECK(r.contains(QLatin1String("<RunLevel>LeastPrivilege</RunLevel>")), "relaunch not elevated");
        CHECK(r.contains(QLatin1String("<UserId>S-1-5-21-1-2-3-1001</UserId>")), "relaunch user by SID");
        const QString d = downloadTaskXml(QStringLiteral("S-1-5-21-1-2-3-1001"), QStringLiteral("C:\\Windows\\explorer.exe"),
                                          QStringLiteral("https://tribevpn.com/dl/TribeVPN.exe"));
        CHECK(d.contains(QLatin1String("<Arguments>&quot;https://tribevpn.com/dl/TribeVPN.exe&quot;</Arguments>")),
              "the download page is opened by the person's shell");
        CHECK(d.contains(QLatin1String("<LogonType>InteractiveToken</LogonType>")) && d.contains(QLatin1String("LeastPrivilege")),
              "the download page opens as the person, not elevated");
        const QString evil = downloadTaskXml(QStringLiteral("S-1-5-21-1-2-3-1001"), QStringLiteral("C:\\Windows\\explorer.exe"),
                                             QStringLiteral("https://evil.example/x.exe"));
        CHECK(evil.contains(QLatin1String("https://tribevpn.com/dl/TribeVPN.exe")) && !evil.contains(QLatin1String("evil")),
              "a download page that is not ours is replaced by the default");
        CHECK(storeUrlAllowed(QUrl("https://tribevpn.com/dl/TribeVPN.exe")) && storeUrlAllowed(QUrl("https://tribevpn.com/")),
              "our pages allowed as the download page");
        CHECK(!storeUrlAllowed(QUrl("http://tribevpn.com/dl/TribeVPN.exe")) && !storeUrlAllowed(QUrl("https://tribevpn.com/x?y=1"))
                  && !storeUrlAllowed(QUrl("file:///C:/x.exe")) && !storeUrlAllowed(QUrl("https://tribevpn.com/a\" b")),
              "anything else refused as the download page");
        CHECK(parseOffer(configBody()).storeUrl == QLatin1String("https://tribevpn.com/dl/TribeVPN.exe"), "download page from the signed body");
    }
    CHECK(interactiveUserSid(QStringLiteral("S-1-5-21-3623811015-3361044348-30300820-1013")), "person SID accepted");
    CHECK(interactiveUserSid(QStringLiteral("S-1-12-1-1234567890-1234567890-1234567890-1234567890")), "a Microsoft Entra account is a person");
    CHECK(!interactiveUserSid(QStringLiteral("S-1-5-18")), "LocalSystem is not a person");
    CHECK(!interactiveUserSid(QStringLiteral("S-1-5-19")), "LocalService is not a person");
    CHECK(!interactiveUserSid(QStringLiteral("S-1-5-21-1-2-3-1001\"><x")), "injection in a SID refused");

    // --- texts ---
    CHECK(codeText(Code::Staged).isEmpty(), "staged has no error text");
    CHECK(!codeText(Code::ServiceOld).isEmpty() && !codeText(Code::HashMismatch).isEmpty(), "failures have a text");

    // --- the runner script and the app share the names (no drift) ---
    {
        QFile f(QStringLiteral(TRIBE_RUNNER_PS1));
        const bool opened = f.open(QIODevice::ReadOnly);
        CHECK(opened, "runner script readable");
        const QString ps = QString::fromUtf8(f.readAll());
        CHECK(ps.contains(QLatin1String(kSilentInstallerValue)), "runner passes the silent installer value");
        CHECK(ps.contains(QStringLiteral("'install', '--accept-licenses', '--accept-messages', '--confirm-command'")),
              "runner uses the CI-proven installer arguments");
        CHECK(ps.contains(QLatin1String("TribeVPN\\Update")) && ps.contains(QLatin1String("TribeVPN\\Relaunch")),
              "runner deletes both tasks by the same names");
        for (const char *st : {"'ok'", "'rolled_back'", "'failed'", "'refused'", "'installing'"})
            CHECK(ps.contains(QLatin1String(st)), (QByteArray("runner writes status ") + st).constData());
        CHECK(ps.contains(QLatin1String("'{0} {1} {2} {3} {4}' -f $Status, $script:Version, $script:StagedAt, $script:RequestId, $Detail")),
              "runner writes the result line parseRunResult reads (status version stagedAt requestId detail)");
        // F1 at source level (behaviour: deploy/tribe/tribe-update-runner.tests.ps1, run in CI and with pwsh):
        // the copy of the previous installation is deleted in one place, behind a health-checked status.
        const qsizetype drop = ps.indexOf(QLatin1String("function DropBackup("));
        const qsizetype dropEnd = ps.indexOf(QLatin1String("\n}\n"), drop);
        CHECK(drop > 0 && dropEnd > drop, "runner has DropBackup");
        const QString dropBody = ps.mid(drop, dropEnd - drop);
        CHECK(dropBody.contains(QLatin1String("if ($Status -ne 'rolled_back') {")),
              "DropBackup acts only after a restore that passed the health check; after 'ok' the service does, asked by the new app");
        CHECK(dropBody.contains(QLatin1String("RemoveIfThere @($Previous, $PreviousOld, $PreviousNew, $RestoreAttemptsFile)")),
              "DropBackup is where the copies go");
        const qsizetype backup = ps.indexOf(QLatin1String("function Backup {"));
        const qsizetype backupEnd = ps.indexOf(QLatin1String("\n}\n"), backup);
        CHECK(backup > 0 && backupEnd > backup, "runner has Backup");
        const QString backupBody = ps.mid(backup, backupEnd - backup);
        // F1 at source level: flushed, then the kept copy steps aside, then the new one takes the name.
        const qsizetype flush = backupBody.indexOf(QLatin1String("if (-not (Sync-Tree $PreviousNew))"));
        const qsizetype aside = backupBody.indexOf(QLatin1String("Move-Dir $Previous $PreviousOld"));
        const qsizetype takes = backupBody.indexOf(QLatin1String("Move-Dir $PreviousNew $Previous"));
        CHECK(flush > 0 && aside > flush && takes > aside, "Backup: flush to disk -> the kept copy steps aside -> the new copy takes the name");
        CHECK(backupBody.contains(QLatin1String("if (BackupUsable $Previous) {")) && !backupBody.contains(QLatin1String("Copy-Item -LiteralPath $PreviousNew")),
              "Backup: a usable kept copy is renamed, never overwritten or deleted");
        CHECK(ps.contains(QLatin1String("(Test-Path -LiteralPath (Join-Path $Copy 'complete'))")),
              "a copy counts only with its marker, written after the flush");
        const qsizetype health = ps.indexOf(QLatin1String("-not (InstallHealthy $installed)"));
        const qsizetype takesCopy = ps.indexOf(QLatin1String("$why = Backup"));
        CHECK(health > 0 && takesCopy > health, "the installation is proven healthy before a copy of it is taken");
        CHECK(ps.contains(QLatin1String("if (BackupUsable) { throw [System.Exception]::new('failed:")),
              "an unhealthy installation with a kept copy stays 'failed' (the kept copy keeps its restore)");
        CHECK(ps.contains(QLatin1String("RecoverBackup")), "a run cut in the middle of a backup is recovered at the next start");
        CHECK(!ps.contains(QLatin1String("function Cleanup")), "the unconditional Cleanup is gone");
        CHECK(!ps.contains(QLatin1String("Remove-Item -LiteralPath $script:InstallDir")),
              "the install folder is never emptied before the restore");
        // F5 at source level: the app is closed before the first refusal can be thrown.
        const qsizetype close = ps.indexOf(QLatin1String("CloseApp ([int]$stage.guiPid)"));
        const qsizetype firstRefusal = ps.indexOf(QLatin1String("throw [System.Exception]::new('"), ps.indexOf(QLatin1String("function Invoke-Locked")));
        CHECK(close > 0 && firstRefusal > close, "the app is closed before any check can refuse");
        CHECK(ps.count(QStringLiteral("'refused:%1 ").arg(QLatin1String(kLaterDetail))) == 2, "the runner's two 'not now' refusals carry the word the app knows");
        CHECK(ps.contains(QLatin1String("download.xml")) && ps.contains(QLatin1String("relaunch.xml")),
              "runner relaunches the app or, without a working app, opens the download page");
        CHECK(ps.contains(QLatin1String("$StageMaxAgeSecs = 3 * 60 ")) && kRunnerClaimMs < 3 * 60 * 1000 && kRunnerStartLimitSecs > 3 * 60,
              "the runner claims whatever the service still waits for, and nothing much older");
        for (const char *name : {kGoFile, kStartedFile, kInstallingFile, kRunnerLockFile})
            CHECK(ps.contains(QStringLiteral("Join-Path $StageDir '%1'").arg(QLatin1String(name))), "the runner and the service mean the same file");
        QFile c(QStringLiteral(TRIBE_COMPONENT_JS));
        CHECK(c.open(QIODevice::ReadOnly) && QString::fromUtf8(c.readAll()).contains(QLatin1String("TribeSilentUpdate")),
              "componentscript.js reads the silent installer value");
    }

    std::printf(g_fail ? "\n%d FAILED\n" : "\nall passed\n", g_fail);
    return g_fail ? 1 : 0;
}

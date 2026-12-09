// Unit check for avpn::WinUpdate (Windows silent self-update, release 148): link guard, hash text,
// versions, the offer in the signed config body, the service's trust decision (signature with a
// key generated here - never a real key), the app's eligibility, the runner result line and the
// Task Scheduler XML. Standalone (QtCore + libcrypto), no Windows, no network.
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

static QByteArray configBody(bool switchOn = true, const QString &version = QStringLiteral("5.1.118"),
                             const QString &url = QStringLiteral("https://tribevpn.com/dl/TribeVPN-5.1.118-148.exe"),
                             const QString &sha = kSha, const QStringList &blocked = {}, bool asLease = false)
{
    QJsonObject features{{QStringLiteral("windows_self_update"), switchOn}, {QStringLiteral("xray_client"), true}};
    QJsonObject urls{{QStringLiteral("store_windows"), QStringLiteral("https://tribevpn.com/dl/TribeVPN.exe")},
                     {QStringLiteral("windows_exe_url"), url},
                     {QStringLiteral("windows_exe_sha256"), sha}};
    QJsonObject rec{{QStringLiteral("windows"), version}, {QStringLiteral("macos"), QStringLiteral("5.1.200")}};
    QJsonArray bl;
    for (const QString &b : blocked)
        bl.append(b);
    QJsonObject root{{QStringLiteral("features"), features},
                     {QStringLiteral("urls"), urls},
                     {QStringLiteral("recommended_version"), rec},
                     {QStringLiteral("blocked_versions"), QJsonObject{{QStringLiteral("windows"), bl}}}};
    if (asLease)
        root.insert(QStringLiteral("type"), QStringLiteral("upstream_lease"));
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
        CHECK(QString::fromLatin1(avpn::kConfigProdPubKeyHex) != QString::fromLatin1(avpn::kConfigDevPubKeyHex),
              "dev and prod keys differ");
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
    CHECK(reconnectAfterUpdate("5.1.118", 1000, 1000 + 120, "5.1.118.148"), "reconnect after a fresh update to the target");
    CHECK(!reconnectAfterUpdate("5.1.118", 1000, 1000 + kReconnectFreshSecs + 1, "5.1.118.148"), "stale record dropped");
    CHECK(!reconnectAfterUpdate("5.1.118", 1000, 1000 + 120, "5.1.117.147"), "rolled back: no reconnect");
    CHECK(!reconnectAfterUpdate("5.1.118", 1000, 900, "5.1.118"), "future-dated record dropped");
    CHECK(!reconnectAfterUpdate(QString(), 1000, 1001, "5.1.118"), "empty record dropped");

    // --- runner result line ---
    {
        const RunResult ok = parseRunResult(QStringLiteral("ok 5.1.118 1765300000\n"));
        CHECK(ok.status == RunStatus::Ok && ok.version == QLatin1String("5.1.118") && ok.stagedAt == 1765300000, "ok line");
        const RunResult rb = parseRunResult(QStringLiteral("rolled_back 5.1.118 1765300000 installer exit 1"));
        CHECK(rb.status == RunStatus::RolledBack && rb.detail == QLatin1String("installer exit 1"), "rolled_back line with detail");
        CHECK(parseRunResult(QStringLiteral("failed 5.1.118 1765300000 restore")).status == RunStatus::Failed, "failed line");
        CHECK(parseRunResult(QStringLiteral("installing 5.1.118 1765300000")).status == RunStatus::Installing, "installing line");
        CHECK(parseRunResult(QStringLiteral("weird 5.1.118 1765300000")).status == RunStatus::None, "unknown status ignored");
        CHECK(parseRunResult(QStringLiteral("ok junk 1765300000")).status == RunStatus::None, "bad version ignored");
        CHECK(parseRunResult(QStringLiteral("ok 5.1.118")).status == RunStatus::None, "missing stamp ignored");
        CHECK(parseRunResult(QString()).status == RunStatus::None, "empty file ignored");
        CHECK(runResultNotice(rb, "5.1.117.147").contains(QLatin1String("5.1.117")), "rollback notice names the version kept");
        CHECK(runResultNotice(ok, "5.1.118.148").isEmpty(), "success has no notice");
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
    }
    CHECK(interactiveUserSid(QStringLiteral("S-1-5-21-3623811015-3361044348-30300820-1013")), "person SID accepted");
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
        QFile c(QStringLiteral(TRIBE_COMPONENT_JS));
        CHECK(c.open(QIODevice::ReadOnly) && QString::fromUtf8(c.readAll()).contains(QLatin1String("TribeSilentUpdate")),
              "componentscript.js reads the silent installer value");
    }

    std::printf(g_fail ? "\n%d FAILED\n" : "\nall passed\n", g_fail);
    return g_fail ? 1 : 0;
}

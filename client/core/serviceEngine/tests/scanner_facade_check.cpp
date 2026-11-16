// AVPN Scanner - coordinator checks (lane L6a): TribeScanner + ScanApiClient driven end to end on a fake
// clock, with a fake probe host that speaks real `tribe-scan-v1` JSON (ScanHostContract.h encoders and
// decoders: freeze ack, final totals, opening / closing access attempts, the shared byte gate), a fake HTTP
// layer playing the server (signed manifest with ETag and 304, scan token, signed probe-batch, release,
// outcomes) and a fake engine (the three tunnel actions, light checks, report checks). One QTcpServer case
// proves the production QNAM layer cuts an answer at its reservation.
// Build + run: tests/build_scanner_facade.sh (--mutate: the coordinator rule breaks, each must fail here).

#include "../ScanApiClient.h"
#include "../TribeScanner.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QTimeZone>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMultiMap>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkRequest>
#include <QPointer>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <QHostAddress>

#include <openssl/evp.h>

#include <cstdio>
#include <cstdlib>
#include <functional>

using namespace avpn;

static int g_checks = 0;
static int g_fail = 0;
static QString g_case;

#define CHECK(cond)                                                                                          \
    do {                                                                                                     \
        ++g_checks;                                                                                          \
        if (!(cond)) {                                                                                       \
            ++g_fail;                                                                                        \
            std::fprintf(stderr, "FAIL %s:%d [%s] %s\n", __FILE__, __LINE__, qPrintable(g_case), #cond);     \
        }                                                                                                    \
    } while (0)

#define CHECK_EQ(a, b)                                                                                       \
    do {                                                                                                     \
        ++g_checks;                                                                                          \
        const auto va = (a);                                                                                 \
        const auto vb = (b);                                                                                 \
        if (!(va == vb)) {                                                                                   \
            ++g_fail;                                                                                        \
            std::fprintf(stderr, "FAIL %s:%d [%s] %s == %s (%s vs %s)\n", __FILE__, __LINE__, qPrintable(g_case), \
                         #a, #b, qPrintable(QVariant::fromValue(va).toString()),                             \
                         qPrintable(QVariant::fromValue(vb).toString()));                                    \
        }                                                                                                    \
    } while (0)

static const qint64 kT0 = 1789000000000LL;
// What the fake live-tunnel probe really transfers: one TLS estimate + the warm and the data request as read
// (body + 400 bytes of headers each) - reported as is, never clamped (review F2).
static const qint64 kLiveSpent = 8192 + (1024 + 400) + (65536 + 400);

// --- markers that must never reach a log line -------------------------------------------------------------
static const char *kApiBase = "https://api.leakhost.example";
static const char *kTunnelBase = "https://tunnel.leakhost.example";
static const char *kDeviceToken = "DEVICE-TOKEN-SECRET";
static const char *kProviderHost = "provider-leak.example";
static const char *kProviderIp = "203.0.113.77";
static const char *kProviderConfig = "SECRET-PROVIDER-CONFIG";
static const QStringList kLeakMarkers = {QStringLiteral("leakhost.example"), QStringLiteral("provider-leak.example"),
                                         QStringLiteral("203.0.113.77"), QStringLiteral("198.51.100."),
                                         QStringLiteral("tsc1."), QStringLiteral("LEASEID"), QStringLiteral("DEVICE-TOKEN"),
                                         QStringLiteral("SECRET-PROVIDER-CONFIG"), QStringLiteral("OWN-CONFIG"),
                                         QStringLiteral("net-access"), QStringLiteral("net-exit"), QStringLiteral("10.8.0.5"),
                                         QStringLiteral("192.0.2."), QStringLiteral("2001:db8"), QStringLiteral("private_key"),
                                         QStringLiteral("AWGPRIVKEY")};

// --- test key (a public seed, never a real key) --------------------------------------------------------------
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

// --- the event loop of the fake world ------------------------------------------------------------------------
struct World;

struct FakeClock : IScanClock {
    qint64 t = kT0;
    qint64 nowMs() override { return t; }
};

struct FakeTimer : IScanTimer {
    FakeClock *clock = nullptr;
    qint64 due = -1;
    void arm(qint64 delayMs) override { due = clock->t + qMax<qint64>(0, delayMs); }
    void cancel() override { due = -1; }
};

struct MemStore : IScanStore {
    QHash<QString, QByteArray> m;
    QByteArray read(const QString &key) const override { return m.value(key); }
    bool write(const QString &key, const QByteArray &value) override
    {
        m.insert(key, value);
        return true;
    }
    void remove(const QString &key) override { m.remove(key); }
};

struct Events {
    FakeClock *clock = nullptr;
    QMultiMap<qint64, std::function<void()>> q;
    void at(qint64 delayMs, std::function<void()> f) { q.insert(clock->t + qMax<qint64>(0, delayMs), std::move(f)); }
};

// --- the fake engine ------------------------------------------------------------------------------------------
struct FakeEngine : IScanEngine {
    Events *ev = nullptr;
    ScanCurrent cur;
    ScanNetFacts net;
    QList<ScanOwnNode> own;
    int userConnects = 0;
    int cancels = 0;
    struct RowCall {
        QString id;
        QStringList order;
        qint64 ttl = 0;
        bool userOrigin = false;
        bool force = false;
    };
    QList<RowCall> rowCalls;
    int lights = 0;
    int reports = 0;
    QString lastReportId;
    QHash<QString, ScanAwgNodeInput> awg;
    QHash<QString, QStringList> knownIps;
    QString liveBase;
    bool queueFull = false;
    std::function<void(const QString &, quint64)> lightHook; // set by the world: answers the facts (with the ask id)

    ScanCurrent current() const override { return cur; }
    mutable std::function<void()> onNetworkRead; // tests: the coordinator read the network now
    ScanNetFacts network() const override
    {
        if (onNetworkRead)
            onNetworkRead();
        return net;
    }
    void fillManifestInput(ScanManifestInput &in) const override
    {
        in.ownNodes = own;
        in.ruSplitOn = true;
    }
    QString ownProbeConfig(const ScanCandidate &c) const override { return QStringLiteral("OWN-CONFIG-") + c.id; }
    QString liveProbeBase(const ScanCurrent &) const override { return liveBase; }
    bool awgProbeInput(const QString &nodeId, ScanAwgNodeInput &out) const override
    {
        if (!awg.contains(nodeId))
            return false;
        out = awg.value(nodeId);
        return true;
    }
    QStringList knownHostIps(const QString &host) const override { return knownIps.value(host); }
    bool appInFront() const override { return true; }
    bool reportQueueFull() const override { return queueFull; }
    QString uiLanguage() const override { return QStringLiteral("ru"); }
    void userConnectForScan() override { ++userConnects; }
    void cancelPendingConnect() override { ++cancels; }
    void connectRow(const QString &nodeId, const QStringList &order, qint64 ttl, bool userOrigin, bool force) override
    {
        rowCalls << RowCall{nodeId, order, ttl, userOrigin, force};
    }
    void startLightChecks(const QString &nodeId) override { startLightChecksFor(nodeId, 0); }
    void startLightChecksFor(const QString &nodeId, quint64 askId) override
    {
        ++lights;
        if (lightHook)
            lightHook(nodeId, askId);
    }
    void startReportCheck(const QString &id, const QJsonObject &, bool) override
    {
        ++reports;
        lastReportId = id;
    }
};

// --- the fake server (HTTP) -------------------------------------------------------------------------------------
struct Server {
    TestKey key{"tribe-scanner-facade-test-NOT-A-REAL-KEY"};
    TestKey wrong{"tribe-scanner-facade-wrong-key"};
    bool badManifestSig = false;
    bool badBatchSig = false;
    qint64 revision = 7;
    qint64 tokenRevision = 7;
    int tokenSerial = 0;
    QByteArray etag = "\"sm1.AAAAAAAAAAAAAAAAAAAAAA\"";
    QList<ScanManifestUpstream> unused;
    QJsonArray nodes;     // ScanManifestNode objects
    QJsonArray upstream;  // ScanManifestUpstream objects
    QHash<QString, QString> refuse; // profile id -> refusal code
    QJsonObject numbers;  // manifest numbers
    int manifestStatus = 0; // non-zero: /v1/scan/manifest answers this status (no body)
    int tokenStatus = 0;    // non-zero: /v1/scan/token answers this status
    int batchPad = 0;     // extra bytes in the probe-batch answer (to pass its reservation)
    int manifestLatency = 40;
    int latency = 40;
    int batchLatency = -1; // -1 = latency
    qint64 deviceBytesPerHour = 0;
    int leaseSerial = 0;
    QStringList releasedLeases;
    int outcomeItems = 0;
    QList<IScanHttp::Request> calls;

    QByteArray manifestBody(qint64 now)
    {
        const QString exp = QDateTime::fromMSecsSinceEpoch(now + 24LL * 3600 * 1000, QTimeZone::UTC).toString(Qt::ISODate);
        const QString texp = QDateTime::fromMSecsSinceEpoch(now + 600000, QTimeZone::UTC).toString(Qt::ISODate);
        const QJsonObject o{{"type", "scan_manifest"}, {"version", 1}, {"issued_at", exp}, {"expires_at", exp}, {"ttl_s", 86400},
                            {"network_key", "wifi"}, {"upstream_revision", double(revision)}, {"upstream_eligible", true},
                            {"direct_api_base", QString::fromLatin1(kApiBase)}, {"tunnel_api_base", QString::fromLatin1(kTunnelBase)},
                            {"scan_token", QJsonObject{{"token", QStringLiteral("tsc1.MANIFEST-TOKEN-%1").arg(++tokenSerial)},
                                                       {"expires_at", texp}, {"ttl_s", 600}, {"max_requests", 400},
                                                       {"max_bytes", 67108864}}},
                            {"device_budget", QJsonObject{{"requests_per_hour", 2000}, {"bytes_per_hour", double(deviceBytesPerHour)}}},
                            {"probe", QJsonObject{{"path", "/v1/probe"}, {"default_bytes", 65536}, {"max_bytes", 1048576},
                                                  {"scheme", "tribe-probe-v1"}}},
                            {"numbers", numbers}, {"nodes", nodes}, {"upstream", upstream}};
        return QJsonDocument(o).toJson(QJsonDocument::Compact);
    }

    IScanHttp::Response handle(const IScanHttp::Request &r, qint64 now)
    {
        calls << r;
        IScanHttp::Response out;
        const QUrl url(r.url);
        const QString path = url.path();
        const auto auth = [&r]() {
            for (const auto &h : r.headers)
                if (h.first == "Authorization")
                    return h.second;
            return QByteArray();
        };
        const auto hdr = [&r](const char *name) {
            for (const auto &h : r.headers)
                if (h.first == name)
                    return h.second;
            return QByteArray();
        };
        if (auth() != QByteArray("Bearer ") + kDeviceToken) {
            out.status = 401;
            return out;
        }
        if (path == QLatin1String("/v1/scan/manifest") && manifestStatus) {
            out.status = manifestStatus;
            out.body = R"({"error":"x"})";
            return out;
        }
        if (path == QLatin1String("/v1/scan/token") && tokenStatus) {
            out.status = tokenStatus;
            out.body = R"({"error":"x"})";
            return out;
        }
        if (path == QLatin1String("/v1/scan/manifest")) {
            if (!hdr("If-None-Match").isEmpty() && hdr("If-None-Match") == etag) {
                out.status = 304;
                out.headers.insert("etag", etag);
                return out;
            }
            out.status = 200;
            out.body = manifestBody(now);
            const QByteArray msg = QByteArray("tribe-scan-manifest-v1\n") + out.body;
            out.headers.insert("x-tribe-sig", badManifestSig ? wrong.sign(msg) : key.sign(msg));
            out.headers.insert("etag", etag);
            return out;
        }
        if (path == QLatin1String("/v1/scan/token")) {
            out.status = 200;
            out.body = QJsonDocument(QJsonObject{{"type", "scan_token"}, {"scan_token", QStringLiteral("tsc1.POST-TOKEN-%1").arg(++tokenSerial)},
                                                 {"expires_in_s", 600}, {"upstream_revision", double(tokenRevision)},
                                                 {"budgets", QJsonObject{{"max_requests", 400}, {"max_bytes", 67108864},
                                                                         {"requests_per_hour", 2000}, {"bytes_per_hour", 268435456}}}})
                           .toJson(QJsonDocument::Compact);
            return out;
        }
        if (path == QLatin1String("/v1/upstream/lease/probe-batch")) {
            const QJsonObject req = QJsonDocument::fromJson(r.body).object();
            const bool cfg = req.value("include_config").toBool();
            QJsonArray items;
            for (const QJsonValue &v : req.value("profile_ids").toArray()) {
                const QString pid = v.toString();
                if (refuse.contains(pid)) {
                    items << QJsonObject{{"profile_id", pid}, {"granted", false}, {"code", refuse.value(pid)}};
                    continue;
                }
                QJsonObject it{{"profile_id", pid}, {"granted", true},
                               {"lease_id", QStringLiteral("LEASEIDLEASEIDLEASEIDLEASEID%1").arg(++leaseSerial, 4, 10, QLatin1Char('0'))},
                               {"expires_in_s", 60}};
                if (cfg)
                    it.insert("config", QString::fromLatin1(kProviderConfig));
                items << it;
            }
            QJsonObject body{{"type", "upstream_probe_batch"}, {"upstream_revision", double(revision)}, {"items", items}};
            if (batchPad > 0)
                body.insert("pad", QString(batchPad, QLatin1Char('x')));
            out.status = 200;
            out.body = QJsonDocument(body).toJson(QJsonDocument::Compact);
            const QByteArray msg = QByteArray("tribe-upstream-lease-v1\n") + out.body;
            out.headers.insert("x-tribe-sig", badBatchSig ? wrong.sign(msg) : key.sign(msg));
            return out;
        }
        if (path == QLatin1String("/v1/upstream/lease/probe-batch/release")) {
            for (const QJsonValue &v : QJsonDocument::fromJson(r.body).object().value("lease_ids").toArray())
                releasedLeases << v.toString();
            out.status = 204;
            return out;
        }
        if (path == QLatin1String("/v1/telemetry/path-outcomes")) {
            outcomeItems += QJsonDocument::fromJson(r.body).object().value("items").toArray().size();
            out.status = 200;
            out.body = R"({"accepted":1,"duplicate":0,"ignored":0,"rejected":0})";
            return out;
        }
        out.status = 404;
        return out;
    }
};

struct FakeHttp : IScanHttp {
    Events *ev = nullptr;
    Server *server = nullptr;
    struct Sent {
        Request req;
        Response resp;
        QString nam; // objectName of the request's own network manager when it went out ("" = the app's)
    };
    QList<Sent> sent;
    qint64 totalBytes = 0;
    void send(const Request &r, DoneFn done) override
    {
        Response resp = server->handle(r, ev->clock->t);
        qint64 bytes = scanHttpRequestBytes(r) + 16 + resp.body.size();
        for (auto it = resp.headers.constBegin(); it != resp.headers.constEnd(); ++it)
            bytes += it.key().size() + it.value().size() + 4;
        if (r.maxBytes >= 0 && bytes > r.maxBytes) { // the production layer aborts there (checked below)
            resp.status = 0;
            resp.body.clear();
            resp.cut = true;
            bytes = r.maxBytes;
        }
        resp.bytes = bytes;
        sent << Sent{r, resp, r.nam ? r.nam->objectName() : QString()};
        totalBytes += bytes;
        const QString path = QUrl(r.url).path();
        const int lat = path == QLatin1String("/v1/scan/manifest") ? server->manifestLatency
                        : path == QLatin1String("/v1/upstream/lease/probe-batch") && server->batchLatency >= 0 ? server->batchLatency
                                                                                                                 : server->latency;
        ev->at(lat, [done, resp]() { done(resp); });
    }
    int count(const char *path) const
    {
        int n = 0;
        for (const Sent &s : sent)
            n += QUrl(s.req.url).path() == QLatin1String(path) ? 1 : 0;
        return n;
    }
    // A copy (the list grows while the world runs); req.url empty = none.
    Sent last(const char *path) const
    {
        for (int i = sent.size() - 1; i >= 0; --i)
            if (QUrl(sent.at(i).req.url).path() == QLatin1String(path))
                return sent.at(i);
        return Sent();
    }
};

// --- the fake probe host (real tribe-scan-v1 JSON) ---------------------------------------------------------------
struct Outcome {
    bool works = true;
    int rtt = 60;
    int durMs = 400;
};

struct FakeHost : IScanHost {
    Events *ev = nullptr;
    ScanHostCaps known;
    ScanHostCaps real;
    ScanHostAvailability avail = ScanHostAvailability::Available;
    bool genKnown = false;
    ScanNetSource gen{QStringLiteral("service"), 0x5e5e5e5e5e5e5e5eULL, 1};
    bool progressGen = true;
    enum class Freeze { Ack, NoAck };
    enum class Cancel { FinalInPoll, FinalInAck, NoFinal };
    Freeze freeze = Freeze::Ack;
    Cancel cancel = Cancel::FinalInPoll;
    QString accessOpen = QStringLiteral("answered"); // answered | network_error | none
    QString refuseStart;          // non-empty: scan_start answered {"error": refuseStart, "detail": refuseDetail}
    QString refuseDetail;
    QString reason = QStringLiteral("service_off"); // unavailableReason() while not Available
    QByteArray pollReplyOnce;     // non-empty: the next poll is answered with exactly this
    bool awgWithheld = false;     // the caps reply withholds AWG for this scan (desktop: live peer unknown)
    QList<QByteArray> startNotNow; // the next scan_start messages are answered with these (one each)
    QList<QByteArray> addNotNow;   // the same for scan_add
    QList<int> startLatency;       // per scan_start: the host takes it (and answers) after this many ms
    QList<int> startReplyLag;      // per scan_start: the host takes it AT ONCE, its answer comes this much later
    qint64 loseScansAt = -1;      // the host forgets every scan from this clock time on (unknown_scan)
    bool capsGen = false;         // the caps reply carries the host's element ("gen", as the iOS extension)
    int awgLivePeerUnknown = 0;   // 1: starts / adds WITH awg_mini are refused (live peer unknown); 2: every start
    QHash<QString, Outcome> outcomes;
    int latency = 5;
    int stopAlls = 0;
    QList<QJsonObject> requests; // decoded (raw JSON objects, for assertions)
    QStringList actions;
    // Scripted ORDER (review R1-R3): for a message this returns true for, the host takes it after `processAfter` ms and
    // its answer comes `replyAfter` ms later - empty when `lose` (the host's reply lost: IScanHost's "no answer").
    std::function<bool(const QJsonObject &req, int &processAfter, int &replyAfter, bool &lose)> script;
    bool replaceForgets = false;               // a new scan_start drops the running scan (the engine: unknown_scan after)
    QString replyingFor;                       // the scan id of the message whose answer is being delivered right now
    QSet<QString> taken;                       // every scan id the host ever started
    QHash<QString, QList<qint64>> finals;      // scan id -> every final total it reported (progress or cancel ack)
    QHash<QString, QList<qint64>> freezeBounds; // scan id -> spent + reserved of every freeze ack it gave
    QHash<QString, qint64> endSpent;           // scan id -> its bytes when it was dropped by a new start

    void deliver(const ReplyFn &reply, const QByteArray &answer, const QString &scan)
    {
        replyingFor = scan;
        reply(answer);
        replyingFor.clear();
    }
    // What the scan really spent so far (the engine's gate), for the "never below" checks.
    qint64 spentOf(const QString &scan) const
    {
        if (endSpent.contains(scan))
            return endSpent.value(scan);
        return scans.contains(scan) ? scans.value(scan).gate.spent() : 0;
    }

    struct Probe {
        ScanHostCandidate c;
        qint64 launchAt = -1;
        qint64 finishAt = -1;
        bool emitted = false;
    };
    struct Scan {
        QString id;
        QString token;
        qint64 startAt = 0;
        qint64 deadline = 0;
        int bytes = 65536;
        ScanHostByteGate gate;
        QList<Probe> probes;
        qint64 seq = 0;
        bool cancelled = false;
        bool ended = false;   // final reported
        bool deadlineHit = false;
        ScanAccessAttempt open;
        ScanAccessAttempt close;
        QList<ScanProbeFacts> items;
    };
    QHash<QString, Scan> scans;
    QString current;

    // The Android scan process (android-scan-process-plan.md §3.5): bound only while the coordinator wants it.
    bool onDemand = false;
    int bindMs = 40;
    ScanNetKind pinKind = ScanNetKind::Unknown;
    QList<bool> wantedCalls;
    QList<qint64> wantedAt;
    quint64 nextEpoch = 0x5c5c5c5c5c5c0001ULL;
    std::function<void(bool)> onWanted; // tests: the app's own monitor follows the wish (ScanAppNetwork start / stop)
    void setWanted(bool w) override
    {
        wantedCalls << w;
        wantedAt << ev->clock->t;
        if (onDemand && onWanted)
            onWanted(w);
        if (!onDemand)
            return;
        if (!w) { // unbound: the process exits; its element is gone
            ev->at(1, [this]() {
                if (wantedCalls.isEmpty() || wantedCalls.last())
                    return; // wanted again meanwhile: still bound
                avail = ScanHostAvailability::Unavailable;
                reason = QStringLiteral("connecting");
                genKnown = false;
                if (onAvailabilityChanged)
                    onAvailabilityChanged();
            });
            return;
        }
        if (avail != ScanHostAvailability::Available)
            reason = QStringLiteral("connecting"); // a bind under way (also a renewed one after a loss)
        ev->at(bindMs, [this]() { // bound: registered, pinned, its element known (a fresh epoch per process start)
            if (wantedCalls.isEmpty() || !wantedCalls.last() || avail == ScanHostAvailability::Available)
                return;
            avail = ScanHostAvailability::Available;
            gen = ScanNetSource{QStringLiteral("scan_service"), nextEpoch++, 1};
            genKnown = true;
            if (onAvailabilityChanged)
                onAvailabilityChanged();
        });
    }
    ScanNetKind pathKind() const override { return avail == ScanHostAvailability::Available ? pinKind : ScanNetKind::Unknown; }

    ScanHostCaps knownCaps() const override { return known; }
    ScanHostAvailability availability() const override { return avail; }
    QString unavailableReason() const override
    {
        return avail == ScanHostAvailability::Available ? QString()
               : avail == ScanHostAvailability::NeedsVpn ? QStringLiteral("no_vpn") : reason;
    }
    bool generation(ScanNetSource &out) const override
    {
        if (!genKnown)
            return false;
        out = gen;
        return true;
    }
    void stopAll() override { ++stopAlls; }

    void sendMessage(const QByteArray &request, ReplyFn reply) override
    {
        const QJsonObject o = QJsonDocument::fromJson(request).object();
        requests << o;
        actions << o.value("action").toString();
        const QString sid = o.value("scan_id").toString();
        if (avail == ScanHostAvailability::Unavailable) { // gone: no answer within the host's bound
            ev->at(2000, [this, reply, sid]() { deliver(reply, QByteArray(), sid); });
            return;
        }
        int proc = 0, after = 0;
        bool lose = false;
        if (script && script(o, proc, after, lose)) {
            ev->at(proc, [this, request, reply, after, lose, sid]() {
                const QByteArray answer = avail == ScanHostAvailability::Available ? handle(request) : QByteArray();
                ev->at(after, [this, reply, answer, lose, sid]() { deliver(reply, lose ? QByteArray() : answer, sid); });
            });
            return;
        }
        if (o.value("action").toString() == QLatin1String("scan_start")) {
            const int lat = startLatency.isEmpty() ? latency : startLatency.takeFirst();
            const int lag = startReplyLag.isEmpty() ? 0 : startReplyLag.takeFirst();
            if (lag > 0) {
                const QByteArray answer = handle(request); // taken now, answered later
                ev->at(lag, [this, reply, answer, sid]() { deliver(reply, answer, sid); });
                return;
            }
            if (lat != latency && avail == ScanHostAvailability::Available) {
                ev->at(lat, [this, request, reply, sid]() { deliver(reply, handle(request), sid); });
                return;
            }
        }
        if (avail == ScanHostAvailability::NeedsVpn) { // the extension is not running (the iOS host's answer)
            ev->at(latency, [this, reply, sid]() { deliver(reply, QByteArrayLiteral("{\"error\":\"no_vpn\"}"), sid); });
            return;
        }
        ev->at(latency, [this, request, reply, sid]() { deliver(reply, handle(request), sid); });
    }

    void launch(Scan &s, qint64 now)
    {
        for (Probe &p : s.probes) {
            if (p.launchAt >= 0 || s.cancelled || s.gate.frozen() || now > s.startAt + s.deadline)
                continue;
            if (!s.gate.admit(p.c.id, p.c.costBytes))
                continue;
            p.launchAt = now;
            const Outcome o = outcomes.value(p.c.id.section(QLatin1Char('#'), 0, 0), Outcome());
            p.finishAt = now + o.durMs;
        }
    }

    ScanProbeFacts itemOf(Scan &s, Probe &p, ScanProbeError err)
    {
        ScanProbeFacts f;
        f.id = p.c.id;
        f.stage = ScanStage::Data;
        f.seq = ++s.seq;
        const QString cid = p.c.id.section(QLatin1Char('#'), 0, 0);
        const Outcome o = outcomes.value(cid, Outcome());
        f.bytesRequested = s.bytes;
        f.startMs = p.launchAt - s.startAt;
        f.endMs = qMax(f.startMs, (err == ScanProbeError::None ? p.finishAt : ev->clock->t) - s.startAt);
        f.error = err;
        f.handshakeOk = p.c.kind == ScanProbeKind::AwgMini && err == ScanProbeError::None && o.works;
        if (err == ScanProbeError::None && o.works) {
            f.httpStatus = 200;
            f.ttfb1Ms = 150;
            f.rttMs = o.rtt;
            f.t64Ms = 120;
            f.durationMs = o.durMs;
            f.bytesReceived = s.bytes;
            f.shaOk = true;
            if (cid.startsWith(QLatin1String("up:"))) {
                f.egressClass = QStringLiteral("other");
                f.egressAsn = 65001;
                f.egressNetToken = QStringLiteral("net-exit-") + cid.mid(3, 4);
                f.dnsExercised = true;
            } else {
                f.egressClass = QStringLiteral("tribe-node");
                f.egressNode = scanHostPartOf(cid);
            }
        } else if (err == ScanProbeError::None) {
            f.httpStatus = 503;
            f.durationMs = o.durMs;
        }
        const qint64 used = qMin<qint64>(p.c.costBytes, err == ScanProbeError::None ? s.bytes + 1024 + 8192 : 4096);
        f.spentBytes = used;
        s.gate.finish(p.c.id, used);
        p.emitted = true;
        return f;
    }

    void advance(Scan &s, qint64 now)
    {
        launch(s, now);
        if (!s.cancelled && now >= s.startAt + s.deadline && !s.deadlineHit) {
            s.deadlineHit = true;
            for (Probe &p : s.probes)
                if (p.launchAt >= 0 && !p.emitted)
                    s.items << itemOf(s, p, ScanProbeError::Deadline);
        }
        for (Probe &p : s.probes)
            if (p.launchAt >= 0 && !p.emitted && p.finishAt <= now && !s.deadlineHit)
                s.items << itemOf(s, p, ScanProbeError::None);
    }

    ScanAccessAttempt attempt(const QString &mode, qint64 atMs)
    {
        ScanAccessAttempt a;
        if (mode == QLatin1String("none"))
            return a;
        a.attempted = true;
        a.httpAnswered = mode == QLatin1String("answered");
        if (a.httpAnswered) {
            a.facts.asn = 64500;
            a.facts.netToken = QStringLiteral("net-access");
        }
        a.atMs = atMs;
        a.hasGen = true;
        a.gen = gen;
        return a;
    }

    void closeScan(Scan &s, qint64 now)
    {
        for (Probe &p : s.probes)
            if (p.launchAt >= 0 && !p.emitted)
                s.items << itemOf(s, p, ScanProbeError::Cancelled);
        if (s.close.attempted == false) {
            s.close = attempt(accessOpen, now - s.startAt);
            s.gate.finish(QStringLiteral("netinfo_close"), 2048);
        }
    }

    QByteArray progressOf(Scan &s, qint64 since, bool final)
    {
        ScanHostProgress p;
        p.scanId = s.id;
        for (const ScanProbeFacts &f : s.items)
            if (f.seq > since)
                p.items << f;
        p.seq = s.seq;
        bool allDone = true;
        for (const Probe &pr : s.probes)
            allDone = allDone && pr.emitted;
        p.phase = s.items.isEmpty() ? QStringLiteral("reach") : QStringLiteral("data");
        p.bytesSpent = s.gate.spent();
        p.bytesReserved = s.gate.reserved();
        p.access = s.open;
        if (final) {
            p.done = true;
            p.finalTotals = true;
            p.phase = QStringLiteral("done");
            p.reason = s.deadlineHit ? QStringLiteral("deadline") : QStringLiteral("cancelled");
            p.accessClose = s.close;
            p.bytesReserved = 0;
            s.ended = true;
            finals[s.id] << p.bytesSpent;
        } else if (allDone && !s.probes.isEmpty()) {
            p.done = true;
            p.reason = QStringLiteral("complete");
        }
        if (progressGen) {
            p.hasGen = true;
            p.gen = gen;
        }
        return scanCompact(scanEncodeProgress(p));
    }

    QByteArray handle(const QByteArray &request)
    {
        const qint64 now = ev->clock->t;
        ScanHostRequest r;
        QString detail;
        const ScanHostError e = scanDecodeRequest(request, r, &detail);
        if (loseScansAt >= 0 && now >= loseScansAt) {
            scans.clear();
            current.clear();
        }
        if (e == ScanHostError::UnknownAction)
            return R"({"error":"unknown_action"})";
        if (e != ScanHostError::None)
            return R"({"error":"bad_request","detail":"decode"})";
        switch (r.action) {
        case ScanHostAction::Caps: {
            QStringList kinds;
            if (real.maxFullConcurrent > 0) kinds << QStringLiteral("xray_full");
            if (real.maxLegConcurrent > 0) kinds << QStringLiteral("xray_leg");
            if (real.maxAwgConcurrent > 0) kinds << QStringLiteral("awg_mini");
            QJsonObject cr = scanEncodeCapsReply(real, kinds);
            if (awgWithheld)
                cr.insert(QLatin1String(kScanCapsAwgWithheldField), QStringLiteral("awg_live_peer_unknown"));
            if (capsGen)
                cr.insert(QStringLiteral("gen"), scanNetSourceToJson(gen));
            return scanCompact(cr);
        }
        case ScanHostAction::Start: {
            if (!startNotNow.isEmpty())
                return startNotNow.takeFirst();
            bool hasAwg = false;
            for (const ScanHostCandidate &c : r.start.candidates)
                hasAwg = hasAwg || c.kind == ScanProbeKind::AwgMini;
            if ((awgLivePeerUnknown == 1 && hasAwg) || awgLivePeerUnknown == 2)
                return QByteArrayLiteral("{\"error\":\"internal\",\"detail\":\"awg_live_peer_unknown\"}");
            if (!refuseStart.isEmpty())
                return scanCompact(refuseDetail.isEmpty() ? QJsonObject{{"error", refuseStart}}
                                                          : QJsonObject{{"error", refuseStart}, {"detail", refuseDetail}});
            Scan s;
            s.id = r.start.scanId;
            s.token = r.start.token;
            s.startAt = now;
            s.deadline = r.start.deadlineMs;
            s.bytes = r.start.bytes;
            s.gate = ScanHostByteGate(r.start.maxBytes);
            if (accessOpen != QLatin1String("none") && s.gate.admit(QStringLiteral("netinfo_open"), r.start.limits.netinfoCostBytes)) {
                s.gate.finish(QStringLiteral("netinfo_open"), 2048);
                s.open = attempt(accessOpen, 0);
            }
            s.gate.admit(QStringLiteral("netinfo_close"), r.start.limits.netinfoCostBytes);
            for (const ScanHostCandidate &c : r.start.candidates)
                s.probes << Probe{c};
            if (!current.isEmpty() && scans.contains(current)) {
                if (replaceForgets) { // the engine: the running scan ends as cancelled and is no longer known
                    Scan &old = scans[current];
                    advance(old, now);
                    closeScan(old, now);
                    endSpent.insert(old.id, old.gate.spent());
                    scans.remove(current);
                } else {
                    scans[current].cancelled = true;
                }
            }
            taken.insert(s.id);
            current = s.id;
            scans.insert(s.id, s);
            launch(scans[s.id], now);
            return scanCompact(scanEncodeAck(s.id, r.start.candidates.size(), 30));
        }
        case ScanHostAction::Add: {
            if (!addNotNow.isEmpty())
                return addNotNow.takeFirst();
            if (!scans.contains(r.start.scanId))
                return scanCompact(QJsonObject{{"error", "unknown_scan"}, {"scan_id", r.start.scanId}});
            for (const ScanHostCandidate &c : r.candidates)
                if (awgLivePeerUnknown && c.kind == ScanProbeKind::AwgMini)
                    return QByteArrayLiteral("{\"error\":\"internal\",\"detail\":\"awg_live_peer_unknown\"}");
            Scan &s = scans[r.start.scanId];
            for (const ScanHostCandidate &c : r.candidates)
                s.probes << Probe{c};
            launch(s, now);
            return scanCompact(scanEncodeAck(s.id, r.candidates.size(), 30));
        }
        case ScanHostAction::Poll: {
            if (!pollReplyOnce.isEmpty()) {
                const QByteArray once = pollReplyOnce;
                pollReplyOnce.clear();
                return once;
            }
            if (!scans.contains(r.start.scanId))
                return scanCompact(QJsonObject{{"error", "unknown_scan"}, {"scan_id", r.start.scanId}});
            Scan &s = scans[r.start.scanId];
            advance(s, now);
            const bool final = (s.cancelled && cancel == Cancel::FinalInPoll) || s.deadlineHit || s.ended;
            if (final && !s.ended)
                closeScan(s, now);
            if (s.cancelled && cancel == Cancel::NoFinal && !s.deadlineHit)
                return progressOf(s, r.since, false);
            return progressOf(s, r.since, final);
        }
        case ScanHostAction::Freeze: {
            if (!scans.contains(r.start.scanId))
                return scanCompact(QJsonObject{{"error", "unknown_scan"}, {"scan_id", r.start.scanId}});
            if (freeze == Freeze::NoAck)
                return QByteArray();
            Scan &s = scans[r.start.scanId];
            advance(s, now);
            s.gate.freeze();
            freezeBounds[s.id] << s.gate.spent() + s.gate.reserved();
            return scanCompact(scanEncodeFreezeAck(s.id, s.gate.spent(), s.gate.reserved()));
        }
        case ScanHostAction::Cancel: {
            if (!scans.contains(r.start.scanId))
                return scanCompact(QJsonObject{{"error", "unknown_scan"}, {"scan_id", r.start.scanId}});
            Scan &s = scans[r.start.scanId];
            advance(s, now);
            s.cancelled = true;
            if (cancel == Cancel::FinalInAck) {
                closeScan(s, now);
                s.ended = true;
                finals[s.id] << s.gate.spent();
                return scanCompact(scanEncodeCancelAck(s.id, s.gate.spent(), 30));
            }
            return scanCompact(scanEncodeAck(s.id, 0, 30));
        }
        }
        return R"({"error":"internal"})";
    }
    int count(const char *action) const { return actions.count(QLatin1String(action)); }
    const QJsonObject *lastRequest(const char *action) const
    {
        for (int i = requests.size() - 1; i >= 0; --i)
            if (requests.at(i).value("action").toString() == QLatin1String(action))
                return &requests.at(i);
        return nullptr;
    }
};

// --- the world ---------------------------------------------------------------------------------------------------
static ScanHostCaps capsMac()
{
    ScanHostCaps c;
    c.maxFullConcurrent = 2;
    c.canVerifyComposite = true;
    c.maxLegConcurrent = 6;
    c.dnsPlan = true;
    c.maxAwgConcurrent = 0;
    c.needsVpn = false;
    c.platform = QStringLiteral("macos");
    return c;
}

static ScanHostCaps capsIos()
{
    ScanHostCaps c;
    c.maxFullConcurrent = 1;
    c.canVerifyComposite = false;
    c.maxLegConcurrent = 4;
    c.dnsPlan = true;
    c.maxAwgConcurrent = 0;
    c.needsVpn = true;
    c.platform = QStringLiteral("ios");
    return c;
}

static const QStringList kPids = {QStringLiteral("a1a1a1a1a1a1a1a1"), QStringLiteral("b2b2b2b2b2b2b2b2"), QStringLiteral("c3c3c3c3c3c3c3c3")};

struct FakeResolver : IScanResolver {
    Events *ev = nullptr;
    QHash<QString, QStringList> answers; // absent host = never answers
    int delayMs = 100;
    QStringList asked;
    void lookup(const QString &host, std::function<void(const QStringList &)> done) override
    {
        asked << host;
        if (!answers.contains(host))
            return;
        const QStringList ips = answers.value(host);
        ev->at(delayMs, [done, ips]() { done(ips); });
    }
};

struct World {
    FakeClock clock;
    FakeResolver resolver;
    QMap<QString, bool> flags;
    FakeTimer timer;
    MemStore store;
    Events ev;
    FakeEngine engine;
    Server server;
    FakeHttp http;
    FakeHost host;
    std::unique_ptr<TribeScanner> s;
    QStringList logs;
    QList<UpstreamLeaseClient::ProbeRequest> liveProbes;
    QStringList liveNams; // objectName of each live probe request's network manager ("" = the app's)
    bool liveWorks = true;
    bool liveBadDigest = false; // the body arrives in full but is not the one the nonce defines
    QList<QPair<int, bool>> liveScript; // per runner call (warm, data, ...): {delay ms, bad digest}; empty = 120 ms, liveBadDigest
    int lightAnswers = -1;              // -1 = every light check is answered; n = only the first n
    int lightDelayMs = 300;
    QList<QPair<QString, qint64>> charges; // the coordinator's own host charges (onHostCharge): host scan id, bytes
    int crossEvents = 0;                // machine events a host answer caused for ANOTHER scan than its own (must stay 0)
    QStringList hostEvents;             // "event scan" of every machine event caused by a host answer / held message

    explicit World(const ScanHostCaps &caps = capsMac(), ScanNetKind kind = ScanNetKind::Wifi, int ownNodes = 8)
    {
        timer.clock = &clock;
        ev.clock = &clock;
        resolver.ev = &ev;
        // the engine knows the probe base's address (the resolved active API base): no resolution wait
        engine.knownIps.insert(QStringLiteral("tunnel.leakhost.example"), {QStringLiteral("192.0.2.10")});
        engine.ev = &ev;
        http.ev = &ev;
        http.server = &server;
        host.ev = &ev;
        host.known = caps;
        host.real = caps;
        engine.net.kind = kind;
        engine.net.reportingKey = kind == ScanNetKind::Cellular ? QStringLiteral("cell:250-02:4g") : QStringLiteral("wifi");
        engine.net.appSources = {ScanNetSource{QStringLiteral("app"), 0xa1a1a1a1a1a1a1a1ULL, 1}};
        for (int i = 0; i < ownNodes; ++i) {
            const QString id = QStringLiteral("%1:xray").arg(4 + i);
            ScanOwnNode n;
            n.nodeId = id;
            n.label = QStringLiteral("Node %1").arg(4 + i);
            n.countryCode = i % 2 ? QStringLiteral("NL") : QStringLiteral("DE");
            n.transport = ScanTransport::Xray;
            n.entryIp = QStringLiteral("198.51.100.%1").arg(10 + i);
            n.transportVersion = QStringLiteral("v-%1").arg(4 + i); // the node pool's version (the row chip)
            n.entryPort = 443;
            engine.own << n;
            server.nodes << QJsonObject{{"node_id", id}, {"tier", 0}, {"rank", i}, {"crowd_works", false}};
            host.outcomes.insert(id, Outcome{true, 50 + 10 * i, 350 + 40 * i});
        }
        for (int i = 0; i < kPids.size(); ++i) {
            const QString pid = kPids.at(i);
            const QString addr = i == 0 ? QString::fromLatin1(kProviderIp) : QString::fromLatin1(kProviderHost);
            const QJsonObject leg{{"tag", "proxy"}, {"protocol", "vless"},
                                  {"outbound", QJsonObject{{"protocol", "vless"}, {"settings", QJsonObject{{"vnext", QJsonArray{QJsonObject{{"address", addr}, {"port", 443}}}}}}}},
                                  {"dialer", QJsonValue::Null}, {"standalone", true}};
            const QJsonObject route{{"route", "leg"}, {"leg", "proxy"}};
            const QJsonObject projection{{"version", 1}, {"legs", QJsonArray{leg}},
                                         {"catch_all", QJsonObject{{"tcp", route}, {"udp", route}}},
                                         {"dns", QJsonArray{QJsonObject{{"address", "1.1.1.1"}, {"tag", QJsonValue::Null}, {"transport", "udp"}, {"route", "leg"}, {"leg", "proxy"}}}}};
            server.upstream << QJsonObject{{"profile_id", pid}, {"label", QStringLiteral("Provider %1").arg(i + 1)}, {"ordinal", 1},
                                           {"label_custom", false}, {"country_code", "FI"}, {"tier", 1}, {"rank", i}, {"crowd_works", false},
                                           {"priority", 0}, {"probe_class", "single"}, {"config_sha256", QString(64, QLatin1Char('a'))},
                                           {"protocols", QJsonArray{"proto:vless"}}, {"trimmed", false}, {"legs_total", 1},
                                           {"projection", projection}};
            host.outcomes.insert(QStringLiteral("up:") + pid, Outcome{true, 70 + 10 * i, 500});
        }
        engine.lightHook = [this](const QString &, quint64 askId) {
            if (lightAnswers == 0)
                return;
            if (lightAnswers > 0)
                --lightAnswers;
            ev.at(lightDelayMs, [this, askId]() {
                ScanLightFact sv;
                sv.kind = ScanFactKind::Services;
                sv.state = ScanFactState::Done;
                sv.chips = {2, 2, 2, 2};
                s->lightFactFor(askId, sv);
                ScanLightFact st;
                st.kind = ScanFactKind::Sites;
                st.state = ScanFactState::Done;
                st.ok = true;
                s->lightFactFor(askId, st);
            });
        };
    }

    void start()
    {
        QMap<QString, bool> f = flags;
        f.insert(QStringLiteral("scanner"), true);
        TuningStore::set({}, f);
        TribeScanner::Deps d;
        d.resolver = &resolver;
        d.engine = &engine;
        d.host = &host;
        d.http = &http;
        d.store = &store;
        d.clock = &clock;
        d.timer = &timer;
        s = std::make_unique<TribeScanner>(d);
        s->log = [this](const QString &l) { logs << l; };
        s->onHostCharge = [this](const QString &id, qint64 bytes) { charges << qMakePair(id, bytes); };
        s->onHostEvent = [this](const char *event, const QString &scan) {
            hostEvents << QString::fromLatin1(event) + QLatin1Char(' ') + scan;
            if (!host.replyingFor.isEmpty() && scan != host.replyingFor) {
                ++crossEvents; // (a): an answer of one scan moved another scan's state
                std::fprintf(stderr, "CROSS %s: answer of %s acted on %s\n", event, qPrintable(host.replyingFor), qPrintable(scan));
            }
        };
        s->api()->log = [this](const QString &l) { logs << QStringLiteral("api ") + l; };
        s->configureApi(nullptr, []() { return QString::fromLatin1(kApiBase); }, [this]() { return server.key.pubHex(); },
                        []() { return QString::fromLatin1(kDeviceToken); });
        s->api()->setProbeRunner([this](const UpstreamLeaseClient::ProbeRequest &r, std::function<void(const UpstreamProbeFacts &)> done) {
            liveProbes << r;
            liveNams << (r.nam ? r.nam->objectName() : QString());
            int delay = 120;
            bool bad = liveBadDigest;
            if (!liveScript.isEmpty()) {
                delay = liveScript.first().first;
                bad = liveScript.first().second;
                liveScript.removeFirst();
            }
            UpstreamProbeFacts f;
            f.bytesRequested = r.bytes;
            f.nonce = r.nonce;
            f.httpStatus = liveWorks ? 200 : 502;
            f.bytesReceived = liveWorks ? r.bytes : 0;
            f.bodySha256Hex = liveWorks ? tribeProbeExpectedSha256Hex(bad ? QByteArray("other-nonce") : r.nonce, r.bytes) : QByteArray();
            f.wireBytes = f.bytesReceived + 400;
            f.ttfbMs = 90;
            f.elapsedMs = 160;
            f.maxStallMs = 0;
            f.egressClass = QStringLiteral("tribe-node");
            f.egressNode = scanHostPartOf(engine.cur.nodeId);
            f.egressAsnHeader = QStringLiteral("unknown");
            ev.at(delay, [done, f]() { done(f); });
        });
    }

    void liveOn(const QString &nodeId, bool working = true)
    {
        engine.cur = ScanCurrent();
        engine.cur.nodeId = nodeId;
        engine.cur.live = true;
        engine.cur.dataFlowing = working;
        engine.cur.connecting = !working;
        engine.cur.liveRttMs = 45;
        engine.cur.origin = nodeId.startsWith(QLatin1String("up:")) ? ScanOrigin::Upstream : ScanOrigin::Own;
        engine.cur.label = QStringLiteral("Live");
        engine.cur.countryCode = QStringLiteral("DE");
        engine.cur.transport = ScanTransport::Xray;
        engine.cur.transportVersion = QStringLiteral("v-live");
    }

    // Advance the fake clock to `until`, delivering every reply and firing the one timer when it is due.
    void runUntil(qint64 until)
    {
        for (int guard = 0; guard < 200000; ++guard) {
            QCoreApplication::processEvents();
            qint64 next = -1;
            if (!ev.q.isEmpty())
                next = ev.q.firstKey();
            if (timer.due >= 0 && (next < 0 || timer.due < next))
                next = timer.due;
            if (next < 0 || next > until) {
                clock.t = qMax(clock.t, until);
                QCoreApplication::processEvents();
                return;
            }
            clock.t = qMax(clock.t, next);
            if (!ev.q.isEmpty() && ev.q.firstKey() <= clock.t) {
                auto f = ev.q.first();
                ev.q.erase(ev.q.begin());
                f();
                continue;
            }
            if (timer.due >= 0 && timer.due <= clock.t) {
                timer.due = -1;
                s->timerFired();
            }
        }
        CHECK(!"event loop runaway");
        // An unbounded wait (a timer re-armed for ever) is a broken rule: the remaining worlds would each spin to the
        // guard too - stop here with the failure.
        std::fprintf(stderr, "scanner_facade_check: event loop runaway in [%s], stopping\n", qPrintable(g_case));
        std::exit(1);
    }
    void run(qint64 ms) { runUntil(clock.t + ms); }

    QString phase() const { return s->view().value(QStringLiteral("phase")).toString(); }
    QVariantList rows() const { return s->view().value(QStringLiteral("rows")).toList(); }
    QVariantMap row(const QString &id) const
    {
        for (const QVariant &v : rows())
            if (v.toMap().value("id").toString() == id)
                return v.toMap();
        return QVariantMap();
    }
    bool rowFlag(const QString &id, const char *flag) const { return row(id).value("flags").toStringList().contains(QLatin1String(flag)); }
    qint64 ledgerLast() const
    {
        const auto &e = s->machine().ledger().entries();
        return e.isEmpty() ? 0 : e.last().bytes;
    }
    int ledgerCount() const { return s->machine().ledger().entries().size(); }
    int ledgerEntriesOf(qint64 bytes) const
    {
        int n = 0;
        for (const ScanLedgerEntry &e : s->machine().ledger().entries())
            n += e.bytes == bytes ? 1 : 0;
        return n;
    }
    qint64 ledgerSum(int cellular = -1) const // -1 = all; 0 / 1 = only Wi-Fi / cellular entries
    {
        qint64 n = 0;
        for (const ScanLedgerEntry &e : s->machine().ledger().entries())
            if (cellular < 0 || e.cellular == (cellular == 1))
                n += e.bytes;
        return n;
    }
    // The coordinator's own charges of one host scan (settleRecord), in order.
    QList<qint64> chargesOf(const QString &scan) const
    {
        QList<qint64> out;
        for (const auto &c : charges)
            if (c.first == scan)
                out << c.second;
        return out;
    }
    qint64 grantOf(const QString &scan) const
    {
        for (int i = host.requests.size() - 1; i >= 0; --i)
            if (host.requests.at(i).value("action").toString() == QLatin1String("scan_start")
                && host.requests.at(i).value("scan_id").toString() == scan)
                return qint64(host.requests.at(i).value("max_bytes").toDouble(-1));
        return -1;
    }
    int sentFor(const char *action, const QString &scan) const
    {
        int n = 0;
        for (const QJsonObject &r : host.requests)
            n += r.value("action").toString() == QLatin1String(action) && r.value("scan_id").toString() == scan ? 1 : 0;
        return n;
    }
    bool logsClean() const
    {
        for (const QString &l : logs)
            for (const QString &m : kLeakMarkers)
                if (l.contains(m)) {
                    std::fprintf(stderr, "LEAK in log line: marker %s\n", qPrintable(m));
                    return false;
                }
        return true;
    }
};

// --- cases -------------------------------------------------------------------------------------------------------

// A full scan end to end: manifest (signed 200, stored with its ETag), caps, the host scan, the seats, the
// live-tunnel proof, the light checks, the stop (freeze, cancel, final), outcomes, cache, ledger.
static void caseFullScan()
{
    g_case = QStringLiteral("full_scan");
    World w;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    CHECK_EQ(w.phase(), QStringLiteral("preparing"));
    w.run(20000);
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    CHECK_EQ(w.http.count("/v1/scan/manifest"), 1);
    CHECK(w.host.count("scan_caps") >= 1);
    CHECK_EQ(w.host.count("scan_start"), 1);
    const QJsonObject *st = w.host.lastRequest("scan_start");
    CHECK(st && st->value("probe").toObject().value("token").toString().startsWith(QLatin1String("tsc1.MANIFEST-TOKEN")));
    CHECK(st && st->value("probe").toObject().value("base").toString() == QLatin1String(kTunnelBase));
    // own candidates carry the engine's config, a provider leg its projection's outbound
    bool ownCfg = false;
    if (st)
        for (const QJsonValue &v : st->value("candidates").toArray())
            ownCfg = ownCfg || v.toObject().value("config").toString().startsWith(QLatin1String("OWN-CONFIG-"));
    CHECK(ownCfg);
    const QJsonObject *add = w.host.lastRequest("scan_add");
    CHECK(add != nullptr);
    if (add) {
        bool legCfg = false;
        for (const QJsonValue &v : add->value("candidates").toArray())
            legCfg = legCfg || v.toObject().value("config").toString().contains(QLatin1String("\"outbound\""));
        CHECK(legCfg);
    }
    CHECK_EQ(w.http.count("/v1/upstream/lease/probe-batch"), 1);
    // stop protocol: freeze first, then the cancel, then the final through a poll
    const int fi = w.host.actions.indexOf(QStringLiteral("scan_freeze"));
    const int ci = w.host.actions.indexOf(QStringLiteral("scan_cancel"));
    CHECK(fi >= 0 && ci > fi);
    CHECK(!w.s->machine().draining());
    CHECK_EQ(w.s->pollsActive(), 0);
    // rows: own rows works, the live row proven by the tunnel probe, providers verified with this scan's access
    CHECK(w.s->view().value("verified").toInt() >= 10);
    CHECK_EQ(w.row(QStringLiteral("4:xray")).value("state").toString(), QStringLiteral("connected"));
    CHECK(w.rowFlag(QStringLiteral("4:xray"), "current"));
    CHECK(!w.rowFlag(QStringLiteral("4:xray"), "live_unverified")); // proven by the live-tunnel probe
    CHECK_EQ(w.liveProbes.size(), 2); // warm + data on one connection
    CHECK(w.liveProbes.size() == 2 && w.liveProbes.at(0).scanToken == st->value("probe").toObject().value("token").toString());
    // seats released with their lease ids, outcomes sent, cache + ledger persisted, light checks ran
    CHECK(!w.server.releasedLeases.isEmpty());
    CHECK(w.server.outcomeItems > 0);
    CHECK(w.store.m.contains(QLatin1String(kScanBudgetStoreKey)));
    CHECK(w.store.m.contains(scanCacheStoreKey(QStringLiteral("wifi"), w.s->lastNetwork().fingerprint)));
    CHECK_EQ(w.engine.lights, 1);
    CHECK_EQ(w.engine.userConnects, 0);
    CHECK_EQ(w.engine.cancels, 0);
    CHECK(w.engine.rowCalls.isEmpty());
    // the one allowance: the ledger entry = every app request's real bytes + the host's final total
    qint64 hostFinal = 0;
    for (const FakeHost::Scan &sc : w.host.scans)
        hostFinal += sc.gate.spent();
    const qint64 lightWorst = w.s->machine().tunables().costLightBytes;
    const qint64 live = kLiveSpent;
    CHECK_EQ(w.ledgerLast(), w.http.totalBytes + hostFinal + lightWorst + live);
    CHECK(w.logsClean());
}

// The live row is proven only by the digest the device computes itself: a full body with another digest
// leaves it «Подключено», unproven, not counted.
static void caseLiveDigest()
{
    g_case = QStringLiteral("live_bad_digest");
    World w;
    w.liveBadDigest = true;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(20000);
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    CHECK_EQ(w.liveProbes.size(), 2);
    CHECK(w.rowFlag(QStringLiteral("4:xray"), "live_unverified"));
}

// 304: the stored copy is revalidated with its exact ETag; the scan uses the token of POST /v1/scan/token.
// A token grant with a newer revision refetches without If-None-Match.
static void caseManifest304()
{
    g_case = QStringLiteral("manifest_304");
    World w;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(20000);
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    w.s->close();
    w.run(31000);
    w.s->open();
    w.run(20000);
    CHECK_EQ(w.http.count("/v1/scan/manifest"), 2);
    const FakeHttp::Sent m = w.http.last("/v1/scan/manifest");
    QByteArray inm;
    for (const auto &h : m.req.headers)
        if (h.first == "If-None-Match")
            inm = h.second;
    CHECK_EQ(inm, w.server.etag);
    CHECK_EQ(m.resp.status, 304);
    CHECK_EQ(w.http.count("/v1/scan/token"), 1);
    const QJsonObject *st = w.host.lastRequest("scan_start");
    CHECK(st && st->value("probe").toObject().value("token").toString().startsWith(QLatin1String("tsc1.POST-TOKEN")));
    CHECK_EQ(w.host.count("scan_start"), 2);
    // the manifest request id got the real bytes of the 304 + the token (ledger = every real byte)
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    // a newer revision in the token grant: the stored copy is dropped, the manifest refetched unconditionally
    w.server.tokenRevision = 9;
    w.server.revision = 9;
    w.s->close();
    w.run(31000);
    w.s->open();
    w.run(20000);
    CHECK_EQ(w.http.count("/v1/scan/manifest"), 4);
    const FakeHttp::Sent m2 = w.http.last("/v1/scan/manifest");
    bool cond = false;
    for (const auto &h : m2.req.headers)
        cond = cond || h.first == "If-None-Match";
    CHECK(!cond && m2.resp.status == 200);
    CHECK(w.logsClean());
}

// A manifest whose signature fails is never used or stored: NoScan "manifest_invalid", no host scan.
static void caseManifestSignature()
{
    g_case = QStringLiteral("manifest_signature");
    World w;
    w.server.badManifestSig = true;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(5000);
    CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
    CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("manifest_invalid"));
    CHECK_EQ(w.host.count("scan_start"), 0);
    CHECK(!w.store.m.contains(scanManifestStoreKey(QStringLiteral("wifi"))));
    CHECK(w.logsClean());
}

// probe-batch: one granted, one no_seat («Не проверено»), one disabled (dropped); only the grant is probed
// and released; a batch with a bad signature grants nothing.
static void caseBatchPartial()
{
    g_case = QStringLiteral("batch_partial");
    World w(capsMac(), ScanNetKind::Wifi, 6);
    w.server.refuse.insert(kPids.at(1), QStringLiteral("no_seat"));
    w.server.refuse.insert(kPids.at(2), QStringLiteral("disabled"));
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(20000);
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    const QString up0 = QStringLiteral("up:") + kPids.at(0);
    const QString up1 = QStringLiteral("up:") + kPids.at(1);
    const QString up2 = QStringLiteral("up:") + kPids.at(2);
    CHECK_EQ(w.row(up0).value("state").toString(), QStringLiteral("works"));
    CHECK(w.rowFlag(up1, "unverified"));
    CHECK(w.row(up2).isEmpty());
    CHECK_EQ(w.server.releasedLeases.size(), 1);
    CHECK(w.server.releasedLeases.size() == 1 && w.server.releasedLeases.first().startsWith(QLatin1String("LEASEID")));
    bool addedOther = false;
    for (const QJsonObject &r : w.host.requests)
        if (r.value("action").toString() == QLatin1String("scan_add"))
            for (const QJsonValue &v : r.value("candidates").toArray())
                addedOther = addedOther || v.toObject().value("id").toString() != up0;
    CHECK(!addedOther);

    g_case = QStringLiteral("batch_bad_signature");
    World b(capsMac(), ScanNetKind::Wifi, 6);
    b.server.badBatchSig = true;
    b.liveOn(QStringLiteral("4:xray"));
    b.start();
    b.s->open();
    b.run(20000);
    CHECK_EQ(b.host.count("scan_add"), 0);
    CHECK(b.rowFlag(up0, "unverified"));
    CHECK(b.server.releasedLeases.isEmpty());
}

// Cellular: the app slice is reserved first; the host's grant = the allowance minus the app slice; every app
// request carries its reservation as its cut, and an answer past it is cut (a transport failure).
static void caseCellularBudget()
{
    g_case = QStringLiteral("cellular_budget");
    World w(capsMac(), ScanNetKind::Cellular, 6);
    w.liveOn(QStringLiteral("4:xray"));
    w.server.batchPad = 20000; // the probe-batch answer passes its 12 KiB reservation
    w.start();
    w.s->open();
    w.run(150);
    const ScanTunables t = w.s->machine().tunables();
    const FakeHttp::Sent m = w.http.last("/v1/scan/manifest");
    CHECK_EQ(m.req.maxBytes, qint64(t.costManifestBytes) + t.costApiBytes);
    w.run(20000);
    const QJsonObject *st = w.host.lastRequest("scan_start");
    CHECK(st != nullptr);
    const qint64 grant = st ? qint64(st->value("max_bytes").toDouble(-1)) : -1;
    const qint64 a = t.budgetScanBytes; // a fresh hour: A = scan_budget_scan_bytes
    const qint64 slice = m.resp.bytes + t.costTunnelProbeBytes + t.costLightBytes + t.costOutcomesBytes
                         + t.costBatchBytes + t.costApiBytes;
    CHECK_EQ(grant, a - slice);

    const FakeHttp::Sent b = w.http.last("/v1/upstream/lease/probe-batch");
    CHECK_EQ(b.req.maxBytes, qint64(t.costBatchBytes));
    CHECK(b.resp.cut && b.resp.bytes == t.costBatchBytes);
    // the cut batch = a transport failure: providers «Не проверено», never probed
    CHECK(w.rowFlag(QStringLiteral("up:") + kPids.at(0), "unverified"));
    CHECK_EQ(w.host.count("scan_add"), 0);
    const FakeHttp::Sent o = w.http.last("/v1/telemetry/path-outcomes");
    CHECK_EQ(o.req.maxBytes, qint64(t.costOutcomesBytes));
    // the ledger never passes the allowance and equals the real bytes
    CHECK(w.ledgerLast() <= a);
    qint64 hostFinal = 0;
    for (const FakeHost::Scan &sc : w.host.scans)
        hostFinal += sc.gate.spent();
    qint64 live = kLiveSpent;
    CHECK_EQ(w.ledgerLast(), w.http.totalBytes + hostFinal + t.costLightBytes + live);
    CHECK(w.logsClean());
}

// Stop -> freeze -> drain: the three charges of the host share (final total; ack spent + reserved; the whole
// grant), plus the final total carried by the cancel ack.
static qint64 drainCase(FakeHost::Freeze fz, FakeHost::Cancel cn, qint64 *grantOut, qint64 *ackOut, qint64 *finalOut,
                        qint64 *appOut, bool *pollsDuringDrain)
{
    World w(capsMac(), ScanNetKind::Cellular, 8);
    w.server.latency = 2; // every app answer is in before the host settles (else it is charged at its worst case)
    w.host.freeze = fz;
    w.host.cancel = cn;
    for (int i = 0; i < 8; ++i)
        w.host.outcomes[QStringLiteral("%1:xray").arg(4 + i)].durMs = 2500 + 100 * i; // still in flight at the stop
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(1500);
    CHECK(w.phase() == QStringLiteral("reach") || w.phase() == QStringLiteral("data"));
    const int pollsBefore = w.host.count("scan_poll");
    w.s->stop(); // «Остановить»: the scan stops, the screen closes, the VPN stays as it is
    const qint64 ackSnapshotAt = w.clock.t;
    Q_UNUSED(ackSnapshotAt);
    w.run(800);
    *pollsDuringDrain = w.host.count("scan_poll") > pollsBefore;
    w.run(15000);
    CHECK(!w.s->machine().draining());
    const QJsonObject *st = w.host.lastRequest("scan_start");
    *grantOut = st ? qint64(st->value("max_bytes").toDouble(-1)) : -1;
    qint64 ack = 0, fin = 0;
    for (const FakeHost::Scan &sc : w.host.scans)
        fin += sc.gate.spent();
    *ackOut = ack;
    *finalOut = fin;
    const ScanTunables t = w.s->machine().tunables();
    qint64 live = kLiveSpent;
    *appOut = w.http.totalBytes + t.costLightBytes + live;
    CHECK_EQ(w.engine.cancels, 0);
    CHECK_EQ(w.engine.userConnects, 0);
    return w.ledgerLast();
}

static void caseDrain()
{
    qint64 grant = 0, ack = 0, fin = 0, app = 0;
    bool polls = false;
    g_case = QStringLiteral("drain_final_in_poll");
    qint64 ledger = drainCase(FakeHost::Freeze::Ack, FakeHost::Cancel::FinalInPoll, &grant, &ack, &fin, &app, &polls);
    CHECK(polls); // the coordinator keeps polling while the machine drains
    CHECK_EQ(ledger, app + fin);
    CHECK(fin < grant);

    g_case = QStringLiteral("drain_final_in_ack");
    ledger = drainCase(FakeHost::Freeze::Ack, FakeHost::Cancel::FinalInAck, &grant, &ack, &fin, &app, &polls);
    CHECK_EQ(ledger, app + fin);

    g_case = QStringLiteral("drain_ack_no_final");
    {
        World w(capsMac(), ScanNetKind::Cellular, 8);
        w.server.latency = 2;
        w.host.cancel = FakeHost::Cancel::NoFinal;
        for (int i = 0; i < 8; ++i)
            w.host.outcomes[QStringLiteral("%1:xray").arg(4 + i)].durMs = 2500 + 100 * i;
        w.liveOn(QStringLiteral("4:xray"));
        w.start();
        w.s->open();
        w.run(1500);
        // the freeze ack's numbers, as the host computes them at that moment
        w.s->stop();
        w.run(6); // the freeze is answered (latency 5)
        qint64 spent = 0, reserved = 0;
        for (const FakeHost::Scan &sc : w.host.scans) {
            spent = sc.gate.spent();
            reserved = sc.gate.reserved();
        }
        w.run(15000);
        const ScanTunables t = w.s->machine().tunables();
        qint64 live = kLiveSpent;
        CHECK(!w.s->machine().draining());
        CHECK_EQ(w.ledgerLast(), w.http.totalBytes + t.costLightBytes + live + spent + reserved);
    }

    g_case = QStringLiteral("drain_no_ack");
    ledger = drainCase(FakeHost::Freeze::NoAck, FakeHost::Cancel::FinalInPoll, &grant, &ack, &fin, &app, &polls);
    CHECK_EQ(ledger, app + grant);
}

// Network change mid-scan (the app's path monitor counts a change): the scan is cancelled and restarted on the
// new tuple; a host element that CHANGES is a network change too; a host element first seen inside a scan is
// folded in at the next open.
static void caseNetworkChange()
{
    g_case = QStringLiteral("network_change_app");
    World w;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(1200);
    CHECK(w.phase() == QStringLiteral("reach") || w.phase() == QStringLiteral("data"));
    const QString first = w.s->machine().scanId();
    const QString gen0 = w.s->lastNetwork().generation();
    w.engine.net.appSources[0].counter = 2;
    w.s->networkChanged();
    CHECK(w.s->lastNetwork().generation() != gen0);
    w.run(20000);
    CHECK_EQ(w.host.count("scan_start"), 2);
    CHECK(w.s->machine().scanId() != first);
    CHECK(w.host.count("scan_freeze") >= 1);
    CHECK_EQ(w.phase(), QStringLiteral("done"));

    g_case = QStringLiteral("network_change_host_gen");
    World h;
    h.host.genKnown = true; // the host gives its element before the scan: it is in the tuple from the open
    h.liveOn(QStringLiteral("4:xray"));
    h.start();
    h.s->open();
    h.run(1200);
    const ScanNetSource *in = scanNetSourceOf(h.s->lastNetwork().sources, QStringLiteral("service"));
    CHECK(in != nullptr);
    const QString hfirst = h.s->machine().scanId();
    h.host.gen.counter = 2; // the host's path monitor counted a change (scan_progress.gen)
    h.run(20000);
    CHECK(h.s->machine().scanId() != hfirst);
    CHECK_EQ(h.host.count("scan_start"), 2);

    g_case = QStringLiteral("host_gen_first_seen_in_scan");
    World f;
    f.liveOn(QStringLiteral("4:xray"));
    f.start();
    f.s->open();
    f.run(20000);
    CHECK_EQ(f.host.count("scan_start"), 1); // seen only inside scan_progress: no restart, never joins
    CHECK_EQ(f.phase(), QStringLiteral("done"));
    CHECK(scanNetSourceOf(f.s->lastNetwork().sources, QStringLiteral("service")) == nullptr);
    f.s->close();
    f.run(1000);
    f.s->open(); // inside the cooldown: the same tuple, the last result, no new scan (S6)
    f.run(500);
    CHECK(scanNetSourceOf(f.s->lastNetwork().sources, QStringLiteral("service")) == nullptr);
    CHECK_EQ(f.host.count("scan_start"), 1);
}

// Cooldown: reopening inside scan_manual_cooldown_s shows the last result and starts nothing; the countdown
// view is refreshed at its nextChangeAtMs without any event; after it «Повторить» scans again.
static void caseCooldown()
{
    g_case = QStringLiteral("cooldown");
    World w;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(12000);
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    w.s->close();
    w.run(1000);
    w.s->open();
    w.run(500);
    CHECK_EQ(w.host.count("scan_start"), 1);
    CHECK_EQ(w.http.count("/v1/scan/manifest"), 1);
    CHECK_EQ(w.s->view().value("bar").toMap().value("button").toString(), QStringLiteral("retry_in_s"));
    CHECK(w.s->view().value("cooldown_ends_at_ms").toDouble() > double(w.clock.t));
    w.run(25000); // no event: the timer re-reads the view at its next change
    CHECK_EQ(w.s->view().value("bar").toMap().value("button").toString(), QStringLiteral("retry"));
    w.s->retry();
    w.run(15000);
    CHECK_EQ(w.host.count("scan_start"), 2);
}

// An abandoned manifest (a network change while Preparing asked again) still gets its real bytes; the live
// probe and the access evidence use the token of the manifest the scan really runs on.
static void caseAbandonedManifest()
{
    g_case = QStringLiteral("abandoned_manifest");
    World w(capsMac(), ScanNetKind::Cellular, 6);
    w.liveOn(QStringLiteral("4:xray"));
    w.server.manifestLatency = 600; // the first answer comes after the second, while the scan still runs
    w.start();
    w.s->open();
    w.run(100);
    CHECK_EQ(w.phase(), QStringLiteral("preparing"));
    w.server.manifestLatency = 40;
    w.engine.net.appSources[0].counter = 2;
    w.s->networkChanged();
    w.run(20000);
    CHECK_EQ(w.http.count("/v1/scan/manifest"), 2);
    CHECK_EQ(w.host.count("scan_start"), 1);
    const QJsonObject *st = w.host.lastRequest("scan_start");
    const QString token = st ? st->value("probe").toObject().value("token").toString() : QString();
    CHECK(!token.isEmpty());
    for (const auto &p : w.liveProbes)
        CHECK_EQ(p.scanToken, token);
    // the scan's ledger entry = every real byte: the abandoned manifest counts its real bytes, not 280 KiB
    const ScanTunables t = w.s->machine().tunables();
    qint64 hostFinal = 0;
    for (const FakeHost::Scan &sc : w.host.scans)
        hostFinal += sc.gate.spent();
    const qint64 live = kLiveSpent;
    CHECK_EQ(w.ledgerCount(), 1);
    CHECK_EQ(w.ledgerLast(), w.http.totalBytes + hostFinal + t.costLightBytes + live);
    // the engine moves to a node the scan did not prove (chosen elsewhere): its live proof uses the token of
    // the scan the screen shows
    w.liveOn(QStringLiteral("12:xray"));
    w.s->engineStateChanged();
    w.run(3000);
    CHECK_EQ(w.liveProbes.size(), 4);
    for (const auto &p : w.liveProbes)
        CHECK_EQ(p.scanToken, token);
}

// Access facts only from THIS scan's host attempts: a later scan whose host made no attempt never reuses the
// earlier scan's facts (its provider rows stay «Не проверено»).
static void caseAccessScope()
{
    g_case = QStringLiteral("access_scope");
    World w(capsMac(), ScanNetKind::Wifi, 6);
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(20000);
    const QString up0 = QStringLiteral("up:") + kPids.at(0);
    CHECK_EQ(w.row(up0).value("state").toString(), QStringLiteral("works"));
    w.host.accessOpen = QStringLiteral("none");
    w.s->close();
    w.run(31000);
    w.s->open();
    w.run(20000);
    CHECK_EQ(w.host.count("scan_start"), 2);
    CHECK(w.rowFlag(up0, "unverified"));
}

// A row tap: the connect request carries userOrigin + forceConnect and the visible order; nothing else ever
// reaches the tunnel (VPN off on macOS: no connect on open). iPhone with the VPN off: the ordinary connect on
// open, and back before «Подключено» cancels exactly that connect.
static void caseConnectPaths()
{
    g_case = QStringLiteral("row_tap");
    World w;
    w.start(); // VPN off, macOS host: the scan runs without a tunnel
    w.s->open();
    w.run(20000);
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    CHECK_EQ(w.engine.userConnects, 0);
    w.s->tapRow(QStringLiteral("5:xray"));
    CHECK_EQ(w.engine.rowCalls.size(), 1);
    if (!w.engine.rowCalls.isEmpty()) {
        const FakeEngine::RowCall c = w.engine.rowCalls.first();
        CHECK_EQ(c.id, QStringLiteral("5:xray"));
        CHECK(c.userOrigin);
        CHECK(c.force);
        CHECK(!c.order.isEmpty() && !c.order.contains(QStringLiteral("5:xray")));
        CHECK(c.ttl > 0);
    }
    CHECK_EQ(w.engine.userConnects, 0);
    CHECK_EQ(w.engine.cancels, 0);

    g_case = QStringLiteral("connect_on_open_ios");
    World i(capsIos());
    i.host.avail = ScanHostAvailability::NeedsVpn;
    i.start();
    i.s->open();
    CHECK_EQ(i.engine.userConnects, 1);
    CHECK_EQ(i.phase(), QStringLiteral("connecting"));
    i.run(300);
    i.s->close(); // back before «Подключено»: the ordinary cancel of THAT connect
    CHECK_EQ(i.engine.cancels, 1);
    i.run(1000);
    CHECK_EQ(i.engine.cancels, 1);
    CHECK(i.engine.rowCalls.isEmpty());

    g_case = QStringLiteral("connect_on_open_ios_connected");
    World j(capsIos());
    j.host.avail = ScanHostAvailability::NeedsVpn;
    j.start();
    j.s->open();
    CHECK_EQ(j.engine.userConnects, 1);
    j.run(400);
    j.liveOn(QStringLiteral("4:xray"));
    j.host.avail = ScanHostAvailability::Available;
    if (j.host.onAvailabilityChanged)
        j.host.onAvailabilityChanged();
    j.s->engineStateChanged();
    j.run(20000);
    CHECK_EQ(j.host.count("scan_start"), 1);
    j.s->close(); // after «Подключено»: nothing turns the VPN off
    j.run(1000);
    CHECK_EQ(j.engine.cancels, 0);
    CHECK_EQ(j.engine.userConnects, 1);
}

static bool onlyScanEntryAppSide(const World &w, qint64 appSlice, const ScanTunables &t);

// No host: the scan ends with NoScan host_* and nothing is sent or polled.
static void caseHostUnavailable()
{
    g_case = QStringLiteral("host_unavailable");
    World w;
    w.host.avail = ScanHostAvailability::Unavailable;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(5000);
    CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
    CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("service_off"));
    CHECK(!w.s->machine().draining());
    CHECK_EQ(w.host.count("scan_start"), 0);
    CHECK_EQ(w.host.count("scan_poll"), 0);
    CHECK_EQ(w.engine.userConnects, 0);

    // the start never reached a host (the iPhone's tunnel is up but its extension does not answer yet):
    // settled at once (no eternal drain), the host charged nothing
    g_case = QStringLiteral("host_not_ready_cellular");
    World c(capsIos(), ScanNetKind::Cellular, 6);
    c.host.avail = ScanHostAvailability::NeedsVpn;
    c.liveOn(QStringLiteral("4:xray"));
    c.start();
    c.s->open();
    c.run(200); // manifest (40 ms) in: the start never leaves the app
    CHECK_EQ(c.phase(), QStringLiteral("no_scan"));
    CHECK_EQ(c.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("host_no_vpn"));
    CHECK_EQ(c.host.count("scan_start"), 0);
    CHECK(!c.s->machine().draining());
    const ScanTunables t = c.s->machine().tunables();
    const qint64 appSlice = qint64(t.costManifestBytes) + t.costApiBytes + t.costTunnelProbeBytes + t.costLightBytes
                            + t.costOutcomesBytes + t.costBatchBytes + t.costApiBytes;
    CHECK(onlyScanEntryAppSide(c, appSlice, t)); // the app side only: host charge 0
}

// The ledger after a scan whose host never took the start: exactly ONE entry for the scan (the first: the
// app side, no host charge) and after it only the post-scan requests the core charges at their worst case
// one by one (e.g. the release of a seat granted after the stop) - never a host grant.
static bool onlyScanEntryAppSide(const World &w, qint64 appSlice, const ScanTunables &t)
{
    const QList<ScanLedgerEntry> &e = w.s->machine().ledger().entries();
    if (e.isEmpty() || e.first().bytes <= 0 || e.first().bytes > appSlice)
        return false;
    const qint64 postMax = qMax(qMax<qint64>(t.costApiBytes, t.costOutcomesBytes), qMax<qint64>(t.costLightBytes, t.costTunnelProbeBytes));
    for (int i = 1; i < e.size(); ++i)
        if (e.at(i).bytes > postMax)
            return false;
    return true;
}

// The desktop host's unavailable reasons: service_off and the version mismatch get their own NoScan reasons
// (no start is ever sent); "connecting" waits for the host, bounded by scan_stop_ms.
static void caseHostReasons()
{
    const QList<QPair<QString, QString>> map = {{QStringLiteral("service_off"), QStringLiteral("service_off")},
                                               {QStringLiteral("service_old"), QStringLiteral("service_old")},
                                               {QStringLiteral("service_mismatch"), QStringLiteral("service_mismatch")},
                                               {QStringLiteral("something_new"), QStringLiteral("service_off")}};
    for (const auto &m : map) {
        g_case = QStringLiteral("host_reason_") + m.first;
        World w;
        w.host.avail = ScanHostAvailability::Unavailable;
        w.host.reason = m.first;
        w.liveOn(QStringLiteral("4:xray"));
        w.start();
        w.s->open();
        w.run(500);
        CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
        CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), m.second);
        CHECK_EQ(w.host.count("scan_start"), 0);
        CHECK(!w.s->machine().draining());
        CHECK_EQ(w.engine.cancels, 0);
    }

    g_case = QStringLiteral("host_connecting_then_ready");
    World c;
    c.host.avail = ScanHostAvailability::Unavailable;
    c.host.reason = QStringLiteral("connecting");
    c.liveOn(QStringLiteral("4:xray"));
    c.start();
    c.s->open();
    c.run(1000);
    CHECK_EQ(c.phase(), QStringLiteral("preparing")); // waiting for the service, nothing sent to it
    CHECK_EQ(c.host.count("scan_start"), 0);
    c.host.avail = ScanHostAvailability::Available;
    c.host.onAvailabilityChanged();
    c.run(300); // the held manifest goes on as soon as the service's caps are in
    CHECK_EQ(c.host.count("scan_start"), 1);
    c.run(20000);
    CHECK_EQ(c.host.count("scan_start"), 1);
    CHECK_EQ(c.phase(), QStringLiteral("done"));

    g_case = QStringLiteral("host_connecting_forever");
    World f;
    f.host.avail = ScanHostAvailability::Unavailable;
    f.host.reason = QStringLiteral("connecting");
    f.liveOn(QStringLiteral("4:xray"));
    f.start();
    f.s->open();
    f.run(f.s->machine().tunables().stopMs - 500);
    CHECK_EQ(f.phase(), QStringLiteral("preparing"));
    f.run(1000); // the bound (scan_stop_ms) passed: the service never came
    CHECK_EQ(f.phase(), QStringLiteral("no_scan"));
    CHECK_EQ(f.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("service_off"));
    CHECK_EQ(f.host.count("scan_start"), 0);
    CHECK(!f.s->machine().draining());
}

// The desktop service's other answers: a kill switch it cannot open for probes stops the scan with
// host_kill_switch; rate_limited / ipc_refused at the start are host errors (NoScan host_other, settled at
// once); a poll refused by the IPC bounds is a skipped round; ipc_refused shutting_down ends the scan bounded.
static void caseServiceErrors()
{
    g_case = QStringLiteral("kill_switch_exemption");
    World k;
    k.host.refuseStart = QStringLiteral("internal");
    k.host.refuseDetail = QStringLiteral("kill_switch_exemption");
    k.liveOn(QStringLiteral("4:xray"));
    k.start();
    k.s->open();
    k.run(500);
    CHECK_EQ(k.phase(), QStringLiteral("no_scan"));
    CHECK_EQ(k.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("host_kill_switch"));
    CHECK(!k.s->machine().draining());
    CHECK_EQ(k.engine.cancels, 0);
    k.host.refuseStart.clear(); // a later scan with the switch fixed: the plain reasons again
    k.run(31000);
    k.s->retry();
    k.run(20000);
    CHECK_EQ(k.phase(), QStringLiteral("done"));

    for (const auto &e : QList<QPair<QString, QString>>{{QStringLiteral("rate_limited"), QStringLiteral("scan_start")},
                                                       {QStringLiteral("ipc_refused"), QStringLiteral("queue_full")}}) {
        g_case = QStringLiteral("start_refused_") + e.first;
        World w;
        w.host.refuseStart = e.first;
        w.host.refuseDetail = e.second;
        w.liveOn(QStringLiteral("4:xray"));
        w.start();
        w.s->open();
        w.run(500);
        CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
        CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), e.first == QLatin1String("rate_limited")
                                                                                    ? QStringLiteral("host_rate_limited")
                                                                                    : QStringLiteral("host_") + e.second);
        CHECK(!w.s->machine().draining());
    }

    g_case = QStringLiteral("poll_refused_round");
    World p;
    p.liveOn(QStringLiteral("4:xray"));
    p.start();
    p.s->open();
    p.run(400);
    p.host.pollReplyOnce = QByteArrayLiteral("{\"error\":\"ipc_refused\",\"detail\":\"queue_full\"}");
    p.run(20000);
    CHECK_EQ(p.phase(), QStringLiteral("done"));
    CHECK(p.s->view().value("verified").toInt() >= 10);

    g_case = QStringLiteral("poll_shutting_down");
    World d(capsMac(), ScanNetKind::Wifi, 8);
    for (int i = 0; i < 8; ++i)
        d.host.outcomes[QStringLiteral("%1:xray").arg(4 + i)].durMs = 4000;
    d.liveOn(QStringLiteral("4:xray"));
    d.start();
    d.s->open();
    d.run(1000);
    d.host.pollReplyOnce = QByteArrayLiteral("{\"error\":\"ipc_refused\",\"detail\":\"shutting_down\"}");
    d.run(350); // the refused poll: the scan ends at once (a host failure, not a skipped round)
    CHECK(d.phase() != QStringLiteral("reach") && d.phase() != QStringLiteral("data"));
    d.run(2500); // the drain is bounded (scan_drain_ms after the freeze ack)
    CHECK(d.phase() != QStringLiteral("reach") && d.phase() != QStringLiteral("data"));
    CHECK(!d.s->machine().draining());
}

// A refused scan_start ({"error":"no_vpn"} of the iOS host, or any error answer): draining() false at once,
// host charge 0, one ledger entry; a reopen right after it stays in the cooldown with that one entry.
static void caseRefusedStart()
{
    g_case = QStringLiteral("refused_start");
    World w(capsMac(), ScanNetKind::Cellular, 6);
    w.host.refuseStart = QStringLiteral("no_vpn");
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(60); // manifest 40 ms + the start's answer 5 ms
    CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
    CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("host_no_vpn"));
    CHECK(!w.s->machine().draining());
    const QJsonObject *st = w.host.lastRequest("scan_start");
    const qint64 grant = st ? qint64(st->value("max_bytes").toDouble(-1)) : -1;
    CHECK(grant > 0);
    const ScanTunables t = w.s->machine().tunables();
    const qint64 appSlice = qint64(t.costManifestBytes) + t.costApiBytes + t.costTunnelProbeBytes + t.costLightBytes
                            + t.costOutcomesBytes + t.costBatchBytes + t.costApiBytes;
    CHECK(onlyScanEntryAppSide(w, appSlice, t));
    CHECK_EQ(w.host.count("scan_freeze"), 0); // nothing to freeze: the host never took it
    w.run(3000);
    CHECK(onlyScanEntryAppSide(w, appSlice, t)); // nothing charged later for the host either
    const int entries = w.ledgerCount();
    CHECK_EQ(w.host.count("scan_poll"), 0);
    // reopen right after the failure: the cooldown holds, nothing new is fetched or started
    w.s->close();
    w.run(500);
    w.s->open();
    w.run(1000);
    CHECK_EQ(w.host.count("scan_start"), 1);
    CHECK_EQ(w.http.count("/v1/scan/manifest"), 1);
    CHECK_EQ(w.ledgerCount(), entries);
    CHECK_EQ(w.s->view().value("bar").toMap().value("button").toString(), QStringLiteral("retry_in_s"));
}

// The host went away mid-scan (the service died / the channel broke) or forgot the running scan: it took the
// start, so the settle is the draining rule - bounded (scan_freeze_ack_ms), the whole grant charged.
static void caseHostDied()
{
    g_case = QStringLiteral("host_died_mid_scan");
    World w(capsMac(), ScanNetKind::Cellular, 8);
    w.server.latency = 2;
    for (int i = 0; i < 8; ++i)
        w.host.outcomes[QStringLiteral("%1:xray").arg(4 + i)].durMs = 4000;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(1500);
    CHECK(w.phase() == QStringLiteral("reach") || w.phase() == QStringLiteral("data"));
    const QJsonObject *st = w.host.lastRequest("scan_start");
    const qint64 grant = st ? qint64(st->value("max_bytes").toDouble(-1)) : -1;
    const int pollsBefore = w.host.count("scan_poll");
    w.host.avail = ScanHostAvailability::Unavailable;
    if (w.host.onAvailabilityChanged)
        w.host.onAvailabilityChanged();
    CHECK(w.phase() != QStringLiteral("reach") && w.phase() != QStringLiteral("data"));
    w.run(1200); // scan_freeze_ack_ms (1000) bounds the settle
    CHECK(!w.s->machine().draining());
    CHECK_EQ(w.ledgerCount(), 1);
    CHECK_EQ(w.host.count("scan_poll"), pollsBefore); // a dead host is not polled
    const ScanTunables t = w.s->machine().tunables();
    const qint64 live = kLiveSpent;
    CHECK_EQ(w.ledgerLast(), w.http.totalBytes + t.costLightBytes + live + grant);

    g_case = QStringLiteral("host_lost_scan");
    World l(capsMac(), ScanNetKind::Cellular, 8);
    l.server.latency = 2;
    for (int i = 0; i < 8; ++i)
        l.host.outcomes[QStringLiteral("%1:xray").arg(4 + i)].durMs = 4000;
    l.liveOn(QStringLiteral("4:xray"));
    l.start();
    l.s->open();
    l.run(1000);
    const QJsonObject *lst = l.host.lastRequest("scan_start");
    const qint64 lgrant = lst ? qint64(lst->value("max_bytes").toDouble(-1)) : -1;
    l.host.loseScansAt = l.clock.t; // the next poll answers unknown_scan for the running scan
    l.run(2000);                    // one poll (300 ms) + the unanswered freeze (1000 ms)
    CHECK(!l.s->machine().draining());
    CHECK(l.phase() != QStringLiteral("reach") && l.phase() != QStringLiteral("data"));
    CHECK_EQ(l.ledgerCount(), 1);
    const qint64 llive = kLiveSpent;
    CHECK_EQ(l.ledgerLast(), l.http.totalBytes + t.costLightBytes + llive + lgrant);
}

// Outside a scan the iOS extension reports its path element in the scan_caps reply: it joins the tuple at the
// next open and a change of it is a network change.
static void caseCapsGen()
{
    g_case = QStringLiteral("caps_gen");
    World w;
    w.host.capsGen = true;
    w.host.progressGen = false;
    w.liveOn(QStringLiteral("4:xray"));
    w.start(); // the construction asks scan_caps: its gen is known before the first open
    w.run(20);
    w.s->open();
    CHECK(scanNetSourceOf(w.s->lastNetwork().sources, QStringLiteral("service")) != nullptr);
    w.run(20000);
    CHECK_EQ(w.host.count("scan_start"), 1);
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    w.host.gen.epoch = 0x6f6f6f6f6f6f6f6fULL; // the extension restarted: a new epoch in the next caps reply
    w.host.avail = ScanHostAvailability::Unavailable;
    w.host.onAvailabilityChanged();
    w.host.avail = ScanHostAvailability::Available;
    w.host.onAvailabilityChanged();
    w.run(50);
    CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("network_changed"));
}

// The machine is built from the host's own scan_caps answer, not the compiled guess.
static void caseCapsFromHost()
{
    g_case = QStringLiteral("caps_from_host");
    ScanHostCaps guess = capsMac();
    guess.maxLegConcurrent = 0;
    guess.dnsPlan = false;
    World w(guess);
    w.host.real = capsMac();
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(20000);
    const QJsonObject *st = w.host.lastRequest("scan_start");
    bool leg = false;
    if (st)
        for (const QJsonValue &v : st->value("candidates").toArray())
            leg = leg || v.toObject().value("kind").toString() == QLatin1String("xray_leg");
    CHECK(leg);
    CHECK(st && st->value("limits").toObject().value("leg_concurrency").toInt() > 0);
}

// The screen fields the core's JSON leaves out: the row's protocol version, the card's server name and
// country, the country menu's localized names, the return-home switch, the network-change shade.
static void caseScreenFields()
{
    g_case = QStringLiteral("screen_fields");
    TuningStore::set({}, {{QStringLiteral("scanner"), true}});
    World w;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    CHECK(!w.s->returnHome());
    w.s->open();
    w.run(20000);
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    CHECK_EQ(w.row(QStringLiteral("5:xray")).value("version").toString(), QStringLiteral("v-5"));
    CHECK_EQ(w.row(QStringLiteral("4:xray")).value("version").toString(), QStringLiteral("v-live"));
    const QVariantMap card = w.s->view().value("card").toMap();
    CHECK_EQ(card.value("server_label").toString(), QStringLiteral("Live"));
    CHECK_EQ(card.value("server_cc").toString(), QStringLiteral("DE"));
    bool de = false, fi = false;
    for (const QVariant &c : w.s->view().value("bar").toMap().value("countries").toList()) {
        const QVariantMap m = c.toMap();
        de = de || (m.value("cc").toString() == QLatin1String("DE") && m.value("name").toString() == QStringLiteral("Германия"));
        fi = fi || (m.value("cc").toString() == QLatin1String("FI") && m.value("name").toString() == QStringLiteral("Финляндия"));
    }
    CHECK(de && fi);
    // scanner_return_home (absent = false) as a property
    TuningStore::set({}, {{QStringLiteral("scanner"), true}, {QStringLiteral("scanner_return_home"), true}});
    w.s->refreshSwitches();
    CHECK(w.s->returnHome());
    TuningStore::set({}, {{QStringLiteral("scanner"), true}});
    w.s->refreshSwitches();
    CHECK(!w.s->returnHome());

    // a change while results are shown: the shade «Сеть сменилась» over NoScan network_changed
    g_case = QStringLiteral("network_changed_shade_results");
    w.run(5000);
    w.engine.net.appSources[0].counter = 5;
    w.s->networkChanged();
    CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("network_changed"));
    CHECK_EQ(w.s->shade().value("text_key").toString(), QStringLiteral("network_changed"));

    // a change mid-scan: the machine rescans by itself, the same shade says so
    g_case = QStringLiteral("network_changed_shade_scan");
    World m;
    m.liveOn(QStringLiteral("4:xray"));
    m.start();
    m.s->open();
    m.run(1200);
    m.engine.net.appSources[0].counter = 2;
    m.s->networkChanged();
    CHECK(m.s->view().value("phase").toString() == QStringLiteral("preparing"));
    CHECK_EQ(m.s->shade().value("text_key").toString(), QStringLiteral("network_changed"));
    // with the screen closed nothing is shown
    g_case = QStringLiteral("network_changed_no_shade_closed");
    World c;
    c.liveOn(QStringLiteral("4:xray"));
    c.start();
    c.s->open();
    c.run(20000);
    c.s->close();
    c.run(3000);
    c.engine.net.appSources[0].counter = 9;
    c.s->networkChanged();
    CHECK(!c.s->shade().value("visible").toBool());
}


// --- contract pass: typed builder, AWG mini input, base IPs, host error detail, report refusal, speed -------

static ScanHostCaps capsAwg()
{
    ScanHostCaps c = capsMac();
    c.maxAwgConcurrent = 2;
    return c;
}

static ScanAwgNodeInput awgInput()
{
    ScanAwgNodeInput a;
    a.privateKey = QString::fromLatin1(QByteArray("AWGPRIVKEY-0123456789abcdefghijk").left(32).toBase64());
    a.address = QStringLiteral("10.8.0.5/32");
    a.mtu = 1280;
    a.peerPublicKey = QString::fromLatin1(QByteArray(32, 'p').toBase64());
    a.endpoint = QStringLiteral("198.51.100.200:51820");
    a.obfuscation = {{QStringLiteral("jc"), QStringLiteral("4")}, {QStringLiteral("h1"), QStringLiteral("1234")}};
    return a;
}

// An own AmneziaWG node with awg_probe: the engine's input + the probe base's IP become the contract's config;
// a node whose config cannot be built never reaches the host and ends «Не проверено».
static World *awgWorld(bool valid, bool known = true)
{
    auto *w = new World(capsAwg(), ScanNetKind::Wifi, 4);
    w->flags.insert(QStringLiteral("scanner_awg_mini"), true);
    w->server.numbers.insert(QStringLiteral("scan_awg_concurrency"), 2);
    ScanOwnNode n;
    n.nodeId = QStringLiteral("20");
    n.label = QStringLiteral("AWG 20");
    n.countryCode = QStringLiteral("NL");
    n.transport = ScanTransport::Awg;
    n.transportVersion = QStringLiteral("3.1");
    n.entryIp = QStringLiteral("198.51.100.200");
    n.entryPort = 51820;
    w->engine.own << n;
    w->server.nodes << QJsonObject{{"node_id", "20"}, {"tier", 0}, {"rank", 9}, {"crowd_works", false}, {"awg_probe", true},
                                   {"awg_echo_target", "10.8.1.1"}};
    w->host.outcomes.insert(QStringLiteral("20"), Outcome{true, 70, 500});
    w->engine.knownIps.insert(QStringLiteral("tunnel.leakhost.example"), {QStringLiteral("192.0.2.10")});
    if (known) {
        ScanAwgNodeInput a = awgInput();
        if (!valid)
            a.peerPublicKey.clear();
        w->engine.awg.insert(QStringLiteral("20"), a);
    }
    return w;
}

static QJsonObject candidateIn(const QJsonObject *start, const char *id)
{
    if (start)
        for (const QJsonValue &v : start->value("candidates").toArray())
            if (v.toObject().value("id").toString() == QLatin1String(id))
                return v.toObject();
    return QJsonObject();
}

static void caseAwgMini()
{
    g_case = QStringLiteral("awg_mini_config");
    std::unique_ptr<World> w(awgWorld(true));
    w->liveOn(QStringLiteral("4:xray"));
    w->start();
    w->s->open();
    w->run(20000);
    const QJsonObject *st = w->host.lastRequest("scan_start");
    const QJsonObject c = candidateIn(st, "20");
    CHECK_EQ(c.value("kind").toString(), QStringLiteral("awg_mini"));
    const QJsonObject cfg = QJsonDocument::fromJson(c.value("config").toString().toUtf8()).object();
    CHECK_EQ(cfg.value("probe").toObject().value("ip").toString(), QStringLiteral("192.0.2.10"));
    CHECK_EQ(cfg.value("probe").toObject().value("host").toString(), QStringLiteral("tunnel.leakhost.example"));
    CHECK_EQ(cfg.value("prime_echo_target").toString(), QStringLiteral("10.8.1.1"));
    CHECK(cfg.value("uapi").toString().contains(QLatin1String("endpoint=198.51.100.200:51820")));
    CHECK_EQ(w->row(QStringLiteral("20")).value("state").toString(), QStringLiteral("works"));
    CHECK_EQ(w->row(QStringLiteral("20")).value("version").toString(), QStringLiteral("3.1"));
    CHECK(w->logsClean());

    g_case = QStringLiteral("awg_mini_refused");
    std::unique_ptr<World> r(awgWorld(false));
    r->liveOn(QStringLiteral("4:xray"));
    r->start();
    r->s->open();
    r->run(20000);
    CHECK(candidateIn(r->host.lastRequest("scan_start"), "20").isEmpty());
    CHECK(r->rowFlag(QStringLiteral("20"), "unverified"));
    CHECK_EQ(r->phase(), QStringLiteral("done"));

    g_case = QStringLiteral("awg_mini_withheld_by_caps");
    std::unique_ptr<World> h(awgWorld(true));
    h->host.real.maxAwgConcurrent = 0; // the desktop service offers no awg_mini kind for this scan ...
    h->host.awgWithheld = true;        // ... and says why
    h->liveOn(QStringLiteral("4:xray"));
    h->start();
    h->s->open();
    h->run(20000);
    CHECK(candidateIn(h->host.lastRequest("scan_start"), "20").isEmpty());
    CHECK(h->rowFlag(QStringLiteral("20"), "unverified")); // «Не проверено», not absent
    CHECK_EQ(h->phase(), QStringLiteral("done"));
    CHECK_EQ(h->s->machine().lastSummary().value("not_verified_reasons").toObject().value("awg_live_peer_unknown").toInt(), 1);

    g_case = QStringLiteral("awg_mini_no_address");
    std::unique_ptr<World> a(awgWorld(true, false));
    a->liveOn(QStringLiteral("4:xray"));
    a->start();
    a->s->open();
    a->run(20000);
    CHECK(candidateIn(a->host.lastRequest("scan_start"), "20").isEmpty());
    CHECK(a->rowFlag(QStringLiteral("20"), "unverified"));
}

// The iOS extension cannot read the live AmneziaWG peer: a start with awg_mini sessions is refused before its
// engine; the coordinator sends it once more without them (they end «Не проверено»), never a host failure,
// never a loop.
static void caseAwgLivePeerUnknown()
{
    g_case = QStringLiteral("awg_live_peer_unknown");
    std::unique_ptr<World> w(awgWorld(true));
    w->host.awgLivePeerUnknown = 1;
    w->liveOn(QStringLiteral("4:xray"));
    w->start();
    w->s->open();
    w->run(20000);
    CHECK_EQ(w->host.count("scan_start"), 2);
    CHECK(candidateIn(w->host.lastRequest("scan_start"), "20").isEmpty());
    CHECK(!candidateIn(w->host.lastRequest("scan_start"), "5:xray").isEmpty());
    CHECK_EQ(w->phase(), QStringLiteral("done"));
    CHECK(w->rowFlag(QStringLiteral("20"), "unverified"));
    CHECK_EQ(w->row(QStringLiteral("5:xray")).value("state").toString(), QStringLiteral("works"));
    CHECK(w->logsClean());

    g_case = QStringLiteral("awg_live_peer_unknown_twice");
    std::unique_ptr<World> t(awgWorld(true));
    t->host.awgLivePeerUnknown = 2; // refused again without awg: one retry only, then the start's failure
    t->liveOn(QStringLiteral("4:xray"));
    t->start();
    t->s->open();
    t->run(20000);
    CHECK_EQ(t->host.count("scan_start"), 2);
    CHECK_EQ(t->phase(), QStringLiteral("no_scan"));
    CHECK(!t->s->machine().draining());
}

// probe.base_ips: the engine's addresses of the probe base's host, else one bounded resolution per scan,
// else none (the host resolves itself).
static void caseBaseIps()
{
    g_case = QStringLiteral("base_ips_engine");
    World e;
    e.engine.knownIps.insert(QStringLiteral("tunnel.leakhost.example"), {QStringLiteral("192.0.2.10"), QStringLiteral("not-an-ip")});
    e.liveOn(QStringLiteral("4:xray"));
    e.start();
    e.s->open();
    e.run(20000);
    const QJsonObject *st = e.host.lastRequest("scan_start");
    CHECK(st && st->value("probe").toObject().value("base_ips").toArray() == QJsonArray{QStringLiteral("192.0.2.10")});
    CHECK(e.resolver.asked.isEmpty());

    g_case = QStringLiteral("base_ips_resolved");
    World r;
    r.engine.knownIps.clear();
    r.resolver.answers.insert(QStringLiteral("tunnel.leakhost.example"), {QStringLiteral("2001:db8::1"), QStringLiteral("192.0.2.20")});
    r.liveOn(QStringLiteral("4:xray"));
    r.start();
    r.s->open();
    r.run(20000);
    const QJsonObject *rs = r.host.lastRequest("scan_start");
    CHECK(rs && rs->value("probe").toObject().value("base_ips").toArray()
                   == (QJsonArray{QStringLiteral("192.0.2.20"), QStringLiteral("2001:db8::1")}));
    CHECK_EQ(r.resolver.asked.size(), 1);
    CHECK(r.logsClean());

    g_case = QStringLiteral("base_ips_resolution_timeout");
    World n; // the engine knows nothing and the resolver never answers
    n.engine.knownIps.clear();
    n.liveOn(QStringLiteral("4:xray"));
    n.start();
    n.s->open();
    n.run(1000);
    CHECK_EQ(n.host.count("scan_start"), 0); // waiting, bounded
    n.run(1000);                              // scan_stage1_timeout_ms (1500) passed
    CHECK_EQ(n.host.count("scan_start"), 1);
    const QJsonObject *ns = n.host.lastRequest("scan_start");
    CHECK(ns && !ns->value("probe").toObject().contains("base_ips"));
    n.run(20000);
    CHECK_EQ(n.phase(), QStringLiteral("done"));
}

// The engine refuses the full check (another diagnostic runs, the queue filled in a race): a notice, the
// card restored, no «sent» text.
static void caseReportRefused()
{
    for (const auto &rc : QList<QPair<QString, QString>>{{QStringLiteral("busy"), QStringLiteral("report_check_busy")},
                                                        {QStringLiteral("queue_full"), QStringLiteral("report_queue_full")}}) {
        g_case = QStringLiteral("report_refused_") + rc.first;
        World w;
        w.liveOn(QStringLiteral("4:xray"));
        w.start();
        w.s->open();
        w.run(20000);
        w.s->tapCheck();
        CHECK_EQ(w.engine.reports, 1);
        CHECK_EQ(w.s->view().value("card").toMap().value("mode").toString(), QStringLiteral("checking"));
        w.s->reportCheckRefused(w.engine.lastReportId, rc.first);
        CHECK_EQ(w.s->shade().value("text_key").toString(), rc.second);
        CHECK(w.s->view().value("card").toMap().value("mode").toString() != QStringLiteral("checking"));
    }
}

// The full check's card facts are bound to their report: a fact of report A after a new scan started, or after
// report B started, never fills the current card.
static void caseReportBoundFacts()
{
    const auto speedFact = []() {
        ScanLightFact f;
        f.kind = ScanFactKind::Speed;
        f.state = ScanFactState::Done;
        f.bars = 5;
        f.word = QStringLiteral("comfortable");
        return f;
    };
    const auto cardSpeed = [](World &w) { return w.s->view().value("card").toMap().value("speed").toMap().value("state").toString(); };

    g_case = QStringLiteral("report_fact_current");
    World w;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(20000);
    w.s->tapCheck();
    const QString a = w.engine.lastReportId;
    CHECK(!a.isEmpty());
    w.s->lightFactForReport(a, speedFact());
    CHECK_EQ(cardSpeed(w), QStringLiteral("done")); // the check's own fact fills the card

    g_case = QStringLiteral("report_fact_after_report_b");
    w.s->reportCheckDone(true, a);
    w.run(2000);
    w.s->tapCheck();                                   // report B
    const QString b = w.engine.lastReportId;
    CHECK(!b.isEmpty() && b != a);
    w.s->lightFactForReport(a, speedFact());           // a late fact of A
    CHECK(cardSpeed(w) != QStringLiteral("done"));
    w.s->lightFactForReport(b, speedFact());
    CHECK_EQ(cardSpeed(w), QStringLiteral("done"));

    g_case = QStringLiteral("report_fact_after_new_scan");
    World n;
    n.liveOn(QStringLiteral("4:xray"));
    n.start();
    n.s->open();
    n.run(20000);
    n.s->tapCheck();                                   // report A runs ...
    const QString ra = n.engine.lastReportId;
    n.lightAnswers = 0;                                // ... the new scan's own light checks never answer
    n.run(31000);
    n.s->retry();                                      // a new scan while A still runs
    n.run(500);
    CHECK(n.host.count("scan_start") == 2);
    ScanLightFact sites;
    sites.kind = ScanFactKind::Sites;
    sites.state = ScanFactState::Done;
    sites.ok = true;
    n.s->lightFactForReport(ra, sites);                // a late fact of A
    CHECK(n.s->view().value("card").toMap().value("sites").toMap().value("state").toString() != QStringLiteral("done"));
}

// The Doctor's speed sample: one sized /v1/probe through the live tunnel with the scan's token, its digest
// verified here, charged to the hour at its worst case, refused when the hour cannot cover it; without a
// scan token a token of its own (never the scan's context).
static void caseSpeedSample()
{
    const qint64 mib = 1048576;
    const qint64 cost = mib + 8192 + 2048;
    const auto sample = [](World &w, qint64 bytes) {
        ScanSpeedSample got;
        bool done = false;
        w.s->sampleSpeed(bytes, 8000, [&](const ScanSpeedSample &s) {
            got = s;
            done = true;
        });
        w.run(1000);
        CHECK(done);
        return got;
    };

    g_case = QStringLiteral("speed_after_scan");
    World w;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(20000);
    const QString scanToken = w.host.lastRequest("scan_start")->value("probe").toObject().value("token").toString();
    const int ledgerBefore = w.ledgerCount();
    const ScanSpeedSample s = sample(w, mib);
    CHECK(s.ok && s.digestOk && s.bytes == mib && s.ms >= 0);
    CHECK_EQ(w.liveProbes.last().bytes, mib);
    CHECK_EQ(w.liveProbes.last().scanToken, scanToken);
    CHECK_EQ(w.ledgerCount(), ledgerBefore + 1);
    CHECK_EQ(w.ledgerLast(), cost);
    CHECK_EQ(w.http.count("/v1/scan/token"), 0);

    g_case = QStringLiteral("speed_bad_digest");
    w.liveBadDigest = true;
    const ScanSpeedSample b = sample(w, mib);
    CHECK(b.ok && !b.digestOk);

    g_case = QStringLiteral("speed_budget");
    World c(capsMac(), ScanNetKind::Cellular, 6);
    c.engine.liveBase = QString::fromLatin1(kTunnelBase);
    QJsonArray full; // the cellular hour almost used up (the ledger the scanner restores at its start)
    full << QJsonObject{{"at_ms", double(c.clock.t)}, {"bytes", 5000000.0}, {"cellular", true}};
    c.store.m.insert(QLatin1String(kScanBudgetStoreKey), QJsonDocument(full).toJson(QJsonDocument::Compact));
    c.liveOn(QStringLiteral("4:xray"));
    c.start();
    const int probesBefore = c.liveProbes.size();
    const ScanSpeedSample bb = sample(c, mib);
    CHECK(!bb.ok && bb.error == QStringLiteral("budget"));
    CHECK_EQ(c.liveProbes.size(), probesBefore);
    CHECK_EQ(c.http.count("/v1/scan/token"), 0);

    g_case = QStringLiteral("speed_own_token");
    World t; // no scan ran: no scan token
    t.engine.liveBase = QString::fromLatin1(kTunnelBase);
    t.liveOn(QStringLiteral("4:xray"));
    t.start();
    const ScanSpeedSample ts = sample(t, mib);
    CHECK(ts.ok && ts.digestOk);
    CHECK_EQ(t.http.count("/v1/scan/token"), 1);
    CHECK(!t.liveProbes.isEmpty() && t.liveProbes.last().scanToken.startsWith(QLatin1String("tsc1.POST-TOKEN")));
    CHECK_EQ(t.ledgerCount(), 2); // the token request and the sample, each at its worst case
    CHECK(t.logsClean());

    g_case = QStringLiteral("speed_no_tunnel");
    World n;
    n.start();
    const ScanSpeedSample ns = sample(n, mib);
    CHECK(!ns.ok && ns.error == QStringLiteral("no_tunnel"));
}

// A failing manifest charges its REAL bytes: ten instant retries on cellular (a scan that never reached a host
// arms no cooldown) never spend the manifest's 280 KiB worst case each.
static void caseManifestFailureBytes()
{
    g_case = QStringLiteral("manifest_failure_bytes");
    World w(capsMac(), ScanNetKind::Cellular, 6);
    w.server.manifestStatus = 503;
    w.start(); // no live tunnel: nothing else is sent around the manifest
    w.s->open();
    w.run(200);
    CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("manifest_unavailable"));
    for (int i = 0; i < 10; ++i) { // instant taps: the core's 1 s manifest backoff sends none of them
        w.s->retry();
        w.run(20);
    }
    CHECK_EQ(w.http.count("/v1/scan/manifest"), 1);
    for (int i = 0; i < 10; ++i) { // ten retries the backoff lets through
        w.run(1000);
        w.s->retry();
        w.run(200);
    }
    CHECK_EQ(w.http.count("/v1/scan/manifest"), 11);
    CHECK_EQ(w.ledgerCount(), 11);
    qint64 real = 0;
    for (const FakeHttp::Sent &x : w.http.sent)
        real += x.resp.bytes;
    qint64 charged = 0;
    for (const ScanLedgerEntry &e : w.s->machine().ledger().entries())
        charged += e.bytes;
    CHECK_EQ(charged, real);
    CHECK(charged < w.s->machine().tunables().costManifestBytes);
}

// A 404 of the scan endpoints = the server's switch is off: NoScan scanner_off (never the service text), and
// nothing more is requested until the switches change.
static void caseScannerOff()
{
    g_case = QStringLiteral("scanner_off_manifest");
    World w;
    w.server.manifestStatus = 404;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(500);
    CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
    CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("scanner_off"));
    for (int i = 0; i < 3; ++i) {
        w.s->retry();
        w.run(200);
    }
    w.s->close();
    w.run(1000);
    w.s->open();
    w.s->connectAndScan();
    w.run(1000);
    CHECK_EQ(w.http.count("/v1/scan/manifest"), 1);
    CHECK_EQ(w.host.count("scan_start"), 0);
    CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("scanner_off"));
    // the switches changed (a /v1/config apply): the Scanner may exist again
    w.server.manifestStatus = 0;
    TuningStore::set({}, {{QStringLiteral("scanner"), true}, {QStringLiteral("doctor_legacy"), true}});
    w.s->refreshSwitches();
    w.s->close();
    w.run(31000); // the core's manual cooldown of that attempt (the live tunnel was checked meanwhile)
    w.s->open();
    w.run(20000);
    CHECK_EQ(w.http.count("/v1/scan/manifest"), 2);
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    TuningStore::set({}, {{QStringLiteral("scanner"), true}});

    g_case = QStringLiteral("scanner_off_token");
    World t;
    t.liveOn(QStringLiteral("4:xray"));
    t.start();
    t.s->open();
    t.run(20000); // a stored manifest with its ETag
    t.s->close();
    t.run(31000);
    t.server.tokenStatus = 404;
    t.s->open();
    t.run(500); // 304, then the token's 404
    CHECK_EQ(t.http.count("/v1/scan/token"), 1);
    CHECK_EQ(t.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("scanner_off"));
    t.s->retry();
    t.run(500);
    CHECK_EQ(t.http.count("/v1/scan/manifest"), 2);
    CHECK_EQ(t.http.count("/v1/scan/token"), 1);
}


// --- a transient "not now" of the host: tunnel_changed / stop_pending / stale_epoch -----------------------

static const QByteArray kTunnelChanged = "{\"error\":\"tunnel_changed\"}";
static const QByteArray kStopPending = "{\"error\":\"internal\",\"detail\":\"stop_pending\"}";
static const QByteArray kStaleEpoch = "{\"error\":\"stale_epoch\",\"detail\":\"host_epoch\"}";
static const QByteArray kStopping = "{\"error\":\"internal\",\"detail\":\"stopping\"}";

static void caseHostNotNow()
{
    g_case = QStringLiteral("not_now_tunnel_changed_once");
    World w;
    w.host.startNotNow = {kTunnelChanged};
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(300);
    CHECK_EQ(w.host.count("scan_start"), 1);
    CHECK(w.phase() != QStringLiteral("no_scan")); // not a failure: the scan waits for the tunnel
    CHECK_EQ(w.host.count("scan_poll"), 0);        // a start the host has not taken is not polled
    w.s->engineStateChanged();                     // the tunnel reported its state
    w.run(20000);
    CHECK_EQ(w.host.count("scan_start"), 2);
    CHECK_EQ(w.phase(), QStringLiteral("done"));

    g_case = QStringLiteral("not_now_twice_no_loop");
    World t; // no live tunnel: nothing proven, so the refusal is the result (with a live row it would be Done)
    t.host.startNotNow = {kTunnelChanged, kTunnelChanged, kTunnelChanged, kTunnelChanged};
    t.start();
    t.s->open();
    t.run(300);
    t.s->engineStateChanged();
    t.run(300);
    for (int i = 0; i < 3; ++i) {
        t.s->engineStateChanged();
        t.run(500);
    }
    t.run(5000);
    CHECK_EQ(t.host.count("scan_start"), 2);       // once more, never a loop
    CHECK_EQ(t.phase(), QStringLiteral("no_scan"));
    CHECK_EQ(t.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("host_busy"));
    CHECK(!t.s->machine().draining());
    CHECK_EQ(t.host.count("scan_freeze"), 0);

    g_case = QStringLiteral("not_now_stop_pending_waits");
    World p;
    p.host.startNotNow = {kStopPending};
    p.liveOn(QStringLiteral("4:xray"));
    p.start();
    p.s->open();
    p.run(1500);
    CHECK_EQ(p.host.count("scan_start"), 1);       // waiting scan_drain_ms (2000)
    p.run(800);
    CHECK_EQ(p.host.count("scan_start"), 2);
    p.run(20000);
    CHECK_EQ(p.phase(), QStringLiteral("done"));

    g_case = QStringLiteral("not_now_stale_epoch_twice");
    World e(capsMac(), ScanNetKind::Cellular, 6);
    e.host.startNotNow = {kStaleEpoch, kStaleEpoch};
    e.start(); // no live tunnel: nothing was probed, the cooldown is not armed
    e.s->open();
    e.run(300);
    e.s->engineStateChanged(); // stale_epoch waits for the tunnel's state like tunnel_changed
    e.run(5000);
    CHECK_EQ(e.host.count("scan_start"), 2);
    CHECK_EQ(e.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("host_busy"));
    CHECK_EQ(e.s->view().value("bar").toMap().value("button").toString(), QStringLiteral("retry"));
    const QJsonObject *st = e.host.lastRequest("scan_start");
    const qint64 grant = st ? qint64(st->value("max_bytes").toDouble(-1)) : -1;
    CHECK(grant > 0 && e.ledgerLast() < grant); // no host charge
    e.run(1100);
    e.s->retry();
    e.run(20000);
    CHECK_EQ(e.host.count("scan_start"), 3);    // «Повторить» works

    g_case = QStringLiteral("not_now_tunnel_changed_no_event");
    World n;
    n.host.startNotNow = {kTunnelChanged};
    n.start();
    n.s->open();
    n.run(3000); // no vpnState within scan_drain_ms: the start was not taken
    CHECK_EQ(n.host.count("scan_start"), 1);
    CHECK_EQ(n.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("host_busy"));

    g_case = QStringLiteral("not_now_stop_while_held");
    World s(capsMac(), ScanNetKind::Cellular, 6);
    s.host.startNotNow = {kStopPending};
    s.liveOn(QStringLiteral("4:xray"));
    s.start();
    s.s->open();
    s.run(300);
    s.s->stop();
    s.run(3000);
    CHECK_EQ(s.host.count("scan_start"), 1);       // stopped while held: never sent again
    CHECK_EQ(s.host.count("scan_freeze"), 0);
    CHECK(!s.s->machine().draining());
    const QJsonObject *sst = s.host.lastRequest("scan_start");
    const qint64 sgrant = sst ? qint64(sst->value("max_bytes").toDouble(-1)) : -1;
    for (const ScanLedgerEntry &x : s.s->machine().ledger().entries())
        CHECK(x.bytes < sgrant);                    // the host was never charged

    g_case = QStringLiteral("not_now_add_once");
    World a(capsMac(), ScanNetKind::Wifi, 4);
    a.host.addNotNow = {kStopPending};
    a.liveOn(QStringLiteral("4:xray"));
    a.start();
    a.s->open();
    a.run(20000);
    CHECK(a.host.count("scan_add") >= 2); // the refused add went once more
    for (int i = 0; i < kPids.size(); ++i)
        CHECK_EQ(a.row(QStringLiteral("up:") + kPids.at(i)).value("state").toString(), QStringLiteral("works"));

    g_case = QStringLiteral("not_now_teardown_pending");
    World d; // the desktop service's name of stop_pending
    d.host.startNotNow = {QByteArrayLiteral("{\"error\":\"teardown_pending\"}")};
    d.liveOn(QStringLiteral("4:xray"));
    d.start();
    d.s->open();
    d.run(1500);
    CHECK_EQ(d.host.count("scan_start"), 1);
    d.run(800);
    CHECK_EQ(d.host.count("scan_start"), 2);
    d.run(20000);
    CHECK_EQ(d.phase(), QStringLiteral("done"));

    g_case = QStringLiteral("not_now_engine_stopping");
    World g; // the engine's name: internal + stopping (a teardown still running) = stop_pending
    g.host.startNotNow = {kStopping};
    g.liveOn(QStringLiteral("4:xray"));
    g.start();
    g.s->open();
    g.run(1500);
    CHECK_EQ(g.host.count("scan_start"), 1);
    g.run(800);
    CHECK_EQ(g.host.count("scan_start"), 2);
    g.run(20000);
    CHECK_EQ(g.phase(), QStringLiteral("done"));

    g_case = QStringLiteral("not_now_stale_epoch_waits_for_tunnel");
    World q;
    q.host.startNotNow = {kStaleEpoch};
    q.liveOn(QStringLiteral("4:xray"));
    q.start();
    q.s->open();
    q.run(1000);
    CHECK_EQ(q.host.count("scan_start"), 1); // not on a timer: on the tunnel's report
    q.s->engineStateChanged();
    q.run(100);
    CHECK_EQ(q.host.count("scan_start"), 2);  // at once on that report
    q.run(20000);
    CHECK_EQ(q.host.count("scan_start"), 2);
    CHECK_EQ(q.phase(), QStringLiteral("done"));

    g_case = QStringLiteral("not_now_with_live_row");
    World l; // refused twice with a live connection: its proven row is the result (Done), no third start
    l.host.startNotNow = {kStopPending, kStopPending};
    l.liveOn(QStringLiteral("4:xray"));
    l.start();
    l.s->open();
    l.run(20000);
    CHECK_EQ(l.host.count("scan_start"), 2);
    CHECK_EQ(l.phase(), QStringLiteral("done"));
    CHECK(!l.s->machine().draining());
}

// Review R1: a held scan_add of scan A that fires after scan B started never touches B's candidates; A's seats go
// back as A's.
static void caseHeldAddOfOlderScan()
{
    g_case = QStringLiteral("held_add_older_scan");
    World w(capsMac(), ScanNetKind::Wifi, 4);
    w.host.addNotNow = {kStopPending};             // A's first add is refused for a moment
    for (const QString &pid : kPids)               // B's provider probes still run when A's held add comes due
        w.host.outcomes[QStringLiteral("up:") + pid].durMs = 4000;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(300);                                    // A's first add was refused and is held (2 s)
    const QJsonObject *first = w.host.lastRequest("scan_add");
    CHECK(first != nullptr);
    const QString aScan = w.s->machine().scanId();
    const auto addsOf = [&w](const QString &scan) {
        int n = 0;
        for (const QJsonObject &r : w.host.requests)
            n += r.value("action").toString() == QLatin1String("scan_add") && r.value("scan_id").toString() == scan ? 1 : 0;
        return n;
    };
    const int aAdds = addsOf(aScan);
    w.engine.net.appSources[0].counter = 7;        // the network changes: scan B
    w.s->networkChanged();
    w.run(20000);                                  // B runs; A's held add comes due meanwhile
    CHECK(w.s->machine().scanId() != aScan);
    CHECK_EQ(addsOf(aScan), aAdds);                // A's held add was never sent again
    for (int i = 0; i < kPids.size(); ++i)         // and never refused B's candidates
        CHECK_EQ(w.row(QStringLiteral("up:") + kPids.at(i)).value("state").toString(), QStringLiteral("works"));
    CHECK_EQ(w.server.releasedLeases.size(), 6);   // A's three and B's three, each once
    CHECK_EQ(QSet<QString>(w.server.releasedLeases.begin(), w.server.releasedLeases.end()).size(), 6);
}

// --- review R1-R3: the "not now" retry path, by class --------------------------------------------------------------
// Invariant 1: a host answer acts only through the context captured when its message was SENT. Invariant 2: one
// settlement per host scan id - a stop while a scan_start is UNANSWERED hands that host scan to the coordinator
// (the machine's share zero): cancelled, polled to its final total, else the whole grant; charged once.

// Scripts the host by message: for scan `scan`, the n-th (0-based) message of `action` is taken after `proc` ms and
// answered `after` ms later (lost when `lose`). Unlisted messages go the ordinary way.
struct HostPlan {
    struct Step {
        QString action;
        int nth = 0;
        int proc = 0;
        int after = 0;
        bool lose = false;
    };
    QString scan;
    QList<Step> steps;
    bool loseRest = false; // every other message of `scan` (after its first scan_start) is answered with nothing
    QHash<QString, int> seen;
    bool apply(const QJsonObject &o, int &proc, int &after, bool &lose)
    {
        if (scan.isEmpty() || o.value("scan_id").toString() != scan)
            return false;
        const QString action = o.value("action").toString();
        const int n = seen.value(action, 0);
        seen[action] = n + 1;
        for (const Step &s : steps)
            if (s.action == action && s.nth == n) {
                proc = s.proc;
                after = s.after;
                lose = s.lose;
                return true;
            }
        if (loseRest && !(action == QLatin1String("scan_start") && n == 0)) {
            proc = 0;
            after = 0;
            lose = true;
            return true;
        }
        return false;
    }
};

// A cellular world whose first scan_start is refused "not now" (stop_pending): the retry goes at ~2.05 s.
static void retriedStartWorld(World &w, HostPlan *plan)
{
    w.server.latency = 2;
    if (w.host.startNotNow.isEmpty())
        w.host.startNotNow = {kStopPending};
    for (int i = 0; i < 6; ++i)
        w.host.outcomes[QStringLiteral("%1:xray").arg(4 + i)].durMs = 3000;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.host.script = [plan](const QJsonObject &o, int &proc, int &after, bool &lose) { return plan->apply(o, proc, after, lose); };
    w.s->open();
    w.run(50);
    plan->scan = w.s->machine().scanId();
    plan->seen.insert(QStringLiteral("scan_start"), 1); // the first (refused) start is behind us
}

static void caseStopDuringRetriedStart()
{
    g_case = QStringLiteral("stop_retried_start_taken");
    World w(capsMac(), ScanNetKind::Cellular, 6);
    HostPlan wp;
    wp.steps = {{QStringLiteral("scan_start"), 1, 0, 800, false}}; // the retry is TAKEN at once, its answer 800 ms later
    retriedStartWorld(w, &wp);
    const QString a = wp.scan;
    w.run(2150);                                   // the retry went at ~2.05 s
    CHECK_EQ(w.sentFor("scan_start", a), 2);
    w.s->stop();                                   // before its answer
    w.run(6000);
    CHECK_EQ(w.sentFor("scan_freeze", a), 0);      // no freeze to a start not answered yet (it could overtake it)
    CHECK(w.sentFor("scan_cancel", a) >= 1);
    CHECK(!w.s->machine().draining());
    const QList<qint64> wf = w.host.finals.value(a);
    CHECK(!wf.isEmpty() && wf.last() > 0);
    CHECK_EQ(w.chargesOf(a).size(), 1);            // its final total, once, by the coordinator
    CHECK_EQ(w.chargesOf(a).value(0, -1), wf.value(0, -2));
    CHECK_EQ(w.ledgerEntriesOf(wf.value(0, -2)), 1);
    CHECK_EQ(w.s->hostRecords(), 0);
    CHECK_EQ(w.crossEvents, 0);

    g_case = QStringLiteral("stop_retried_start_never_taken");
    World n(capsMac(), ScanNetKind::Cellular, 6);
    n.host.startNotNow = {kStopPending, kStopPending};
    HostPlan np;
    np.steps = {{QStringLiteral("scan_start"), 1, 0, 800, false}}; // the retry is refused at once, the refusal comes late
    retriedStartWorld(n, &np);
    n.run(2150);
    n.s->stop();
    n.run(6000);
    CHECK(!n.s->machine().draining());
    const qint64 ngrant = n.grantOf(np.scan);
    for (const ScanLedgerEntry &x : n.s->machine().ledger().entries())
        CHECK(x.bytes < ngrant);                   // never taken: zero for the host
    CHECK(n.chargesOf(np.scan).isEmpty());
    CHECK_EQ(n.s->hostRecords(), 0);

    g_case = QStringLiteral("stop_retried_start_taken_late");
    World l(capsMac(), ScanNetKind::Cellular, 6);
    HostPlan lp;
    lp.steps = {{QStringLiteral("scan_start"), 1, 800, 0, false}}; // the retry reaches the host only after the stop
    retriedStartWorld(l, &lp);
    l.run(2150);
    l.s->stop();                                   // a cancel now: unknown_scan (it overtook the start) - proves nothing
    l.run(6000);                                   // then the host takes the start: cancelled again, polled to its final
    const QList<qint64> lf = l.host.finals.value(lp.scan);
    CHECK(l.sentFor("scan_cancel", lp.scan) >= 2);
    CHECK(!lf.isEmpty());
    CHECK_EQ(l.chargesOf(lp.scan).size(), 1);
    CHECK_EQ(l.chargesOf(lp.scan).value(0, -1), lf.value(0, -2)); // what it really used, not zero, not the grant
    CHECK_EQ(l.ledgerEntriesOf(l.grantOf(lp.scan)), 0);
    CHECK_EQ(l.s->hostRecords(), 0);
}

// R2 exactly: a stop overtakes the retried start (unknown_scan), the host then takes the start but its acceptance
// is LOST (an empty answer). The coordinator cancels and polls that host scan: its final total is charged once.
// Without any further answer: the whole grant, once.
static void caseLostAcceptance()
{
    g_case = QStringLiteral("r2_lost_acceptance_final_via_poll");
    World w(capsMac(), ScanNetKind::Cellular, 6);
    HostPlan wp;
    wp.steps = {{QStringLiteral("scan_start"), 1, 800, 0, true}}; // taken 800 ms later, the "accepted" lost
    retriedStartWorld(w, &wp);
    const QString a = wp.scan;
    w.run(2150);
    w.s->stop();
    w.run(8000);
    CHECK(w.host.taken.contains(a));
    const QList<qint64> wf = w.host.finals.value(a);
    CHECK(!wf.isEmpty());
    CHECK_EQ(w.chargesOf(a).size(), 1);
    CHECK_EQ(w.chargesOf(a).value(0, -1), wf.value(0, -2)); // the final total that came with a poll
    CHECK(w.chargesOf(a).value(0, -1) >= w.host.spentOf(a));
    CHECK_EQ(w.ledgerEntriesOf(w.grantOf(a)), 0);
    CHECK_EQ(w.s->hostRecords(), 0);
    CHECK(!w.s->machine().draining());

    g_case = QStringLiteral("r2_lost_acceptance_no_answer");
    World n(capsMac(), ScanNetKind::Cellular, 6);
    HostPlan np;
    np.steps = {{QStringLiteral("scan_start"), 1, 800, 0, true}};
    np.loseRest = true;                            // and nothing about it is ever answered again
    retriedStartWorld(n, &np);
    n.run(2150);
    n.s->stop();
    n.run(12000);
    const qint64 g = n.grantOf(np.scan);
    CHECK(g > 0);
    CHECK_EQ(n.chargesOf(np.scan).size(), 1);
    CHECK_EQ(n.chargesOf(np.scan).value(0, -1), g); // never zero by default: the whole grant
    CHECK_EQ(n.ledgerEntriesOf(g), 1);              // once
    CHECK(n.sentFor("scan_poll", np.scan) >= 1);    // it was asked (bounded)
    n.run(30000);
    CHECK_EQ(n.ledgerEntriesOf(g), 1);
    CHECK_EQ(n.s->hostRecords(), 0);
    CHECK(n.s->pollsActive() == 0 && !n.s->machine().draining());

    // Its acceptance not answered within the start's bound (scan_stop_ms): the whole grant; the "accepted" that comes
    // after is told to stop (one cancel) and adds nothing.
    g_case = QStringLiteral("late_ack_after_conservative");
    World c(capsMac(), ScanNetKind::Cellular, 6);
    HostPlan cp;
    cp.steps = {{QStringLiteral("scan_start"), 1, 0, 9000, false}, // taken at once, answered 9 s later
                {QStringLiteral("scan_cancel"), 0, 0, 0, true}};   // the first cancel's answer lost
    retriedStartWorld(c, &cp);
    c.run(2150);
    c.s->stop();
    c.run(8500);                                   // 10.7 s: the bound passed
    const qint64 cg = c.grantOf(cp.scan);
    CHECK_EQ(c.chargesOf(cp.scan).size(), 1);
    CHECK_EQ(c.chargesOf(cp.scan).value(0, -1), cg);
    const int cc = c.sentFor("scan_cancel", cp.scan);
    c.run(3000);                                   // the late "accepted" at ~11 s
    CHECK_EQ(c.sentFor("scan_cancel", cp.scan), cc + 1);
    CHECK_EQ(c.chargesOf(cp.scan).size(), 1);
    CHECK_EQ(c.ledgerEntriesOf(cg), 1);
    c.run(10000);
    CHECK_EQ(c.s->hostRecords(), 0);

    // The retried start refused, that refusal LOST: unknown_scan to a cancel sent after the (empty) answer proves it
    // never ran - zero, not the grant.
    g_case = QStringLiteral("lost_refusal_unknown_is_zero");
    World z(capsMac(), ScanNetKind::Cellular, 6);
    z.host.startNotNow = {kStopPending, kStopPending};
    HostPlan zp;
    zp.steps = {{QStringLiteral("scan_start"), 1, 0, 800, true}};
    retriedStartWorld(z, &zp);
    z.run(2150);
    z.s->stop();
    z.run(6000);
    CHECK(!z.host.taken.contains(zp.scan));
    CHECK(z.sentFor("scan_cancel", zp.scan) >= 2);
    CHECK(z.chargesOf(zp.scan).isEmpty());
    CHECK_EQ(z.ledgerEntriesOf(z.grantOf(zp.scan)), 0);
    CHECK_EQ(z.s->hostRecords(), 0);
}

// R3: the retried start was taken, its acknowledgement is late; the stop settles it (its final, charged), the network
// changes, then the late acknowledgement comes: no second cancel, no second charge.
static void caseLateAckAfterSettled()
{
    g_case = QStringLiteral("r3_late_ack_after_settled");
    World w(capsMac(), ScanNetKind::Cellular, 6);
    w.host.cancel = FakeHost::Cancel::FinalInAck;  // the engine: the final total in the cancel ack, and the SAME again
    HostPlan wp;
    wp.steps = {{QStringLiteral("scan_start"), 1, 0, 3000, false}};
    retriedStartWorld(w, &wp);
    const QString a = wp.scan;
    w.run(2150);
    w.s->stop();
    w.run(700);
    const QList<qint64> wf = w.host.finals.value(a);
    CHECK(!wf.isEmpty());
    CHECK_EQ(w.chargesOf(a).size(), 1);
    w.engine.net.appSources[0].counter = 9;        // the network changes before the late acknowledgement
    w.s->networkChanged();
    const int cancels = w.sentFor("scan_cancel", a);
    w.run(10000);                                  // the late "accepted" arrives at ~5 s
    CHECK_EQ(w.sentFor("scan_cancel", a), cancels);
    CHECK_EQ(w.chargesOf(a).size(), 1);
    CHECK_EQ(w.chargesOf(a).value(0, -1), wf.value(0, -2));
    CHECK_EQ(w.ledgerEntriesOf(wf.value(0, -2)), 1);
    CHECK_EQ(w.s->hostRecords(), 0);

    g_case = QStringLiteral("r3_machine_settled_no_second_charge");
    World m(capsMac(), ScanNetKind::Cellular, 6);
    m.host.cancel = FakeHost::Cancel::FinalInAck;
    m.host.freeze = FakeHost::Freeze::NoAck;       // the machine settles by its own rule: the whole grant
    HostPlan mp;
    retriedStartWorld(m, &mp);
    m.run(2150);                                   // the retry answered at once: the machine owns it
    m.s->stop();
    m.run(3000);
    const qint64 mg = m.grantOf(mp.scan);
    CHECK(mg > 0);
    CHECK_EQ(m.ledgerEntriesOf(mg), 0);            // the grant only inside the machine's one entry (with the app side)
    CHECK(m.chargesOf(mp.scan).isEmpty());         // the machine charged it; nothing here
    m.run(10000);
    CHECK(m.chargesOf(mp.scan).isEmpty());
    CHECK_EQ(m.s->hostRecords(), 0);
}

// An unknown_scan that overtook a start still in flight proves nothing: the start is taken later - its final total
// is charged, never zero.
static void caseUnknownOvertakesStart()
{
    g_case = QStringLiteral("unknown_scan_overtakes_start");
    World w(capsMac(), ScanNetKind::Cellular, 6);
    HostPlan wp;
    wp.steps = {{QStringLiteral("scan_start"), 1, 800, 0, false}, {QStringLiteral("scan_cancel"), 0, 0, 0, false}};
    retriedStartWorld(w, &wp);
    const QString a = wp.scan;
    w.run(2150);
    w.s->stop();
    w.run(300);
    CHECK(w.chargesOf(a).isEmpty());               // the first cancel's unknown_scan settled nothing
    w.run(8000);
    const QList<qint64> wf = w.host.finals.value(a);
    CHECK(!wf.isEmpty() && wf.value(0) > 0);
    CHECK_EQ(w.chargesOf(a).size(), 1);
    CHECK_EQ(w.chargesOf(a).value(0, -1), wf.value(0, -2));
    CHECK_EQ(w.s->hostRecords(), 0);
}

// Duplicate final totals (a cancel ack with its final, a poll's final, the engine's repeated cancel) in any order: the
// host scan is charged once, at that total.
static void caseDuplicateFinals()
{
    struct Order {
        const char *name;
        QList<HostPlan::Step> steps;
    };
    const QList<Order> orders = {
        // the poll's final first, the first cancel's ack (with the same final) after it
        {"poll_then_cancel_ack", {{QStringLiteral("scan_start"), 1, 0, 600, false}, {QStringLiteral("scan_cancel"), 0, 0, 1500, false}}},
        // the cancel ack's final first, a poll in flight brings it again
        {"cancel_ack_then_poll", {{QStringLiteral("scan_start"), 1, 0, 600, false}, {QStringLiteral("scan_cancel"), 0, 0, 1200, false},
                                  {QStringLiteral("scan_poll"), 0, 0, 1000, false}}},
        // the first cancel's answer lost: a second cancel (the engine answers the same final again) and the polls
        {"repeated_cancel", {{QStringLiteral("scan_start"), 1, 0, 600, false}, {QStringLiteral("scan_cancel"), 0, 0, 50, true},
                             {QStringLiteral("scan_poll"), 0, 0, 700, false}}},
    };
    for (const Order &o : orders) {
        g_case = QStringLiteral("duplicate_finals_%1").arg(QLatin1String(o.name));
        World w(capsMac(), ScanNetKind::Cellular, 6);
        w.host.cancel = FakeHost::Cancel::FinalInAck;
        HostPlan p;
        p.steps = o.steps;
        retriedStartWorld(w, &p);
        w.run(2150);
        w.s->stop();
        w.run(8000);
        const QList<qint64> f = w.host.finals.value(p.scan);
        CHECK(f.size() >= 2);                      // the host did report it more than once
        for (qint64 x : f)
            CHECK_EQ(x, f.value(0));               // the same total each time (the engine's rule)
        CHECK_EQ(w.chargesOf(p.scan).size(), 1);
        CHECK_EQ(w.chargesOf(p.scan).value(0, -1), f.value(0, -2));
        CHECK_EQ(w.ledgerEntriesOf(f.value(0, -2)), 1);
        CHECK_EQ(w.s->hostRecords(), 0);
    }
}

// The settlement record's bound: a host that never answers one message (against IScanHost's rule) - the record is
// forgotten scan_stop_ms after it settled; the very late answer then changes nothing.
static void caseRecordBound()
{
    g_case = QStringLiteral("record_forgotten_at_bound");
    World w(capsMac(), ScanNetKind::Cellular, 6);
    HostPlan p;
    p.steps = {{QStringLiteral("scan_start"), 1, 0, 300, false}, {QStringLiteral("scan_cancel"), 0, 0, 600000, false}};
    retriedStartWorld(w, &p);
    w.run(2150);
    w.s->stop();
    w.run(4000);
    CHECK_EQ(w.chargesOf(p.scan).size(), 1);       // settled by a poll's final; the first cancel still unanswered
    CHECK_EQ(w.s->hostRecords(), 1);
    w.run(10000);
    CHECK_EQ(w.s->hostRecords(), 0);               // forgotten within scan_stop_ms of settling
    w.run(600000);                                 // the cancel's answer finally comes
    CHECK_EQ(w.chargesOf(p.scan).size(), 1);
    CHECK_EQ(w.s->hostRecords(), 0);
}

// R1 exactly: scan A's scan_add is refused "not now", but that answer arrives only after a network change started
// scan B with the SAME provider profiles. B is never touched; A's add is not sent again; every seat released once.
static void caseLateAddRefusal()
{
    g_case = QStringLiteral("r1_add_refusal_after_network_change");
    World w(capsMac(), ScanNetKind::Wifi, 4);
    w.host.addNotNow = {kStopPending};
    for (const QString &pid : kPids)               // B's provider probes still run when A's refusal arrives
        w.host.outcomes[QStringLiteral("up:") + pid].durMs = 4000;
    HostPlan p;
    p.steps = {{QStringLiteral("scan_add"), 0, 0, 1500, false}}; // A's first add: refused at once, the answer 1.5 s later
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.host.script = [&p](const QJsonObject &o, int &proc, int &after, bool &lose) { return p.apply(o, proc, after, lose); };
    p.scan = QStringLiteral("-"); // set below, before the first add
    w.s->open();
    w.run(20);
    p.scan = w.s->machine().scanId();
    const QString a = p.scan;
    w.run(380);
    const int aAdds = w.sentFor("scan_add", a);
    CHECK(aAdds >= 1);                             // A's first add is out, its answer not in yet
    w.engine.net.appSources[0].counter = 7;        // the network changes: scan B, the same profiles
    w.s->networkChanged();
    w.run(20000);
    CHECK(w.s->machine().scanId() != a);
    CHECK_EQ(w.sentFor("scan_add", a), aAdds);     // A's refused add never sent again
    for (int i = 0; i < kPids.size(); ++i)         // and never refused B's candidates
        CHECK_EQ(w.row(QStringLiteral("up:") + kPids.at(i)).value("state").toString(), QStringLiteral("works"));
    for (const QString &e : w.hostEvents)
        CHECK(!e.startsWith(QLatin1String("candidate_refused")));
    CHECK_EQ(w.server.releasedLeases.size(), 6);   // A's three and B's three, each once
    CHECK_EQ(QSet<QString>(w.server.releasedLeases.begin(), w.server.releasedLeases.end()).size(), 6);
    CHECK_EQ(w.crossEvents, 0);
}

static void longProbes(World &w, int ms)
{
    for (const QString &id : w.host.outcomes.keys())
        w.host.outcomes[id].durMs = ms;
}

static bool scanning(const World &w) { return w.phase() == QLatin1String("reach") || w.phase() == QLatin1String("data"); }

// Review 16.11 (progress before ownership): scan A's second poll is taken at once on G1 and answered 1.2 s later; the
// host's path monitor counts a change meanwhile (G1 -> G2, scan B starts on G2); A's answer (G1) comes while A still
// drains. It settles A's bytes only: B is neither cancelled nor restarted, the tuple keeps G2, A is charged once.
static void caseLateProgressOfOlderScan()
{
    g_case = QStringLiteral("late_progress_of_older_scan");
    World w;
    w.host.genKnown = true;                        // G1 (counter 1) joins the tuple at the open
    longProbes(w, 6000);                           // B still runs when A's answer arrives
    HostPlan p;
    p.scan = QStringLiteral("-");
    p.steps = {{QStringLiteral("scan_poll"), 1, 0, 1200, false}};
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.host.script = [&p](const QJsonObject &o, int &proc, int &after, bool &lose) { return p.apply(o, proc, after, lose); };
    w.s->open();
    w.run(20);
    const QString a = w.s->machine().scanId();
    p.scan = a;
    for (int i = 0; i < 300 && w.sentFor("scan_poll", a) < 2; ++i)
        w.run(10);
    CHECK_EQ(w.sentFor("scan_poll", a), 2);        // A's held poll is out: answered on G1
    w.host.gen.counter = 2;                        // G2
    w.host.onGenerationChanged();
    w.run(300);
    const QString b = w.s->machine().scanId();
    CHECK(b != a);
    CHECK_EQ(w.host.count("scan_start"), 2);
    CHECK(scanning(w));
    CHECK(w.s->machine().draining());              // A is still polled: its answer reaches onPollReply
    const QString aProgress = QStringLiteral("host_progress ") + a;
    const int before = w.hostEvents.count(aProgress);
    w.run(1000);                                   // A's answer (G1) arrives
    CHECK(w.hostEvents.count(aProgress) > before); // delivered: A's bytes
    CHECK_EQ(w.s->machine().scanId(), b);          // B neither restarted...
    CHECK_EQ(w.host.count("scan_start"), 2);
    CHECK_EQ(w.sentFor("scan_freeze", b), 0);      // ...nor cancelled
    CHECK_EQ(w.sentFor("scan_cancel", b), 0);
    CHECK(scanning(w));
    const ScanNetSource *in = scanNetSourceOf(w.s->lastNetwork().sources, QStringLiteral("service"));
    CHECK(in != nullptr && in->counter == 2);      // the tuple keeps G2
    w.run(20000);
    CHECK_EQ(w.phase(), QStringLiteral("done"));
    CHECK_EQ(w.host.count("scan_start"), 2);
    CHECK(!w.s->machine().draining());
    CHECK_EQ(w.host.finals.value(a).size(), 1);    // A ended at the host, reported its final once
    CHECK(w.chargesOf(a).isEmpty());               // the machine settled A; nothing charged here as well
    CHECK_EQ(w.ledgerCount(), 2);                  // one ledger entry for A, one for B
    CHECK_EQ(w.s->hostRecords(), 0);
    CHECK_EQ(w.crossEvents, 0);

    // Ownership on its own: A's held poll is taken only after the path moved on again (G3), so its late answer
    // carries a NEWER element than B's G2. It still settles only A: B is restarted by its OWN next report of G3.
    g_case = QStringLiteral("late_progress_newer_gen_of_older_scan");
    World n;
    n.host.genKnown = true;
    longProbes(n, 6000);
    QString sa = QStringLiteral("-"), sb = QStringLiteral("-");
    int aPolls = 0, bPolls = 0;
    n.host.script = [&](const QJsonObject &o, int &proc, int &after, bool &lose) {
        if (o.value("action").toString() != QLatin1String("scan_poll"))
            return false;
        const QString id = o.value("scan_id").toString();
        lose = false;
        if (id == sa && aPolls++ == 1) { // A's second poll: taken 900 ms later, answered at once
            proc = 900;
            after = 0;
            return true;
        }
        if (id == sb && bPolls++ == 0) { // B's first poll: taken at once (G2), answered after A's
            proc = 0;
            after = 700;
            return true;
        }
        return false;
    };
    n.liveOn(QStringLiteral("4:xray"));
    n.start();
    n.s->open();
    n.run(20);
    const QString na = n.s->machine().scanId();
    sa = na;
    for (int i = 0; i < 300 && n.sentFor("scan_poll", na) < 2; ++i)
        n.run(10);
    CHECK_EQ(n.sentFor("scan_poll", na), 2);
    const qint64 t0 = n.clock.t;
    n.host.gen.counter = 2;                        // G2: B starts
    n.host.onGenerationChanged();
    const QString nb = n.s->machine().scanId();
    CHECK(nb != na);
    sb = nb;
    n.ev.at(800, [&n]() { n.host.gen.counter = 3; }); // G3, before the host takes A's held poll
    n.runUntil(t0 + 790);
    CHECK_EQ(n.sentFor("scan_poll", nb), 1);       // B's only poll so far is out, answered on G2
    n.runUntil(t0 + 905);                          // A's answer (G3) has come
    CHECK_EQ(n.s->machine().scanId(), nb);         // it did not restart B
    CHECK_EQ(n.sentFor("scan_freeze", nb), 0);
    in = scanNetSourceOf(n.s->lastNetwork().sources, QStringLiteral("service"));
    CHECK(in != nullptr && in->counter == 2);
    n.run(1500);                                   // B's own next report of G3
    in = scanNetSourceOf(n.s->lastNetwork().sources, QStringLiteral("service"));
    CHECK(in != nullptr && in->counter == 3);
    CHECK(n.s->machine().scanId() != nb);
    n.run(20000);
    CHECK(!n.s->machine().draining());
    CHECK_EQ(n.host.finals.value(na).size(), 1);
    CHECK(n.chargesOf(na).isEmpty());
    CHECK_EQ(n.s->hostRecords(), 0);
    CHECK_EQ(n.crossEvents, 0);
}

static int manifestCalls(const World &w)
{
    int n = 0;
    for (const IScanHttp::Request &r : w.server.calls)
        n += r.url.contains(QLatin1String("/v1/scan/manifest")) ? 1 : 0;
    return n;
}

// Review 16.11 (the same shape in scan_caps): an iOS-like host reports its element in scan_caps and scan_progress. A
// caps query is taken at once on G1 and answered 1.5 s later; meanwhile the current scan's progress moves the element
// to G2 (a higher counter, or a new monitor start) and B's manifest waits for that caps answer. The late G1 never
// moves the tuple back (before: G1 restored, B retargeted to it, then G2 again - two more network changes, two more
// manifest fetches): B is fetched once and runs on G2, nothing restarts it. Then the last caps element (G1, from the
// open) is read again on an availability event: still the past, the result stays.
static void caseLateCapsGen()
{
    for (const bool newEpoch : {false, true}) {
        g_case = QStringLiteral("late_caps_gen_%1").arg(QLatin1String(newEpoch ? "left_epoch" : "older_counter"));
        World w;
        w.host.capsGen = true;
        longProbes(w, 3000);
        int caps = 0;
        int holdCaps = -1;
        w.host.script = [&caps, &holdCaps](const QJsonObject &o, int &proc, int &after, bool &lose) {
            if (o.value("action").toString() != QLatin1String("scan_caps") || caps++ != holdCaps)
                return false;
            proc = 0;
            after = 1500;
            lose = false;
            return true;
        };
        w.liveOn(QStringLiteral("4:xray"));
        w.start();                                 // the construction's caps: G1 known before the open
        w.run(20);
        w.s->open();                               // G1 joins the tuple
        w.run(1200);
        const QString a = w.s->machine().scanId();
        CHECK(scanning(w));
        holdCaps = caps;
        const qint64 tHold = w.clock.t;
        w.host.onAvailabilityChanged();            // still available: scan_caps asked again (held, G1)
        w.run(10);
        CHECK_EQ(w.host.count("scan_caps"), holdCaps + 1);
        if (newEpoch) {
            w.host.gen.epoch = 0x7a7a7a7a7a7a7a7aULL; // the extension restarted: a new monitor start
            w.host.gen.counter = 0;
        } else {
            w.host.gen.counter = 2;
        }
        const ScanNetSource g2 = w.host.gen;
        w.run(600);                                // A's next progress carries G2: A ends, B waits for the caps
        CHECK(w.s->machine().scanId() != a);
        const int fetched = manifestCalls(w);      // A's and B's
        w.runUntil(tHold + 1500);                  // the held caps answer (G1) has just come
        const ScanNetSource *in = scanNetSourceOf(w.s->lastNetwork().sources, QStringLiteral("service"));
        CHECK(in != nullptr && *in == g2);         // the tuple keeps G2
        w.run(2000);                               // B started
        const QString b = w.s->machine().scanId();
        CHECK_EQ(w.host.count("scan_start"), 2);
        CHECK_EQ(manifestCalls(w), fetched);       // no manifest fetched again for a restored G1
        in = scanNetSourceOf(w.s->lastNetwork().sources, QStringLiteral("service"));
        CHECK(in != nullptr && *in == g2);
        w.run(20000);
        CHECK_EQ(w.s->machine().scanId(), b);
        CHECK_EQ(w.host.count("scan_start"), 2);   // B never restarted
        CHECK_EQ(w.phase(), QStringLiteral("done"));
        w.host.onAvailabilityChanged();            // the last caps element read again (G1 from the open)
        w.run(50);
        in = scanNetSourceOf(w.s->lastNetwork().sources, QStringLiteral("service"));
        CHECK(in != nullptr && *in == g2);
        CHECK_EQ(w.phase(), QStringLiteral("done")); // the result is not voided as "network changed"
        CHECK_EQ(w.crossEvents, 0);
    }
}

// --- property: random answer ORDERS for one start / "not now" retry / stop / network change sequence ---------------
struct Rng {
    quint64 s;
    explicit Rng(quint64 seed) : s(seed * 0x9E3779B97F4A7C15ULL + 0x2545F4914F6CDD1DULL) {}
    quint64 next()
    {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
    int in(int lo, int hi) { return lo + int(next() % quint64(hi - lo + 1)); }
    bool chance(int pct) { return in(0, 99) < pct; }
};

static const QList<QByteArray> kNotNowAll = {kStopPending, kTunnelChanged, kStaleEpoch, kStopping};

// Every message of scan A (after its first, refused start) is taken at a random moment, answered at a random moment
// later, or its answer lost; a "not now" retry, a stop and a network change land at random moments.
struct RandomRun {
    QString a;
    bool viaStop = false;
    int httpAtChange = -1;
};

static void randomSequence(World &w, Rng &rng, RandomRun &run, bool cellularFirst)
{
    w.host.replaceForgets = true;
    w.host.cancel = rng.chance(50) ? FakeHost::Cancel::FinalInAck : FakeHost::Cancel::FinalInPoll;
    w.host.startNotNow = {kNotNowAll.at(rng.in(0, kNotNowAll.size() - 1))};
    w.start();
    w.host.script = [&w, &rng, &run](const QJsonObject &o, int &proc, int &after, bool &lose) {
        if (run.a.isEmpty() || o.value("scan_id").toString() != run.a)
            return false;
        proc = rng.in(0, 2500);
        after = rng.in(0, 2500);
        lose = rng.chance(25);
        Q_UNUSED(w);
        return true;
    };
    w.s->open();
    w.run(200); // A's first scan_start went out (~80 ms) and was refused "not now"
    run.a = w.s->machine().scanId();
    const auto change = [&w, &run, cellularFirst]() {
        run.httpAtChange = w.http.sent.size();
        if (cellularFirst) {
            w.engine.net.kind = ScanNetKind::Wifi;
            w.engine.net.reportingKey = QStringLiteral("wifi");
        }
        w.engine.net.appSources[0].counter += 1;
        w.s->networkChanged();
    };
    if (rng.chance(80)) // the tunnel's report (tunnel_changed / stale_epoch wait for it; sometimes it never comes)
        w.ev.at(rng.in(0, 2400), [&w]() { w.s->engineStateChanged(); });
    const int tEnd = rng.in(0, 6000);
    run.viaStop = rng.chance(50);
    if (run.viaStop) {
        w.ev.at(tEnd, [&w]() { w.s->stop(); });
        const int tNet = tEnd + rng.in(0, 3000);
        w.ev.at(tNet, change);
        w.ev.at(tNet + rng.in(1100, 2500), [&w]() { w.s->open(); });
    } else {
        w.ev.at(tEnd, change);
        w.ev.at(tEnd + rng.in(1100, 2500), [&w]() { w.s->open(); }); // a no-op while B scans
    }
    w.run(45000);
}

// (a) no machine event of scan B caused by an answer of scan A; (b) per host scan id the ledger got its host charge
// exactly once and never below what the engine reported or spent; settlement records all forgotten.
static void propertyBytes()
{
    int withB = 0, coordinatorSettled = 0;
    for (int seed = 1; seed <= 200; ++seed) {
        g_case = QStringLiteral("property_bytes_seed_%1").arg(seed);
        Rng rng{quint64(seed)};
        RandomRun run;
        World w(capsMac(), ScanNetKind::Cellular, 2);
        w.server.upstream = QJsonArray(); // no seats here: every cellular byte is A's manifest or A's host scan
        for (int i = 0; i < 2; ++i)
            w.host.outcomes[QStringLiteral("%1:xray").arg(4 + i)].durMs = 60000;
        randomSequence(w, rng, run, true);
        const QString a = run.a;
        withB += w.s->machine().scanId() != a ? 1 : 0;
        coordinatorSettled += w.chargesOf(a).isEmpty() ? 0 : 1;
        // A ran on cellular, everything after the change on Wi-Fi: the cellular entries are A's alone.
        qint64 appA = 0;
        for (int i = 0; i < run.httpAtChange && i < w.http.sent.size(); ++i)
            appA += w.http.sent.at(i).resp.bytes;
        const qint64 hostA = w.ledgerSum(1) - appA;
        const qint64 g = w.grantOf(a);
        QSet<qint64> allowed{g};
        for (qint64 f : w.host.finals.value(a))
            allowed << f;
        for (qint64 b : w.host.freezeBounds.value(a))
            allowed << b;
        if (!w.host.taken.contains(a))
            allowed << 0;
        qint64 floor = w.host.spentOf(a);
        for (qint64 f : w.host.finals.value(a))
            floor = qMax(floor, f);
        const bool once = allowed.contains(hostA);
        CHECK(once);                               // exactly one of its legitimate charges - never two of them
        CHECK(hostA >= floor);                     // never below its final total / what it spent
        if (!once || hostA < floor)
            std::fprintf(stderr, "  seed %d: host charge %lld (grant %lld, floor %lld, taken %d, finals %d, coordinator %d)\n",
                         seed, (long long)hostA, (long long)g, (long long)floor, int(w.host.taken.contains(a)),
                         int(w.host.finals.value(a).size()), int(w.chargesOf(a).size()));
        CHECK(w.chargesOf(a).size() <= 1);
        CHECK_EQ(w.crossEvents, 0);
        CHECK_EQ(w.s->hostRecords(), 0);
        CHECK(!w.s->machine().draining());
    }
    g_case = QStringLiteral("property_bytes_coverage");
    CHECK(withB >= 50);                            // the sequence did start scan B in many runs
    CHECK(coordinatorSettled >= 20);               // and handed unanswered starts to the coordinator in many
    std::printf("property_bytes: 200 runs, scan B in %d, coordinator-settled in %d\n", withB, coordinatorSettled);
}

// (a) and (c) with seats: every lease id granted is released, once.
static void propertySeats()
{
    int withB = 0;
    for (int seed = 1; seed <= 120; ++seed) {
        g_case = QStringLiteral("property_seats_seed_%1").arg(seed);
        Rng rng{quint64(seed) + 1000};
        RandomRun run;
        World w(capsMac(), ScanNetKind::Wifi, 2);
        for (int i = 0; i < 2; ++i)
            w.host.outcomes[QStringLiteral("%1:xray").arg(4 + i)].durMs = 60000;
        for (const QString &pid : kPids)
            w.host.outcomes[QStringLiteral("up:") + pid].durMs = rng.chance(50) ? 60000 : 1500;
        if (rng.chance(50))
            w.host.addNotNow = {kNotNowAll.at(rng.in(0, kNotNowAll.size() - 1))};
        randomSequence(w, rng, run, false);
        withB += w.s->machine().scanId() != run.a ? 1 : 0;
        QSet<QString> released;
        for (const QString &l : w.server.releasedLeases)
            released << l;
        CHECK_EQ(released.size(), w.server.releasedLeases.size()); // no seat released twice
        for (int i = 1; i <= w.server.leaseSerial; ++i)
            CHECK(released.contains(QStringLiteral("LEASEIDLEASEIDLEASEIDLEASEID%1").arg(i, 4, 10, QLatin1Char('0'))));
        CHECK_EQ(w.crossEvents, 0);
        CHECK_EQ(w.s->hostRecords(), 0);
    }
    g_case = QStringLiteral("property_seats_coverage");
    CHECK(withB >= 30);
    std::printf("property_seats: 120 runs, scan B in %d\n", withB);
}

// --- review F1 / F5 / F2: replies bound to their scan, the wire allowance of a probe ------------------------

// F1: a live-probe result that comes after the network changed (a new scan probes the same live node) never
// proves the new scan's row; its bytes are still accounted.
static void caseStaleLiveProbe()
{
    g_case = QStringLiteral("stale_live_probe");
    World w;
    // runner calls: A warm 50 ms, A data 3000 ms (good, late), B warm 50 ms, B data 4000 ms (BAD digest)
    w.liveScript = {{50, false}, {3000, false}, {50, false}, {4000, true}};
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(400);
    CHECK_EQ(w.liveProbes.size(), 2);           // A's data request is in flight
    const QString a = w.s->machine().scanId();
    w.engine.net.appSources[0].counter = 7;    // the network changes: scan B
    w.s->networkChanged();
    w.run(20000);
    CHECK(w.s->machine().scanId() != a);
    CHECK_EQ(w.liveProbes.size(), 4);
    CHECK(w.rowFlag(QStringLiteral("4:xray"), "live_unverified")); // only B's own (bad) result counts
    CHECK(w.logsClean());
}

// F5: a probe-batch reply that comes after the network changed never touches the new scan: its seats are
// released at once, the new scan's leases and verdicts stay its own.
static void caseStaleBatch()
{
    g_case = QStringLiteral("stale_batch");
    World w(capsMac(), ScanNetKind::Wifi, 4);
    w.server.batchLatency = 1500;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(300);
    CHECK_EQ(w.http.count("/v1/upstream/lease/probe-batch"), 1); // A's batch in flight
    w.engine.net.appSources[0].counter = 7;
    w.s->networkChanged();
    w.run(1400); // A's reply (granted 0001..0003) arrives; B's is still in flight
    QStringList aLeases;
    for (int i = 1; i <= 3; ++i)
        aLeases << QStringLiteral("LEASEIDLEASEIDLEASEIDLEASEID%1").arg(i, 4, 10, QLatin1Char('0'));
    for (const QString &l : aLeases)
        CHECK(w.server.releasedLeases.contains(l)); // released at once, not handed to scan B
    CHECK_EQ(w.host.count("scan_add"), 0);         // nothing of A reached B's host scan
    w.run(20000);
    for (int i = 0; i < kPids.size(); ++i)
        CHECK_EQ(w.row(QStringLiteral("up:") + kPids.at(i)).value("state").toString(), QStringLiteral("works"));
    // B's grants (0004..0006) were probed with their own lease ids and released by B
    const QJsonObject *add = w.host.lastRequest("scan_add");
    CHECK(add != nullptr);
    for (int i = 4; i <= 6; ++i)
        CHECK(w.server.releasedLeases.contains(QStringLiteral("LEASEIDLEASEIDLEASEIDLEASEID%1").arg(i, 4, 10, QLatin1Char('0'))));
    CHECK_EQ(w.server.releasedLeases.size(), 6);
}

// The light checks' facts belong to the scan / network / live node that asked: after a change a late fact of
// the old check is dropped (here the new check never answers: its card rows end unknown, not the old facts).
static void caseStaleLightFacts()
{
    g_case = QStringLiteral("stale_light_facts");
    World w;
    w.lightAnswers = 1;     // only the first light check (scan A's) ever answers
    w.lightDelayMs = 600;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->open();
    w.run(200);
    CHECK_EQ(w.engine.lights, 1);
    w.engine.net.appSources[0].counter = 7;
    w.s->networkChanged();
    w.run(20000);
    CHECK(w.engine.lights >= 2);
    const QVariantMap card = w.s->view().value("card").toMap();
    CHECK_EQ(card.value("sites").toMap().value("state").toString(), QStringLiteral("unknown"));
}

// F2: the live-tunnel probe's allowance is enforced on the wire (headers + body as read, aborted at once) and
// the ledger gets what really came - an oversized error body, oversized headers - never a clamped figure.
static void caseWireCap()
{
    g_case = QStringLiteral("wire_cap");
    QTcpServer srv;
    CHECK(srv.listen(QHostAddress::LocalHost, 0));
    QString mode = QStringLiteral("big_error");
    qint64 streamed = 0;
    QObject::connect(&srv, &QTcpServer::newConnection, [&srv, &mode, &streamed]() {
        while (QTcpSocket *c = srv.nextPendingConnection()) {
            QObject::connect(c, &QTcpSocket::readyRead, c, [c, &mode, &streamed]() {
                c->readAll();
                if (mode == QLatin1String("stream")) {
                    // an unbounded body: written as fast as the socket takes it, until the client goes
                    c->write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n");
                    auto *t = new QTimer(c);
                    QObject::connect(t, &QTimer::timeout, c, [c, &streamed]() {
                        if (c->state() != QAbstractSocket::ConnectedState || c->bytesToWrite() > 262144)
                            return;
                        const QByteArray chunk(65536, 's');
                        streamed += c->write(chunk);
                    });
                    t->start(2);
                    return;
                }
                if (mode == QLatin1String("big_headers")) {
                    c->write("HTTP/1.1 200 OK\r\nX-Pad: " + QByteArray(60000, 'h') + "\r\nContent-Length: 4\r\n\r\nbody");
                } else {
                    const QByteArray body(200000, 'e');
                    c->write("HTTP/1.1 503 Service Unavailable\r\nContent-Length: " + QByteArray::number(body.size()) + "\r\n\r\n");
                    c->write(body);
                }
            });
        }
    });
    QNetworkAccessManager nam;
    UpstreamLeaseClient lease;
    lease.configure(&nam, []() { return QString(); }, QString(), []() { return QString(); });
    const QString base = QStringLiteral("http://127.0.0.1:%1").arg(srv.serverPort());
    const auto run = [&](qint64 cap, qint64 bytes) {
        UpstreamLeaseClient::ProbeRequest r;
        r.base = base;
        r.scanToken = QStringLiteral("tsc1.test");
        r.bytes = bytes;
        r.nonce = scanProbeNonce();
        r.timeoutMs = 5000;
        r.maxWireBytes = cap;
        bool done = false;
        UpstreamProbeFacts got;
        lease.runProbe(r, [&](const UpstreamProbeFacts &f) {
            got = f;
            done = true;
        });
        QElapsedTimer t;
        t.start();
        while (!done && t.elapsed() < 6000)
            QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
        CHECK(done);
        return got;
    };
    // an oversized error body: cut at the allowance, the count is what was read (one chunk past it at most)
    UpstreamProbeFacts e = run(30000, 65536);
    CHECK(e.cutAtCap);
    CHECK(e.wireBytes <= 30000);             // the app never READ more than the allowance
    CHECK(e.wireBytes > 30000 - 16384);
    // oversized headers: counted, cut
    mode = QStringLiteral("big_headers");
    UpstreamProbeFacts h = run(30000, 65536);
    CHECK(h.cutAtCap);
    CHECK(h.wireBytes >= 60000);
    // an unbounded streamed body: the bytes the app reads never pass the allowance, whatever the peer sends
    mode = QStringLiteral("stream");
    UpstreamProbeFacts st = run(30000, 65536);
    CHECK(st.cutAtCap);
    CHECK(st.wireBytes <= 30000);
    CHECK(streamed > st.wireBytes); // the peer did send more: it never reached the app
    mode = QStringLiteral("big_error");
    // no allowance (the upstream session's data check): today's behaviour - the body bounded by `bytes` only
    mode = QStringLiteral("big_error");
    UpstreamProbeFacts d = run(-1, 65536);
    CHECK(!d.cutAtCap);
    CHECK(d.bytesReceived > 65536); // read until past `bytes`, then aborted, as before

    // the coordinator's live probe through the real runner: the ledger figure is what came, past the allowance
    mode = QStringLiteral("big_headers");
    ScanSettingsStore store;
    ScanApiClient api(nullptr, &store);
    api.configure([]() { return QString(); }, []() { return QString(); }, []() { return QString(); });
    api.setNetworkManager(&nam);
    ScanProbeFacts got;
    bool done = false;
    const qint64 cost = 40000;
    api.liveProbe(base, QStringLiteral("tsc1.test"), QString(), 1024, 65536, cost, 5000, [&](const ScanProbeFacts &f) {
        got = f;
        done = true;
    });
    QElapsedTimer t;
    t.start();
    while (!done && t.elapsed() < 6000)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
    CHECK(done);
    CHECK(got.error == ScanProbeError::Budget);
    CHECK(got.spentBytes > cost);                 // reported as is, never clamped to the allowance
    CHECK(got.spentBytes <= 8192 + 60000 + 512);  // and the transfer stopped at the headers
    // an oversized error body: stopped by the warm request's own body bound, counted as read
    mode = QStringLiteral("big_error");
    done = false;
    api.liveProbe(base, QStringLiteral("tsc1.test"), QString(), 1024, 65536, cost, 5000, [&](const ScanProbeFacts &f) {
        got = f;
        done = true;
    });
    t.restart();
    while (!done && t.elapsed() < 6000)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
    CHECK(done);
    CHECK_EQ(got.httpStatus, 503);
    CHECK(got.spentBytes > 8192 + 1024);          // more than the body asked for: what really came
    CHECK(got.spentBytes <= cost);
}

// The shade queue surface: a machine shade shows, hides after its hold, frees the slot.
static void caseShade()
{
    g_case = QStringLiteral("shade");
    World w;
    w.liveOn(QStringLiteral("4:xray"));
    w.start();
    w.s->showShade(QStringLiteral("warning"), QStringLiteral("test_key"), {QStringLiteral("1")});
    CHECK(w.s->shade().value("visible").toBool());
    CHECK_EQ(w.s->shade().value("text_key").toString(), QStringLiteral("test_key"));
    w.run(1600);
    CHECK(w.s->shade().value("leaving").toBool() || !w.s->shade().value("visible").toBool());
    w.run(1000);
    CHECK(!w.s->shade().value("visible").toBool());
}

// The production HTTP layer cuts an answer the moment it would pass the request's reservation.
static void caseQnamCut()
{
    g_case = QStringLiteral("qnam_cut");
    QTcpServer srv;
    CHECK(srv.listen(QHostAddress::LocalHost, 0));
    QObject::connect(&srv, &QTcpServer::newConnection, [&srv]() {
        QTcpSocket *c = srv.nextPendingConnection();
        QObject::connect(c, &QTcpSocket::readyRead, c, [c]() {
            c->readAll();
            const QByteArray body(200000, 'z');
            c->write("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "
                     + QByteArray::number(body.size()) + "\r\n\r\n");
            c->write(body);
        });
    });
    QNetworkAccessManager nam;
    ScanQnamHttp http(&nam);
    IScanHttp::Request rq;
    rq.url = QStringLiteral("http://127.0.0.1:%1/v1/scan/manifest").arg(srv.serverPort());
    rq.maxBytes = 30000;
    rq.timeoutMs = 5000;
    bool done = false;
    IScanHttp::Response got;
    http.send(rq, [&](const IScanHttp::Response &r) {
        got = r;
        done = true;
    });
    QElapsedTimer t;
    t.start();
    while (!done && t.elapsed() < 5000)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
    CHECK(done);
    CHECK(got.cut);
    CHECK_EQ(got.status, 0);
    CHECK(got.bytes <= rq.maxBytes);
    CHECK(got.body.isEmpty());

    // and an answer inside the reservation is complete
    IScanHttp::Request ok = rq;
    ok.maxBytes = 400000;
    done = false;
    http.send(ok, [&](const IScanHttp::Response &r) {
        got = r;
        done = true;
    });
    t.restart();
    while (!done && t.elapsed() < 5000)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
    CHECK(done && !got.cut && got.status == 200 && got.body.size() == 200000);
}


// --- the Android probe process (android-scan-process-plan.md v3 + amendments; every rule in both flag positions) -------

static ScanHostCaps capsAndroidProcess()
{
    ScanHostCaps c;
    c.maxFullConcurrent = 1;
    c.maxLegConcurrent = 4;
    c.dnsPlan = true;
    c.needsVpn = false; // the probe process probes beside any tunnel, the VPN off too
    c.platform = QStringLiteral("android");
    return c;
}

static const ScanNetSource kScanServiceGen{QStringLiteral("scan_service"), 0x5c5c5c5c5c5c5c01ULL, 1};

static int logIndex(const World &w, const QString &part)
{
    for (int i = 0; i < w.logs.size(); ++i)
        if (w.logs.at(i).contains(part))
            return i;
    return -1;
}

static void flushDeletes()
{
    QCoreApplication::processEvents();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
}

// lateHostJoin (§3.4): the manifest waits for the host (no byte grant before it); the host's element joins while the
// scan prepares, without a second manifest; a change of it after the join cancels and restarts the scan.
static void caseProcessLateJoin()
{
    for (const bool on : {true, false}) {
        g_case = on ? QStringLiteral("process_late_join") : QStringLiteral("process_late_join_flags_off");
        World w(capsAndroidProcess());
        w.host.avail = ScanHostAvailability::Unavailable;
        w.host.reason = QStringLiteral("connecting");
        w.start();
        if (on)
            w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        w.run(1000); // the manifest is in, the scan process still binding
        CHECK_EQ(w.phase(), QStringLiteral("preparing"));
        CHECK_EQ(w.host.count("scan_start"), 0);
        CHECK_EQ(w.http.count("/v1/upstream/lease/probe-batch"), 0); // nothing granted before the join
        const QString scan = w.s->machine().scanId();
        w.host.gen = kScanServiceGen;
        w.host.genKnown = true;
        w.host.avail = ScanHostAvailability::Available;
        w.host.onAvailabilityChanged();
        w.run(300);
        CHECK_EQ(w.host.count("scan_start"), 1);
        CHECK_EQ(manifestCalls(w), 1);
        CHECK(w.s->machine().scanId() == scan);
        const bool joined = scanNetSourceOf(w.s->lastNetwork().sources, QStringLiteral("scan_service")) != nullptr;
        CHECK(joined == on); // release 140: an element joins only at the next open()
        CHECK(w.s->machine().network() == w.s->lastNetwork());
        if (!on)
            continue;
        CHECK(logIndex(w, QStringLiteral("host joined")) >= 0
              && logIndex(w, QStringLiteral("host joined")) < logIndex(w, QStringLiteral("action start_host_scan")));
        // a change of the joined element: «Сеть сменилась — проверяем заново», the scan restarts
        w.host.gen.counter = 2;
        w.host.onGenerationChanged();
        w.run(50);
        CHECK(w.s->machine().scanId() != scan);
        CHECK_EQ(manifestCalls(w), 2);
        CHECK_EQ(w.s->shade().value(QStringLiteral("text_key")).toString(), QStringLiteral("network_changed"));
        w.run(20000);
        CHECK_EQ(w.phase(), QStringLiteral("done"));
        CHECK_EQ(w.host.count("scan_start"), 2);
    }
}

// forwardHostReason (§3.8): the process host's reasons, before a start and in flight; never service_off.
static void caseProcessHostReasons()
{
    struct Before {
        const char *reason;
        const char *on;
        const char *off;
        bool wait;
    };
    const QList<Before> before = {{"vpn_blocked", "host_vpn_blocked", "service_off", false},
                                  {"tunnel_changed", "host_tunnel_changed", "service_off", false},
                                  {"network_bind", "host_internal", "service_off", false},
                                  {"no_network", "host_no_network", "service_off", false}, // review R5
                                  {"connecting", "host_internal", "service_off", true}};
    for (const Before &b : before) {
        for (const bool on : {true, false}) {
            g_case = QStringLiteral("process_reason_%1%2").arg(QLatin1String(b.reason), on ? QString() : QStringLiteral("_flags_off"));
            World w(capsAndroidProcess());
            w.host.avail = ScanHostAvailability::Unavailable;
            w.host.reason = QLatin1String(b.reason);
            w.start();
            if (on)
                w.s->setPolicy(ScanProcessPolicy::all(true));
            w.s->open();
            w.run(b.wait ? w.s->machine().tunables().stopMs + 1000 : 500); // "connecting": held, then the bound
            CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
            CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QLatin1String(on ? b.on : b.off));
            CHECK_EQ(w.host.count("scan_start"), 0);
        }
    }
    // blocked after an accepted start (another VPN appeared mid-scan): host_vpn_blocked, settled by the bounded rule
    for (const bool on : {true, false}) {
        g_case = on ? QStringLiteral("process_blocked_in_flight") : QStringLiteral("process_blocked_in_flight_flags_off");
        World w(capsAndroidProcess());
        w.host.gen = kScanServiceGen;
        w.host.genKnown = true;
        longProbes(w, 4000);
        w.start();
        if (on)
            w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        w.run(600);
        CHECK_EQ(w.host.count("scan_start"), 1);
        CHECK(w.phase() == QStringLiteral("reach") || w.phase() == QStringLiteral("data"));
        w.host.avail = ScanHostAvailability::Unavailable;
        w.host.reason = QStringLiteral("vpn_blocked");
        w.host.onAvailabilityChanged();
        w.run(6000);
        CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
        // release 140: the joined element's disappearance is also a network change, which then names the screen
        CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(),
                 on ? QStringLiteral("host_vpn_blocked") : QStringLiteral("network_changed"));
        CHECK(!w.s->machine().draining()); // the unanswered freeze: the whole grant, bounded
        CHECK(w.ledgerSum() >= w.grantOf(w.s->machine().scanId()));
    }
}

// Q3 (lead 16.11): the manifest fails on the network while the probe process is still being reached, or already says
// another VPN / a block applies to Tribe (another app's lockdown fails both): the screen says host_vpn_blocked; with
// the process open (or still connecting past the bound) the failure stays today's manifest_unavailable.
static void caseProcessManifestFailureBlocked()
{
    enum class Then { Blocked, Open, AlreadyBlocked };
    for (const Then then : {Then::Blocked, Then::Open, Then::AlreadyBlocked}) {
        for (const bool on : {true, false}) {
            g_case = QStringLiteral("process_manifest_failure_%1%2")
                         .arg(then == Then::Blocked ? QStringLiteral("blocked") : then == Then::Open ? QStringLiteral("open") : QStringLiteral("already_blocked"),
                              on ? QString() : QStringLiteral("_flags_off"));
            World w(capsAndroidProcess());
            w.server.manifestStatus = 503;
            w.host.avail = ScanHostAvailability::Unavailable;
            w.host.reason = then == Then::AlreadyBlocked ? QStringLiteral("vpn_blocked") : QStringLiteral("connecting");
            w.start();
            if (on)
                w.s->setPolicy(ScanProcessPolicy::all(true));
            w.s->open();
            w.run(300); // the manifest failed; the host has not answered yet
            if (then == Then::Blocked) {
                w.host.reason = QStringLiteral("vpn_blocked");
                w.host.onAvailabilityChanged();
            } else if (then == Then::Open) {
                w.host.gen = kScanServiceGen;
                w.host.genKnown = true;
                w.host.avail = ScanHostAvailability::Available;
                w.host.reason.clear();
                w.host.onAvailabilityChanged();
            }
            w.run(500);
            CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
            const QString reason = w.s->view().value("empty").toMap().value("reason").toString();
            if (!on)
                CHECK_EQ(reason, QStringLiteral("manifest_unavailable")); // release 140: as before
            else
                CHECK_EQ(reason, then == Then::Open ? QStringLiteral("manifest_unavailable") : QStringLiteral("host_vpn_blocked"));
            CHECK_EQ(w.host.count("scan_start"), 0);
        }
    }
    // still connecting when the bound passes: today's failure
    {
        g_case = QStringLiteral("process_manifest_failure_connecting_bound");
        World w(capsAndroidProcess());
        w.server.manifestStatus = 503;
        w.host.avail = ScanHostAvailability::Unavailable;
        w.host.reason = QStringLiteral("connecting");
        w.start();
        w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        w.run(w.s->machine().tunables().stopMs + 1000);
        CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
        CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("manifest_unavailable"));
    }
}

// ownNamPerScan (§3.7): one manager per scan - every request of the scan (manifest, token, batch, release, outcomes,
// both live probe requests) goes out on it, never on the app's; replaced on a network change and on a tunnel
// transition (the old one retired); released with the screen.
static void caseProcessOwnNam()
{
    for (const bool on : {true, false}) {
        g_case = on ? QStringLiteral("process_own_nam") : QStringLiteral("process_own_nam_flags_off");
        World w(capsAndroidProcess());
        w.host.gen = kScanServiceGen;
        w.host.genKnown = true;
        w.liveOn(QStringLiteral("4:xray"));
        // scan 1's live probe (warm, data) as usual; scan 2's warm request spans the tunnel transition below
        w.liveScript = {{120, false}, {120, false}, {600, false}, {120, false}};
        w.start();
        QList<QPointer<QNetworkAccessManager>> made;
        w.s->onNetworkManager = [&made](QNetworkAccessManager *n) { made << QPointer<QNetworkAccessManager>(n); };
        auto serial = std::make_shared<int>(0);
        w.s->setNetworkManagerFactory([serial](QObject *parent) {
            auto *n = new QNetworkAccessManager(parent);
            n->setObjectName(QStringLiteral("scan-nam-%1").arg(++*serial)); // names: addresses of deleted ones are reused
            return n;
        });
        if (on)
            w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        w.run(1200);
        CHECK(w.phase() == QStringLiteral("reach") || w.phase() == QStringLiteral("data") || w.phase() == QStringLiteral("self"));
        const int firstSent = int(w.http.sent.size());
        CHECK(firstSent >= 2 && !w.liveProbes.isEmpty());
        if (!on) {
            for (const FakeHttp::Sent &x : w.http.sent)
                CHECK(x.req.nam == nullptr); // release 140: the app's manager
            for (const auto &lp : w.liveProbes)
                CHECK(lp.nam == nullptr);
            CHECK(made.isEmpty() && w.s->scanNetworkManager() == nullptr);
            continue;
        }
        CHECK_EQ(made.size(), 1);
        const QString first = QStringLiteral("scan-nam-1");
        for (const FakeHttp::Sent &x : w.http.sent)
            CHECK_EQ(x.nam, first);
        for (const QString &n : w.liveNams)
            CHECK_EQ(n, first);
        // a network change of the scan: what goes out from now on (the old scan's release and outcomes, the new scan) is
        // on a new manager; the old one is retired
        w.engine.net.appSources[0].counter = 2;
        w.s->networkChanged();
        flushDeletes();
        CHECK(made.size() == 2 && made.value(0).isNull());
        const QString second = QStringLiteral("scan-nam-2");
        CHECK(w.http.sent.size() > firstSent);
        for (int i = firstSent; i < w.http.sent.size(); ++i)
            CHECK_EQ(w.http.sent.at(i).nam, second);
        w.run(300);
        // the engine's own tunnel transition: the scan's next requests go on a fresh manager
        const int beforeTunnel = int(w.http.sent.size());
        const int liveBeforeTunnel = int(w.liveNams.size());
        w.s->tunnelTransition(true, false);
        flushDeletes();
        CHECK(made.value(1).isNull());
        w.run(20000);
        CHECK_EQ(w.phase(), QStringLiteral("done"));
        CHECK(w.http.sent.size() > beforeTunnel && made.size() >= 3);
        for (int i = beforeTunnel; i < w.http.sent.size(); ++i)
            CHECK(!w.http.sent.at(i).nam.isEmpty() && w.http.sent.at(i).nam != first && w.http.sent.at(i).nam != second);
        for (int i = liveBeforeTunnel; i < w.liveNams.size(); ++i)
            CHECK(!w.liveNams.at(i).isEmpty() && w.liveNams.at(i) != second);
        for (const QString &n : w.liveNams)
            CHECK(!n.isEmpty()); // both live probe requests always on a scan manager, never the app's
        // the screen closes: released once idle (here at once: nothing of it is in flight)
        QPointer<QNetworkAccessManager> last = made.last();
        w.s->close();
        w.run(100);
        flushDeletes();
        CHECK(last.isNull());
        for (const auto &n : made)
            CHECK(n.isNull()); // nothing of a scan's managers outlives it
    }
    // a network change with nothing sent after it (the result is shown, the screen open): retired all the same
    g_case = QStringLiteral("process_own_nam_change_while_shown");
    World r(capsAndroidProcess());
    r.host.gen = kScanServiceGen;
    r.host.genKnown = true;
    r.start();
    QList<QPointer<QNetworkAccessManager>> rm;
    r.s->onNetworkManager = [&rm](QNetworkAccessManager *n) { rm << QPointer<QNetworkAccessManager>(n); };
    r.s->setNetworkManagerFactory([](QObject *parent) { return new QNetworkAccessManager(parent); });
    r.s->setPolicy(ScanProcessPolicy::all(true));
    r.s->open();
    r.run(20000);
    CHECK_EQ(r.phase(), QStringLiteral("done"));
    CHECK(!rm.isEmpty() && !rm.last().isNull());
    const QPointer<QNetworkAccessManager> shown = rm.last();
    const int sent = int(r.http.sent.size());
    r.engine.net.appSources[0].counter = 3;
    r.s->networkChanged();
    flushDeletes();
    CHECK_EQ(int(r.http.sent.size()), sent); // nothing went out after the change...
    CHECK(shown.isNull());                   // ...and the manager of the old path is gone
}

// appSideOnlyWhenOpen (§3.5): the screen closes while the live probe's warm request is in flight - its data request
// is never launched.
static void caseProcessCancelLive()
{
    for (const bool on : {true, false}) {
        g_case = on ? QStringLiteral("process_cancel_live") : QStringLiteral("process_cancel_live_flags_off");
        World w(capsAndroidProcess());
        w.host.gen = kScanServiceGen;
        w.host.genKnown = true;
        w.liveOn(QStringLiteral("4:xray"));
        w.liveScript = {{2000, false}, {120, false}}; // the warm request takes 2 s
        w.start();
        if (on)
            w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        w.run(600);
        CHECK_EQ(w.liveProbes.size(), 1);
        w.s->close();
        w.run(5000);
        CHECK_EQ(w.liveProbes.size(), on ? 1 : 2);
        if (on)
            CHECK(logIndex(w, QStringLiteral("live_probe cancelled before its data request")) >= 0);
        CHECK(!w.s->machine().draining());
    }
}

// The cancel token at the API client (a fake probe runner): set during the warm request = no data request, error
// "cancelled" with the warm request's bytes; not set = both requests.
static void caseLiveProbeCancelToken()
{
    g_case = QStringLiteral("live_probe_cancel_token");
    for (const bool cancelIt : {true, false}) {
        MemStore store;
        ScanApiClient api(nullptr, &store);
        QList<UpstreamLeaseClient::ProbeRequest> calls;
        api.setProbeRunner([&calls](const UpstreamLeaseClient::ProbeRequest &r, std::function<void(const UpstreamProbeFacts &)> done) {
            calls << r;
            UpstreamProbeFacts f;
            f.bytesRequested = r.bytes;
            f.nonce = r.nonce;
            f.httpStatus = 200;
            f.bytesReceived = r.bytes;
            f.bodySha256Hex = tribeProbeExpectedSha256Hex(r.nonce, r.bytes);
            f.wireBytes = r.bytes + 300;
            f.ttfbMs = 40;
            f.elapsedMs = 80;
            QTimer::singleShot(0, [done, f]() { done(f); });
        });
        auto cancel = std::make_shared<bool>(false);
        bool called = false;
        ScanProbeFacts got;
        api.liveProbe(QStringLiteral("https://tunnel.example.invalid"), QStringLiteral("tsc1.TEST-NOT-A-TOKEN"), QString(), 1024,
                      65536, 82944, 5000, [&](const ScanProbeFacts &f) {
                          called = true;
                          got = f;
                      },
                      cancel);
        CHECK(calls.size() == 1 && calls.at(0).cancel.get() == cancel.get());
        if (cancelIt)
            *cancel = true; // the screen closed while the warm request ran
        for (int i = 0; i < 10 && !called; ++i)
            QCoreApplication::processEvents();
        CHECK(called);
        if (cancelIt) {
            CHECK_EQ(calls.size(), 1);
            CHECK(got.error == ScanProbeError::Cancelled && got.httpStatus == 0 && !got.shaOk);
            CHECK_EQ(got.spentBytes, qint64(8192 + 1024 + 300));
        } else {
            CHECK_EQ(calls.size(), 2);
            CHECK(got.shaOk && got.error == ScanProbeError::None);
        }
    }
}

// lateHostJoin's on-demand host, silentHostRelease, suspend / resume (§3.4, §3.5): wanted with the screen (before the
// network is read), released when nothing is left to settle - its element leaves without a network change (the result
// and the cooldown stay); the background closes the screen and the front opens it again.
static void caseProcessHostLifecycle()
{
    for (const bool on : {true, false}) {
        g_case = on ? QStringLiteral("process_host_lifecycle") : QStringLiteral("process_host_lifecycle_flags_off");
        World w(capsAndroidProcess());
        w.host.onDemand = true;
        w.host.avail = ScanHostAvailability::Unavailable;
        w.host.reason = QStringLiteral("connecting");
        w.host.pinKind = ScanNetKind::Wifi;
        w.start();
        if (on)
            w.s->setPolicy(ScanProcessPolicy::all(true));
        if (on) {
            auto epoch = std::make_shared<quint64>(0xa1a1a1a1a1a10000ULL);
            w.host.onWanted = [&w, epoch](bool wanted) { // ScanAppNetwork start (seeded, a new epoch) / stop
                if (wanted)
                    w.engine.net.appSources = {ScanNetSource{QStringLiteral("app"), ++*epoch, 1}};
                else
                    w.engine.net.appSources.clear();
            };
            w.engine.net.appSources.clear(); // not running before the screen opens
        }
        bool wantedAtEveryRead = true; // the app's monitor is started (by the wish) before the network is read
        w.engine.onNetworkRead = [&w, &wantedAtEveryRead]() {
            if (w.host.wantedCalls.isEmpty() || !w.host.wantedCalls.last())
                wantedAtEveryRead = false;
        };
        w.s->open();
        w.engine.onNetworkRead = nullptr;
        if (on)
            CHECK(wantedAtEveryRead);
        if (!on) {
            CHECK(w.host.wantedCalls.isEmpty());
            w.run(w.s->machine().tunables().stopMs + 1000); // never bound: release 140's "connecting" bound
            CHECK(w.host.wantedCalls.isEmpty());
            CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
            continue;
        }
        // wanted at open (setPolicy found nothing to keep it for), before anything of the scan was requested
        CHECK(!w.host.wantedCalls.isEmpty() && w.host.wantedCalls.last() && w.host.wantedCalls.count(true) == 1);
        CHECK(logIndex(w, QStringLiteral("host wanted")) >= 0
              && logIndex(w, QStringLiteral("host wanted")) < logIndex(w, QStringLiteral("action request_manifest")));
        w.run(20000);
        CHECK_EQ(w.phase(), QStringLiteral("done"));
        CHECK_EQ(manifestCalls(w), 1);
        CHECK(w.s->view().value(QStringLiteral("verified")).toInt() > 0);
        CHECK(w.s->machine().network().hostKind == ScanNetKind::Wifi); // the pin's kind is in the tuple
        const qint64 cool = w.s->machine().cooldownUntil();
        CHECK(cool > w.clock.t);
        const int verified = w.s->view().value(QStringLiteral("verified")).toInt();
        w.s->close();
        w.run(3000); // nothing left to settle: released, the element leaves silently
        CHECK(w.host.wantedCalls.last() == false);
        CHECK(scanNetSourceOf(w.s->lastNetwork().sources, QStringLiteral("scan_service")) == nullptr);
        CHECK(scanNetSourceOf(w.s->lastNetwork().sources, QStringLiteral("app")) != nullptr); // only the host's element left
        CHECK_EQ(w.s->machine().cooldownUntil(), cool);
        CHECK_EQ(w.phase(), QStringLiteral("done"));
        CHECK_EQ(w.s->view().value(QStringLiteral("verified")).toInt(), verified); // the result stays current
        // reopened inside the cooldown: the app's monitor restarted (a new epoch) - same network, so the cooldown holds
        // (keepCooldownOnSameIdentity) and no new scan starts; the rows are the cache now (S6 without a linger, §3.5)
        w.s->open();
        w.run(500);
        CHECK_EQ(manifestCalls(w), 1);
        CHECK_EQ(w.phase(), QStringLiteral("no_scan"));
        CHECK_EQ(w.s->view().value("empty").toMap().value("reason").toString(), QStringLiteral("cooldown"));
        CHECK(w.host.wantedCalls.last() == true);
        // the app goes to the background: the screen closes (remembered), the host is released
        w.s->suspendForBackground();
        CHECK(w.s->suspended() && !w.s->screenOpen());
        w.run(3000);
        CHECK(w.host.wantedCalls.last() == false);
        w.run(30000); // past the cooldown
        w.s->resumeFromBackground();
        CHECK(!w.s->suspended() && w.s->screenOpen() && w.host.wantedCalls.last() == true);
        w.run(20000);
        CHECK_EQ(manifestCalls(w), 2); // a new scan, joined on the new process element
        CHECK_EQ(w.phase(), QStringLiteral("done"));
        CHECK(scanNetSourceOf(w.s->lastNetwork().sources, QStringLiteral("scan_service")) != nullptr);
        // an explicit close forgets the suspension: the front never reopens a screen the user left
        w.s->suspendForBackground();
        w.s->close();
        w.s->resumeFromBackground();
        CHECK(!w.s->screenOpen());
    }
}

// splitPathBudget (§3.7): a host scan the coordinator settles itself (the user stopped while its start was unanswered)
// is charged by the host's pin - cellular here while the app path is Wi-Fi; release 140: by the network's kind.
static void caseProcessRecordByPin()
{
    for (const bool on : {true, false}) {
        g_case = on ? QStringLiteral("process_record_by_pin") : QStringLiteral("process_record_by_pin_flags_off");
        World w(capsAndroidProcess(), ScanNetKind::Wifi, 6);
        w.host.gen = kScanServiceGen;
        w.host.genKnown = true;
        w.host.pinKind = ScanNetKind::Cellular;
        w.host.startReplyLag = {800}; // taken at once, its answer 800 ms later
        w.start();
        if (on)
            w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        for (int i = 0; i < 100 && w.host.count("scan_start") == 0; ++i)
            w.run(20);
        const QString scan = w.s->machine().scanId();
        CHECK_EQ(w.sentFor("scan_start", scan), 1);
        w.s->stop(); // before the start's answer: the coordinator settles this host scan
        w.run(6000);
        CHECK(!w.s->machine().draining());
        const QList<qint64> ch = w.chargesOf(scan);
        CHECK_EQ(ch.size(), 1);
        int matched = 0;
        bool cellular = false;
        for (const ScanLedgerEntry &e : w.s->machine().ledger().entries())
            if (e.bytes == ch.value(0, -1)) {
                ++matched;
                cellular = e.cellular;
            }
        CHECK_EQ(matched, 1);
        CHECK(cellular == on);
    }
}

// Review R3: the scan process's pin moves from Wi-Fi to cellular with the element unchanged (the best physical network
// moved while both stay up): the coordinator hears it, the scan restarts on the new tuple («Сеть сменилась»), and the
// scan the move cut is charged cellular; release 140 (flags off): no restart, one entry by the tuple's kind.
static void caseProcessPinKindMove()
{
    for (const bool on : {true, false}) {
        g_case = on ? QStringLiteral("process_pin_kind_move") : QStringLiteral("process_pin_kind_move_flags_off");
        World w(capsAndroidProcess(), ScanNetKind::Wifi, 6);
        w.host.gen = kScanServiceGen;
        w.host.genKnown = true;
        w.host.pinKind = ScanNetKind::Wifi;
        longProbes(w, 4000);
        w.start();
        if (on)
            w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        w.run(600);
        CHECK_EQ(w.host.count("scan_start"), 1);
        const QString scan = w.s->machine().scanId();
        CHECK(w.phase() == QStringLiteral("reach") || w.phase() == QStringLiteral("data"));
        w.host.pinKind = ScanNetKind::Cellular; // the same element, another kind
        w.host.onGenerationChanged();
        w.run(50);
        if (on) {
            CHECK(w.s->machine().scanId() != scan);
            CHECK_EQ(w.s->shade().value(QStringLiteral("text_key")).toString(), QStringLiteral("network_changed"));
            CHECK(w.s->lastNetwork().hostKind == ScanNetKind::Cellular);
        } else {
            CHECK(w.s->machine().scanId() == scan);
        }
        // the cut scan settles (its freeze answered) long before the new one (4 s probes) commits anything
        w.run(1500);
        if (on)
            CHECK(!w.s->machine().ledger().entries().isEmpty() && w.ledgerSum(1) > 0); // its host share: cellular
        else
            CHECK_EQ(w.ledgerSum(1), 0);
    }
}

// Review R4: the screen closes while the manifest chain runs - between the conditional request and its 304, or
// between the token request and a grant with a newer revision. No next step goes out (no token, no refetch), no
// manager is made for the closed screen, and none is alive once the chain ended.
static void caseProcessCloseDuringManifestChain()
{
    for (const bool atToken : {false, true}) {
        g_case = atToken ? QStringLiteral("process_close_before_refetch") : QStringLiteral("process_close_before_304");
        World w(capsAndroidProcess());
        w.host.gen = kScanServiceGen;
        w.host.genKnown = true;
        w.start();
        QList<QPointer<QNetworkAccessManager>> made;
        w.s->onNetworkManager = [&made](QNetworkAccessManager *n) { made << QPointer<QNetworkAccessManager>(n); };
        w.s->setNetworkManagerFactory([](QObject *parent) { return new QNetworkAccessManager(parent); });
        w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        w.run(20000); // a whole scan: the manifest is stored with its ETag
        CHECK_EQ(w.phase(), QStringLiteral("done"));
        w.s->close();
        w.run(31000);
        flushDeletes();
        const int tokens = w.http.count("/v1/scan/token");
        const int manifests = w.http.count("/v1/scan/manifest");
        if (atToken) {
            w.server.tokenRevision = 9; // the grant names a newer revision: today the chain would refetch
            w.server.revision = 9;
        } else {
            w.server.manifestLatency = 300;
        }
        w.s->open();
        w.run(atToken ? 60 : 100); // the 304 arrived and the token went out / the conditional request is in flight
        CHECK_EQ(w.http.count("/v1/scan/manifest"), manifests + 1);
        CHECK_EQ(w.http.count("/v1/scan/token"), atToken ? tokens + 1 : tokens);
        const int madeAtClose = int(made.size());
        w.s->close();
        w.run(3000);
        flushDeletes();
        w.run(10);
        flushDeletes();
        CHECK_EQ(w.http.count("/v1/scan/token"), atToken ? tokens + 1 : tokens); // no token after close
        CHECK_EQ(w.http.count("/v1/scan/manifest"), manifests + 1);              // no refetch after close
        CHECK_EQ(int(made.size()), madeAtClose);                                  // no manager for the closed screen
        int alive = 0;
        for (const auto &n : made)
            alive += n.isNull() ? 0 : 1;
        CHECK_EQ(alive, 0);
    }
    // a survivor after close: the probe-batch answer comes after the screen closed, its seats are released - the
    // release goes out, and no manager is alive afterwards (release 140 kept a new one until the next open)
    {
        g_case = QStringLiteral("process_close_late_batch");
        World w(capsAndroidProcess());
        w.host.gen = kScanServiceGen;
        w.host.genKnown = true;
        w.server.batchLatency = 1500;
        w.start();
        QList<QPointer<QNetworkAccessManager>> made;
        w.s->onNetworkManager = [&made](QNetworkAccessManager *n) { made << QPointer<QNetworkAccessManager>(n); };
        w.s->setNetworkManagerFactory([](QObject *parent) { return new QNetworkAccessManager(parent); });
        w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        for (int i = 0; i < 200 && w.http.count("/v1/upstream/lease/probe-batch") == 0; ++i)
            w.run(10);
        CHECK_EQ(w.http.count("/v1/upstream/lease/probe-batch"), 1);
        const int releases = w.http.count("/v1/upstream/lease/probe-batch/release");
        w.s->close();
        w.run(4000);
        flushDeletes();
        w.run(10);
        flushDeletes();
        CHECK(w.http.count("/v1/upstream/lease/probe-batch/release") > releases); // the late seats were released
        int alive = 0;
        for (const auto &n : made)
            alive += n.isNull() ? 0 : 1;
        CHECK_EQ(alive, 0);
    }
}

// Review R4: a retired manager whose last reply's owner sends one more request on it at once (a seat release after a
// late batch answer) keeps it until that one ended too - never deleted under a running reply; then it goes.
static void caseRetiredNamKeepsItsSurvivor()
{
    g_case = QStringLiteral("retired_nam_survivor");
    QTcpServer srv;
    CHECK(srv.listen(QHostAddress::LocalHost, 0));
    QObject::connect(&srv, &QTcpServer::newConnection, [&srv]() {
        QTcpSocket *c = srv.nextPendingConnection();
        QObject::connect(c, &QTcpSocket::readyRead, c, [c]() {
            c->readAll();
            c->write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            c->disconnectFromHost();
        });
    });
    QObject owner;
    QPointer<QNetworkAccessManager> nam(new QNetworkAccessManager(&owner));
    ScanQnamHttp http(nullptr);
    IScanHttp::Request rq;
    rq.nam = nam.data();
    rq.url = QStringLiteral("http://127.0.0.1:%1/v1/upstream/lease/probe-batch").arg(srv.serverPort());
    rq.maxBytes = 100000;
    rq.timeoutMs = 5000;
    bool first = false, second = false;
    IScanHttp::Response got2;
    http.send(rq, [&](const IScanHttp::Response &) {
        first = true;
        if (!nam)
            return;
        IScanHttp::Request r2 = rq; // the survivor, sent at once from the answer
        r2.nam = nam.data();
        r2.url = QStringLiteral("http://127.0.0.1:%1/v1/upstream/lease/probe-batch/release").arg(srv.serverPort());
        http.send(r2, [&](const IScanHttp::Response &r) {
            got2 = r;
            second = true;
        });
    });
    scanRetireNetworkManager(nam.data(), false); // retired while the first runs
    QElapsedTimer t;
    t.start();
    while (!second && t.elapsed() < 5000)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
    CHECK(first && second);
    CHECK_EQ(got2.status, 200); // not aborted by a deletion under it
    t.restart();
    while (nam && t.elapsed() < 2000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    }
    CHECK(nam.isNull()); // then it went
}

// The scan's manager copies the app manager's settings (never its connections); retiring it.
static void caseScanNamSettings()
{
    g_case = QStringLiteral("scan_nam_settings");
    QNetworkAccessManager engine;
    engine.setProxy(QNetworkProxy(QNetworkProxy::HttpProxy, QStringLiteral("192.0.2.1"), 3128));
    engine.setRedirectPolicy(QNetworkRequest::SameOriginRedirectPolicy);
    engine.setTransferTimeout(std::chrono::milliseconds(12345));
    engine.setStrictTransportSecurityEnabled(true);
    engine.setAutoDeleteReplies(true);
    QObject owner;
    QNetworkAccessManager *n = scanNetworkManagerLike(&engine, &owner);
    CHECK(n != nullptr && n != &engine && n->parent() == &owner);
    CHECK(n->proxy() == engine.proxy() && n->redirectPolicy() == engine.redirectPolicy()
          && n->transferTimeoutAsDuration() == engine.transferTimeoutAsDuration()
          && n->isStrictTransportSecurityEnabled() && n->autoDeleteReplies());
    QNetworkAccessManager *d = scanNetworkManagerLike(nullptr, &owner);
    CHECK(d != nullptr && d->parent() == &owner && d->proxy().type() == QNetworkAccessManager().proxy().type());
    QPointer<QNetworkAccessManager> pn(n), pd(d);
    scanRetireNetworkManager(n, false); // idle: goes
    flushDeletes();
    CHECK(pn.isNull());
    scanRetireNetworkManager(d, true); // queued: never from inside the caller's own step
    CHECK(!pd.isNull());
    flushDeletes();
    CHECK(pd.isNull());
}


// The app path (ScanAppNetwork default_kind) is read again right before the scan is admitted: "unknown" at open (API
// 31+ before its callback) is cellular; known as Wi-Fi by the time the manifest is in, the scan runs under Wi-Fi's
// rules (no cap). Kept unknown: the cellular cap.
static void caseProcessAppPath()
{
    for (const bool known : {true, false}) {
        g_case = known ? QStringLiteral("process_app_path_known") : QStringLiteral("process_app_path_unknown");
        World w(capsAndroidProcess());
        w.host.gen = kScanServiceGen;
        w.host.genKnown = true;
        w.host.pinKind = ScanNetKind::Wifi;
        w.engine.net.hasAppPath = true;
        w.engine.net.appPathKind = ScanNetKind::Unknown;
        w.server.manifestLatency = 300;
        w.start();
        w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        w.run(100);
        if (known)
            w.engine.net.appPathKind = ScanNetKind::Wifi; // the callback fired while the manifest was on its way
        w.run(1000);
        CHECK_EQ(w.host.count("scan_start"), 1);
        const qint64 grant = w.grantOf(w.s->machine().scanId());
        if (known)
            CHECK_EQ(grant, qint64(-1));
        else
            CHECK(grant > 0 && grant < 1572864);
    }
}

// No automatic rebind after the scan process was lost (died, refused, its backstop) - the user's «Повторить» renews
// the wish (the Kotlin side binds again only after a renewed one), and the scan goes on once it is back.
static void caseProcessRenewAfterLoss()
{
    for (const bool on : {true, false}) {
        g_case = on ? QStringLiteral("process_renew_after_loss") : QStringLiteral("process_renew_after_loss_flags_off");
        World w(capsAndroidProcess());
        w.host.onDemand = on;
        w.host.avail = on ? ScanHostAvailability::Unavailable : ScanHostAvailability::Available;
        w.host.reason = QStringLiteral("connecting");
        w.host.gen = kScanServiceGen;
        w.host.genKnown = !on;
        w.start();
        if (on)
            w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        w.run(20000);
        CHECK_EQ(w.phase(), QStringLiteral("done"));
        const int wishes = int(w.host.wantedCalls.count(true));
        // the process is gone without our asking
        w.host.avail = ScanHostAvailability::Unavailable;
        w.host.reason = QStringLiteral("scan_process");
        w.host.genKnown = false;
        w.host.onAvailabilityChanged();
        w.run(40000); // past the cooldown; nothing rebinds by itself
        CHECK_EQ(int(w.host.wantedCalls.count(true)), wishes);
        w.s->retry();
        if (!on) {
            CHECK(w.host.wantedCalls.isEmpty()); // release 140: no wish at all
            continue;
        }
        CHECK_EQ(int(w.host.wantedCalls.count(true)), wishes + 1); // renewed by the user's retry
        w.run(20000);
        CHECK_EQ(w.phase(), QStringLiteral("done"));
        CHECK_EQ(manifestCalls(w), 2);
        CHECK_EQ(w.host.count("scan_start"), 2);
    }
}


// S3 in process mode (plan §3.11): the probe process never needs the tunnel - even a scan_caps answer saying
// needs_vpn (an older engine) never makes the Scanner connect with the VPN off; flags off: release 140's
// connect-on-open follows the caps as before.
static void caseProcessNeverConnects()
{
    for (const bool on : {true, false}) {
        g_case = on ? QStringLiteral("process_never_connects") : QStringLiteral("process_never_connects_flags_off");
        World w(capsAndroidProcess());
        w.host.real.needsVpn = true; // the host's caps answer asks for the tunnel
        w.host.gen = kScanServiceGen;
        w.host.genKnown = true;
        w.start();
        if (on)
            w.s->setPolicy(ScanProcessPolicy::all(true));
        w.s->open();
        w.run(20000);
        w.run(40000); // past the cooldown
        w.s->retry();
        w.run(500);
        CHECK_EQ(w.engine.userConnects, on ? 0 : 1);
        CHECK_EQ(w.engine.cancels, 0);
        CHECK(!w.s->machine().caps().needsVpn == on);
    }
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    caseFullScan();
    caseLiveDigest();
    caseManifest304();
    caseManifestSignature();
    caseBatchPartial();
    caseCellularBudget();
    caseDrain();
    caseNetworkChange();
    caseCooldown();
    caseAbandonedManifest();
    caseAccessScope();
    caseConnectPaths();
    caseHostUnavailable();
    caseRefusedStart();
    caseHostReasons();
    caseServiceErrors();
    caseHostDied();
    caseCapsGen();
    caseCapsFromHost();
    caseShade();
    caseStaleLiveProbe();
    caseHostNotNow();
    caseHeldAddOfOlderScan();
    caseStopDuringRetriedStart();
    caseLostAcceptance();
    caseLateAckAfterSettled();
    caseUnknownOvertakesStart();
    caseDuplicateFinals();
    caseRecordBound();
    caseLateAddRefusal();
    caseLateProgressOfOlderScan();
    caseLateCapsGen();
    propertyBytes();
    propertySeats();
    caseStaleBatch();
    caseStaleLightFacts();
    caseWireCap();
    caseManifestFailureBytes();
    caseScannerOff();
    caseAwgMini();
    caseAwgLivePeerUnknown();
    caseBaseIps();
    caseReportRefused();
    caseSpeedSample();
    caseReportBoundFacts();
    caseScreenFields();
    caseQnamCut();
    caseProcessLateJoin();
    caseProcessHostReasons();
    caseProcessManifestFailureBlocked();
    caseProcessOwnNam();
    caseProcessCancelLive();
    caseLiveProbeCancelToken();
    caseProcessHostLifecycle();
    caseScanNamSettings();
    caseProcessRecordByPin();
    caseProcessPinKindMove();
    caseProcessCloseDuringManifestChain();
    caseRetiredNamKeepsItsSurvivor();
    caseProcessAppPath();
    caseProcessRenewAfterLoss();
    caseProcessNeverConnects();
    if (g_fail) {
        std::fprintf(stderr, "scanner_facade_check: %d of %d checks FAILED\n", g_fail, g_checks);
        return 1;
    }
    std::printf("scanner_facade_check: OK (%d checks)\n", g_checks);
    return 0;
}

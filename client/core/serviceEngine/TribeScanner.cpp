#include "TribeScanner.h"

#include "DoctorReport.h"    // doctor::countryDisplayName: the app's country names (ru / es tables, QLocale)
#include "ScanPlan.h"        // scanAwgMiniFlag
#include "TuningStore.h"
#include "UpstreamVerdict.h" // upstreamUnverifiableStrictTuned

#include <QCryptographicHash>
#include <QDateTime>
#include <QDebug>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QPointer>
#include <QTimer>

#include <climits>

namespace avpn {

namespace {

// The clock pair (header): monotonic inside the process, forward wall jumps taken, backward ones not.
class SystemScanClock : public IScanClock
{
public:
    SystemScanClock()
    {
        m_mono.start();
        m_anchor = QDateTime::currentMSecsSinceEpoch();
    }
    qint64 nowMs() override
    {
        qint64 t = m_anchor + m_mono.elapsed();
        const qint64 wall = QDateTime::currentMSecsSinceEpoch();
        if (wall > t + 2000) { // the machine slept or the wall clock was set forward
            m_anchor += wall - t;
            t = wall;
        }
        if (t < m_last)
            t = m_last;
        m_last = t;
        return t;
    }

private:
    QElapsedTimer m_mono;
    qint64 m_anchor = 0;
    qint64 m_last = 0;
};

class QtScanTimer : public IScanTimer
{
public:
    QtScanTimer()
    {
        m_t.setSingleShot(true);
        m_t.setTimerType(Qt::PreciseTimer);
        QObject::connect(&m_t, &QTimer::timeout, [this]() {
            if (onFire)
                onFire();
        });
    }
    void arm(qint64 delayMs) override { m_t.start(int(qBound(qint64(0), delayMs, qint64(INT_MAX)))); }
    void cancel() override { m_t.stop(); }

private:
    QTimer m_t;
};

QByteArray compactArray(const QJsonArray &a) { return QJsonDocument(a).toJson(QJsonDocument::Compact); }

} // namespace

QString scanCacheStoreKey(const QString &networkKey, const QString &fingerprint)
{
    const QByteArray h = QCryptographicHash::hash((QStringLiteral("tribe-scan-cache|") + networkKey + QLatin1Char('|') + fingerprint).toUtf8(),
                                                  QCryptographicHash::Sha256);
    return QLatin1String(kScanCacheStorePrefix) + QString::fromLatin1(h.toHex().left(16));
}

TribeScanner::TribeScanner(const Deps &d, QObject *parent)
    : QObject(parent), m_engine(d.engine), m_host(d.host), m_m(d.host ? d.host->knownCaps() : ScanHostCaps())
{
    Q_ASSERT(m_engine);
    if (d.store) {
        m_store = d.store;
    } else {
        m_ownStore = std::make_unique<ScanSettingsStore>();
        m_store = m_ownStore.get();
    }
    if (d.clock) {
        m_clock = d.clock;
    } else {
        m_ownClock = std::make_unique<SystemScanClock>();
        m_clock = m_ownClock.get();
    }
    if (d.timer) {
        m_timer = d.timer;
    } else {
        m_ownTimer = std::make_unique<QtScanTimer>();
        m_timer = m_ownTimer.get();
    }
    m_http = d.http;
    m_api = new ScanApiClient(m_http, m_store, this);
    m_api->log = [this](const QString &line) { emitLog(QStringLiteral("api ") + line); };
    QPointer<TribeScanner> self(this);
    m_timer->onFire = [self]() {
        if (self)
            self->timerFired();
    };
    m_m.restoreBudget(QJsonDocument::fromJson(m_store->read(QLatin1String(kScanBudgetStoreKey))).array());
    m_enabled = TuningStore::flag(QLatin1String(kScannerFlag), false);
    m_doctorLegacy = TuningStore::flag(QLatin1String(kDoctorLegacyFlag), false);
    m_connectOnOpen = scanConnectOnOpenFlag();
    m_returnHome = TuningStore::flag(QLatin1String(kScannerReturnHomeFlag), false);
    if (m_host) {
        m_host->onAvailabilityChanged = [self]() {
            if (self)
                self->hostAvailabilityChanged();
        };
        m_host->onGenerationChanged = [self]() {
            if (self)
                self->hostGenerationChanged();
        };
        ScanNetSource g;
        if (hostGenerationNow(g)) {
            m_hostGenFolded = true;
            m_hostGen = g;
        }
    }
    m_lastNet = buildNetwork();
    if (m_host && m_host->availability() == ScanHostAvailability::Available)
        queryCaps(nullptr);
    dispatch(m_m.reportQueueState(m_engine->reportQueueFull(), now()));
}

TribeScanner::~TribeScanner()
{
    if (m_timer)
        m_timer->onFire = nullptr;
    if (m_host) {
        m_host->onAvailabilityChanged = nullptr;
        m_host->onGenerationChanged = nullptr;
        bool open = false;
        for (const HostScan &h : m_hostScans)
            open = open || !h.finalSeen;
        if (open)
            m_host->stopAll(); // best effort; never touches the tunnel
    }
}

void TribeScanner::configureApi(QNetworkAccessManager *nam, std::function<QString()> apiBase,
                                std::function<QString()> pubKeyHex, std::function<QString()> deviceToken)
{
    if (!m_http && nam) {
        m_ownHttp = std::make_unique<ScanQnamHttp>(nam);
        m_http = m_ownHttp.get();
        m_api->setHttp(m_http);
    }
    m_api->configure(std::move(apiBase), std::move(pubKeyHex), std::move(deviceToken));
    if (nam)
        m_api->setNetworkManager(nam);
}

qint64 TribeScanner::now() { return m_clock->nowMs(); }

void TribeScanner::emitLog(const QString &line) const
{
    if (log)
        log(line);
    else
        qInfo().noquote() << "[scanner]" << line;
}

int TribeScanner::pollsActive() const
{
    int n = 0;
    for (const HostScan &h : m_hostScans)
        n += h.finalSeen ? 0 : 1;
    return n;
}

// --- the event loop of the machine -----------------------------------------------------------------------------

void TribeScanner::dispatch(const ScanStep &s)
{
    m_machineWake = s.wakeAtMs; // the latest step describes the machine's current deadlines
    for (const ScanAction &a : s.actions)
        m_queue << a;
    if (m_dispatching)
        return;
    m_dispatching = true;
    while (!m_queue.isEmpty())
        execute(m_queue.takeFirst());
    m_dispatching = false;
    afterStep();
}

void TribeScanner::afterStep()
{
    refreshView();
    reschedule();
}

void TribeScanner::execute(const ScanAction &a)
{
    switch (a.kind) {
    case ScanActionKind::RequestManifest:
        doRequestManifest(a);
        break;
    case ScanActionKind::StartHostScan:
        doStartHost(a);
        break;
    case ScanActionKind::AddHostCandidates:
        doAddHost(a);
        break;
    case ScanActionKind::FreezeHostScan:
        doFreeze(a);
        break;
    case ScanActionKind::StopHostScan:
        doCancel(a);
        break;
    case ScanActionKind::RequestProbeBatch:
        doProbeBatch(a);
        break;
    case ScanActionKind::ReleaseProbeLeases:
        doRelease(a);
        break;
    case ScanActionKind::StartLightChecks:
        doLight(a);
        break;
    case ScanActionKind::StartReportCheck:
        emitLog(QStringLiteral("action start_report_check with_connection=%1").arg(a.withConnection));
        m_engine->startReportCheck(a.reportId, a.report, a.withConnection);
        break;
    case ScanActionKind::ShowShade:
        doShade(a.shade);
        break;
    case ScanActionKind::SendOutcomes:
        doOutcomes(a);
        break;
    case ScanActionKind::PersistResults:
        persistCache(a.cached);
        break;
    case ScanActionKind::PersistBudget:
        m_store->write(QLatin1String(kScanBudgetStoreKey), compactArray(a.ledger));
        break;
    case ScanActionKind::CloseScreen:
        emitLog(QStringLiteral("action close_screen"));
        emit closeScreenRequested();
        break;
    case ScanActionKind::OpenScreen:
        emitLog(QStringLiteral("action open_screen"));
        emit openScreenRequested();
        break;
    case ScanActionKind::ProbeLiveTunnel:
        doLiveProbe(a);
        break;
    // The only three that reach the tunnel (CONNECT-INVARIANTS §32): handed to the engine lane unchanged.
    case ScanActionKind::UserConnectForScan:
        emitLog(QStringLiteral("action user_connect_for_scan"));
        m_engine->userConnectForScan();
        break;
    case ScanActionKind::CancelPendingConnect:
        emitLog(QStringLiteral("action cancel_pending_connect"));
        m_engine->cancelPendingConnect();
        break;
    case ScanActionKind::ConnectRow:
        emitLog(QStringLiteral("action connect_row order=%1 user_origin=%2 force=%3")
                    .arg(a.ids.size())
                    .arg(a.userOrigin)
                    .arg(a.forceConnect));
        m_engine->connectRow(a.nodeId, a.ids, a.hintTtlMs, a.userOrigin, a.forceConnect);
        break;
    }
}

void TribeScanner::reschedule()
{
    qint64 due = -1;
    for (qint64 t : {m_machineWake, m_viewWake, m_shadeWake, m_nextPollAt, m_heldUntil})
        if (t >= 0 && (due < 0 || t < due))
            due = t;
    if (due < 0) {
        m_timer->cancel();
        return;
    }
    m_timer->arm(qMax<qint64>(0, due - now()));
}

void TribeScanner::timerFired()
{
    const qint64 t = now();
    if (m_shadeWake >= 0 && t >= m_shadeWake) {
        m_shadeWake = -1;
        applyShadeStep(m_shade.tick(t));
    }
    if (m_nextPollAt >= 0 && t >= m_nextPollAt)
        pollHost();
    if (m_heldUntil >= 0 && t >= m_heldUntil)
        resolveHeld(true);
    if (m_machineWake >= 0 && t >= m_machineWake) {
        m_machineWake = -1;
        dispatch(m_m.tick(t)); // a wake-up of the machine: it stops probes / fills the card, never the tunnel
        return;
    }
    afterStep();
}

void TribeScanner::refreshView()
{
    const qint64 t = now();
    const ScanView v = m_m.view(t);
    QJsonObject j = scanViewToJson(v);
    // Screen fields the core's JSON leaves out (scanner-api-note.md (b)): the row's protocol version (the
    // engine's node data, «Amnezia v3.1»), the card's server name and country, the country menu's names.
    QJsonArray rows = j.value(QLatin1String("rows")).toArray();
    for (int i = 0; i < rows.size() && i < v.rows.size(); ++i) {
        QJsonObject r = rows.at(i).toObject();
        r.insert(QStringLiteral("version"), v.rows.at(i).transportVersion);
        rows[i] = r;
    }
    j.insert(QStringLiteral("rows"), rows);
    QJsonObject card = j.value(QLatin1String("card")).toObject();
    if (v.card.mode != ScanCardMode::Hidden && v.card.mode != ScanCardMode::Off) {
        card.insert(QStringLiteral("server_label"), v.card.serverLabel);
        card.insert(QStringLiteral("server_cc"), v.card.serverCountry);
    }
    j.insert(QStringLiteral("card"), card);
    QJsonObject bar = j.value(QLatin1String("bar")).toObject();
    QJsonArray countries = bar.value(QLatin1String("countries")).toArray();
    const QString lang = m_engine->uiLanguage();
    for (int i = 0; i < countries.size(); ++i) {
        QJsonObject c = countries.at(i).toObject();
        c.insert(QStringLiteral("name"), doctor::countryDisplayName(c.value(QLatin1String("cc")).toString(), lang));
        countries[i] = c;
    }
    bar.insert(QStringLiteral("countries"), countries);
    j.insert(QStringLiteral("bar"), bar);
    j.insert(QStringLiteral("cooldown_ends_at_ms"), double(t < m_m.cooldownUntil() ? m_m.cooldownUntil() : 0));
    j.insert(QStringLiteral("next_change_at_ms"), double(v.nextChangeAtMs));
    j.insert(QStringLiteral("screen_open"), m_m.screenOpen());
    if (!m_relabel.first.isEmpty() && m_relabel.first == m_m.scanId() && v.phase == ScanPhase::NoScan) {
        QJsonObject e = j.value(QLatin1String("empty")).toObject();
        if (e.value(QLatin1String("reason")).toString().startsWith(QLatin1String("host_"))) {
            e.insert(QStringLiteral("reason"), m_relabel.second);
            j.insert(QStringLiteral("empty"), e);
        }
    }
    m_viewWake = v.nextChangeAtMs;
    if (j == m_viewJson)
        return;
    m_viewJson = j;
    QJsonObject withNow = j;
    withNow.insert(QStringLiteral("now_ms"), double(t));
    m_viewMap = withNow.toVariantMap();
    emit viewChanged();
}

// --- network -----------------------------------------------------------------------------------------------------

ScanNetwork TribeScanner::buildNetwork() const
{
    const ScanNetFacts f = m_engine->network();
    ScanNetwork n;
    n.kind = f.kind;
    n.key = scanNetworkKeyValid(f.reportingKey) ? f.reportingKey : QStringLiteral("unknown");
    n.sources = f.appSources;
    if (m_hostGenFolded)
        n.sources << m_hostGen;
    n.fingerprint = scanNetFingerprint(QLatin1String(scanNetKindName(f.kind)), n.key, f.gatewayHash);
    return n;
}

ScanCachedResult TribeScanner::cachedFor(const ScanNetwork &n) const
{
    const QByteArray raw = m_store->read(scanCacheStoreKey(n.key, n.fingerprint));
    if (raw.isEmpty())
        return ScanCachedResult();
    return scanCachedResultFromJson(QJsonDocument::fromJson(raw).object());
}

void TribeScanner::persistCache(const ScanCachedResult &c)
{
    if (c.networkKey.isEmpty())
        return;
    const QString key = scanCacheStoreKey(c.networkKey, c.fingerprint);
    m_store->write(key, QJsonDocument(scanCachedResultToJson(c)).toJson(QJsonDocument::Compact));
    QJsonArray idx = QJsonDocument::fromJson(m_store->read(QLatin1String(kScanCacheIndexKey))).array();
    for (int i = idx.size() - 1; i >= 0; --i)
        if (idx.at(i).toString() == key)
            idx.removeAt(i);
    idx << key;
    while (idx.size() > kScanCacheMaxNetworks) {
        m_store->remove(idx.first().toString());
        idx.removeFirst();
    }
    m_store->write(QLatin1String(kScanCacheIndexKey), compactArray(idx));
    emitLog(QStringLiteral("action persist_results rows=%1").arg(c.rows.size()));
}

void TribeScanner::notifyNetwork()
{
    const ScanNetwork n = buildNetwork();
    if (n == m_lastNet)
        return;
    m_lastNet = n;
    emitLog(QStringLiteral("network kind=%1 sources=%2").arg(QLatin1String(scanNetKindName(n.kind))).arg(n.sources.size()));
    const ScanPhase before = m_m.phase();
    dispatch(m_m.networkChanged(n, cachedFor(n), m_engine->appInFront(), now()));
    // «Сеть сменилась — проверяем заново» (artboard): a scan the change restarted (the machine rescans by
    // itself), or results that the change turned into the new network's cache (NoScan network_changed).
    const bool restarted = (before == ScanPhase::Reach || before == ScanPhase::Data || before == ScanPhase::Self)
                           && scanPhaseScanning(m_m.phase());
    const bool resultsVoided = m_m.phase() == ScanPhase::NoScan && m_m.view(now()).empty.reason == QLatin1String("network_changed");
    if (m_m.screenOpen() && (restarted || resultsVoided)) {
        ShadeRequest r;
        r.tone = ShadeTone::Info;
        r.textKey = QStringLiteral("network_changed");
        doShade(r);
    }
}

// The host's element of the strict tuple (plan §2.11a). It joins the tuple only at open(), from
// IScanHost::generation() (the host's own answer outside a scan). Once in, any change of it (generation() or
// scan_progress.gen) or its disappearance is a network change. A host that reports its element only inside
// scan_progress never joins: inside that scan the machine's own guard (the opening attempt's gen against
// every later gen, noteAttempts / scanExclusionWhy) already voids access and exclusion on a change; folding
// it later would turn every reopen inside the cooldown into a new scan (S6).
void TribeScanner::foldHostGen(const ScanNetSource &g, bool fromProgress)
{
    Q_UNUSED(fromProgress);
    if (!m_hostGenFolded || g == m_hostGen)
        return;
    m_hostGen = g;
    notifyNetwork();
}

void TribeScanner::hostAvailabilityChanged()
{
    const ScanHostAvailability av = m_host ? m_host->availability() : ScanHostAvailability::Unavailable;
    emitLog(QStringLiteral("host %1 %2").arg(QLatin1String(scanHostAvailabilityName(av)), m_host ? m_host->unavailableReason() : QString()));
    if (av == ScanHostAvailability::Available) {
        // A manifest held for a connecting host goes on once the caps of the host are in.
        if (!m_held.requestId.isEmpty()) {
            QPointer<TribeScanner> self(this);
            queryCaps([self]() {
                if (self)
                    self->resolveHeld(false);
            });
        } else {
            queryCaps(nullptr);
        }
        hostGenerationChanged();
        return;
    }
    resolveHeld(false);
    m_capsGenKnown = false;
    // The host went away while its scan ran (the service died, the channel broke): it took the start, so bytes
    // may have moved unreported - the machine freezes (unanswered here) and settles with the whole grant
    // after scan_freeze_ack_ms, bounded.
    const QString sid = m_m.scanId();
    if (m_hostScans.contains(sid) && (m_m.phase() == ScanPhase::Reach || m_m.phase() == ScanPhase::Data))
        dispatch(m_m.hostFailed(sid, hostUnavailableError(), now()));
    if (m_hostGenFolded) { // the source vanished
        m_hostGenFolded = false;
        notifyNetwork();
    }
}

bool TribeScanner::hostGenerationNow(ScanNetSource &out) const
{
    if (!m_host || m_host->availability() != ScanHostAvailability::Available)
        return false;
    if (m_host->generation(out))
        return true;
    if (m_capsGenKnown) { // outside a scan the iOS extension reports its element in the scan_caps reply
        out = m_capsGen;
        return true;
    }
    return false;
}

void TribeScanner::hostGenerationChanged()
{
    ScanNetSource g;
    if (hostGenerationNow(g))
        foldHostGen(g, false);
    else if (m_hostGenFolded) {
        m_hostGenFolded = false; // the source vanished
        notifyNetwork();
    }
}

void TribeScanner::queryCaps(std::function<void()> then)
{
    if (then)
        m_capsWaiters << then;
    if (!m_host || m_host->availability() != ScanHostAvailability::Available) {
        const QList<std::function<void()>> w = m_capsWaiters;
        m_capsWaiters.clear();
        for (const auto &f : w)
            f();
        return;
    }
    if (m_capsInFlight)
        return;
    m_capsInFlight = true;
    QPointer<TribeScanner> self(this);
    sendHost(scanCompact(scanEncodeCaps()), [self](const QByteArray &reply) {
        if (!self)
            return;
        self->m_capsInFlight = false;
        const ScanHostReply r = scanDecodeReply(reply);
        if (r.kind == ScanHostReplyKind::Caps) {
            // The host's path element outside a scan rides in the caps reply ("gen", iOS extension).
            const QJsonValue g = QJsonDocument::fromJson(reply).object().value(QLatin1String("gen"));
            ScanNetSource gs;
            if (!g.isUndefined() && !g.isNull() && scanNetSourceFromJson(g, gs)) {
                self->m_capsGenKnown = true;
                self->m_capsGen = gs;
                self->foldHostGen(gs, false); // a change of a joined element; a new one joins at open()
            }
            self->m_m.setCaps(r.caps); // the machine is built from the host's own answer
            self->emitLog(QStringLiteral("host caps full=%1 legs=%2 awg=%3 needs_vpn=%4")
                              .arg(r.caps.maxFullConcurrent)
                              .arg(r.caps.maxLegConcurrent)
                              .arg(r.caps.maxAwgConcurrent)
                              .arg(r.caps.needsVpn));
        } else {
            self->emitLog(QStringLiteral("host caps error=%1").arg(reply.isEmpty() ? QStringLiteral("no_answer") : QLatin1String(scanHostErrorName(r.error))));
        }
        const QList<std::function<void()>> w = self->m_capsWaiters;
        self->m_capsWaiters.clear();
        for (const auto &f : w)
            f();
    });
}

void TribeScanner::sendHost(const QByteArray &request, IScanHost::ReplyFn reply)
{
    if (!m_host) {
        QTimer::singleShot(0, this, [reply]() {
            if (reply)
                reply(QByteArray());
        });
        return;
    }
    m_host->sendMessage(request, std::move(reply));
}

ScanHostError TribeScanner::hostUnavailableError() const
{
    if (m_host && m_host->availability() == ScanHostAvailability::NeedsVpn)
        return ScanHostError::NoVpn;
    return ScanHostError::Internal;
}

// --- manifest ------------------------------------------------------------------------------------------------------

void TribeScanner::doRequestManifest(const ScanAction &a)
{
    emitLog(QStringLiteral("action request_manifest cost=%1").arg(a.costBytes));
    m_manifestReqId = a.requestId;
    PendingManifest pm;
    pm.requestId = a.requestId;
    m_manifests.insert(a.requestId, pm);
    const QString id = a.requestId;
    QPointer<TribeScanner> self(this);
    m_api->fetchManifest(a.networkKey, a.costBytes, now(), [self, id](const ScanApiClient::Manifest &r) {
        if (!self)
            return;
        auto it = self->m_manifests.find(id);
        if (it == self->m_manifests.end())
            return;
        it->result = r;
        it->manifestDone = true;
        self->manifestComplete(id);
    });
    // The host's caps of this scan (iOS reports the composite capability per scan): asked beside the manifest.
    queryCaps([self, id]() {
        if (!self)
            return;
        auto it = self->m_manifests.find(id);
        if (it == self->m_manifests.end())
            return;
        it->capsDone = true;
        self->manifestComplete(id);
    });
}

void TribeScanner::manifestComplete(const QString &id)
{
    auto it = m_manifests.find(id);
    if (it == m_manifests.end() || !it->manifestDone || !it->capsDone)
        return;
    const ScanApiClient::Manifest r = it->result;
    m_manifests.erase(it);
    if (id == m_manifestReqId && r.ok && m_host && m_host->availability() == ScanHostAvailability::Unavailable
        && m_host->unavailableReason() == QLatin1String("connecting")) {
        // The desktop service is still being reached (the first seconds after the app started): the scan waits
        // in Preparing for onAvailabilityChanged, at most scan_stop_ms (the scan's own bound; no deadline runs yet).
        emitLog(QStringLiteral("manifest held: host connecting"));
        m_held = PendingManifest{id, true, true, r};
        m_heldUntil = now() + m_m.tunables().stopMs;
        reschedule();
        return;
    }
    deliverManifest(id, r);
}

// The NoScan reason of a host that cannot take a scan at all (no start is ever sent to it). One vocabulary
// with the screen: service_off («Служба Tribe VPN не запущена»; also "connecting" that never came and any
// unknown code), service_old / service_mismatch (the app and the installed service differ: update the
// service; connecting still works).
static QString scanUnavailableNoScanReason(const QString &hostReason)
{
    if (hostReason == QLatin1String("service_old") || hostReason == QLatin1String("service_mismatch"))
        return hostReason;
    return QStringLiteral("service_off");
}

void TribeScanner::deliverManifest(const QString &id, const ScanApiClient::Manifest &r)
{
    const qint64 t = now();
    if (id != m_manifestReqId) {
        // Abandoned (a network change asked again): only its real bytes go back to its reservation.
        emitLog(QStringLiteral("manifest abandoned bytes=%1").arg(r.bytes));
        dispatch(m_m.appRequestDone(id, r.bytes, t));
        return;
    }
    if (r.ok && m_host && m_host->availability() == ScanHostAvailability::Unavailable) {
        // A desktop host that cannot take the scan: no start is sent; the screen says why.
        const QString reason = scanUnavailableNoScanReason(m_host->unavailableReason());
        emitLog(QStringLiteral("host unavailable: %1").arg(reason));
        dispatch(m_m.manifestUnavailable(reason, t));
    } else if (r.ok) {
        ScanManifestInput in;
        in.manifest = r.view;
        m_engine->fillManifestInput(in);
        in.access = ScanAccess(); // the host's own attempt of THIS scan is the only access evidence (§2.11)
        in.apiBytes = r.bytes;
        in.awgMiniEnabled = scanAwgMiniFlag();
        in.strictUnverifiable = upstreamUnverifiableStrictTuned();
        m_active.requestId = id;
        m_active.token = r.scanToken;
        m_active.tunnelBase = r.tunnelApiBase;
        m_active.directBase = r.directApiBase;
        m_active.body = r.body;
        if (!m_shade.visible() && m_shade.pendingCount() == 0)
            m_shade = ShadeQueue(shadeTimingFrom(r.view.numbers));
        dispatch(m_m.manifestReady(in, t));
    } else {
        dispatch(m_m.manifestUnavailable(r.reason, t));
    }
    dispatch(m_m.appRequestDone(id, r.bytes, now())); // idempotent after manifestReady; the real bytes otherwise
}

// A held manifest: delivered when the host answers, or (force: the bound passed) with the host's reason.
void TribeScanner::resolveHeld(bool force)
{
    if (m_held.requestId.isEmpty())
        return;
    const bool connecting = m_host && m_host->availability() == ScanHostAvailability::Unavailable
                            && m_host->unavailableReason() == QLatin1String("connecting");
    if (connecting && !force && m_held.requestId == m_manifestReqId)
        return;
    const PendingManifest h = m_held;
    m_held = PendingManifest();
    m_heldUntil = -1;
    deliverManifest(h.requestId, h.result); // still connecting after the bound = service_off
}

// --- the probe host --------------------------------------------------------------------------------------------------

QString TribeScanner::configOf(const ScanCandidate &c) const
{
    if (c.origin == ScanOrigin::Own)
        return m_engine->ownProbeConfig(c);
    if (c.kind == ScanProbeKind::XrayFull)
        return m_leases.value(c.id).config; // the probe lease's sanitized config (include_config)
    return scanProviderLegConfig(m_active.body, c.profileId);
}

void TribeScanner::doStartHost(const ScanAction &a)
{
    const qint64 t = now();
    if (!m_host || m_host->availability() != ScanHostAvailability::Available) {
        emitLog(QStringLiteral("action start_host_scan refused host=%1")
                    .arg(QLatin1String(scanHostAvailabilityName(m_host ? m_host->availability() : ScanHostAvailability::Unavailable))));
        // The start never reached a host: nothing was admitted, the scan settles at once (host charge 0).
        dispatch(m_m.hostFailed(a.scanId, hostUnavailableError(), t, /*startAccepted=*/false));
        return;
    }
    HostScan hs;
    hs.token = m_active.token;
    hs.started = true;
    m_hostScans.insert(a.scanId, hs);
    const ScanStartRequest req = scanBuildStartRequest(a, m_active.token, m_active.tunnelBase, ScanAccess(),
                                                       [this](const ScanCandidate &c) { return configOf(c); });
    emitLog(QStringLiteral("action start_host_scan candidates=%1 max_bytes=%2").arg(req.candidates.size()).arg(req.maxBytes));
    const QString scanId = a.scanId;
    QPointer<TribeScanner> self(this);
    sendHost(scanCompact(scanEncodeStart(req)), [self, scanId](const QByteArray &reply) {
        if (!self)
            return;
        const ScanHostReply r = scanDecodeReply(reply);
        if (r.kind == ScanHostReplyKind::Ack)
            return;
        if (reply.isEmpty()) {
            self->emitLog(QStringLiteral("host start no_answer"));
            return; // it may have started: the polls tell (unknown_scan ends them)
        }
        self->emitLog(QStringLiteral("host start error=%1").arg(QLatin1String(scanHostErrorName(r.error))));
        auto it = self->m_hostScans.find(scanId);
        if (it != self->m_hostScans.end())
            self->m_hostScans.erase(it); // refused: nothing to poll
        // The error IS the reply to scan_start: the host never took it (host charge 0, settled at once). The
        // desktop service that cannot open its kill switch for probes says why: the screen shows
        // host_kill_switch (the machine's reason is host_<error>, relabelled in the view for that scan).
        if (r.error == ScanHostError::Internal && r.detail == QLatin1String("kill_switch_exemption"))
            self->m_relabel = qMakePair(scanId, QStringLiteral("host_kill_switch"));
        self->dispatch(self->m_m.hostFailed(scanId, r.error, self->now(), /*startAccepted=*/false));
    });
    if (m_nextPollAt < 0)
        m_nextPollAt = t + m_m.tunables().pollMs;
}

void TribeScanner::doAddHost(const ScanAction &a)
{
    if (!m_host || m_host->availability() != ScanHostAvailability::Available)
        return; // the host scan is gone; its candidates end with the machine's deadline
    const QList<ScanHostCandidate> cands = scanBuildHostCandidates(a.candidates, [this](const ScanCandidate &c) { return configOf(c); });
    emitLog(QStringLiteral("action add_host_candidates n=%1").arg(cands.size()));
    QPointer<TribeScanner> self(this);
    sendHost(scanCompact(scanEncodeAdd(a.scanId, cands)), [self](const QByteArray &reply) {
        if (!self)
            return;
        const ScanHostReply r = scanDecodeReply(reply);
        if (r.kind != ScanHostReplyKind::Ack)
            self->emitLog(QStringLiteral("host add error=%1").arg(reply.isEmpty() ? QStringLiteral("no_answer") : QLatin1String(scanHostErrorName(r.error))));
    });
}

void TribeScanner::doFreeze(const ScanAction &a)
{
    emitLog(QStringLiteral("action freeze_host_scan"));
    if (!m_host || m_host->availability() != ScanHostAvailability::Available)
        return; // no ack: the machine charges the whole grant after scan_freeze_ack_ms
    const QString scanId = a.scanId;
    QPointer<TribeScanner> self(this);
    sendHost(scanCompact(scanEncodeFreeze(scanId)), [self, scanId](const QByteArray &reply) {
        if (!self)
            return;
        const ScanHostReply r = scanDecodeReply(reply);
        if (r.kind == ScanHostReplyKind::FreezeAck && r.scanId == scanId)
            self->dispatch(self->m_m.hostFreezeAck(scanId, r.bytesSpent, r.bytesReserved, self->now()));
    });
}

void TribeScanner::doCancel(const ScanAction &a)
{
    emitLog(QStringLiteral("action stop_host_scan"));
    if (!m_host || m_host->availability() != ScanHostAvailability::Available)
        return;
    const QString scanId = a.scanId;
    QPointer<TribeScanner> self(this);
    sendHost(scanCompact(scanEncodeCancel(scanId)), [self, scanId](const QByteArray &reply) {
        if (!self)
            return;
        const ScanHostReply r = scanDecodeReply(reply);
        if (r.kind == ScanHostReplyKind::Ack && r.scanId == scanId && r.finalTotals) {
            self->m_hostScans.remove(scanId); // the final total came with the ack
            self->dispatch(self->m_m.hostCancelAck(scanId, r.bytesSpent, self->now()));
            return;
        }
        if (r.kind == ScanHostReplyKind::Error && r.error == ScanHostError::UnknownScan)
            self->m_hostScans.remove(scanId);
        // Otherwise the final totals come with a poll (the machine keeps draining()).
        if (self->m_nextPollAt < 0 && self->m_hostScans.contains(scanId)) {
            self->m_nextPollAt = self->now() + self->m_m.tunables().pollMs;
            self->reschedule();
        }
    });
}

void TribeScanner::pollHost()
{
    const qint64 t = now();
    bool any = false;
    QStringList drop;
    const bool running = m_m.phase() == ScanPhase::Reach || m_m.phase() == ScanPhase::Data;
    const bool hostUp = m_host && m_host->availability() == ScanHostAvailability::Available;
    for (auto it = m_hostScans.begin(); it != m_hostScans.end(); ++it) {
        if (it->finalSeen) {
            drop << it.key();
            continue;
        }
        // Poll while the host scan runs, and while the machine still waits for any scan's final totals.
        if (!(running && it.key() == m_m.scanId()) && !m_m.draining()) {
            drop << it.key();
            continue;
        }
        any = true;
        if (it->pollInFlight || !hostUp)
            continue; // a host that cannot answer is not asked; the machine's bounded settle covers it
        it->pollInFlight = true;
        const QString scanId = it.key();
        QPointer<TribeScanner> self(this);
        sendHost(scanCompact(scanEncodePoll(scanId, it->since)), [self, scanId](const QByteArray &reply) {
            if (self)
                self->onPollReply(scanId, reply);
        });
    }
    for (const QString &k : drop)
        m_hostScans.remove(k);
    m_nextPollAt = any ? t + m_m.tunables().pollMs : -1;
}

void TribeScanner::onPollReply(const QString &scanId, const QByteArray &reply)
{
    auto it = m_hostScans.find(scanId);
    if (it == m_hostScans.end())
        return;
    it->pollInFlight = false;
    if (reply.isEmpty()) {
        reschedule(); // no answer this round
        return;
    }
    const ScanHostReply r = scanDecodeReply(reply);
    if (r.kind == ScanHostReplyKind::Progress && r.progress.scanId == scanId) {
        for (const ScanProbeFacts &f : r.progress.items)
            it->since = qMax(it->since, f.seq);
        const QString token = it->token;
        if (r.progress.finalTotals)
            m_hostScans.erase(it);
        deliverProgress(r.progress, token);
        return;
    }
    const bool refusedRound = r.kind == ScanHostReplyKind::Error
                              && (r.errorCode == QLatin1String("rate_limited")
                                  || (r.errorCode == QLatin1String("ipc_refused") && r.detail != QLatin1String("shutting_down")));
    if (refusedRound) {
        // The service's IPC bounds refused this poll (too_large / rate_limited / queue_full): the next round
        // asks again; the machine's own deadline bounds the scan.
        emitLog(QStringLiteral("host poll refused %1 %2").arg(r.errorCode, r.detail.left(16)));
        reschedule();
        return;
    }
    if (r.kind == ScanHostReplyKind::Error) {
        emitLog(QStringLiteral("host poll error=%1").arg(QLatin1String(scanHostErrorName(r.error))));
        m_hostScans.erase(it);
        const bool running = scanId == m_m.scanId() && (m_m.phase() == ScanPhase::Reach || m_m.phase() == ScanPhase::Data);
        if (r.error != ScanHostError::UnknownScan || running)
            dispatch(m_m.hostFailed(scanId, r.error, now())); // the host took the start: the draining rule, bounded
        else
            afterStep(); // an older scan the host already dropped: the machine's own timeout settles it
        return;
    }
    reschedule();
}

void TribeScanner::deliverProgress(ScanHostProgress p, const QString &startToken)
{
    if (p.hasGen)
        foldHostGen(p.gen, true);
    // Access facts only from the host scan of THIS scan, started with THIS scan's token (review F5): a progress
    // of an older host scan still settles its bytes, but its attempts never reach the machine.
    const bool current = p.scanId == m_m.scanId() && !m_active.token.isEmpty() && startToken == m_active.token;
    if (!current) {
        p.access = ScanAccessAttempt();
        p.accessClose = ScanAccessAttempt();
    }
    dispatch(m_m.hostProgress(p, now()));
}

// --- seats -----------------------------------------------------------------------------------------------------------

void TribeScanner::doProbeBatch(const ScanAction &a)
{
    QStringList pids;
    QHash<QString, QString> candOf; // profile id -> candidate id
    for (const ScanCandidate &c : a.candidates) {
        pids << c.profileId;
        candOf.insert(c.profileId, c.id);
    }
    emitLog(QStringLiteral("action request_probe_batch n=%1 include_config=%2 cost=%3").arg(pids.size()).arg(a.includeConfig).arg(a.costBytes));
    const QString reqId = a.requestId;
    QPointer<TribeScanner> self(this);
    m_api->probeBatch(pids, a.includeConfig, a.costBytes, [self, reqId, candOf](const ScanApiClient::Batch &b) {
        if (!self)
            return;
        self->dispatch(self->m_m.appRequestDone(reqId, b.bytes, self->now()));
        // Every lease is known before any grant reaches the machine (a late grant is released at once).
        for (const ScanApiClient::BatchItem &it : b.items)
            if (it.granted && candOf.contains(it.profileId))
                self->m_leases.insert(candOf.value(it.profileId), Lease{it.leaseId, it.config});
        for (const ScanApiClient::BatchItem &it : b.items) {
            const QString cand = candOf.value(it.profileId);
            if (cand.isEmpty())
                continue;
            if (it.granted)
                self->dispatch(self->m_m.probeLeaseGranted(cand, ScanAccess(), self->now()));
            else
                self->dispatch(self->m_m.probeLeaseRefused(cand, it.code, self->now()));
        }
    });
}

void TribeScanner::doRelease(const ScanAction &a)
{
    QStringList leaseIds;
    for (const QString &id : a.ids) {
        const auto it = m_leases.constFind(id);
        if (it != m_leases.constEnd()) {
            leaseIds << it->leaseId;
            m_leases.remove(id);
        }
    }
    emitLog(QStringLiteral("action release_probe_leases n=%1").arg(leaseIds.size()));
    const QString reqId = a.requestId;
    QPointer<TribeScanner> self(this);
    m_api->releaseLeases(leaseIds, a.costBytes, [self, reqId](qint64 bytes) {
        if (self)
            self->dispatch(self->m_m.appRequestDone(reqId, bytes, self->now()));
    });
}

// --- the rest of the app side ----------------------------------------------------------------------------------

void TribeScanner::doOutcomes(const ScanAction &a)
{
    emitLog(QStringLiteral("action send_outcomes n=%1").arg(a.outcomes.size()));
    const QString reqId = a.requestId;
    QPointer<TribeScanner> self(this);
    m_api->sendOutcomes(a.networkKey, a.outcomes, a.costBytes, [self, reqId](int, qint64 bytes) {
        if (self)
            self->dispatch(self->m_m.appRequestDone(reqId, bytes, self->now()));
    });
}

void TribeScanner::doLiveProbe(const ScanAction &a)
{
    const ScanCurrent c = m_engine->current();
    QString base = m_engine->liveProbeBase(c);
    if (base.isEmpty())
        base = m_active.tunnelBase;
    const QString profileId = a.nodeId.startsWith(QLatin1String("up:")) ? a.nodeId.mid(3) : QString();
    emitLog(QStringLiteral("action probe_live_tunnel bytes=%1").arg(a.bytes));
    const QString nodeId = a.nodeId;
    const QString reqId = a.requestId;
    QPointer<TribeScanner> self(this);
    m_api->liveProbe(base, m_active.token, profileId, a.warmBytes, a.bytes, a.costBytes, m_m.tunables().stage2TotalMs,
                     [self, nodeId, reqId](const ScanProbeFacts &f) {
                         if (!self)
                             return;
                         self->dispatch(self->m_m.liveProbeResult(nodeId, f, self->now()));
                         self->dispatch(self->m_m.appRequestDone(reqId, f.spentBytes > 0 ? f.spentBytes : -1, self->now()));
                     });
}

void TribeScanner::doLight(const ScanAction &a)
{
    emitLog(QStringLiteral("action start_light_checks"));
    m_engine->startLightChecks(a.nodeId);
    // The checks run in the engine and report no byte count: their worst case is their charge, reported at
    // once so the request id never waits for the allowance to close.
    if (!a.requestId.isEmpty())
        dispatch(m_m.appRequestDone(a.requestId, -1, now()));
}

void TribeScanner::doShade(const ShadeRequest &r)
{
    emitLog(QStringLiteral("action show_shade %1 %2").arg(QLatin1String(shadeToneName(r.tone)), r.textKey));
    applyShadeStep(m_shade.enqueue(r, now()));
}

void TribeScanner::applyShadeStep(const ShadeStep &s)
{
    m_shadeWake = s.wakeAtMs;
    QVariantMap m;
    m.insert(QStringLiteral("visible"), m_shade.visible());
    m.insert(QStringLiteral("leaving"), m_shade.leaving());
    m.insert(QStringLiteral("id"), m_shade.visible() ? double(m_shade.visibleId()) : 0.0);
    const ShadeRequest r = m_shade.visibleRequest();
    m.insert(QStringLiteral("tone"), m_shade.visible() ? QString::fromLatin1(shadeToneName(r.tone)) : QString());
    m.insert(QStringLiteral("text_key"), m_shade.visible() ? r.textKey : QString());
    m.insert(QStringLiteral("args"), m_shade.visible() ? r.args : QStringList());
    if (m != m_shadeMap) {
        m_shadeMap = m;
        emit shadeChanged();
    }
    if (!m_dispatching)
        reschedule();
}

// --- QML ---------------------------------------------------------------------------------------------------------------

void TribeScanner::open(bool withCheck)
{
    if (!m_enabled) {
        emitLog(QStringLiteral("open ignored: scanner switch off"));
        return;
    }
    ScanNetSource g;
    if (!m_hostGenFolded && hostGenerationNow(g)) {
        m_hostGenFolded = true; // the host's element joins the tuple here, before anything is measured
        m_hostGen = g;
    }
    ScanOpen o;
    o.network = buildNetwork();
    o.current = m_engine->current();
    o.cached = cachedFor(o.network);
    o.withCheck = withCheck;
    o.connectOnOpen = m_connectOnOpen;
    m_lastNet = o.network;
    emitLog(QStringLiteral("open with_check=%1").arg(withCheck));
    dispatch(m_m.reportQueueState(m_engine->reportQueueFull(), now()));
    dispatch(m_m.opened(o, now()));
}

void TribeScanner::close() { dispatch(m_m.closed(now())); }
void TribeScanner::stop() { dispatch(m_m.stopTapped(now())); }
void TribeScanner::retry() { dispatch(m_m.retryTapped(now())); }
void TribeScanner::connectAndScan() { dispatch(m_m.connectAndScanTapped(now())); }
void TribeScanner::gotIt() { dispatch(m_m.gotItTapped(now())); }
void TribeScanner::chooseCountry(const QString &cc) { dispatch(m_m.filterChosen(cc, now())); }
void TribeScanner::tapRow(const QString &id) { dispatch(m_m.rowTapped(id, now())); }
void TribeScanner::tapCheck() { dispatch(m_m.checkTapped(now())); }
void TribeScanner::tapReportLink() { dispatch(m_m.reportLinkTapped(now())); }

void TribeScanner::tapShade() { applyShadeStep(m_shade.tapped(now())); }

void TribeScanner::showShade(const QString &tone, const QString &textKey, const QStringList &args, const QString &key)
{
    ShadeRequest r;
    r.tone = shadeToneFrom(tone);
    r.textKey = textKey;
    r.args = args;
    r.key = key;
    doShade(r);
}

// --- engine lane ------------------------------------------------------------------------------------------------------

void TribeScanner::engineStateChanged() { dispatch(m_m.vpnState(m_engine->current(), now())); }
void TribeScanner::networkChanged() { notifyNetwork(); }
void TribeScanner::appForeground() { dispatch(m_m.appForeground(now())); }
void TribeScanner::lightFact(const ScanLightFact &f) { dispatch(m_m.lightFact(f, now())); }
void TribeScanner::reportCheckStarted() { dispatch(m_m.reportCheckStarted(now())); }
void TribeScanner::reportCheckProgress(int step, int total) { dispatch(m_m.reportCheckProgress(step, total, now())); }

void TribeScanner::reportCheckDone(bool sent, const QString &reportId)
{
    dispatch(m_m.reportCheckDone(sent ? ScanReportDelivery::Sent : ScanReportDelivery::Queued, now(), reportId));
}

void TribeScanner::connectFailed(const QString &nodeId) { dispatch(m_m.connectFailed(nodeId, now())); }
void TribeScanner::attemptEnded() { dispatch(m_m.attemptEnded(now())); }
void TribeScanner::reportQueueChanged() { dispatch(m_m.reportQueueState(m_engine->reportQueueFull(), now())); }

void TribeScanner::refreshSwitches()
{
    const bool en = TuningStore::flag(QLatin1String(kScannerFlag), false);
    const bool legacy = TuningStore::flag(QLatin1String(kDoctorLegacyFlag), false);
    const bool coo = scanConnectOnOpenFlag();
    const bool home = TuningStore::flag(QLatin1String(kScannerReturnHomeFlag), false);
    if (en == m_enabled && legacy == m_doctorLegacy && coo == m_connectOnOpen && home == m_returnHome)
        return;
    const bool switchedOff = m_enabled && !en;
    m_enabled = en;
    m_doctorLegacy = legacy;
    m_connectOnOpen = coo;
    m_returnHome = home;
    emit switchesChanged();
    if (switchedOff) {
        // The Scanner no longer exists: the screen closes as on «назад» (which cancels only a pending connect
        // this scan started); the host stops what it runs for us.
        dispatch(m_m.closed(now()));
        if (m_host)
            m_host->stopAll();
    }
}

void TribeScanner::noteUpstreamRevision(qint64 revision) { m_api->dropManifestsBelowRevision(revision); }

} // namespace avpn

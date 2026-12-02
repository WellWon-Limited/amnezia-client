// client/core/serviceEngine/AndroidScanHost.cpp
// AVPN serviceEngine - the Android probe host of the Scanner (AndroidScanHost.h): IScanHost over
// AndroidController::sendScanMessage -> activity -> Action.SCAN_MESSAGE -> :amneziaXrayService (ScanHostCore.kt),
// replies back as ServiceEvent.SCAN_REPLY with the request's id. Plan scanner-client-plan.md v2.2 §2.5, §2.11a;
// lane A3. Compiled for Android only (client/cmake/avpn.cmake, if(ANDROID)).
//
// Process mode (android-scan-process-plan.md v3 + amendments A-1, A-2; names: android-scan-process-wire.md §2): the
// probe-only process :tribeScan through org.amnezia.vpn.TribeScanServiceClient (direct JNI, static methods):
//   message(int id, String requestJson, String ownTunnel): boolean   false = not bound -> {"error":"no_host"} here
//   setWanted(boolean wanted): void                                  bind / unbind :tribeScan
//   scanInTunnelHost(boolean on): boolean                            false = no tunnel service is running
// and the app's own monitor org.amnezia.vpn.util.net.ScanAppNetwork: start(Context), stop(), elementIfRunning()
// (plan §3.2 "utils module"; their JNI signatures are this file's and are reported to the Kotlin lane). Replies and
// states of both hosts come through the existing natives (AndroidController::scanReplyReceived / scanHostStateReceived)
// and are told apart by their source (AndroidScanHost.h androidScanStateRead). A mode change runs the
// AndroidScanModeSwitch order: at most one host ever gets scan messages.
// The Kotlin half (feat/asp-kotlin) keeps the in-tunnel wish in the UI process's memory only and re-sends it at every
// bind of the activity: so C++ sends "off" after every app start in process mode (the first refreshMode), and after a
// switch OFF it keeps a persisted latch (QSettings kScanInTunnelOnLatchKey) and sends "on" after an app start and at
// every bind (AndroidController::status) until an in_tunnel:true acknowledgement clears it - so a tunnel service that
// stored "off" (its own file) is corrected even after a restart. A scan process the client reports lost
// ({"reason":"scan_process"}: died, refused, the 5 s backstop) is never rebound by itself; the next renewed wish
// withdraws and re-sends it (Kotlin ignores a repeated setWanted(true)).
//
// Nothing here touches the tunnel: no connect, no stop, no restart. "In-tunnel off / on" only closes or opens the
// in-tunnel probe host inside the tunnel service, never its tunnel. Request bytes carry the scan token and configs:
// never logged (ids and sizes only).
//
// Upstream Amnezia has no counterpart.
#include "AndroidScanHost.h"

#include "NodeRotation.h" // xrayClientSupported(): Xray offered on Android
#include "TuningStore.h"
#ifdef AVPN_DEV_TOOLS
#include "TribeScanner.h" // installDevAutorun (development builds only)
#include <QFile>
#include <QJsonArray>
#include <QPointer>
#include <QStandardPaths>
#endif
#include "platforms/android/android_controller.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDebug>
#include <QElapsedTimer>
#include <QJniEnvironment>
#include <QJniObject>
#include <QObject>
#include <QSettings>
#include <QTimer>
#include <QtCore/qcoreapplication_platform.h>

namespace avpn {

namespace {
qint64 nowMs() { return QDateTime::currentMSecsSinceEpoch(); }

// The mode switch's clock: monotonic (its waits are bounds, never wall time).
qint64 monoMs()
{
    static QElapsedTimer t;
    if (!t.isValid())
        t.start();
    return t.elapsed();
}

constexpr char kScanClient[] = "org/amnezia/vpn/TribeScanServiceClient";
constexpr char kScanInTunnelOnLatchKey[] = "avpn/scanInTunnelOnUnconfirmed"; // set at a switch OFF, cleared by in_tunnel:true

bool latchLoad() { return QSettings().value(QLatin1String(kScanInTunnelOnLatchKey), false).toBool(); }
void latchStore(bool on)
{
    QSettings s;
    if (on)
        s.setValue(QLatin1String(kScanInTunnelOnLatchKey), true);
    else
        s.remove(QLatin1String(kScanInTunnelOnLatchKey));
}
constexpr char kScanAppNetwork[] = "org/amnezia/vpn/util/net/ScanAppNetwork";

// A missing Kotlin method (an APK without the process lane) throws: cleared here, read as a failure.
bool jniFailed()
{
    QJniEnvironment env;
    return env.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
}

bool jniMessage(qint64 id, const QByteArray &request, const char *ownTunnel)
{
    const QJniObject req = QJniObject::fromString(QString::fromUtf8(request));
    const QJniObject own = QJniObject::fromString(QLatin1String(ownTunnel));
    const jboolean ok = QJniObject::callStaticMethod<jboolean>(kScanClient, "message", "(ILjava/lang/String;Ljava/lang/String;)Z",
                                                               jint(id), req.object<jstring>(), own.object<jstring>());
    if (jniFailed())
        return false;
    return ok;
}

void jniSetWanted(bool on)
{
    QJniObject::callStaticMethod<void>(kScanClient, "setWanted", "(Z)V", jboolean(on));
    if (jniFailed())
        qWarning() << "AndroidScanHost: TribeScanServiceClient.setWanted is missing";
}

// false = no tunnel service is running (the wish rides the next bind / CONNECT). A missing method is NOT "not running":
// read as delivered, so the step waits for an acknowledgement that never comes and fails closed (A-1).
bool jniInTunnel(bool on)
{
    const jboolean running = QJniObject::callStaticMethod<jboolean>(kScanClient, "scanInTunnelHost", "(Z)Z", jboolean(on));
    if (jniFailed()) {
        qWarning() << "AndroidScanHost: TribeScanServiceClient.scanInTunnelHost is missing - the mode change fails closed";
        return true;
    }
    return running;
}

void appNetStart()
{
    const QJniObject context = QNativeInterface::QAndroidApplication::context();
    if (!context.isValid())
        return;
    QJniObject::callStaticMethod<void>(kScanAppNetwork, "start", "(Landroid/content/Context;)V", context.object());
    if (jniFailed())
        qWarning() << "AndroidScanHost: ScanAppNetwork.start is missing";
}

void appNetStop()
{
    QJniObject::callStaticMethod<void>(kScanAppNetwork, "stop", "()V");
    jniFailed();
}
} // namespace

struct AndroidScanHost::State
{
    AndroidScanHost *host = nullptr;
    QObject context; // receiver of AndroidController's signals, the timers and the queued replies (GUI thread)
    QTimer expiry;
    QTimer modeTimer;
    AndroidScanPending pending;
    // release 140: the in-tunnel host
    bool open = false;      // the service's probe host admits scans (SCAN_HOST_STATE)
    bool connected = false; // the VPN is connected (AndroidController); false = the service's state is stale
    bool hasGen = false;
    ScanNetSource gen;
    // the app's own tunnel, for MSG_SCAN_OWN_TUNNEL ("changing" until the first connection-state fact)
    AndroidOwnTunnelTracker ownTunnel;
    // process mode
    AndroidScanModeSwitch sw;
    bool wanted = false;        // the coordinator needs the host (setWanted)
    bool bound = false;         // :tribeScan is bound for us (setWanted(true) asked; not lost, not undone)
    bool kotlinWanted = false;  // what TribeScanServiceClient.setWanted last got
    bool lost = false;          // the client reported the process gone (scan_process): no rebind until a renewed wish
    bool onLatch = false;       // after a switch OFF: "on" not yet acknowledged with in_tunnel:true (persisted)
    bool startResendDone = false; // the latch's resend after this app start went out
    bool appNetStarted = false; // ScanAppNetwork.start() was called and not stopped
    bool pOpen = false;
    bool pHasGen = false;
    ScanNetSource pGen;
    ScanNetKind pKind = ScanNetKind::Unknown;
    QString pReason;

    bool processMode() const { return sw.processTarget(); }
    bool legacyAvailable() const { return sw.relay() == AndroidScanModeSwitch::Relay::InTunnel && open && connected; }
    bool processAvailable() const { return sw.relay() == AndroidScanModeSwitch::Relay::Process && bound && pOpen && pHasGen; }
    bool available() const { return processMode() ? processAvailable() : legacyAvailable(); }
    bool genNow(ScanNetSource &out) const
    {
        if (processMode()) {
            if (!processAvailable())
                return false;
            out = pGen;
            return true;
        }
        if (!hasGen || !legacyAvailable())
            return false;
        out = gen;
        return true;
    }
    QString reasonNow() const
    {
        if (available())
            return QString();
        if (!processMode())
            return QStringLiteral("no_vpn");
        if (sw.failed() || lost)
            return QStringLiteral("scan_process"); // the mode change failed closed / the process is gone
        if (sw.switching() || !bound || !pReason.size())
            return QStringLiteral("connecting");
        return pReason;
    }

    using Snapshot = AndroidScanHostSeen;
    Snapshot snapshot() const
    {
        Snapshot s;
        s.available = available();
        s.hasGen = genNow(s.gen);
        s.reason = reasonNow();
        s.processMode = processMode();
        s.kind = processMode() && processAvailable() ? pKind : ScanNetKind::Unknown; // pathKind()
        return s;
    }

    // Availability / reason / generation (or the pin's kind, review R3) moved since `before`: tell the coordinator (on
    // the GUI thread, queued - never from inside one of its own calls).
    void notify(const Snapshot &before)
    {
        const AndroidScanHostMoved moved = androidScanHostMoved(before, snapshot());
        const bool genMoved = moved.generation;
        const bool availMoved = moved.availability;
        if (!genMoved && !availMoved)
            return;
        QTimer::singleShot(0, &context, [this, genMoved, availMoved]() {
            if (!host)
                return;
            if (genMoved && host->onGenerationChanged)
                host->onGenerationChanged();
            if (availMoved && host->onAvailabilityChanged)
                host->onAvailabilityChanged();
        });
    }

    void armExpiry()
    {
        const qint64 next = pending.nextDeadlineMs();
        if (next < 0) {
            expiry.stop();
            return;
        }
        const qint64 wait = next - nowMs();
        expiry.start(int(wait < 0 ? 0 : (wait > 10000 ? 10000 : wait)));
    }

    void armMode()
    {
        const qint64 at = sw.wakeAtMs();
        if (at < 0) {
            modeTimer.stop();
            return;
        }
        modeTimer.start(int(qBound<qint64>(0, at - monoMs(), kAndroidScanModeAckMs)));
    }

    void bind()
    {
        if (!appNetStarted) {
            appNetStart();
            appNetStarted = true;
        }
        if (!bound && wanted && sw.processBindAllowed()) {
            if (kotlinWanted)
                jniSetWanted(false); // after a loss: the client binds again only after the wish was withdrawn
            bound = true;
            lost = false;
            pOpen = false;
            pHasGen = false;
            pReason.clear(); // "connecting" until the (new) process registers
            kotlinWanted = true;
            jniSetWanted(true);
        }
    }

    // stopMonitor: the app's ScanAppNetwork too (not needed now, or leaving process mode: release 140 starts it itself).
    void unbind(bool stopMonitor)
    {
        bound = false;
        lost = false;
        if (kotlinWanted) {
            kotlinWanted = false;
            jniSetWanted(false); // the process stops everything and exits
        }
        pOpen = false;
        pHasGen = false;
        pReason.clear();
        pKind = ScanNetKind::Unknown;
        if (appNetStarted && stopMonitor) {
            appNetStarted = false;
            appNetStop();
        }
    }

    // The mode switch's commands, in order (AndroidScanModeSwitch.h).
    void run(const QList<AndroidScanModeSwitch::Cmd> &cmds)
    {
        for (const AndroidScanModeSwitch::Cmd c : cmds) {
            switch (c) {
            case AndroidScanModeSwitch::Cmd::InTunnelOff:
            case AndroidScanModeSwitch::Cmd::InTunnelOn: {
                const bool on = c == AndroidScanModeSwitch::Cmd::InTunnelOn;
                if (on != onLatch) { // a switch OFF: "on" stays owed until acknowledged; ON: nothing owed
                    onLatch = on;
                    latchStore(on);
                }
                const bool running = jniInTunnel(on);
                qInfo() << "AndroidScanHost: in-tunnel host" << (on ? "on" : "off") << (running ? "sent" : "no tunnel service");
                run(sw.inTunnelDelivered(running, monoMs()));
                break;
            }
            case AndroidScanModeSwitch::Cmd::ProcessStopAll:
                stopProcessForSwitch();
                break;
            case AndroidScanModeSwitch::Cmd::ProcessUnbind:
                unbind(!sw.processTarget()); // leaving process mode: its monitor too
                break;
            case AndroidScanModeSwitch::Cmd::ProcessBindAllowed:
                if (wanted)
                    bind();
                break;
            }
        }
        armMode();
    }

    // A connection-state fact about the app's own tunnel. A change of what the scan process is told goes to a bound
    // process at once, as a host-local scan_caps carrying it (AndroidOwnTunnelTracker): it re-reads the value only
    // with a message, and nothing is relayed while it reports itself closed - its tunnel_changed / vpn_blocked from
    // an earlier value would otherwise stay until the screen closes. The answer is not needed (its generation, if
    // any, is read like every caps answer).
    void ownTunnelFact(bool tunnelConnected, bool transitional)
    {
        const bool changed = ownTunnel.set(tunnelConnected, transitional);
        if (!AndroidOwnTunnelTracker::pushTo(processMode(), bound, changed))
            return;
        const QByteArray request = QByteArrayLiteral("{\"action\":\"scan_caps\"}");
        const qint64 id = pending.add([](const QByteArray &) {}, nowMs() + androidScanReplyTimeoutMs(request));
        armExpiry();
        if (!jniMessage(id, request, ownTunnel.wire())) {
            pending.take(id); // not connected yet: the process reads the value with the first message after it registers
            armExpiry();
        }
    }

    // After a switch OFF (also in an earlier run of the app): "on" again, once per app start and at every bind, until
    // an in_tunnel:true acknowledgement - only while the in-tunnel host is the one in force (never in process mode).
    void resendOnIfOwed(const char *why)
    {
        if (!onLatch || processMode() || sw.relay() != AndroidScanModeSwitch::Relay::InTunnel)
            return;
        qInfo() << "AndroidScanHost: in-tunnel host on again (" << why << ")";
        jniInTunnel(true); // idempotent at the service; the acknowledgement clears the latch
    }

    // OFF: the host-local stop-all, answered (its own 3 s bound) before the unbind.
    void stopProcessForSwitch()
    {
        if (!bound) {
            run(sw.processStopped(monoMs()));
            return;
        }
        const QByteArray request = androidScanStopAllRequest();
        const qint64 id = pending.add(
            [this](const QByteArray &) {
                const Snapshot before = snapshot();
                run(sw.processStopped(monoMs()));
                notify(before);
            },
            nowMs() + androidScanReplyTimeoutMs(request));
        armExpiry();
        if (!jniMessage(id, request, ownTunnel.wire())) {
            QTimer::singleShot(0, &context, [this, id]() {
                const AndroidScanPending::ReplyFn fn = pending.take(id);
                armExpiry();
                if (fn)
                    fn(QByteArray());
            });
        }
    }
};

namespace {
std::shared_ptr<AndroidScanHost::State> makeState()
{
    auto s = std::make_shared<AndroidScanHost::State>();
    AndroidScanHost::State *raw = s.get();
    s->onLatch = latchLoad();
    s->expiry.setSingleShot(true);
    s->modeTimer.setSingleShot(true);
    QObject::connect(&s->expiry, &QTimer::timeout, &s->context, [raw]() {
        const QList<AndroidScanPending::ReplyFn> late = raw->pending.expire(nowMs());
        for (const AndroidScanPending::ReplyFn &fn : late)
            if (fn)
                fn(QByteArray()); // the per-action bound elapsed: no answer
        if (!late.isEmpty())
            qWarning() << "AndroidScanHost: no answer from the probe host within the bound," << late.size() << "request(s)";
        raw->armExpiry();
    });
    QObject::connect(&s->modeTimer, &QTimer::timeout, &s->context, [raw]() {
        const AndroidScanHost::State::Snapshot before = raw->snapshot();
        raw->run(raw->sw.tick(monoMs()));
        if (raw->sw.failed())
            qWarning() << "AndroidScanHost: the probe host mode change was not acknowledged in time - fail closed";
        raw->notify(before);
    });
    QObject::connect(AndroidController::instance(), &AndroidController::scanReplyReceived, &s->context,
                     [raw](qint64 id, const QByteArray &reply) {
                         const AndroidScanPending::ReplyFn fn = raw->pending.take(id); // only ITS request
                         raw->armExpiry();
                         if (!fn)
                             return; // late (its bound elapsed) or unknown: dropped
                         ScanNetSource g;
                         if (androidScanReplyGen(reply, g)) {
                             const AndroidScanHost::State::Snapshot before = raw->snapshot();
                             if (g.source == QLatin1String(kAndroidScanProcessSource)) {
                                 if (raw->processMode() && raw->bound && raw->pOpen) {
                                     raw->pHasGen = true;
                                     raw->pGen = g;
                                 }
                             } else if (!raw->hasGen || raw->gen != g) {
                                 raw->hasGen = true;
                                 raw->gen = g;
                             }
                             raw->notify(before);
                         }
                         fn(reply);
                     },
                     Qt::QueuedConnection);
    QObject::connect(AndroidController::instance(), &AndroidController::scanHostStateReceived, &s->context,
                     [raw](const QByteArray &json) {
                         AndroidScanState st;
                         if (!androidScanStateRead(json, st))
                             return;
                         const AndroidScanHost::State::Snapshot before = raw->snapshot();
                         if (st.from == AndroidScanState::From::ScanProcess) {
                             // Only the process we bound in process mode; a late state of an unbound one is dropped.
                             if (raw->processMode() && raw->bound && !st.open && st.reason == QLatin1String("scan_process")) {
                                 // The client lost it (died, refused, its 5 s backstop) and unbound: no rebind by
                                 // itself - the next renewed wish withdraws and re-sends it (bind()).
                                 raw->bound = false;
                                 raw->lost = true;
                                 raw->pOpen = false;
                                 raw->pHasGen = false;
                                 raw->pReason = st.reason;
                                 raw->pKind = ScanNetKind::Unknown;
                             } else if (raw->processMode() && raw->bound) {
                                 raw->pOpen = androidScanProcessOpen(st);
                                 raw->pHasGen = raw->pOpen && st.hasGen;
                                 if (raw->pHasGen)
                                     raw->pGen = st.gen;
                                 raw->pKind = raw->pOpen ? st.kind : ScanNetKind::Unknown;
                                 raw->pReason = raw->pOpen ? QString() : st.reason;
                             }
                         } else {
                             raw->open = st.open; // the in-tunnel host (release 140)
                             raw->hasGen = st.hasGen;
                             if (st.hasGen)
                                 raw->gen = st.gen;
                             if (st.hasInTunnel && st.inTunnel && raw->onLatch) {
                                 raw->onLatch = false; // "on" acknowledged: nothing owed any more
                                 latchStore(false);
                             }
                             if (st.hasInTunnel)
                                 raw->run(raw->sw.inTunnelState(st.inTunnel, monoMs()));
                         }
                         raw->notify(before);
                     },
                     Qt::QueuedConnection);
    // The activity's status snapshot after every bind to its tunnel service: the own tunnel as it is (also on a cold
    // start with a live tunnel), and an owed in-tunnel "on" again.
    QObject::connect(AndroidController::instance(), &AndroidController::status, &s->context,
                     [raw](AndroidController::ConnectionState state) {
                         using CS = AndroidController::ConnectionState;
                         raw->ownTunnelFact(state == CS::CONNECTED, state == CS::CONNECTING || state == CS::DISCONNECTING
                                                                        || state == CS::RECONNECTING);
                         raw->resendOnIfOwed("bind");
                     },
                     Qt::QueuedConnection);
    QObject::connect(AndroidController::instance(), &AndroidController::connectionStateChanged, &s->context,
                     [raw](Vpn::ConnectionState state) {
                         const AndroidScanHost::State::Snapshot before = raw->snapshot();
                         raw->connected = state == Vpn::ConnectionState::Connected;
                         const bool transitional = state == Vpn::ConnectionState::Preparing || state == Vpn::ConnectionState::Connecting
                                                   || state == Vpn::ConnectionState::Reconnecting
                                                   || state == Vpn::ConnectionState::Disconnecting;
                         raw->ownTunnelFact(raw->connected, transitional);
                         if (!raw->connected) {
                             raw->open = false;   // the service's state is not known while the tunnel is down
                             raw->hasGen = false; // nor its element
                         }
                         raw->notify(before);
                     },
                     Qt::QueuedConnection);
    return s;
}

using State = AndroidScanHost::State;

std::shared_ptr<State> &sharedState()
{
    static std::shared_ptr<State> s;
    if (!s)
        s = makeState();
    return s;
}
} // namespace

AndroidScanHost::AndroidScanHost() : m_state(sharedState())
{
    m_state->host = this;
}

AndroidScanHost::~AndroidScanHost()
{
    m_state->host = nullptr; // a late reply finds no host
}

ScanHostCaps AndroidScanHost::knownCaps() const { return androidScanKnownCaps(m_state->processMode()); }

ScanHostAvailability AndroidScanHost::availability() const
{
    if (m_state->available())
        return ScanHostAvailability::Available;
    return m_state->processMode() ? ScanHostAvailability::Unavailable : ScanHostAvailability::NeedsVpn;
}

QString AndroidScanHost::unavailableReason() const { return m_state->reasonNow(); }

void AndroidScanHost::sendMessage(const QByteArray &request, ReplyFn reply)
{
    if (!reply)
        return;
    const std::weak_ptr<State> weak = m_state;
    const bool process = m_state->processMode();
    const QByteArray none = process ? androidScanNoHostReply() : androidScanNoVpnReply();
    if (!m_state->available()) {
        QTimer::singleShot(0, &m_state->context, [reply, none]() { reply(none); });
        return;
    }
    const qint64 id = m_state->pending.add(reply, nowMs() + androidScanReplyTimeoutMs(request));
    m_state->armExpiry();
    const bool sent = process ? jniMessage(id, request, m_state->ownTunnel.wire())
                              : AndroidController::instance()->sendScanMessage(id, request);
    if (!sent) {
        // Not handed to a bound host: answered here, queued (never from inside sendMessage).
        QTimer::singleShot(0, &m_state->context, [weak, id, none]() {
            const std::shared_ptr<State> s = weak.lock();
            if (!s)
                return;
            const AndroidScanPending::ReplyFn fn = s->pending.take(id);
            s->armExpiry();
            if (fn)
                fn(none);
        });
    }
}

bool AndroidScanHost::generation(ScanNetSource &out) const { return m_state->genNow(out); }

ScanNetKind AndroidScanHost::pathKind() const
{
    return m_state->processMode() && m_state->processAvailable() ? m_state->pKind : ScanNetKind::Unknown;
}

void AndroidScanHost::stopAll()
{
    if (!m_state->available())
        return;
    const QByteArray request = androidScanStopAllRequest();
    const qint64 id = m_state->pending.add([](const QByteArray &) {}, nowMs() + androidScanReplyTimeoutMs(request));
    m_state->armExpiry();
    const bool sent = m_state->processMode() ? jniMessage(id, request, m_state->ownTunnel.wire())
                                             : AndroidController::instance()->sendScanMessage(id, request);
    if (!sent)
        m_state->pending.take(id);
}

void AndroidScanHost::setWanted(bool wanted)
{
    State &s = *m_state;
    s.wanted = wanted;
    if (!s.processMode())
        return; // release 140: the in-tunnel host lives with the tunnel; nothing to bind
    const State::Snapshot before = s.snapshot();
    if (wanted) {
        if (s.sw.failed())
            s.run(s.sw.retry(monoMs())); // the host is needed again: one more bounded attempt of the mode change
        s.bind();                        // the app's monitor first (seeded), then :tribeScan once the switch allows
    } else {
        s.unbind(true);
    }
    s.notify(before);
}

bool AndroidScanHost::processModeWanted()
{
    return androidScanProcessMode(TuningStore::flag(QStringLiteral("scanner"), false),
                                  TuningStore::flag(QLatin1String(kScannerAndroidProbeProcessFlag), false), xrayClientSupported());
}

bool AndroidScanHost::refreshMode()
{
    State &s = *sharedState();
    const bool want = processModeWanted();
    if (want != s.processMode() || s.sw.failed()) {
        const State::Snapshot before = s.snapshot();
        qInfo() << "AndroidScanHost: probe host mode" << (want ? "process" : "in-tunnel");
        s.run(s.sw.setProcess(want, monoMs()));
        s.notify(before);
    }
    if (!s.startResendDone) {
        s.startResendDone = true;
        s.resendOnIfOwed("app start"); // the Kotlin side keeps the wish in memory only
    }
    return s.processMode();
}

bool AndroidScanHost::processMode() { return sharedState()->processMode(); }

bool AndroidScanHost::appGeneration(ScanNetSource &out, QString *kind, QString *defaultKind)
{
    QJniObject json;
    if (processMode()) {
        // Process mode: read without starting (setWanted starts it, seeded, before the network is read at open).
        json = QJniObject::callStaticObjectMethod(kScanAppNetwork, "elementIfRunning", "()Ljava/lang/String;");
    } else {
        const QJniObject context = QNativeInterface::QAndroidApplication::context();
        if (!context.isValid())
            return false;
        json = QJniObject::callStaticObjectMethod(kScanAppNetwork, "element", "(Landroid/content/Context;)Ljava/lang/String;",
                                                  context.object());
    }
    if (jniFailed() || !json.isValid())
        return false;
    const QJsonObject o = QJsonDocument::fromJson(json.toString().toUtf8()).object();
    if (kind)
        *kind = o.value(QLatin1String("kind")).toString();
    if (defaultKind)
        *defaultKind = o.value(QLatin1String("default_kind")).toString();
    ScanNetSource s;
    if (!scanNetSourceFromJson(o, s))
        return false;
    out = s;
    return true;
}

#ifdef AVPN_DEV_TOOLS
void AndroidScanHost::installDevAutorun(TribeScanner *scanner)
{
    const QString path = QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation)
                         + QStringLiteral("/tribe-scan-autorun.json");
    QFile f(path);
    if (!scanner || !f.open(QIODevice::ReadOnly))
        return;
    const QJsonObject c = QJsonDocument::fromJson(f.read(4096)).object();
    const int autorunS = qBound(0, c.value(QLatin1String("autorun_s")).toInt(0), 600);
    const int scanAfterS = qBound(0, c.value(QLatin1String("scan_after_s")).toInt(0), 600);
    const int closeAfterS = qBound(10, c.value(QLatin1String("close_after_s")).toInt(90), 900);
    const QString scope = c.value(QLatin1String("scope")).toString();
    qInfo().noquote() << "[avpn scan-autorun] armed autorun_s" << autorunS << "scan_after_s" << scanAfterS
                      << "close_after_s" << closeAfterS << "scope" << scope << "file" << path;
    if (autorunS <= 0)
        return;
    QPointer<TribeScanner> sc(scanner);
    auto snapshot = [sc](const char *when) {
        if (!sc)
            return;
        const QVariantMap v = sc->view();
        QStringList rows;
        for (const QVariant &r : v.value(QStringLiteral("rows")).toList()) {
            const QVariantMap m = r.toMap();
            rows << m.value(QStringLiteral("id")).toString() + QLatin1Char('=') + m.value(QStringLiteral("state")).toString();
        }
        qInfo().noquote() << "[avpn scan-autorun] view" << when << "phase" << v.value(QStringLiteral("phase")).toString()
                          << "reason" << v.value(QStringLiteral("empty")).toMap().value(QStringLiteral("reason")).toString()
                          << "verified" << v.value(QStringLiteral("verified")).toInt() << "rows" << rows.join(QLatin1Char(' '))
                          << "screen_open" << sc->screenOpen() << "process_mode" << processMode();
    };
    auto tries = std::make_shared<int>(0);
    auto attempt = std::make_shared<std::function<void()>>();
    *attempt = [sc, tries, attempt, scanAfterS, closeAfterS, scope, snapshot]() {
        if (!sc)
            return;
        if (!sc->enabled() && ++*tries < 60) { // wait for /v1/config, up to 2 min
            QTimer::singleShot(2000, sc.data(), *attempt);
            return;
        }
        qInfo().noquote() << "[avpn scan-autorun] show enabled" << sc->enabled() << "waited_tries" << *tries;
        if (!sc->enabled())
            return; // no Scanner on this device now (its switches): nothing to show or press
        sc->show();
        if (scanAfterS > 0)
            QTimer::singleShot(scanAfterS * 1000, sc.data(), [sc, scope, snapshot]() {
                if (!sc)
                    return;
                snapshot("before_scan");
                if (!scope.isEmpty())
                    sc->chooseCountry(scope);
                qInfo().noquote() << "[avpn scan-autorun] scan (retry)";
                sc->retry();
            });
        auto ticker = new QTimer(sc.data());
        QObject::connect(ticker, &QTimer::timeout, sc.data(), [snapshot]() { snapshot("tick"); });
        ticker->start(5000);
        QTimer::singleShot(closeAfterS * 1000, sc.data(), [sc, ticker, snapshot]() {
            if (!sc)
                return;
            ticker->stop();
            ticker->deleteLater();
            snapshot("close");
            qInfo().noquote() << "[avpn scan-autorun] close";
            sc->close();
        });
    };
    QTimer::singleShot(autorunS * 1000, scanner, *attempt);
}
#endif

} // namespace avpn

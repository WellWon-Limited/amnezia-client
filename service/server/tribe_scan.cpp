// service/server/tribe_scan.cpp - the desktop probe host of the root service (see tribe_scan.h).
#include "tribe_scan.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDebug>
#include <QElapsedTimer>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QMetaObject>
#include <QMutexLocker>
#include <QNetworkInterface>
#include <QRandomGenerator>
#include <QSocketNotifier>
#include <QThread>
#include <QTimer>

#include <chrono>

#include <amnezia_xray.h>

#include "core/utils/networkUtilities.h"

#ifdef Q_OS_MACOS
    #include "platforms/macos/daemon/macosfirewall.h"

    #include <cstring>
    #include <fcntl.h>
    #include <net/if.h>
    #include <net/route.h>
    #include <sys/socket.h>
    #include <unistd.h>
#endif

namespace avpn {

namespace {

TribeScanHost *g_host = nullptr; // the service's one host (main thread)

const char kErrJson[] = R"({"error":"bad_request","detail":"json"})";
const char kErrUnknownAction[] = R"({"error":"unknown_action"})";
const char kErrNoUplink[] = R"({"error":"bad_request","detail":"host_options.bind_interface"})";
const char kErrStartRate[] = R"({"error":"rate_limited","detail":"scan_start"})";
const char kErrInternal[] = R"({"error":"internal"})";
const char kErrExemption[] = R"({"error":"internal","detail":"kill_switch_exemption"})";

bool plainIfname(const QString &name)
{
    if (name.isEmpty() || name.size() > 15)
        return false;
    for (const QChar c : name) {
        const bool ok = (c >= QLatin1Char('a') && c <= QLatin1Char('z')) || (c >= QLatin1Char('A') && c <= QLatin1Char('Z'))
                        || (c >= QLatin1Char('0') && c <= QLatin1Char('9'));
        if (!ok)
            return false;
    }
    return true;
}

// An id from the client as a log token: plain ids only (the app's are "scan-<ms>-<n>"), nothing else.
QString logId(const QString &id)
{
    if (id.isEmpty() || id.size() > 64)
        return QStringLiteral("-");
    for (const QChar c : id) {
        const bool ok = (c >= QLatin1Char('a') && c <= QLatin1Char('z')) || (c >= QLatin1Char('A') && c <= QLatin1Char('Z'))
                        || (c >= QLatin1Char('0') && c <= QLatin1Char('9')) || c == QLatin1Char('-') || c == QLatin1Char('_')
                        || c == QLatin1Char('.') || c == QLatin1Char(':');
        if (!ok)
            return QStringLiteral("?");
    }
    return id;
}

quint64 randomEpoch()
{
    quint64 e = 0;
    while (e == 0)
        e = QRandomGenerator::system()->generate64();
    return e;
}

qint64 steadyMs()
{
    static QElapsedTimer t = [] {
        QElapsedTimer s;
        s.start();
        return s;
    }();
    return t.elapsed();
}

// --- production dependencies -------------------------------------------------------------------------------

QByteArray engineMessage(const QByteArray &message, const QByteArray &hostOptions)
{
    QByteArray msg = message;     // the C API takes char *: detached copies
    QByteArray opts = hostOptions;
    char *out = amnezia_xray_scan_message(msg.data(), opts.isEmpty() ? nullptr : opts.data());
    if (!out)
        return QByteArray(kErrInternal);
    QByteArray reply(out);
    amnezia_xray_free(out);
    return reply;
}

bool engineStopAll(int waitMs)
{
    char *out = amnezia_xray_scan_stop_all(int64_t(waitMs));
    if (!out)
        return false;
    const QJsonObject o = QJsonDocument::fromJson(QByteArray(out)).object();
    amnezia_xray_free(out);
    return o.value(QLatin1String("stopped")).toBool();
}

TribeScanUplink readUplink()
{
    TribeScanUplink u;
    const QPair<QString, QNetworkInterface> gi = NetworkUtilities::getGatewayAndIface();
    const QNetworkInterface &iface = gi.second;
    if (!iface.isValid())
        return u;
    u.name = iface.name();
    u.index = iface.index();
    u.gateway = gi.first;
    const QNetworkInterface::InterfaceFlags f = iface.flags();
    u.up = f.testFlag(QNetworkInterface::IsUp) && f.testFlag(QNetworkInterface::IsRunning);
    u.loopback = f.testFlag(QNetworkInterface::IsLoopBack) || iface.type() == QNetworkInterface::Loopback;
    u.virtualType = iface.type() == QNetworkInterface::Virtual;
    for (const QNetworkAddressEntry &e : iface.addressEntries())
        u.addresses << e.ip().toString();
    return u;
}

} // namespace

// --- pure parts --------------------------------------------------------------------------------------------------

bool TribeScanRateWindow::admit(qint64 nowMs)
{
    while (!m_events.isEmpty() && m_events.first() <= nowMs - m_windowMs)
        m_events.removeFirst();
    if (m_events.size() >= m_max)
        return false;
    m_events.append(nowMs);
    return true;
}

bool tribeScanIsVirtualIfname(const QString &name)
{
    static const char *const prefixes[] = {"utun", "ipsec", "ppp", "gif", "stf", "bridge", "awdl", "llw"};
    for (const char *p : prefixes)
        if (name.startsWith(QLatin1String(p)))
            return true;
    return false;
}

bool tribeScanUplinkUsable(const TribeScanUplink &u)
{
    return u.index > 0 && !u.name.isEmpty() && u.up && !u.loopback && !u.virtualType && !tribeScanIsVirtualIfname(u.name);
}

QByteArray tribeScanUplinkFingerprint(const TribeScanUplink &u)
{
    if (!tribeScanUplinkUsable(u))
        return QByteArray();
    QStringList addrs = u.addresses;
    addrs.sort();
    const QString in = QStringLiteral("tribe-scan-uplink-v1|%1|%2|%3|%4")
                           .arg(QString::number(u.index), u.name, u.gateway, addrs.join(QLatin1Char(',')));
    return QCryptographicHash::hash(in.toUtf8(), QCryptographicHash::Sha256);
}

QByteArray tribeScanGenerationJson(const ScanNetSource &g)
{
    return QJsonDocument(scanNetSourceToJson(g)).toJson(QJsonDocument::Compact);
}

QByteArray tribeScanHostOptions(const ScanNetSource &gen, const TribeScanUplink *bindTo)
{
    QJsonObject o;
    o.insert(QStringLiteral("gen"), scanNetSourceToJson(gen));
    if (bindTo) {
        o.insert(QStringLiteral("bind_interface_index"), bindTo->index);
        if (plainIfname(bindTo->name))
            o.insert(QStringLiteral("bind_interface"), bindTo->name);
    }
    return QJsonDocument(o).toJson(QJsonDocument::Compact);
}

bool TribeScanGeneration::observe(const QByteArray &fingerprint, bool loss)
{
    const QByteArray f = fingerprint.isEmpty() ? QByteArrayLiteral("none") : fingerprint;
    if (!m_haveBaseline) {
        m_haveBaseline = true;
        m_fingerprint = f;
        return false;
    }
    const bool moved = loss || f != m_fingerprint;
    m_fingerprint = f;
    if (moved)
        ++m_counter;
    return moved;
}

ScanNetSource TribeScanGeneration::now() const
{
    ScanNetSource s;
    s.source = QStringLiteral("service");
    s.epoch = m_epoch;
    s.counter = m_counter;
    return s;
}

bool tribeScanKnownAction(const QString &a)
{
    return a == QLatin1String("scan_caps") || a == QLatin1String("scan_start") || a == QLatin1String("scan_add")
           || a == QLatin1String("scan_poll") || a == QLatin1String("scan_freeze") || a == QLatin1String("scan_cancel");
}

TribeScanRequestInfo tribeScanInspectRequest(const QByteArray &message)
{
    TribeScanRequestInfo r;
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(message, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return r;
    const QJsonObject o = doc.object();
    r.object = true;
    r.action = o.value(QLatin1String("action")).toString().left(32);
    r.scanId = o.value(QLatin1String("scan_id")).toString().left(64);
    const QJsonValue d = o.value(QLatin1String("deadline_ms"));
    if (d.isDouble())
        r.deadlineMs = qint64(d.toDouble());
    return r;
}

TribeScanReplyInfo tribeScanInspectReply(const QByteArray &reply)
{
    TribeScanReplyInfo r;
    const QJsonDocument doc = QJsonDocument::fromJson(reply);
    if (!doc.isObject())
        return r;
    const QJsonObject o = doc.object();
    if (o.contains(QLatin1String("error"))) {
        r.error = o.value(QLatin1String("error")).toString().left(64);
        return r;
    }
    r.type = o.value(QLatin1String("type")).toString().left(32);
    r.scanId = o.value(QLatin1String("scan_id")).toString().left(64);
    r.finalTotals = o.value(QLatin1String("final")).toBool();
    return r;
}

TribeScanRouteEvent tribeScanRouteEvent(const char *msg, qsizetype len, int uplinkIndex)
{
    TribeScanRouteEvent ev;
#ifdef Q_OS_MACOS
    // Every routing message starts with u_short msglen, u_char version, u_char type.
    if (!msg || len < 4 || quint8(msg[2]) != RTM_VERSION)
        return ev;
    const int type = quint8(msg[3]);
    switch (type) {
    case RTM_ADD:
    case RTM_DELETE:
    case RTM_CHANGE: {
        if (len < qsizetype(sizeof(rt_msghdr)))
            return ev;
        rt_msghdr h;
        std::memcpy(&h, msg, sizeof(h));
        // Cloned per-destination routes and host routes (exclusions, the Xray /32s) churn all the time and
        // say nothing about the uplink; only gateway routes do (the default route among them).
        if ((h.rtm_flags & (RTF_HOST | RTF_WASCLONED | RTF_LLINFO)) || !(h.rtm_flags & RTF_GATEWAY))
            return ev;
        ev.resample = true;
        ev.loss = type == RTM_DELETE && uplinkIndex > 0 && h.rtm_index == uplinkIndex;
        return ev;
    }
    case RTM_NEWADDR:
    case RTM_DELADDR: {
        if (len < qsizetype(sizeof(ifa_msghdr)))
            return ev;
        ifa_msghdr h;
        std::memcpy(&h, msg, sizeof(h));
        ev.resample = true;
        ev.loss = type == RTM_DELADDR && uplinkIndex > 0 && h.ifam_index == uplinkIndex;
        return ev;
    }
    case RTM_IFINFO: {
        if (len < qsizetype(sizeof(if_msghdr)))
            return ev;
        if_msghdr h;
        std::memcpy(&h, msg, sizeof(h));
        ev.resample = true;
        ev.loss = uplinkIndex > 0 && h.ifm_index == uplinkIndex && !((h.ifm_flags & IFF_UP) && (h.ifm_flags & IFF_RUNNING));
        return ev;
    }
    default:
        return ev;
    }
#else
    Q_UNUSED(msg)
    Q_UNUSED(len)
    Q_UNUSED(uplinkIndex)
    return ev;
#endif
}

TribeScanDeps tribeScanServiceDeps()
{
    TribeScanDeps d;
    d.message = engineMessage;
    d.stopAll = engineStopAll;
    d.uplink = readUplink;
#ifdef Q_OS_MACOS
    d.armFirewall = [](const QString &ifname) { return MacOSFirewall::setScanExemption(ifname); };
    d.disarmFirewall = [] { MacOSFirewall::clearScanExemption(); };
#else
    // Windows: the WFP kill switch already permits the service executable (IPv4 and IPv6 ALE layers,
    // client/platforms/windows/daemon/windowsfirewall.cpp), probes included. Linux: not a Scanner target.
    d.armFirewall = [](const QString &) { return 0; };
    d.disarmFirewall = [] {};
#endif
    return d;
}

// --- the host ----------------------------------------------------------------------------------------------------

TribeScanHost::TribeScanHost(TribeScanDeps deps, QObject *parent)
    : IpcScanInterfaceSimpleSource(parent), m_deps(std::move(deps)), m_clock(steadyMs), m_gen(randomEpoch())
{
    setScanIpcVersion(kTribeScanIpcVersion);
    // Crash recovery: an exemption a previous service instance left behind (it died mid-scan).
    if (m_deps.disarmFirewall)
        m_deps.disarmFirewall();
    sample(m_deps.uplink ? m_deps.uplink() : TribeScanUplink(), false); // the baseline, published

    m_thread = new QThread;
    m_thread->setObjectName(QStringLiteral("tribe-scan"));
    m_workerContext = new QObject;
    m_workerContext->moveToThread(m_thread);
    QObject::connect(m_thread, &QThread::finished, m_workerContext, &QObject::deleteLater);
    m_thread->start();

#ifdef Q_OS_MACOS
    if (m_deps.routeMonitor) {
        // Read-only: no message is ever written to this socket.
        m_routeSocket = ::socket(PF_ROUTE, SOCK_RAW, 0);
        if (m_routeSocket >= 0) {
            ::fcntl(m_routeSocket, F_SETFL, ::fcntl(m_routeSocket, F_GETFL) | O_NONBLOCK);
            m_routeNotifier = new QSocketNotifier(m_routeSocket, QSocketNotifier::Read, this);
            QObject::connect(m_routeNotifier, &QSocketNotifier::activated, this, [this]() { readRouteSocket(); });
        } else {
            qWarning() << "[tribescan] route monitor unavailable, errno" << errno;
        }
    }
#endif
    if (QCoreApplication::instance())
        QObject::connect(QCoreApplication::instance(), &QCoreApplication::aboutToQuit, this, [this]() { shutdown(); });
    g_host = this;
}

TribeScanHost::~TribeScanHost()
{
    shutdown();
    if (g_host == this)
        g_host = nullptr;
}

qint64 TribeScanHost::nowMs() const
{
    return m_clock ? m_clock() : steadyMs();
}

int TribeScanHost::scanSubmit(quint64 requestId, const QString &message)
{
    if (m_shuttingDown.load())
        return int(TribeScanSubmit::ShuttingDown);
    if (message.size() > kTribeScanMaxMessageBytes) {
        qInfo() << "[tribescan] refused too_large chars" << message.size();
        return int(TribeScanSubmit::TooLarge);
    }
    if (!m_rate.admit(nowMs()))
        return int(TribeScanSubmit::RateLimited);
    if (m_pending.load() >= kTribeScanMaxPending)
        return int(TribeScanSubmit::QueueFull);
    QByteArray bytes = message.toUtf8();
    if (bytes.size() > kTribeScanMaxMessageBytes) {
        qInfo() << "[tribescan] refused too_large bytes" << bytes.size();
        return int(TribeScanSubmit::TooLarge);
    }
    ++m_pending;
    QMetaObject::invokeMethod(
        m_workerContext,
        [this, requestId, bytes = std::move(bytes)]() {
            const QByteArray reply = process(bytes);
            QMetaObject::invokeMethod(
                this,
                [this, requestId, reply]() {
                    --m_pending;
                    emit scanReply(requestId, QString::fromUtf8(reply));
                },
                Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
    return int(TribeScanSubmit::Accepted);
}

int TribeScanHost::scanStopAll()
{
    if (m_shuttingDown.load())
        return int(TribeScanSubmit::ShuttingDown);
    QMetaObject::invokeMethod(
        m_workerContext,
        [this]() {
            const bool stopped = m_everStarted.load() && m_deps.stopAll ? m_deps.stopAll(kTribeScanStopForAppMs) : true;
            endActive(QString(), "app_stop_all");
            qInfo() << "[tribescan] stop-all reason=app stopped=" << stopped;
        },
        Qt::QueuedConnection);
    return int(TribeScanSubmit::Accepted);
}

// Worker thread: one message, start to end.
QByteArray TribeScanHost::process(const QByteArray &message)
{
    const TribeScanRequestInfo req = tribeScanInspectRequest(message);
    if (!req.object)
        return QByteArray(kErrJson);
    if (!tribeScanKnownAction(req.action))
        return QByteArray(kErrUnknownAction);
    const bool start = req.action == QLatin1String("scan_start");

    TribeScanUplink up;
    if (start || req.action == QLatin1String("scan_poll")) { // a fresh path sample for the generation
        up = m_deps.uplink ? m_deps.uplink() : TribeScanUplink();
        sample(up, false);
    }
    ScanNetSource gen;
    {
        QMutexLocker l(&m_mutex);
        gen = m_gen.now();
    }

    if (!start) {
        const QByteArray reply = m_deps.message ? m_deps.message(message, tribeScanHostOptions(gen)) : QByteArray(kErrInternal);
        const TribeScanReplyInfo r = tribeScanInspectReply(reply);
        if (r.finalTotals && !r.scanId.isEmpty())
            endActive(r.scanId, "final"); // the host scan is over: its exemption goes
        return reply;
    }

    if (!m_startRate.admit(nowMs())) {
        qInfo() << "[tribescan] scan_start refused rate_limited";
        return QByteArray(kErrStartRate);
    }
    if (!tribeScanUplinkUsable(up)) {
        qInfo() << "[tribescan] scan_start refused no_physical_uplink";
        return QByteArray(kErrNoUplink);
    }

    // Extension point - the AmneziaWG probe runner (lane L3, plan §2.4 "AWG"): awg_mini candidates are
    // scheduled by the engine through its AwgOpener (tribescan, patch 0012). On the desktop the opener
    // belongs in the bindings (Go): it spawns `<service dir>/amneziawg-go probe -bound-if <index>` per
    // session with a hard kill at the deadline. The service will then add to host_options here:
    // "awg_runner" (the absolute path of the amneziawg-go next to this binary) and "live_awg_peer" (the
    // public key of the live AWG peer, client/daemon/daemon.cpp m_connections, so the runner refuses
    // it); the child inherits this process's group, so the pf exemption below already covers its UDP.
    // Until then the engine's caps offer no awg_mini and none is ever scheduled here.

    quint64 serial = 0;
    bool exemptionFailed = false;
    {
        QMutexLocker fw(&m_fwMutex);
        const int arm = m_deps.armFirewall ? m_deps.armFirewall(up.name) : 0;
        QMutexLocker l(&m_mutex);
        if (arm < 0) {
            exemptionFailed = true;
            m_active = Active(); // the attempt flushed a previous scan's rule too
        } else {
            m_active.scanId = req.scanId;
            m_active.serial = ++m_serial;
            m_active.armed = arm > 0;
            serial = m_active.serial;
        }
    }
    if (exemptionFailed) {
        // The kill switch is ours and blocks the uplink, and its exemption did not load: fail closed. A scan
        // still running in the engine lost its rule as well, so it ends too.
        if (m_everStarted.load() && m_deps.stopAll)
            m_deps.stopAll(kTribeScanStopForAppMs);
        qInfo() << "[tribescan] scan_start refused kill_switch_exemption";
        return QByteArray(kErrExemption);
    }
    m_everStarted.store(true);
    const QByteArray reply = m_deps.message ? m_deps.message(message, tribeScanHostOptions(gen, &up)) : QByteArray(kErrInternal);
    const TribeScanReplyInfo r = tribeScanInspectReply(reply);
    if (r.type == QLatin1String("scan_ack")) {
        // deadline_ms is bounded by the contract (1 s .. 120 s); an out-of-range value was refused above
        // by the engine, never acked.
        const qint64 deadline = qBound(qint64(1000), req.deadlineMs < 0 ? qint64(120000) : req.deadlineMs, qint64(120000));
        scheduleDisarm(serial, deadline + kTribeScanDisarmGraceMs);
    } else {
        endActive(req.scanId, "start_refused");
    }
    qInfo().noquote() << "[tribescan] scan_start scan=" + logId(req.scanId) << "bytes" << message.size() << "->"
                      << logId(r.type.isEmpty() ? r.error : r.type);
    return reply;
}

void TribeScanHost::sample(const TribeScanUplink &up, bool loss)
{
    const QByteArray fp = tribeScanUplinkFingerprint(up);
    ScanNetSource g;
    bool publish = false;
    {
        QMutexLocker l(&m_mutex);
        m_gen.observe(fp, loss);
        m_lastUplinkIndex = tribeScanUplinkUsable(up) ? up.index : 0;
        g = m_gen.now();
        publish = !m_havePublished || g != m_published;
        m_published = g;
        m_havePublished = true;
    }
    if (publish)
        publishGeneration(g);
}

void TribeScanHost::publishGeneration(const ScanNetSource &g)
{
    const QString json = QString::fromUtf8(tribeScanGenerationJson(g));
    if (QThread::currentThread() == thread()) {
        setScanGeneration(json);
        return;
    }
    QMetaObject::invokeMethod(this, [this, json]() { setScanGeneration(json); }, Qt::QueuedConnection);
}

void TribeScanHost::endActive(const QString &scanId, const char *why)
{
    QMutexLocker fw(&m_fwMutex);
    bool armed = false;
    {
        QMutexLocker l(&m_mutex);
        if (m_active.serial == 0 || (!scanId.isEmpty() && m_active.scanId != scanId))
            return;
        armed = m_active.armed;
        m_active = Active();
    }
    if (armed && m_deps.disarmFirewall) {
        m_deps.disarmFirewall();
        qInfo() << "[tribescan] exemption removed:" << why;
    }
}

void TribeScanHost::scheduleDisarm(quint64 serial, qint64 afterMs)
{
    QMetaObject::invokeMethod(
        this,
        [this, serial, afterMs]() {
            // A single shot that removes a firewall exemption of a scan the app never closed (it quit or
            // crashed); it never acts on a tunnel. Precise: a coarse timer may fire 5 % early, which for a
            // 120 s deadline would be before the scan itself ends.
            QTimer::singleShot(std::chrono::milliseconds(afterMs), Qt::PreciseTimer, this, [this, serial]() {
                QString id;
                {
                    QMutexLocker l(&m_mutex);
                    if (m_active.serial != serial)
                        return;
                    id = m_active.scanId;
                }
                endActive(id, "deadline");
            });
        },
        Qt::QueuedConnection);
}

void TribeScanHost::stopAllBeforeTunnelChange(const char *reason)
{
    if (!m_everStarted.load())
        return; // the engine never ran a scan in this process
    const bool stopped = m_deps.stopAll ? m_deps.stopAll(kTribeScanStopBeforeTunnelMs) : true;
    endActive(QString(), reason);
    qInfo() << "[tribescan] stop-all reason=" << reason << "stopped=" << stopped;
}

void TribeScanHost::notePathEvent(bool loss)
{
    sample(m_deps.uplink ? m_deps.uplink() : TribeScanUplink(), loss);
}

void TribeScanHost::readRouteSocket()
{
#ifdef Q_OS_MACOS
    int index = 0;
    {
        QMutexLocker l(&m_mutex);
        index = m_lastUplinkIndex;
    }
    bool resample = false;
    bool loss = false;
    char buf[2048];
    for (int i = 0; i < 64; ++i) { // bounded: the notifier fires again for the rest
        const ssize_t n = ::recv(m_routeSocket, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0)
            break;
        const TribeScanRouteEvent ev = tribeScanRouteEvent(buf, qsizetype(n), index);
        resample = resample || ev.resample;
        loss = loss || ev.loss;
    }
    if (resample || loss)
        notePathEvent(loss);
#endif
}

void TribeScanHost::shutdown()
{
    if (m_shuttingDown.exchange(true))
        return;
    if (m_everStarted.load() && m_deps.stopAll)
        m_deps.stopAll(kTribeScanStopOnQuitMs);
    endActive(QString(), "shutdown");
#ifdef Q_OS_MACOS
    if (m_routeNotifier) {
        m_routeNotifier->setEnabled(false);
        delete m_routeNotifier;
        m_routeNotifier = nullptr;
    }
    if (m_routeSocket >= 0) {
        ::close(m_routeSocket);
        m_routeSocket = -1;
    }
#endif
    if (m_thread) {
        m_thread->quit();
        // Every engine call is bounded (a replacing scan_start waits up to 3 s); a worker that still runs
        // after this is left to the process exit instead of being destroyed while running.
        if (m_thread->wait(10000))
            delete m_thread;
        else
            qWarning() << "[tribescan] worker did not stop in time";
        m_thread = nullptr;
        m_workerContext = nullptr;
    }
}

void tribeScanBeforeTunnelChange(const char *reason)
{
    if (g_host)
        g_host->stopAllBeforeTunnelChange(reason);
}

} // namespace avpn

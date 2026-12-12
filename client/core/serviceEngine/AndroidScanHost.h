// client/core/serviceEngine/AndroidScanHost.h
// AVPN serviceEngine - the Android probe host of the Scanner (IScanHost.h) over AndroidController's scan channel
// to :amneziaXrayService, whose Kotlin host (client/android/xray/src/main/kotlin/scan/) relays tribe-scan-v1 to the
// libxray tribe.3 engine. Plan ~/avpn-build/plans/provider-pool/scanner-client-plan.md v2.2 §2.5, §2.11a; lane A3.
// [AndroidScanHost.cpp is Android-only; the inline helpers below are pure QtCore and carry the tests:
// client/core/serviceEngine/tests/build_android_scan_host.sh]
//
// Relay rules (IScanHost.h): request bytes to the service unchanged, reply bytes back unchanged, `reply` exactly
// once on the GUI thread and never from inside sendMessage, an empty reply = no answer (the per-action bound
// elapsed). Every asynchronous reply is bound to the request that asked for it by a request id: a late reply of
// a request whose bound elapsed is dropped, never given to another request. The host's own answer: {"error":
// "no_vpn"} while the service's probe host is not open (availability NeedsVpn: the engine lives in the Xray tunnel
// process - with an AmneziaWG tunnel or the VPN off there is none, decision A-7; this host never starts it). The
// service pushes {"open":bool,"gen":{...}} (ServiceEvent.SCAN_HOST_STATE) on every change and after STATUS:
// availability and generation() come from it (the element is known outside a scan).
//
// The probe process (android-scan-process-plan.md v3 + amendments A-1, A-2; shared names android-scan-process-wire.md):
// with features.scanner_android_probe_process_v2 on and Xray offered on Android (process mode) probes run in the
// probe-only process :tribeScan instead (org.amnezia.vpn.TribeScanService), reached by direct JNI through
// org.amnezia.vpn.TribeScanServiceClient: message(id, request, ownTunnel), setWanted(on), scanInTunnelHost(on). Then
// the host needs no VPN (known caps needs_vpn false), is bound only while the coordinator wants it
// (IScanHost::setWanted), is Available only with open:true and a generation of source "scan_service", reports its
// pin's kind (pathKind) and its reason while it cannot probe (vpn_blocked, tunnel_changed, connecting, network_bind,
// no_network, scan_process). A mode change runs the AndroidScanModeSwitch order (at most one host relays). States of
// both hosts arrive through the same native (onScanHostState) and are told apart by their source.
// Upstream Amnezia has no counterpart.
#pragma once

#include "AndroidScanModeSwitch.h"
#include "IScanHost.h"
#include "ScanNetworkGeneration.h"
#include "ScanTypes.h"

#include <QByteArray>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QList>
#include <QString>

#include <algorithm>
#include <functional>
#include <memory>

namespace avpn {

// What the Android host can do before the service answered scan_caps: the engine's Android platform (libxray
// 0013: 1 full, 4 legs, no AmneziaWG runner in this release - plan §2.5), lowered later by the service's memory
// headroom in its scan_caps. needsVpn: probes run inside the Xray tunnel process (release 140) - not in process mode,
// where the probe process probes beside any tunnel and with the VPN off (android-scan-process-plan.md §3.1).
inline ScanHostCaps androidScanKnownCaps(bool processMode = false)
{
    ScanHostCaps c;
    c.maxFullConcurrent = 1;
    c.canVerifyComposite = false;
    c.maxLegConcurrent = 4;
    c.dnsPlan = true;
    c.maxAwgConcurrent = 0;
    c.reachStage = true;
    c.needsVpn = !processMode;
    c.platform = QStringLiteral("android");
    return c;
}

// The bound of one relayed message by its action - the same table as the service side (ScanHostCore.replyBoundMs)
// and the iOS host: a scan_start may wait for a stop-all in progress and the engine's replacement of a running
// scan; scan_add waits for the same gate; the host-local scan_stop_all waits for the engine.
inline int androidScanReplyTimeoutMs(const QByteArray &request)
{
    const QString action = QJsonDocument::fromJson(request).object().value(QLatin1String("action")).toString();
    if (action == QLatin1String("scan_start"))
        return 6000;
    if (action == QLatin1String("scan_add"))
        return 3500;
    if (action == QLatin1String("scan_cancel") || action == QLatin1String("scan_stop_all"))
        return 3000;
    return 2000;
}

inline QByteArray androidScanNoVpnReply() { return QByteArrayLiteral("{\"error\":\"no_vpn\"}"); }
// Process mode: the scan process is not bound (TribeScanServiceClient.message returned false, or no host relays now):
// the host's own answer (android-scan-process-wire.md §2).
inline QByteArray androidScanNoHostReply() { return QByteArrayLiteral("{\"error\":\"no_host\"}"); }

// The host-local stop of every scan (the service's ScanHostCore: engine stop-all under its gate); not a contract
// action, the engine never sees it.
inline QByteArray androidScanStopAllRequest() { return QByteArrayLiteral("{\"action\":\"scan_stop_all\"}"); }

// The service's state payload {"open":bool,"gen":{...}}; false when malformed. `hasGen` false when gen is absent or
// malformed.
inline bool androidScanStateDecode(const QByteArray &json, bool &open, bool &hasGen, ScanNetSource &gen)
{
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject())
        return false;
    const QJsonObject o = doc.object();
    if (!o.value(QLatin1String("open")).isBool())
        return false;
    open = o.value(QLatin1String("open")).toBool();
    ScanNetSource s;
    hasGen = scanNetSourceFromJson(o.value(QLatin1String("gen")), s);
    if (hasGen)
        gen = s;
    return true;
}

// --- states of both hosts (android-scan-process-wire.md §1) -----------------------------------------------------------
// The scan process's element source; the in-tunnel host keeps "xray_service".
inline constexpr char kAndroidScanProcessSource[] = "scan_service";

// One SCAN_HOST_STATE, from either host. Told apart by what only one of them sends: `in_tunnel` = a tunnel service
// (its acknowledgement of SCAN_IN_TUNNEL_HOST, next to its usual open / gen); gen.source "scan_service", or `reason` /
// `kind` without a generation = the scan process; anything else = the in-tunnel host of release 140.
struct AndroidScanState {
    enum class From { TunnelService, ScanProcess };
    From from = From::TunnelService;
    bool open = false;
    bool hasGen = false;
    ScanNetSource gen;
    ScanNetKind kind = ScanNetKind::Unknown; // scan process: the kind of its pinned physical network
    QString reason;                          // scan process: "" when open, else one of androidScanProcessReason's
    bool hasInTunnel = false;                // tunnel service: it acknowledged the in-tunnel wish
    bool inTunnel = false;                   //   ... and its in-tunnel host is open
};

// The scan process's reasons (wire §1); any other value is the generic scan_process (the coordinator: host_internal).
inline QString androidScanProcessReason(const QString &raw)
{
    static const char *const known[] = {"vpn_blocked", "tunnel_changed", "connecting", "network_bind", "no_network", "scan_process"};
    for (const char *k : known)
        if (raw == QLatin1String(k))
            return raw;
    return QStringLiteral("scan_process");
}

// false when malformed (not an object, no boolean "open").
inline bool androidScanStateRead(const QByteArray &json, AndroidScanState &out)
{
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject())
        return false;
    const QJsonObject o = doc.object();
    if (!o.value(QLatin1String("open")).isBool())
        return false;
    AndroidScanState st;
    st.open = o.value(QLatin1String("open")).toBool();
    ScanNetSource g;
    st.hasGen = scanNetSourceFromJson(o.value(QLatin1String("gen")), g);
    if (st.hasGen)
        st.gen = g;
    const QJsonValue it = o.value(QLatin1String("in_tunnel"));
    st.hasInTunnel = it.isBool();
    st.inTunnel = it.toBool(false);
    const bool processGen = st.hasGen && st.gen.source == QLatin1String(kAndroidScanProcessSource);
    const bool processKeys = !st.hasGen && (o.contains(QLatin1String("reason")) || o.contains(QLatin1String("kind")));
    st.from = !st.hasInTunnel && (processGen || processKeys) ? AndroidScanState::From::ScanProcess
                                                              : AndroidScanState::From::TunnelService;
    if (st.from == AndroidScanState::From::ScanProcess) {
        st.kind = scanNetKindFrom(o.value(QLatin1String("kind")).toString());
        const QString r = o.value(QLatin1String("reason")).toString();
        st.reason = st.open && r.isEmpty() ? QString() : androidScanProcessReason(r.isEmpty() ? QStringLiteral("scan_process") : r);
    }
    out = st;
    return true;
}

// The scan process can take scans: open, with a generation of its own source (plan §3.4 point 1).
inline bool androidScanProcessOpen(const AndroidScanState &s)
{
    return s.from == AndroidScanState::From::ScanProcess && s.open && s.hasGen
           && s.gen.source == QLatin1String(kAndroidScanProcessSource) && s.reason.isEmpty();
}

// What the coordinator must hear after a state of either host (review R3): the generation moved - also when only the
// pinned network's KIND changed (the best physical network moved from Wi-Fi to cellular while both stay up: the
// coordinator rebuilds its tuple, whose hostKind differs) - and / or availability, reason or mode moved.
struct AndroidScanHostSeen {
    bool available = false;
    bool hasGen = false;
    ScanNetSource gen;
    QString reason;
    bool processMode = false;
    ScanNetKind kind = ScanNetKind::Unknown;
};
struct AndroidScanHostMoved {
    bool generation = false;
    bool availability = false;
};
inline AndroidScanHostMoved androidScanHostMoved(const AndroidScanHostSeen &before, const AndroidScanHostSeen &after)
{
    AndroidScanHostMoved m;
    m.generation = before.hasGen != after.hasGen || (before.hasGen && after.hasGen && before.gen != after.gen)
                   || before.kind != after.kind;
    m.availability = before.available != after.available || before.reason != after.reason
                     || before.processMode != after.processMode;
    return m;
}

// The `gen` element of a scan_caps / scan_progress reply; false when absent, null or malformed. Read only: the reply
// bytes go to the coordinator unchanged.
inline bool androidScanReplyGen(const QByteArray &reply, ScanNetSource &out)
{
    const QJsonObject o = QJsonDocument::fromJson(reply).object();
    const QString type = o.value(QLatin1String("type")).toString();
    if (o.contains(QLatin1String("error"))
        || (type != QLatin1String("scan_caps") && type != QLatin1String("scan_progress")))
        return false;
    ScanNetSource s;
    if (!scanNetSourceFromJson(o.value(QLatin1String("gen")), s))
        return false;
    out = s;
    return true;
}

// Request ids go to the scan process as a Java int (TribeScanServiceClient.message(int id, ...)) and come back as a
// long (QtAndroidController.onScanReply): they stay within 1..2^31-1, wrapping and skipping an id still pending.
inline constexpr qint64 kAndroidScanMaxId = 2147483647;

// Requests in flight, each bound to its id and its deadline. A reply completes only its own id, once; an expired
// id is gone (its late reply is dropped). Pure: the host drives it with its clock and one timer.
class AndroidScanPending
{
public:
    using ReplyFn = std::function<void(const QByteArray &)>;

    explicit AndroidScanPending(qint64 maxId = kAndroidScanMaxId) : m_maxId(qMax<qint64>(1, maxId)) {}

    qint64 add(ReplyFn fn, qint64 deadlineMs)
    {
        for (qint64 n = 0; n <= m_maxId; ++n) { // bounded: the table never holds 2^31 requests
            m_lastId = m_lastId >= m_maxId ? 1 : m_lastId + 1;
            if (!m_items.contains(m_lastId))
                break;
        }
        const qint64 id = m_lastId;
        m_items.insert(id, Item{std::move(fn), deadlineMs});
        return id;
    }

    // The reply's callback (removed from the table); empty when the id is unknown or already done.
    ReplyFn take(qint64 id)
    {
        auto it = m_items.find(id);
        if (it == m_items.end())
            return ReplyFn();
        ReplyFn fn = std::move(it->fn);
        m_items.erase(it);
        return fn;
    }

    // Every callback whose deadline passed (removed), oldest id first.
    QList<ReplyFn> expire(qint64 nowMs)
    {
        QList<qint64> ids;
        for (auto it = m_items.cbegin(); it != m_items.cend(); ++it)
            if (it->deadlineMs <= nowMs)
                ids << it.key();
        std::sort(ids.begin(), ids.end());
        QList<ReplyFn> out;
        for (qint64 id : ids)
            out << take(id);
        return out;
    }

    // The earliest deadline; -1 when nothing is pending.
    qint64 nextDeadlineMs() const
    {
        qint64 next = -1;
        for (const Item &i : m_items)
            if (next < 0 || i.deadlineMs < next)
                next = i.deadlineMs;
        return next;
    }

    int size() const { return int(m_items.size()); }

private:
    struct Item
    {
        ReplyFn fn;
        qint64 deadlineMs = 0;
    };
    qint64 m_maxId = kAndroidScanMaxId;
    qint64 m_lastId = 0;
    QHash<qint64, Item> m_items;
};

#if defined(Q_OS_ANDROID)
class AndroidScanHost final : public IScanHost
{
public:
    AndroidScanHost();
    ~AndroidScanHost() override;

    ScanHostCaps knownCaps() const override;
    ScanHostAvailability availability() const override;
    QString unavailableReason() const override;
    void sendMessage(const QByteArray &request, ReplyFn reply) override;
    bool generation(ScanNetSource &out) const override;
    void stopAll() override;
    // Process mode: bind / unbind :tribeScan (and start / stop the app's ScanAppNetwork) as the coordinator needs it.
    void setWanted(bool wanted) override;
    ScanNetKind pathKind() const override;

    // The app process's element (source "app") and the physical kind of its underlying network
    // (NetworkState.kt ScanAppNetwork): for ScanNetFacts on Android (the engine lane's IScanEngine::network()).
    // false / "" before its monitor saw a network. Process mode: read without starting the monitor
    // (ScanAppNetwork.elementIfRunning; started by setWanted); defaultKind = its "default_kind" (the system default
    // physical network: the app path). Legacy: element() as in release 140 (starts on first read).
    static bool appGeneration(ScanNetSource &out, QString *kind = nullptr, QString *defaultKind = nullptr);

    // Process mode wanted by the switches now (features.scanner, features.scanner_android_probe_process_v2, Xray offered
    // on Android: NodeRotation.h::xrayClientSupported) - a pure read.
    static bool processModeWanted();
#ifdef AVPN_DEV_TOOLS
    // Development builds only (AVPN_DEV_TOOLS; never a release build): the iOS autorun's twin for the emulator, whose
    // host-GPU window of this app is blank. Documents/tribe-scan-autorun.json {"autorun_s": n (0 = off), "scan_after_s":
    // m (0 = page only), "scope": "", "close_after_s": k} - n s after start the Scanner page is shown (show()), m s
    // later «Сканировать» (retry()), the view is logged every 5 s ("[avpn scan-autorun]"), and the page is closed
    // after k s. Nothing else; the tunnel is never touched.
    static void installDevAutorun(class TribeScanner *scanner);
#endif
    // Apply it: the AndroidScanModeSwitch order between the two hosts (JNI to TribeScanServiceClient). Returns the
    // mode. Called by TribeScanner::refreshSwitches (every config apply); idempotent.
    static bool refreshMode();
    // The mode in force (the last refreshMode()).
    static bool processMode();

    struct State;

private:
    std::shared_ptr<State> m_state;
};
#endif

} // namespace avpn

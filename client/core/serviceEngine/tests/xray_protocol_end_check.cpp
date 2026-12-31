// client/core/serviceEngine/tests/xray_protocol_end_check.cpp
// AVPN (review F1 of 24.11.2026): how the REAL XrayProtocol (client/core/protocols/xrayProtocol.cpp, built with
// AddressSanitizer) ends a session, against a fake service: the IpcInterface and IpcProcessInterface sources of
// ipc/*.rep on local sockets in the temp dir (test stand-ins in xray_protocol_stub/ replace VpnProtocol, the
// IpcClient URLs and the network lookups - nothing reaches the installed service).
//   E1-E3  the protocol is destroyed inside a wait of its own teardown (the quit's disconnectFromVpn delivered
//          by the nested event loop) in each failure path - the routing setup failed, the resource-busy retry
//          could not create tun2socks, tun2socks exited - and nothing touches it afterwards (ASan stops the
//          run on a use after free);
//   E4     the same failure with the protocol alive: the teardown runs once, tun2socks is ended, the error
//          is reported (Error state, the error code);
//   E5     the destructor ends a connected session (teardown, tun2socks ended) without emitting a signal;
//   E6     (round mac-D2) the service gone under a connected session (killed or crashed): the tun2socks replica loses its
//          source - the session ends with an error (the engine reconnects), it never stays Connected. Before the fix the
//          state stayed Connected (device: traffic left the Mac directly for 40+ s, a provider seat was kept); the ended
//          session sends no teardown to a service (the first call waited 30 s on the dead connection).
// The previous code (stop(); setLastError(...) at the three call sites, stop() from the destructor) fails E1-E3
// under ASan and E5. Run by build_xray_protocol_end.sh.
#include "xrayProtocol.h"

#include "core/utils/constants/configKeys.h"
#include "core/utils/constants/protocolConstants.h" // release 147: the tun gateway of the routes check
#include "core/utils/networkUtilities.h"           // release 147: the stand-in uplink gateway
#include "rep_ipc_interface_source.h"
#include "rep_ipc_process_interface_source.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRemoteObjectHost>
#include <QThread>
#include <QTimer>

#include <cstdio>
#include <functional>
#include <memory>
#include <vector>

static int g_checks = 0;
static int g_failed = 0;
#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        ++g_checks;                                                                                                    \
        if (!(cond)) {                                                                                                 \
            ++g_failed;                                                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                       \
        }                                                                                                              \
    } while (0)

template <typename P>
static bool waitFor(P pred, int ms = 5000)
{
    QElapsedTimer t;
    t.start();
    while (!pred()) {
        if (t.elapsed() > ms)
            return false;
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    return true;
}

#ifndef AVPN_TEST_WIN
static void pump(int ms)
{
    waitFor([]() { return false; }, ms);
}

#endif

class FakeProcess : public IpcProcessInterfaceSource
{
public:
    QByteArray err, out;
    bool started = false;
    int terminates = 0, kills = 0, closes = 0;

    void writeErr(const QByteArray &bytes)
    {
        err += bytes;
        emit readyReadStandardError();
    }
    void exit(int code, QProcess::ExitStatus status) { emit finished(code, status); }

    void start() override { started = true; }
    void terminate() override { ++terminates; }
    void kill() override { ++kills; }
    std::function<void()> onClose;
    void close() override
    {
        ++closes;
        if (onClose)
            onClose();
    }
    void setArguments(const QStringList &) override {}
    void setInputChannelMode(QProcess::InputChannelMode) override {}
    void setNativeArguments(const QString &) override {}
    void setProcessChannelMode(QProcess::ProcessChannelMode) override {}
    void setProgram(int) override {}
    void setWorkingDirectory(const QString &) override {}
    QByteArray readAll() override { return {}; }
    QByteArray readAllStandardError() override { return std::exchange(err, QByteArray()); }
    QByteArray readAllStandardOutput() override { return std::exchange(out, QByteArray()); }
    bool waitForFinished() override { return true; }
    bool waitForFinished(int) override { return true; }
    bool waitForStarted() override { return true; }
    bool waitForStarted(int) override { return true; }
};

class FakeService : public IpcInterfaceSource
{
public:
    bool createTunOk = true;
    bool failCreateProcess = false;
    int externalProcess = -1;
    QStringList calls;
    std::function<void(const QString &)> onCall;
    std::vector<std::unique_ptr<FakeProcess>> processes;
    std::vector<std::unique_ptr<QRemoteObjectHost>> hosts;

    int count(const QString &slot) const { return int(calls.count(slot)); }
    FakeProcess *last() { return processes.empty() ? nullptr : processes.back().get(); }

    int createPrivilegedProcess() override
    {
        note("createPrivilegedProcess");
        if (failCreateProcess)
            return -1;
        if (externalProcess > 0)
            return externalProcess;
        const int pid = int(processes.size()) + 1;
        processes.push_back(std::make_unique<FakeProcess>());
        hosts.push_back(std::make_unique<QRemoteObjectHost>(QUrl(avpn_test::processUrl(pid))));
        hosts.back()->enableRemoting(processes.back().get());
        return pid;
    }
    QList<QPair<QString, QStringList>> routeAdds; // release 147: every routeAddList (gateway, ranges)
    // release 147, review round 2 F2: the count a routeAddList answers (default: every route placed)
    std::function<int(const QString &, const QStringList &)> routeAddAnswer;
    int routeAddList(const QString &gw, const QStringList &ips) override
    {
        routeAdds.append({ gw, ips });
        note("routeAddList");
        return routeAddAnswer ? routeAddAnswer(gw, ips) : int(ips.size());
    }
    void playNetworkChanged() { emit networkChanged(); } // release 147, review round 2 F3
    bool clearSavedRoutes() override { return note("clearSavedRoutes"); }
    bool routeDeleteList(const QString &, const QStringList &) override { return note("routeDeleteList"); }
    bool flushDns() override { return note("flushDns"); }
    void resetIpStack() override { note("resetIpStack"); }
    bool checkAndInstallDriver() override { return note("checkAndInstallDriver"); }
    QStringList getTapList() override { return {}; }
    void cleanUp() override {}
    void setLogsEnabled(bool) override {}
    void clearLogs() override {}
    bool createTun(const QString &, const QString &) override { return note("createTun") && createTunOk; }
    bool deleteTun(const QString &) override { return note("deleteTun"); }
    bool StartRoutingIpv6() override { return note("StartRoutingIpv6"); }
    bool ipv6Ok = true;
    bool StopRoutingIpv6() override { return note("StopRoutingIpv6") && ipv6Ok; }
    bool disableKillSwitch() override { return note("disableKillSwitch"); }
    bool disableAllTraffic() override { return note("disableAllTraffic"); }
    bool refreshKillSwitch(bool) override { return note("refreshKillSwitch"); }
    bool setKillSwitchHold(int, const QStringList &) override { return note("setKillSwitchHold"); }
    bool addKillSwitchAllowedRange(const QStringList) override { return note("addKillSwitchAllowedRange"); }
    bool resetKillSwitchAllowedRange(const QStringList) override { return note("resetKillSwitchAllowedRange"); }
    bool enablePeerTraffic(const QJsonObject &) override { return note("enablePeerTraffic"); }
    bool enableKillSwitch(const QJsonObject &, int) override { return note("enableKillSwitch"); }
    bool updateResolvers(const QString &, const QList<QHostAddress> &) override { return note("updateResolvers"); }
    bool restoreResolvers() override { return note("restoreResolvers"); }
    bool xrayStart(const QString &) override { return note("xrayStart"); }
    bool xrayStop() override { return note("xrayStop"); }
    QJsonObject xrayRuntimeStatus(const QString &) override { note("status"); return {}; }
    bool startNetworkCheck(const QString &, const QString &) override { return true; }
    bool stopNetworkCheck() override { return true; }

private:
    bool note(const char *slot)
    {
        calls << QString::fromLatin1(slot);
        if (const auto hook = onCall) // a copy: the hook may clear onCall while it runs
            hook(QString::fromLatin1(slot));
        return true;
    }
};

static QJsonObject protocolConfig()
{
    const QJsonObject xray{ { QStringLiteral("inbounds"), QJsonArray() }, { QStringLiteral("outbounds"), QJsonArray() } };
    QJsonObject wrapper;
    wrapper.insert(amnezia::configKey::config, QString::fromUtf8(QJsonDocument(xray).toJson(QJsonDocument::Compact)));
    QJsonObject cfg;
    cfg.insert(QStringLiteral("xray_config_data"), wrapper);
    cfg.insert(amnezia::configKey::hostName, QStringLiteral("192.0.2.10"));
    cfg.insert(amnezia::configKey::dns1, QStringLiteral("1.1.1.1"));
    cfg.insert(amnezia::configKey::dns2, QStringLiteral("1.0.0.1"));
    return cfg;
}

static const QByteArray kStackLine = "{\"msg\":\"[STACK] tun://utun22 <-> socks5://test:test@127.0.0.1:10808\"}\n";

// Starts a protocol until its tun2socks runs; null on failure.
static FakeProcess *startTun(FakeService &svc, XrayProtocol *proto)
{
    const size_t before = svc.processes.size();
    if (proto->start() != ErrorCode::NoError)
        return nullptr;
    if (!waitFor([&]() { return svc.processes.size() > before && svc.last()->started; }))
        return nullptr;
    return svc.last();
}

#ifndef AVPN_TEST_WIN
// The quit path's disconnectFromVpn, delivered by a nested event loop of the teardown: the first teardown call
// arms a zero-time deletion, so the protocol goes while stop() still waits on the service.
static void destroyInsideTeardown(FakeService &svc, XrayProtocol *&proto, bool &destroyed)
{
    svc.onCall = [&](const QString &slot) {
        if (slot != QLatin1String("disableKillSwitch"))
            return;
        svc.onCall = nullptr;
        QTimer::singleShot(0, [&]() {
            delete proto;
            proto = nullptr;
            destroyed = true;
        });
    };
}

static void destroyedInFailurePath(FakeService &svc, const char *name, const std::function<void(FakeProcess *)> &fail,
                                   bool failRouting = false, bool failRetry = false)
{
    svc.createTunOk = true;
    svc.failCreateProcess = false;
    auto *proto = new XrayProtocol(protocolConfig());
    FakeProcess *tun = startTun(svc, proto);
    CHECK(tun != nullptr);
    if (!tun)
        return;
    const int teardownsBefore = svc.count(QStringLiteral("xrayStop"));
    bool destroyed = false;
    destroyInsideTeardown(svc, proto, destroyed);
    svc.createTunOk = !failRouting;
    svc.failCreateProcess = failRetry;
    fail(tun);
    CHECK(waitFor([&]() { return destroyed; }, 5000));
    pump(300); // whatever would still run on the destroyed protocol runs now (and ASan reports it)
    CHECK(proto == nullptr);
    CHECK(svc.count(QStringLiteral("xrayStop")) == teardownsBefore + 1); // the teardown went on to its end
    std::fprintf(stderr, "%s: destroyed inside the teardown, nothing touched it afterwards\n", name);
}

static void failureAlive(FakeService &svc)
{
    svc.createTunOk = true;
    svc.failCreateProcess = false;
    auto proto = std::make_unique<XrayProtocol>(protocolConfig());
    FakeProcess *tun = startTun(svc, proto.get());
    CHECK(tun != nullptr);
    if (!tun)
        return;
    tun->writeErr(kStackLine);
    CHECK(waitFor([&]() { return proto->connectionState() == Vpn::ConnectionState::Connected; }));
    const int stopsBefore = svc.count(QStringLiteral("xrayStop"));
    // 31.12.2026: a dead tun2socks under a running session is a component loss (TunnelCrashGate.h), told before the Error
    // state. It used to be told as nothing: the facade read the Error as the person's stop and the VPN stayed off.
    QStringList order;
    proto->setServiceLostHandler([&order]() { order << QStringLiteral("component_lost"); });
    QObject::connect(proto.get(), &VpnProtocol::connectionStateChanged, [&order](Vpn::ConnectionState st) {
        if (st == Vpn::ConnectionState::Error)
            order << QStringLiteral("error");
    });
    tun->exit(1, QProcess::CrashExit);
    CHECK(waitFor([&]() { return proto->connectionState() == Vpn::ConnectionState::Error; }));
    pump(200);
    CHECK(proto->lastError() == ErrorCode::Tun2SockExecutableCrashed);
    CHECK(svc.count(QStringLiteral("xrayStop")) == stopsBefore + 1);
    CHECK(tun->terminates == 1 && tun->closes == 1);
    proto->stop(); // VpnConnection's stop after the error: no second teardown
    CHECK(svc.count(QStringLiteral("xrayStop")) == stopsBefore + 1);
    CHECK(proto->connectionState() == Vpn::ConnectionState::Disconnected);
    CHECK(order == (QStringList{QStringLiteral("component_lost"), QStringLiteral("error")}));
}

static void destructorQuiet(FakeService &svc)
{
    svc.createTunOk = true;
    svc.failCreateProcess = false;
    auto *proto = new XrayProtocol(protocolConfig());
    FakeProcess *tun = startTun(svc, proto);
    CHECK(tun != nullptr);
    if (!tun)
        return;
    tun->writeErr(kStackLine);
    CHECK(waitFor([&]() { return proto->connectionState() == Vpn::ConnectionState::Connected; }));
    int emitted = 0;
    QObject::connect(proto, &VpnProtocol::connectionStateChanged, [&emitted](Vpn::ConnectionState) { ++emitted; });
    const int stopsBefore = svc.count(QStringLiteral("xrayStop"));
    delete proto;
    pump(200);
    CHECK(emitted == 0);
    CHECK(svc.count(QStringLiteral("xrayStop")) == stopsBefore + 1); // the session still ends with the object
    CHECK(tun->terminates == 1 && tun->closes == 1);
    std::fprintf(stderr, "E5 destructor: %d signals emitted, teardown %d, tun2socks terminate %d close %d\n", emitted,
                 svc.count(QStringLiteral("xrayStop")) - stopsBefore, tun->terminates, tun->closes);
}

static void serviceGone(FakeService &svc)
{
    svc.createTunOk = true;
    svc.failCreateProcess = false;
    auto proto = std::make_unique<XrayProtocol>(protocolConfig());
    FakeProcess *tun = startTun(svc, proto.get());
    CHECK(tun != nullptr);
    if (!tun)
        return;
    tun->writeErr(kStackLine);
    CHECK(waitFor([&]() { return proto->connectionState() == Vpn::ConnectionState::Connected; }));
    const int teardownsBefore = svc.count(QStringLiteral("disableKillSwitch")) + svc.count(QStringLiteral("xrayStop"));
    // Round mac-D3: the loss of the service is told as such (VpnConnection::daemonLost: the facade keeps the intent and
    // reconnects, as for AmneziaWG) - once, and before the Error state the facade classifies.
    QStringList order;
    proto->setServiceLostHandler([&order]() { order << QStringLiteral("service_lost"); });
    QObject::connect(proto.get(), &VpnProtocol::connectionStateChanged, [&order](Vpn::ConnectionState st) {
        if (st == Vpn::ConnectionState::Error)
            order << QStringLiteral("error");
    });
    QElapsedTimer endClock;
    endClock.start();
    svc.hosts.back().reset(); // the host of the session's process object goes away, as with the service
    const bool ended = waitFor([&]() { return proto->connectionState() == Vpn::ConnectionState::Error; }, 5000);
    CHECK(ended);
    pump(100);
    CHECK(order == (QStringList{QStringLiteral("service_lost"), QStringLiteral("error")}));
    CHECK(endClock.elapsed() < 2000); // at once - no wait on the dead connection
    CHECK(proto->lastError() == ErrorCode::AmneziaServiceConnectionFailed);
    // the gone service's session is not torn down in another service (it holds nothing of it; on the device the first
    // teardown call waited 30 s on the dead connection while Connected stayed on screen)
    CHECK(svc.count(QStringLiteral("disableKillSwitch")) + svc.count(QStringLiteral("xrayStop")) == teardownsBefore);
    std::fprintf(stderr, "E6 service gone: session ended=%d state=%d error=%d\n", int(ended), int(proto->connectionState()),
                 int(proto->lastError()));
}

// Release 147 (RU split on every transport, CONNECT-INVARIANTS §22 item 9): the macOS service's Xray session with the
// split (splitTunnelType 2 = VpnAllExceptSites, the engine's seeded list in splitTunnelSites) is a full tunnel plus the
// RU ranges on the physical gateway. Before 147 this mode placed NO route into the tunnel (the reason the engine
// forced the split off for desktop Xray).
//   E7  split: the 8 tunnel routes via the tun gateway, then the IPv4 ranges (IPv6 dropped, duplicates once) via the
//       uplink gateway, and the session reaches Connected;
//   E8  full tunnel (splitTunnelType 0): the 8 tunnel routes only - exactly as before 147;
//   E9  split with an empty list: the tunnel and resolver routes, no bypass call, the start goes on.
// Review round 2 of the RU split:
//   E10 (F2) the resolvers' host routes into the tunnel come before the RU ranges (E7's order); they failed -> no RU
//       ranges at all, the session is a full tunnel and still reaches Connected;
//   E11 (F3) the uplink gateway is gone between construction and the routing (a network change during the start): no
//       RU ranges on the old gateway - full tunnel; the next network change places them on the new gateway, once; a
//       network change after the session ended places nothing.
static QList<QPair<QString, QStringList>> routesOfStart(FakeService &svc, const QJsonObject &cfg,
                                                        const std::function<void(XrayProtocol *)> &whileConnected = {})
{
    svc.createTunOk = true;
    svc.failCreateProcess = false;
    svc.routeAdds.clear();
    auto proto = std::make_unique<XrayProtocol>(cfg);
    FakeProcess *tun = startTun(svc, proto.get());
    CHECK(tun != nullptr);
    if (!tun)
        return {};
    tun->writeErr(kStackLine);
    CHECK(waitFor([&]() { return proto->connectionState() == Vpn::ConnectionState::Connected; }));
    if (whileConnected)
        whileConnected(proto.get());
    const auto adds = svc.routeAdds;
    proto->stop();
    pump(100);
    return adds;
}

static void ruSplitRoutes(FakeService &svc)
{
    static const QStringList tunnel = { "1.0.0.0/8",  "2.0.0.0/7",  "4.0.0.0/6",  "8.0.0.0/5",
                                        "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1" };
    const QString tunGw = amnezia::protocols::xray::defaultLocalAddr;
    const QString uplinkGw = NetworkUtilities::getGatewayAndIface().first; // the stand-in's 192.0.2.254

    QJsonObject split = protocolConfig();
    split.insert(amnezia::configKey::splitTunnelType, 2);
    split.insert(amnezia::configKey::splitTunnelSites,
                 QJsonArray{ "95.167.0.0/16", "94.25.0.0/16", "2a02:6b8::/32", "95.167.0.0/16", "77.88.8.0/24" });
    const QStringList dnsHosts = { "1.1.1.1", "1.0.0.1" }; // protocolConfig's dns1 / dns2
    const QStringList ruRanges = { "95.167.0.0/16", "94.25.0.0/16", "77.88.8.0/24" };
    auto adds = routesOfStart(svc, split);
    CHECK(adds.size() == 3);
    if (adds.size() == 3) {
        CHECK(adds[0].first == tunGw && adds[0].second == tunnel);
        CHECK(adds[1].first == tunGw && adds[1].second == dnsHosts); // F2: the resolvers into the tunnel, first
        CHECK(adds[2].first == uplinkGw);
        CHECK(adds[2].second == ruRanges);
    }
    std::fprintf(stderr, "E7 RU split: %lld route calls, bypass ranges %lld via %s\n", (long long)adds.size(),
                 adds.size() == 3 ? (long long)adds[2].second.size() : -1LL, qPrintable(uplinkGw));

    // E10 (F2): the resolvers' routes failed -> no RU range is placed; the session is a full tunnel
    svc.routeAddAnswer = [&](const QString &gw, const QStringList &ips) {
        return gw == tunGw && ips == dnsHosts ? 1 : int(ips.size());
    };
    adds = routesOfStart(svc, split);
    svc.routeAddAnswer = nullptr;
    CHECK(adds.size() == 2);
    if (adds.size() == 2)
        CHECK(adds[0].second == tunnel && adds[1].second == dnsHosts);
    for (const auto &a : adds)
        CHECK(a.first != uplinkGw);
    std::fprintf(stderr, "E10 resolvers' routes failed: %lld route calls, none via the uplink\n", (long long)adds.size());

    // E11 (F3): the gateway of the construction is gone at the routing - no ranges on it; the next network change
    // places them on the new gateway, once
    const QString newGw = QStringLiteral("198.51.100.1");
    QList<QPair<QString, QStringList>> afterChange;
    int afterSecondChange = -1;
    {
        svc.createTunOk = true;
        svc.failCreateProcess = false;
        svc.routeAdds.clear();
        NetworkUtilities::testGateway() = uplinkGw;
        auto proto = std::make_unique<XrayProtocol>(split); // constructed on the old network
        NetworkUtilities::testGateway() = QString();          // the network goes during the start
        FakeProcess *tun = startTun(svc, proto.get());
        CHECK(tun != nullptr);
        if (tun) {
            tun->writeErr(kStackLine);
            CHECK(waitFor([&]() { return proto->connectionState() == Vpn::ConnectionState::Connected; }));
            adds = svc.routeAdds;
            CHECK(adds.size() == 2); // the tunnel and the resolvers only
            for (const auto &a : adds)
                CHECK(a.first == tunGw);
            svc.playNetworkChanged(); // a change that still brings no IPv4 gateway: nothing yet
            pump(200);
            CHECK(svc.routeAdds.size() == 2);
            NetworkUtilities::testGateway() = newGw;
            svc.playNetworkChanged();
            CHECK(waitFor([&]() { return svc.routeAdds.size() == 3; }, 3000));
            afterChange = svc.routeAdds.mid(2);
            CHECK(afterChange.size() == 1 && afterChange[0].first == newGw && afterChange[0].second == ruRanges);
            svc.playNetworkChanged(); // placed once
            pump(200);
            afterSecondChange = int(svc.routeAdds.size());
            CHECK(afterSecondChange == 3);
        }
        proto->stop();
        pump(100);
    }
    // a session that ended without a gateway: a later network change places nothing
    {
        svc.routeAdds.clear();
        NetworkUtilities::testGateway() = QString();
        auto proto = std::make_unique<XrayProtocol>(split);
        FakeProcess *tun = startTun(svc, proto.get());
        CHECK(tun != nullptr);
        if (tun) {
            tun->writeErr(kStackLine);
            CHECK(waitFor([&]() { return proto->connectionState() == Vpn::ConnectionState::Connected; }));
        }
        proto->stop();
        pump(100);
        const int before = int(svc.routeAdds.size());
        NetworkUtilities::testGateway() = newGw;
        svc.playNetworkChanged();
        pump(300);
        CHECK(int(svc.routeAdds.size()) == before);
    }
    NetworkUtilities::testGateway() = uplinkGw;
    std::fprintf(stderr, "E11 gateway gone at the start: ranges after the change via %s (%lld calls), total %d\n",
                 afterChange.isEmpty() ? "-" : qPrintable(afterChange[0].first), (long long)afterChange.size(),
                 afterSecondChange);

    QJsonObject full = protocolConfig();
    full.insert(amnezia::configKey::splitTunnelType, 0);
    adds = routesOfStart(svc, full);
    CHECK(adds.size() == 1 && adds[0].first == tunGw && adds[0].second == tunnel);
    std::fprintf(stderr, "E8 full tunnel: %lld route call(s), as before\n", (long long)adds.size());

    QJsonObject empty = protocolConfig();
    empty.insert(amnezia::configKey::splitTunnelType, 2);
    empty.insert(amnezia::configKey::splitTunnelSites, QJsonArray{ "2a02:6b8::/32" });
    adds = routesOfStart(svc, empty);
    // the tunnel routes and the resolvers' (the split mode places them itself), no bypass call
    CHECK(adds.size() == 2 && adds[0].first == tunGw && adds[0].second == tunnel);
    if (adds.size() == 2)
        CHECK(adds[1].first == tunGw && adds[1].second == dnsHosts);
    std::fprintf(stderr, "E9 split without IPv4 ranges: %lld route call(s), the start goes on\n", (long long)adds.size());
}

#else
#include "core/serviceEngine/DirectSplitList.h"

#include "connection_helpers.h"
#include <QSemaphore>
#include <QHostInfo>
#include <optional>
#include "core/utils/containers/containerUtils.h"
#include "core/utils/serverConfigUtils.h"
#include "awg.h"

struct RouteSession : QObject {
    struct Config { DockerContainer defaultContainer; };
    DockerContainer m_connectContainer, preferred;
    RouteSession *m_serversRepository = this, *m_appSettingsRepository = this;
    QString selected = "B";
    QString defaultServerId() const { return selected; }
    auto serverKind(const QString &) const { return serverConfigUtils::Native; }
    std::optional<Config> nativeConfig(const QString &id) const { CHECK(id == selected); return Config{preferred}; }
    std::optional<Config> selfHostedAdminConfig(const QString &) const { return {}; }
    std::optional<Config> selfHostedUserConfig(const QString &) const { return {}; }
    std::optional<Config> apiV2Config(const QString &) const { return {}; }
    bool isSitesSplitTunnelingEnabled() const { return true; }
    RouteMode routeMode() const { return RouteMode::VpnOnlyForwardSites; }
    QVariantMap vpnSites(RouteMode mode) const { CHECK(mode == routeMode()); return {{"203.0.113.42", QVariant()}}; }
    using SecureAppSettingsRepository = RouteSession;
    static QStringList siteIpList(const QVariant &) { CHECK(false); return {}; }
    void addVpnSite(RouteMode, const QString &, const QStringList &) { CHECK(false); }
    QString remoteAddress() const { return "192.0.2.10"; }
    QJsonObject m_vpnConfiguration = protocolConfig();
    QSharedPointer<VpnProtocol> m_vpnProtocol;
#include "routes.h"
};

static void windowsProfileRoutes(FakeService &svc)
{
    struct AwgStub : VpnProtocol {
        using VpnProtocol::VpnProtocol;
        ErrorCode start() override { return ErrorCode::NoError; }
        void stop() override {}
    };
    CHECK(waitFor([] { return !IpcClient::InterfaceIfReady().isNull(); }));
    for (auto actual : {DockerContainer::Xray, DockerContainer::Awg, DockerContainer::None}) {
        RouteSession session;
        session.m_connectContainer = actual;
        session.preferred = actual == DockerContainer::Xray ? DockerContainer::Awg : DockerContainer::Xray;
        session.m_vpnConfiguration.insert(configKey::splitTunnelType, int(session.routeMode()));
        if (actual == DockerContainer::Awg)
            session.m_vpnProtocol = QSharedPointer<AwgStub>::create(session.m_vpnConfiguration);
        else
            session.m_vpnProtocol = QSharedPointer<XrayProtocol>::create(session.m_vpnConfiguration);
        svc.calls.clear();
        svc.routeAdds.clear();
        session.onConnectionStateChanged(Vpn::Connected);
        CHECK(waitFor([&] { return svc.count("flushDns") == 1; }));
        if (actual == DockerContainer::Awg) {
            CHECK(!waitFor([&] { return !svc.routeAdds.isEmpty(); }, 1300));
            CHECK(svc.count("routeDeleteList") == 0);
        } else {
            CHECK(waitFor([&] { return svc.routeAdds.size() == 2; }));
            const QString gw = protocols::xray::defaultLocalAddr;
            CHECK(svc.routeAdds.value(0) == qMakePair(gw, QStringList({"1.1.1.1", "1.0.0.1"})));
            CHECK(svc.routeAdds.value(1) == qMakePair(gw, QStringList({"203.0.113.42"})));
        }
        CHECK(session.selected == "B");
    }
}

// Run the slow process host independently so QtRO's real one-second delivery deadline can expire.
class SlowProcessHost : public QThread
{
public:
    static constexpr int pid = 4000;
    QSemaphore ready;
    bool enabled = false;
    int kills = 0, closes = 0;
    void run() override
    {
        FakeProcess process;
        process.onClose = [] { QThread::msleep(2000); };
        QRemoteObjectHost host{ QUrl(avpn_test::processUrl(pid)) };
        enabled = host.enableRemoting(&process);
        ready.release();
        exec();
        kills = process.kills;
        closes = process.closes;
    }
};

static void windowsLateAck(FakeService &svc)
{
    SlowProcessHost host;
    host.start();
    host.ready.acquire();
    CHECK(host.enabled);
    svc.externalProcess = host.pid;
    XrayProtocol proto(protocolConfig());
    CHECK(proto.start() == ErrorCode::NoError);
    svc.externalProcess = -1;
    QElapsedTimer elapsed;
    elapsed.start();
    proto.stop();
    CHECK(elapsed.elapsed() >= 800 && elapsed.elapsed() < 1800);
    CHECK(proto.connectionState() == Vpn::Disconnected);
    host.quit();
    host.wait();
    CHECK(host.kills == 1 && host.closes == 1);
}

// A callback must return before a cancel queued by the DNS service can be delivered.
static void windowsDnsCallback(FakeService &svc)
{
    bool cancelled = false;
    QObject receiver;
    svc.onCall = [&](const QString &slot) {
        if (slot == "flushDns")
            QTimer::singleShot(0, &receiver, [&] { cancelled = true; });
    };
    withInterfaceNow([&](QSharedPointer<IpcInterfaceReplica> iface) {
        logIpcResult(&receiver, iface->flushDns(), "flushed", "failed");
        CHECK(!cancelled);
    });
    CHECK(waitFor([&] { return cancelled; }));
    svc.onCall = nullptr;
}

// Exercise the facade's actual stop effects before the engine sees the terminal.
struct SeatObserver {
    struct Tunnel {
        int releases = 0;
        void upstreamTunnelDown() { ++releases; }
    } m_tunnel;
    struct Config { int calls = 0; void noteTunnelDown() { ++calls; } } config;
    Config *m_configSvc = &config;
    using SessionGeneration = int;
    int m_stopGeneration = 0, m_stopRetries = 0, m_lastEffectsMs = 0;
    QTimer m_stopRetryTimer;
    QString m_lastEffectsNode;
    Vpn::ConnectionState m_lastTunnelState = Vpn::Connecting;
    void syncControlPlaneEdge(bool) {}
    void observe(Vpn::ConnectionState s, bool windowsTunnelEnded)
    {
#include "terminal_effects.h"
        m_lastTunnelState = s;
    }
};

// Only the surrounding controller is a stand-in. Run the actual disconnect command.
struct VpnConnection : QObject {
    Q_OBJECT
signals:
#include "native_state_signal.h"
public:
    VpnConnection()
    {
        connect(this, &VpnConnection::nativeStateObserved, this, [this](Vpn::ConnectionState s, bool ended) {
            seat.observe(s, ended);
        }, Qt::QueuedConnection);
    }
    QString m_connectServerId;
    bool m_swallowTransitionalDisconnected = false;
    SeatObserver seat;
    QSharedPointer<VpnProtocol> m_vpnProtocol;
    Vpn::ConnectionState m_connectionState = Vpn::Connecting;
    QList<Vpn::ConnectionState> states;
    void connectionStateChanged(Vpn::ConnectionState state) { states.append(state); }
    ErrorCode diagnostic = ErrorCode::NoError;
    void vpnProtocolError(ErrorCode error) { diagnostic = error; }
    void start()
    {
#include "start_result.h"
    }
    void setConnectionState(Vpn::ConnectionState state);
    void onConnectionStateChanged(Vpn::ConnectionState state)
    {
        if (state == Vpn::Disconnected || state == Vpn::Error) {
            withInterfaceNow([&](QSharedPointer<IpcInterfaceReplica> iface) {
                logIpcResult(this, iface->flushDns(), "flushed", "failed");
                logIpcResult(this, iface->clearSavedRoutes(), "cleared", "failed");
            });
        }
    }
    void disconnectFromVpn();
};
#include "native_state.moc"
#include "disconnect.h"

static void windowsQueuedDisconnect(FakeService &svc)
{
    svc.calls.clear();
    svc.ipv6Ok = false;
    VpnConnection conn;
    auto old = QSharedPointer<XrayProtocol>::create(protocolConfig());
    conn.m_vpnProtocol = old;
    FakeProcess *tun = startTun(svc, old.data());
    CHECK(tun);
    if (!tun)
        return;
    QObject::connect(old.data(), &VpnProtocol::connectionStateChanged, &conn, &VpnConnection::setConnectionState);
    QObject::connect(old.data(), &VpnProtocol::connectionStateChanged, old.data(), [&](Vpn::ConnectionState s) {
        if (s == Vpn::Error)
            QTimer::singleShot(0, old.data(), [&] { conn.disconnectFromVpn(); });
    });
    tun->writeErr(kStackLine);
    CHECK(waitFor([&] { return !conn.m_vpnProtocol; }));
    CHECK((conn.states == QList<Vpn::ConnectionState>{ Vpn::Error, Vpn::Disconnecting, Vpn::Disconnected }));
    CHECK(conn.m_connectionState == Vpn::Disconnected);
    CHECK(waitFor([&] { return conn.seat.m_lastTunnelState == Vpn::Disconnected; }));
    CHECK(conn.seat.config.calls == 1 && conn.seat.m_tunnel.releases == 1);
    svc.ipv6Ok = true;
    XrayProtocol next(protocolConfig());
    auto *replacement = startTun(svc, &next);
    CHECK(replacement);
    if (replacement)
        replacement->writeErr(kStackLine);
    CHECK(waitFor([&] { return next.connectionState() == Vpn::Connected; }));
    CHECK(svc.count("clearSavedRoutes") == 1 && svc.count("flushDns") == 1);
    CHECK(svc.calls.lastIndexOf("clearSavedRoutes") < svc.calls.lastIndexOf("xrayStart"));
    next.stop();
}

static void windowsProviderExit(FakeService &svc)
{
    svc.ipv6Ok = true;
    VpnConnection conn;
    SeatObserver &seat = conn.seat;
    const auto owner = QSharedPointer<XrayProtocol>::create(protocolConfig());
    conn.m_vpnProtocol = owner;
    XrayProtocol &proto = *owner;
    FakeProcess *tun = startTun(svc, &proto);
    CHECK(tun);
    if (!tun)
        return;
    QObject::connect(&proto, &VpnProtocol::connectionStateChanged, &conn, &VpnConnection::setConnectionState);
    tun->writeErr(kStackLine);
    CHECK(waitFor([&] { return seat.m_lastTunnelState == Vpn::Connected; }));
    CHECK(seat.m_tunnel.releases == 0);
    tun->exit(1, QProcess::NormalExit);
    CHECK(waitFor([&] { return seat.m_lastTunnelState == Vpn::Error; }));
    CHECK(proto.lastError() == ErrorCode::Tun2SockExecutableCrashed);
    CHECK(seat.m_tunnel.releases == 1);
    // A later controller diagnostic must not turn this retained protocol's Error into a second stop.
    conn.setConnectionState(Vpn::Error);
    conn.setConnectionState(Vpn::Connecting);
    CHECK(waitFor([&] { return seat.m_lastTunnelState == Vpn::Connecting; }));
    CHECK(seat.m_tunnel.releases == 1);
}

static void windowsPartialStart(FakeService &svc)
{
    svc.calls.clear();
    svc.failCreateProcess = true;
    VpnConnection conn;
    const auto proto = QSharedPointer<XrayProtocol>::create(protocolConfig());
    conn.m_vpnProtocol = proto;
    QObject::connect(proto.data(), &VpnProtocol::connectionStateChanged, &conn, &VpnConnection::setConnectionState);
    QObject::connect(proto.data(), &VpnProtocol::connectionStateChanged, &conn, [&](Vpn::ConnectionState s) {
        CHECK(s == Vpn::Error);
        CHECK(svc.count("xrayStop") == 1);
    });
    conn.start();
    CHECK(conn.diagnostic == ErrorCode::AmneziaServiceConnectionFailed);
    CHECK(waitFor([&] { return conn.seat.m_lastTunnelState == Vpn::Error; }));
    svc.failCreateProcess = false;
    CHECK(svc.count("xrayStart") == 1 && svc.count("createPrivilegedProcess") == 1);
    CHECK(svc.count("xrayStop") == 1 && svc.calls.indexOf("xrayStop") > svc.calls.indexOf("createPrivilegedProcess"));
    CHECK(proto->lastError() == ErrorCode::AmneziaServiceConnectionFailed);
    CHECK(conn.states == QList<Vpn::ConnectionState>{ Vpn::Error });
    CHECK(conn.seat.config.calls == 1 && conn.seat.m_tunnel.releases == 1);
    conn.disconnectFromVpn();
    CHECK(waitFor([&] { return conn.seat.m_lastTunnelState == Vpn::Disconnected && svc.count("clearSavedRoutes") > 0; }));
    CHECK(svc.count("xrayStop") == 1 && svc.count("clearSavedRoutes") == 1);
    CHECK(conn.seat.config.calls == 1 && conn.seat.m_tunnel.releases == 1);

    VpnConnection preflight;
    preflight.setConnectionState(Vpn::Error);
    CHECK(waitFor([&] { return preflight.seat.m_lastTunnelState == Vpn::Error; }));
    CHECK(preflight.seat.config.calls == 0 && preflight.seat.m_tunnel.releases == 0);
    CHECK(waitFor([&] { return svc.count("clearSavedRoutes") == 2; }));
}

static void windowsCancelledStart(FakeService &svc)
{
    svc.calls.clear();
    svc.failCreateProcess = true;
    VpnConnection conn;
    conn.m_vpnProtocol.reset(new XrayProtocol(protocolConfig()));
    QObject::connect(conn.m_vpnProtocol.data(), &VpnProtocol::connectionStateChanged, &conn, &VpnConnection::setConnectionState);
    // The user's stop drops the last protocol reference inside start's cleanup wait.
    svc.onCall = [&](const QString &slot) {
        if (slot == "restoreResolvers") {
            svc.onCall = nullptr;
            QTimer::singleShot(0, &conn, &VpnConnection::disconnectFromVpn);
        }
    };
    conn.start();
    svc.onCall = nullptr;
    svc.failCreateProcess = false;
    CHECK(waitFor([&] { return conn.seat.m_lastTunnelState == Vpn::Disconnected; }));
    CHECK(conn.m_vpnProtocol.isNull() && conn.diagnostic == ErrorCode::NoError);
    CHECK((conn.states == QList<Vpn::ConnectionState>{ Vpn::Disconnecting, Vpn::Disconnected }));
    CHECK(waitFor([&] { return svc.count("clearSavedRoutes") == 1; }));
    CHECK(svc.count("xrayStop") == 1 && conn.seat.config.calls == 1 && conn.seat.m_tunnel.releases == 1);
}

// A pending switch may start as soon as the old protocol's terminal signal arrives.
static void windowsReplacement(FakeService &svc, bool cancelDuringStop)
{
    svc.calls.clear();
    svc.ipv6Ok = false;
    XrayProtocol old(protocolConfig()), next(protocolConfig());
    FakeProcess *tun = startTun(svc, &old);
    CHECK(tun);
    if (!tun)
        return;
    bool switched = false;
    QObject::connect(&old, &VpnProtocol::connectionStateChanged, &old, [&](Vpn::ConnectionState state) {
        if (state != Vpn::Disconnected && state != Vpn::Error)
            return;
        withInterfaceNow([&](QSharedPointer<IpcInterfaceReplica> iface) {
            logIpcResult(&old, iface->flushDns(), "flushed", "failed");
            logIpcResult(&old, iface->clearSavedRoutes(), "cleared", "failed");
        });
        if (!switched) {
            switched = true;
            svc.ipv6Ok = true;
            QTimer::singleShot(0, &next, [&] {
                if (!failedXrayAlreadyStopped(&old))
                    old.stop();
                auto *replacement = startTun(svc, &next);
                CHECK(replacement);
                if (replacement)
                    replacement->writeErr(kStackLine);
            });
        }
    });
    svc.onCall = [&](const QString &slot) {
        if (cancelDuringStop && slot == "restoreResolvers") {
            svc.onCall = nullptr;
            QTimer::singleShot(0, &old, &XrayProtocol::stop);
        }
    };
    tun->writeErr(kStackLine);
    CHECK(waitFor([&] { return next.connectionState() == Vpn::Connected; }));
    svc.onCall = nullptr;
    CHECK(svc.count("xrayStart") == 2 && svc.count("xrayStop") == 1);
    CHECK(svc.count("clearSavedRoutes") == 1);
    CHECK(svc.calls.lastIndexOf("xrayStop") < svc.calls.lastIndexOf("xrayStart"));
    CHECK(svc.calls.lastIndexOf("clearSavedRoutes") < svc.calls.lastIndexOf("xrayStart"));
    next.stop();
}

static void windowsSwitch(FakeService &svc)
{
    auto cfg = protocolConfig();
    cfg.insert(amnezia::configKey::splitTunnelType, 2);
    cfg.insert(amnezia::configKey::splitTunnelSites, QJsonArray{ "95.167.0.0/16" });
    for (QString step : QStringList{ "updateResolvers", "routeAddList", "enablePeerTraffic", "status",
                                     "restoreResolvers", "close", "ipv6Failure", "connected" }) {
        svc.calls.clear();
        svc.ipv6Ok = step != "restoreResolvers" && step != "close" && step != "ipv6Failure";
        avpn::RuSplitAppliedStore::reset();
        TestAdapter::lookups = 0;
        XrayProtocol proto(cfg);
        FakeProcess *tun = startTun(svc, &proto);
        CHECK(tun);
        if (!tun)
            return;
        if (step == "close")
            tun->onClose = [&] { QTimer::singleShot(0, &proto, &XrayProtocol::stop); };
        // A switch during a service reply.
        svc.onCall = [&](const QString &slot) {
            if (slot == step) {
                svc.onCall = nullptr;
                QTimer::singleShot(0, &proto, &XrayProtocol::stop);
            }
        };
        QList<Vpn::ConnectionState> states;
        QObject::connect(&proto, &VpnProtocol::connectionStateChanged, &proto,
                         [&](Vpn::ConnectionState state) { states.append(state); });
        tun->writeErr(kStackLine);
        CHECK(waitFor([&] { return proto.connectionState() != Vpn::Unknown; }));
        svc.onCall = nullptr;
        if (step == "ipv6Failure") {
            CHECK(states == QList<Vpn::ConnectionState>{ Vpn::Error });
            CHECK(proto.connectionState() == Vpn::Error && proto.lastError() == ErrorCode::InternalError);
        } else if (step == "connected") {
            CHECK(proto.connectionState() == Vpn::Connected && svc.count("status") == 1);
            proto.stop();
        } else {
            CHECK(proto.connectionState() == Vpn::Disconnected && proto.lastError() == ErrorCode::NoError);
            CHECK(avpn::RuSplitAppliedStore::get() == avpn::RuSplitApplied::Unknown);
            if (step == "updateResolvers")
                CHECK(TestAdapter::lookups == 0);
            if (step != "status")
                CHECK(svc.count("status") == 0);
        }
        CHECK(svc.count("xrayStop") == 1);
        CHECK(tun->kills == 1 && tun->closes == 1);
        tun->onClose = nullptr;
    }
}
#endif

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    FakeService svc;
    QRemoteObjectHost host{ QUrl(avpn_test::serviceUrl()) };
    CHECK(host.enableRemoting(&svc));

#ifdef AVPN_TEST_WIN
    windowsSwitch(svc);
    windowsDnsCallback(svc);
    windowsProfileRoutes(svc);
    windowsReplacement(svc, true);
    windowsReplacement(svc, false);
    windowsQueuedDisconnect(svc);
    windowsProviderExit(svc);
    windowsPartialStart(svc);
    windowsCancelledStart(svc);
    windowsLateAck(svc);
#else
    destroyedInFailurePath(svc, "E1 routing setup failed", [](FakeProcess *tun) { tun->writeErr(kStackLine); }, true);
    destroyedInFailurePath(
            svc, "E2 retry could not create tun2socks",
            [](FakeProcess *tun) {
                tun->out = "open /dev/utun22: resource busy";
                tun->exit(1, QProcess::NormalExit);
            },
            false, true);
    destroyedInFailurePath(svc, "E3 tun2socks exited", [](FakeProcess *tun) { tun->exit(1, QProcess::NormalExit); });
    failureAlive(svc);
    destructorQuiet(svc);
    serviceGone(svc);
    ruSplitRoutes(svc);
#endif

    if (g_failed) {
        std::fprintf(stderr, "xray_protocol_end_check: %d of %d checks FAILED\n", g_failed, g_checks);
        return 1;
    }
    std::printf("xray_protocol_end_check: all %d checks passed\n", g_checks);
    return 0;
}

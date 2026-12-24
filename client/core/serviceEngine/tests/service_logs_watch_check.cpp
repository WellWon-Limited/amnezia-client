// AVPN (25.12.2026, build_service_logs_watch.sh): the service starts with its log closed; the app tells it "log on / off"
// each time its IPC connection becomes valid. The real IpcClient and the production registration (svc_logs.inc, cut out of
// AvpnEngineQml's constructor) against a real QtRO host. The app's other request at start-up (CoreController::initLogging
// through Logger::setServiceLogsEnabled) is played apart: the watcher's own sends are the "svc_logs sent" journal lines,
// the service's calls are all of them.
#include "ipcClient.h"
#include "rep_ipc_interface_source.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QRemoteObjectHost>
#include <QTimer>
#include <cstdio>
#include <memory>

static int g_failed = 0, g_total = 0;
#define CHECK(expr)                                                                                                    \
    do {                                                                                                               \
        ++g_total;                                                                                                     \
        if (!(expr)) {                                                                                                 \
            ++g_failed;                                                                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #expr);                                          \
        }                                                                                                              \
    } while (0)

static void wait(int ms)
{
    QEventLoop l;
    QTimer::singleShot(ms, &l, &QEventLoop::quit);
    l.exec();
}
template <typename F>
static bool waitFor(F done, int ms = 10000)
{
    QElapsedTimer t;
    t.start();
    while (!done() && t.elapsed() < ms)
        wait(20);
    return done();
}

class Service : public IpcInterfaceSource
{
public:
    QList<bool> logs; // every setLogsEnabled of this service's life
    void setLogsEnabled(bool on) override { logs << on; }
    int createPrivilegedProcess() override { return -1; }
    int routeAddList(const QString &, const QStringList &) override { return 0; }
    bool clearSavedRoutes() override { return true; }
    bool routeDeleteList(const QString &, const QStringList &) override { return true; }
    bool flushDns() override { return true; }
    void resetIpStack() override { }
    bool checkAndInstallDriver() override { return true; }
    QStringList getTapList() override { return {}; }
    void cleanUp() override { }
    void clearLogs() override { }
    bool createTun(const QString &, const QString &) override { return true; }
    bool deleteTun(const QString &) override { return true; }
    bool StartRoutingIpv6() override { return true; }
    bool StopRoutingIpv6() override { return true; }
    bool disableKillSwitch() override { return true; }
    bool disableAllTraffic() override { return true; }
    bool refreshKillSwitch(bool) override { return true; }
    bool setKillSwitchHold(int, const QStringList &) override { return true; }
    bool addKillSwitchAllowedRange(const QStringList) override { return true; }
    bool resetKillSwitchAllowedRange(const QStringList) override { return true; }
    bool enablePeerTraffic(const QJsonObject &) override { return true; }
    bool enableKillSwitch(const QJsonObject &, int) override { return true; }
    bool updateResolvers(const QString &, const QList<QHostAddress> &) override { return true; }
    bool restoreResolvers() override { return true; }
    bool xrayStart(const QString &) override { return true; }
    bool xrayStop() override { return true; }
    QJsonObject xrayRuntimeStatus(const QString &) override { return {}; }
    bool startNetworkCheck(const QString &, const QString &) override { return true; }
    bool stopNetworkCheck() override { return true; }
};
struct Running { // one life of the service process
    Service service;
    QRemoteObjectHost host;
    Running() : host(QUrl(QStringLiteral("local:") + qEnvironmentVariable("AVPN_TEST_SOCKET"))) { host.enableRemoting(&service); }
};

namespace avpn {
struct TribeJournal {
    static inline bool on = false;
    static bool active() { return on; }
};
} // namespace avpn

struct Facade : QObject {
    struct Store {
        bool save = false;
        bool isSaveLogs() const { return save; }
    } store;
    Store *m_store = &store;
    QStringList journal;
    void reliabilityEvent(const QString &l) { journal << l; }
    void constructed()
    {
#include "svc_logs.inc"
    }
    int sent(bool on) const { return int(journal.count(QStringLiteral("svc_logs sent on=%1").arg(int(on)))); }
    int sent() const { return sent(true) + sent(false); }
};
// CoreController::initLogging -> Logger::setServiceLogsEnabled: the request of before, once per app start.
static void initLogging(const Facade &f)
{
    const bool on = f.store.save || avpn::TribeJournal::active();
    IpcClient::withInterface([on](QSharedPointer<IpcInterfaceReplica> iface) { iface->setLogsEnabled(on); });
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    auto facade = std::make_unique<Facade>();
    Facade &f = *facade;
    avpn::TribeJournal::on = true;

    { // the app is up before the service: nothing is sent, nothing waits; then once, with the journal on
        QElapsedTimer t;
        t.start();
        f.constructed();
        wait(300);
        CHECK(t.elapsed() < 900 && f.journal.isEmpty() && !IpcClient::interfaceValid());
        Running r;
        CHECK(waitFor([&] { return IpcClient::interfaceValid(); }));
        CHECK(waitFor([&] { return r.service.logs.size() >= 1; }, 2000));
        wait(300);
        CHECK(f.sent(true) == 1 && f.sent() == 1 && r.service.logs == QList<bool>{ true });
    }
    CHECK(waitFor([] { return !IpcClient::interfaceValid(); }));
    { // the service is replaced under the running app: a new process, its log closed - told once, nobody else tells it
        f.journal.clear();
        Running r;
        CHECK(waitFor([&] { return IpcClient::interfaceValid(); }));
        CHECK(waitFor([&] { return r.service.logs.size() >= 1; }, 2000));
        wait(300);
        CHECK(f.sent(true) == 1 && f.sent() == 1 && r.service.logs == QList<bool>{ true });

        // an app that starts beside a valid service: its start-up request, then the watcher's own - the same value, the
        // state of the service is right after both, and no further one comes
        Facade second;
        const int before = int(r.service.logs.size());
        initLogging(second);
        second.constructed();
        CHECK(waitFor([&] { return r.service.logs.size() >= before + 2; }, 2000));
        wait(300);
        CHECK(second.sent(true) == 1 && second.sent() == 1);
        CHECK(int(r.service.logs.size()) == before + 2 && r.service.logs.count(true) == before + 2);
    }
    // The value is read at each connection: the journal, the saved setting, or neither; a facade without a store.
    struct Case {
        bool journal, save, store, expect;
    };
    for (const Case &c : { Case{ false, false, true, false }, Case{ false, true, true, true }, Case{ true, false, false, true },
                           Case{ false, true, false, false } }) {
        CHECK(waitFor([] { return !IpcClient::interfaceValid(); }));
        avpn::TribeJournal::on = c.journal;
        f.store.save = c.save;
        f.m_store = c.store ? &f.store : nullptr;
        f.journal.clear();
        Running r;
        CHECK(waitFor([&] { return r.service.logs.size() >= 1; }));
        wait(200);
        CHECK(f.sent(c.expect) == 1 && f.sent() == 1 && r.service.logs == QList<bool>{ c.expect });
    }
    CHECK(waitFor([] { return !IpcClient::interfaceValid(); }));
    { // the facade is gone: its watch with it
        facade.reset();
        Running r;
        CHECK(waitFor([&] { return IpcClient::interfaceValid(); }));
        wait(300);
        CHECK(r.service.logs.isEmpty());
    }
    if (g_failed) {
        fprintf(stderr, "service_logs_watch_check: %d/%d FAILED\n", g_failed, g_total);
        return 1;
    }
    printf("service_logs_watch_check: OK (%d checks)\n", g_total);
    return 0;
}

// AVPN - the service step of the facade on the macOS desktop app (CONNECT-INVARIANTS §25, §32; owner's Mac 24.12.2026:
// an automatic restart after a night's sleep asked for the administrator password to update the service, three dialogs
// opened inside each other, two installs ran, 90 s without internet). Scenarios of facade_engine_check.cpp, which
// includes this file after wake_facade_sim.h. The production code (service_macos.inc: AvpnEngineQml.cpp as the macOS app
// compiles it, cut out by build_facade_engine.sh) runs against the real ServiceEngine on MacWake's clock and event loop.
// Simulated: the service's facts, the dialog, the installer, the worker's thread, the start past the service step.
//
// Three counters: D = dialogs opened (and how deep inside each other), A = administrator password requests, I = installer
// runs that finished. AVPN_FACADE_SRC runs the same scenarios on another tree (build_facade_engine.sh).
#pragma once

#include <QRegularExpression>

struct ServiceFacts {
    bool installed = true, running = true, outdated = false;
    bool pending = false;  // the installer's "pending" marker
    bool starting = false; // ... while launchd is still starting the service
    bool incompatible = false;
    static ServiceFacts older() { return { true, true, true }; }
    static ServiceFacts current() { return {}; }
    static ServiceFacts stopped() { return { true, false, false }; }
};
struct ServiceWorld {
    virtual ~ServiceWorld() = default;
    ServiceFacts svc;
    virtual bool dialog(bool required, bool repair) = 0;
    virtual bool runInstaller() = 0;
};
static ServiceWorld *g_service = nullptr;

namespace avpn {
bool macServiceInstalled() { return g_service->svc.installed; }
bool macServiceRunning() { return g_service->svc.running; }
bool macServiceOutdated() { return g_service->svc.outdated; }
bool macServiceRepairDue() { return g_service->svc.pending; }
bool macServiceSettled() { return macServiceRunning() && !macServiceRepairDue(); }
MacServicePendingState macServicePendingNow()
{
    MacServicePendingState s;
    s.repairDue = g_service->svc.pending;
    s.starting = s.repairDue && g_service->svc.starting;
    s.phase = s.starting ? MacServiceStartPhase::Starting : MacServiceStartPhase::NotRunning;
    return s;
}
bool macInstallServiceConfirm(QString *errOut, bool required, bool repair)
{
    const bool ok = g_service->dialog(required, repair);
    if (!ok && errOut)
        *errOut = QStringLiteral("declined");
    return ok;
}
bool macInstallServiceRun(QString *) { return g_service->runInstaller(); }
} // namespace avpn

struct MacService : MacWake, ServiceWorld {
    // --- the names the production code uses -----------------------------------------------------------------------
    struct IpcClient {
        static bool interfaceIncompatible() { return g_service->svc.incompatible; }
    };
    static inline MacService *self = nullptr;
    static inline qint64 sleptMs = 0; // the worker's own time inside its body
    struct QElapsedTimer {
        void start() { sleptMs = 0; }
        qint64 elapsed() const { return sleptMs; }
    };
    // The worker's thread: its body runs when its time is over (the installer 3 s, the wait for launchd 5 s).
    struct QThread : ::QObject {
        std::function<void()> body;
        void finished() { }
        static void msleep(unsigned long ms) { sleptMs += qint64(ms); }
        template <typename F>
        static QThread *create(F f)
        {
            auto *t = new QThread;
            t->body = f;
            return t;
        }
        void start()
        {
            ++self->workers;
            self->workersAtOnce = qMax(self->workersAtOnce, ++self->workersNow);
            QTimer::singleShot(5000, self, [this] {
                body();
                if (const auto then = std::exchange(self->afterLastPoll, nullptr))
                    then();
                --self->workersNow;
                delete this;
            });
        }
    };
    void connect(QThread *, void (QThread::*)(), QThread *, void (::QObject::*)()) { }
    struct QMetaObject {
        template <typename F>
        static void invokeMethod(MacService *s, F f, Qt::ConnectionType) { QTimer::singleShot(0, s, f); }
        template <typename Hold, typename List>
        static void invokeMethod(VpnConnection *, const char *, Qt::ConnectionType, const Hold &hold, const List &)
        {
            self->note(QStringLiteral("lease"), QString::number(int(*static_cast<const bool *>(hold.data))));
        }
    };

    // --- the facade's members -------------------------------------------------------------------------------------
    struct {
        bool scanner = true;
    } m_scanSwitches;
    bool m_svcInstalling = false, m_svcInstallInFlight = false, m_svcUpgradeDeclined = false, m_scanSvcBusy = false;
    bool m_svcInstallCuredIncompatible = false, m_svcIncompatibleLogged = false, m_exiting = false;
    bool m_startPrepared = false, m_subEnforcedStop = false, m_graceStopInFlight = false;
    quint64 m_svcTapGen = 0;
    MacServiceRepairLatch m_svcRepairLatch;
    QString m_svcInstallRow;
    DaemonAdoptHint m_daemonAdoptHint;
    QList<QHostAddress> m_apiHostIps;

    void cancelStartPreparation() override { m_startPrepared = false; }
    void logServiceDiag(const char *) { }
    void restartForServiceUpdate() { ++appRestarts; }
    void identifyAdoptedSession() { }
    void hookDaemonWakeSignals() { }
    void scannerEnsureServiceRunningChanged() { }
    void scanServiceDone(const QString &result, const QString &) { scanResults << result; }

#include "service_macos.inc"

    // --- the simulation ---------------------------------------------------------------------------------------------
    struct Dialog {
        bool required, repair;
        int depth;
    };
    QList<Dialog> dialogs;
    int depth = 0, passwords = 0, installs = 0, workers = 0, workersNow = 0, workersAtOnce = 0, appRestarts = 0;
    int preparations = 0;
    int startsOnDialogStack = 0; // attempts that began in the call a dialog was opened from, not from a queued reconcile()
    quint64 dialogTurn = ~quint64(0);
    QStringList scanResults;
    std::function<void()> afterLastPoll; // happens after the first worker's last look, before its end reaches the facade
    std::function<void()> underDialog; // happens while the first dialog is open (a dialog pumps events)
    QList<bool> answers;               // one per dialog in the order they close; the last one stays
    QStringList record;                // "<ms since recordFrom> lease|want|attempt <value>"
    qint64 recordFrom = 0;
    QList<int> origins; // attempt_start origin=

    explicit MacService(const ServiceFacts &facts) : MacWake(/*retryOn=*/true, /*live=*/false)
    {
        svc = facts;
        g_service = self = this;
        m_lastTunnelState = Vpn::Disconnected;
        answers = { true };
        recordFrom = clock;
        leaseTick();
    }
    void leaseTick() // the constructor's m_killSwitchHoldTimer
    {
        syncKillSwitchHold();
        note(QStringLiteral("want"), QString::number(int(m_wantConnected)));
        QTimer::singleShot(2000, this, [this] { leaseTick(); });
    }
    void note(const QString &what, const QString &value)
    {
        record << QString::number(clock - recordFrom) + QLatin1Char(' ') + what + QLatin1Char(' ') + value;
    }
    bool dialog(bool required, bool repair) override
    {
        dialogs << Dialog{ required, repair, ++depth };
        if (D() > 20) { // asks again after every answer: a failure, not a hang that eats memory
            fprintf(stderr, "FAIL: the dialog opens for ever\n");
            fflush(nullptr);
            std::_Exit(3);
        }
        const auto events = std::exchange(underDialog, nullptr);
        if (events)
            events();
        --depth;
        dialogTurn = turn;
        return answers.size() > 1 ? answers.takeFirst() : answers.first();
    }
    bool runInstaller() override
    {
        ++passwords;
        ++installs;
        svc = ServiceFacts::current();
        if (m_lastTunnelState == Vpn::Connected) { // the installer restarts the service under the tunnel
            m_componentLost = true;
            native(Vpn::Disconnected);
        }
        return true;
    }
    void lossEffects(LossClass loss, const QString &) override { lossCase(loss); }
    void nativeConnected(bool ourStopPendingBefore) override
    {
        connectedCase(ourStopPendingBefore);
        QTimer::singleShot(200, this, [this] { // the data check of the session passes
            if (m_engine.isVerifying() && m_engine.verifySucceeded(80))
                syncAttempt();
            m_busy = m_engine.attemptRunning();
        });
    }
    // guardedStart: beginStartPreparation with a pool (it ends in a queued reconcile), the service step, the attempt.
    void guardedStart() override
    {
        if (m_exiting)
            return;
        if (!m_startPrepared) {
            ++preparations;
            QTimer::singleShot(0, this, [this] {
                m_startPrepared = m_wantConnected;
                reconcile();
            });
            return;
        }
        m_adoptedNoProto = false;
        if (!serviceStep())
            return;
        if (turn == dialogTurn)
            ++startsOnDialogStack;
        m_startPrepared = false;
        attemptBegins();
        scanNotifyNetwork(); // the start observes the network it begins on
        origins << int(m_attemptOrigin);
        note(QStringLiteral("attempt"), QString::number(facadeStarts + 1));
        MacWake::guardedStart();
    }

    int D() const { return int(dialogs.size()); }
    int maxDepth() const
    {
        int d = 0;
        for (const Dialog &x : dialogs)
            d = qMax(d, x.depth);
        return d;
    }
    bool counts(int d, int a, int i) const
    {
        const bool ok = D() == d && maxDepth() == qMin(d, 1) && depth == 0 && passwords == a && installs == i && workersAtOnce <= 1
            && startsOnDialogStack == 0;
        if (!ok)
            fprintf(stderr, "  D=%d depth=%d A=%d I=%d workers_at_once=%d starts_on_dialog_stack=%d (expected D=%d depth<=1 A=%d I=%d)\n", D(),
                    maxDepth(), passwords, installs, workersAtOnce, startsOnDialogStack, d, a, i);
        return ok;
    }
    bool stepFree() const { return !m_svcInstallInFlight && !m_svcInstalling && !m_scanSvcBusy; }
    // A tunnel this process did not start is found alive (the app updated itself over it; or a late native Connected).
    void adoptLive()
    {
        m_adoptedNoProto = true;
        native(Vpn::Connected);
        pass(500);
        CHECK(live() && facadeStarts == 0);
    }
    // A Connect of the person, served: connected over the current service.
    void served()
    {
        start();
        pass(2000);
        CHECK(live() && facadeStarts == 1 && D() == 0);
        facadeStarts = 0;
        journal.clear();
    }
    void serviceLost() // the service is gone and is back at once (launchd), the tunnel with it
    {
        m_componentLost = true;
        native(Vpn::Disconnected);
    }
    // A pick of another server over the live tunnel: pinAndReconnectImpl with the user origin, up to its reconcile().
    void pick(const QString &node)
    {
        noteIntentChange();
        pickOrigin(StartOrigin::User);
        m_engine.setUserChoice(path::UserChoice::exactPath(node));
        m_wantConnected = true;
        m_needsRestart = true;
        m_restartOrigin = QStringLiteral("pin");
        syncIntent();
        reconcile();
    }
    void sleepAndWake(qint64 ms)
    {
        noteSleepSignal(SleepSignal::WillSleep);
        clock += ms;
        noteSleepSignal(SleepSignal::DidWake);
    }
};

static void scenario(const char *name, const char *what, const std::function<void()> &run)
{
    const int before = g_failed;
    run();
    printf("SVC %-5s %s  %s\n", name, g_failed == before ? "pass" : "FAIL", what);
    fflush(stdout);
}

static void serviceScenarios()
{
    using Vpn = MacService::Vpn;
    using Facts = ServiceFacts;

    // ---- N1: one dialog, one worker, nothing continues on facts from before the dialog ------------------------------
    const auto storm = [](MacService &f) { // the night of 24.12: every automatic entry while the dialog is open
        f.setUplink(false);
        f.pass(1000);
        f.m_wakeRestartPending = true;
        f.setUplink(true);
        f.wakeKick();
        f.pass(2000);
        f.start(); // the orb reads "Connect" while the dialog is open
        f.pass(2000);
    };
    scenario("T1", "events and a second tap under the dialog, accept", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { storm(f); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 1, 1));
        CHECK(f.live() && f.facadeStarts == 1 && f.stepFree() && !f.svc.outdated);
    });
    scenario("T2", "the same, decline", [&] {
        MacService f(Facts::older());
        f.answers = { false };
        f.underDialog = [&] { storm(f); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0));
        CHECK(f.live() && f.facadeStarts == 1 && f.stepFree() && f.svc.outdated && f.m_svcUpgradeDeclined);
    });
    for (const bool accept : { false, true })
        scenario(accept ? "T3b" : "T3a", accept ? "Stop under the dialog, accept" : "Stop under the dialog, decline", [&] {
            MacService f(Facts::older());
            f.answers = { accept };
            f.underDialog = [&] { f.stop(); };
            f.start();
            f.pass(20000);
            CHECK(f.counts(1, 0, 0));
            CHECK(f.facadeStarts == 0 && f.m_tunnel.ups.isEmpty() && !f.m_wantConnected && f.stepFree() && !f.m_busy);
        });
    scenario("T4", "a live tunnel is adopted under the dialog, accept", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.native(Vpn::Connected); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0));
        CHECK(f.live() && f.facadeStarts == 0 && f.m_tunnel.ups.isEmpty() && f.m_tunnel.downs == 0 && f.stepFree());
    });
    scenario("T4b", "... under the repair dialog of an unfinished install", [&] {
        MacService f({ true, true, true, /*pending=*/true });
        f.underDialog = [&] { f.native(Vpn::Connected); f.pass(1000); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.dialogs.first().repair);
        CHECK(f.live() && f.facadeStarts == 0 && f.m_tunnel.downs == 0 && f.stepFree());
    });
    scenario("T4c", "... under the Scanner's update dialog", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.native(Vpn::Connected); f.pass(1000); };
        f.scannerEnsureService();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.scanResults == QStringList{ QStringLiteral("vpn_on") });
        CHECK(f.live() && f.facadeStarts == 0 && f.m_tunnel.downs == 0 && f.stepFree());
    });
    scenario("T5b", "sleep under the dialog of a missing service, accept: nothing until the wake, then it asks again", [&] {
        MacService f({ false, false, true });
        f.underDialog = [&] { f.noteSleepSignal(SleepSignal::WillSleep); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.facadeStarts == 0);
        f.noteSleepSignal(SleepSignal::DidWake);
        f.pass(20000);
        CHECK(f.counts(2, 1, 1) && f.live() && f.facadeStarts == 1);
    });
    scenario("T5", "sleep under the dialog, accept before the awake edge", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.noteSleepSignal(SleepSignal::WillSleep); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.facadeStarts == 0);
        f.noteSleepSignal(SleepSignal::DidWake);
        f.pass(5000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1);
    });
    for (const bool accept : { false, true })
        scenario(accept ? "T6b" : "T6a", accept ? "Connect under the Scanner's dialog, accept" : "Connect under the Scanner's dialog, decline", [&] {
            MacService f(Facts::older());
            f.answers = { accept };
            f.underDialog = [&] { f.start(); f.pass(2000); };
            f.scannerEnsureService();
            f.pass(20000);
            CHECK(f.counts(1, int(accept), int(accept)));
            CHECK(f.scanResults == QStringList{ accept ? QStringLiteral("ok") : QStringLiteral("declined") });
            CHECK(f.live() && f.facadeStarts == 1 && f.stepFree() && f.svc.outdated == !accept);
        });
    scenario("T7", "the Scanner's button under the dialog of Connect", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.scannerEnsureService(); f.pass(1000); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 1, 1) && f.scanResults == QStringList{ QStringLiteral("busy") });
        CHECK(f.live() && f.facadeStarts == 1);
    });
    scenario("T8a", "guard: a stopped service, the wait fails, the repair is accepted - its worker is not refused", [&] {
        MacService f(Facts::stopped());
        f.start();
        f.pass(30000);
        CHECK(f.counts(1, 1, 1) && f.dialogs.first().repair && f.workers == 2);
        CHECK(f.live() && f.facadeStarts == 1 && f.stepFree());
    });
    scenario("T8b", "... Stop under the repair dialog, accept", [&] {
        MacService f(Facts::stopped());
        f.underDialog = [&] { f.stop(); };
        f.start();
        f.pass(30000);
        CHECK(f.counts(1, 0, 0) && f.workers == 1);
        CHECK(f.facadeStarts == 0 && !f.m_wantConnected && f.stepFree() && !f.m_busy);
    });
    scenario("T8c", "guard: ... the repair is declined: off, no attempt, no loop", [&] {
        MacService f(Facts::stopped());
        f.answers = { false };
        f.start();
        f.pass(30000);
        CHECK(f.counts(1, 0, 0) && f.workers == 1);
        CHECK(f.facadeStarts == 0 && !f.m_wantConnected && f.stepFree() && !f.m_busy);
        CHECK(f.count("intent_off why=svc_repair_declined") == 1);
    });
    scenario("T9", "a worker is started while another runs", [&] {
        MacService f(Facts::older());
        int done = 0;
        f.startSvcWorker(true, [&](bool, const QString &) { ++done; });
        f.startSvcWorker(true, [&](bool, const QString &) { ++done; });
        f.pass(20000);
        CHECK(f.workers == 1 && f.workersAtOnce == 1 && f.installs == 1 && done == 1 && !f.m_svcInstalling);
    });

    // ---- N2: only a Connect made with the VPN off offers the update of an older, running, compatible service --------
    const qint64 night = 8LL * 3600 * 1000;
    scenario("T10", "the field defect: adopted session, older service, dead after the night; then Stop and Connect", [&] {
        MacService f(Facts::older());
        f.adoptLive();
        f.sleepAndWake(night);
        f.pass(20000);
        CHECK(f.counts(0, 0, 0) && !f.m_svcUpgradeDeclined);
        CHECK(f.live() && f.facadeStarts == 1 && f.count("intent_off") == 0);
        f.stop();
        f.pass(2000);
        f.answers = { false };
        f.start();
        f.pass(5000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 2 && f.m_svcUpgradeDeclined);
    });
    // Every automatic start, from an adopted session and from a served Connect whose service reads older by now.
    const std::vector<std::pair<const char *, std::function<void(MacService &)>>> automatic = {
        { "wake restart", [&](MacService &f) {
             f.m_engine.setUserChoice(path::UserChoice::exactPath(QStringLiteral("9"))); // the facade's own restart
             f.sleepAndWake(night);
             f.pass(20000);
         } },
        { "wake retry", [](MacService &f) {
             f.native(Vpn::Disconnected);
             f.pass(1000);
             CHECK(!f.m_wantConnected && f.facadeStarts == 0);
             f.m_wakeRestartPending = true;
             f.wakeKick();
             f.pass(5000);
         } },
        { "uplink return", [](MacService &f) {
             f.setUplink(false);
             f.native(Vpn::Disconnected);
             f.pass(5000);
             CHECK(f.m_wantConnected && f.facadeStarts == 0);
             f.setUplink(true);
             f.pass(5000);
         } },
        { "failover retry", [](MacService &f) {
             f.serversAnswer = false;
             CHECK(f.m_engine.wakeSessionLost(QStringLiteral("other")));
             f.syncAttempt();
             for (int i = 0; i < 600 && f.m_engine.attemptRunning(); ++i)
                 f.pass(100);
             CHECK(f.m_engine.failoverRetryWaiting() && f.facadeStarts == 0);
             f.serversAnswer = true;
             f.pass(35000);
         } },
        { "service lost", [](MacService &f) { f.serviceLost(); f.pass(5000); } },
        { "bypass change", [](MacService &f) { f.reapplyBypass(); f.pass(5000); } },
        { "server change", [](MacService &f) { f.pick(QStringLiteral("10")); f.pass(5000); } },
    };
    for (const bool adopted : { true, false })
        for (const auto &start : automatic)
            scenario("T11", qPrintable(QStringLiteral("%1, %2").arg(adopted ? QStringLiteral("adopted") : QStringLiteral("served"),
                                                                    QLatin1String(start.first))), [&] {
                MacService f(adopted ? Facts::older() : Facts::current());
                if (adopted)
                    f.adoptLive();
                else
                    f.served();
                f.svc = Facts::older();
                f.answers = { false };
                start.second(f);
                CHECK(f.counts(0, 0, 0) && !f.m_svcUpgradeDeclined);
                CHECK(f.live() && f.facadeStarts == 1 && f.stepFree());
            });
    scenario("T11b", "a change asked for inside the person's own attempt restarts it later, the service reads older by now", [&] {
        MacService f(Facts::current());
        f.answers = { false };
        f.start();
        f.pass(200);
        CHECK(f.facadeStarts == 1 && f.m_engine.attemptRunning() && !f.live());
        f.svc = Facts::older();
        f.reapplyBypass();
        f.pass(5000);
        CHECK(f.counts(0, 0, 0) && f.live() && f.facadeStarts == 2);
        CHECK(f.origins == (QList<int>{ 0, 4 })); // the journal's attempt_start origin=: the person's, then automatic
    });
    // A tap that was not served before something else took over: the start that follows is not the person's.
    scenario("T12a", "tap, a live tunnel is adopted before the service step, then lost", [&] {
        MacService f(Facts::older());
        f.answers = { false };
        f.start();
        f.native(Vpn::Connected);
        f.pass(500); // its data check; a loss inside the check is the engine's own transition, not a facade start
        CHECK(f.live() && f.D() == 0 && f.facadeStarts == 0);
        f.serviceLost();
        f.pass(5000);
        CHECK(f.counts(0, 0, 0) && f.live() && f.facadeStarts == 1);
    });
    scenario("T12b", "tap, Stop, then a pending wake retry", [&] {
        MacService f(Facts::older());
        f.answers = { false };
        f.start();
        f.stop();
        f.pass(1000);
        CHECK(f.facadeStarts == 0);
        f.m_wakeRestartPending = true;
        f.wakeKick();
        f.pass(5000);
        CHECK(f.counts(0, 0, 0) && f.live() && f.facadeStarts == 1);
    });
    scenario("T12c", "tap, sleep and wake", [&] {
        MacService f(Facts::older());
        f.answers = { false };
        f.start();
        f.sleepAndWake(night);
        f.pass(5000);
        CHECK(f.counts(0, 0, 0) && f.live() && f.facadeStarts == 1);
    });
    scenario("T12g", "a start over a tunnel that is up, the service lost later", [&] {
        MacService f(Facts::older());
        f.answers = { false };
        f.adoptLive();
        f.start();
        f.pass(1000);
        f.serviceLost();
        f.pass(5000);
        CHECK(f.counts(0, 0, 0) && f.live() && f.facadeStarts == 1);
    });
    // Review F3: the wait for the network ends on three routes - parked and resumed by the uplink's event; the event
    // before the queued reconcile saw the wait; the uplink back before that reconcile, its event still to come.
    for (const int route : { 0, 1, 2 }) {
        const char *names[] = { "T12d", "T12e", "T12f" };
        const char *what[] = { "tap, the network lost, parked, the uplink returns", "... loss and return back to back",
                               "... the uplink is back before its event" };
        scenario(names[route], what[route], [&] {
            MacService f(Facts::older());
            f.answers = { false };
            f.adoptLive();
            f.native(Vpn::Reconnecting); // not "connected" for the tap, not a terminal state for reconcile()
            f.start();
            f.setUplink(false);
            f.native(Vpn::Disconnected);
            CHECK(f.m_waitUplink && f.m_wantConnected);
            if (route == 0) {
                f.pass(3000);
                CHECK(f.count("start_wait_uplink") >= 1 && f.facadeStarts == 0);
            }
            if (route == 2)
                f.uplink = true;
            else
                f.setUplink(true);
            f.pass(5000);
            CHECK(f.counts(0, 0, 0) && f.live() && f.facadeStarts == 1);
        });
    }
    scenario("T13", "guard: Connect from off, decline, Stop, Connect: asked once in total", [&] {
        MacService f(Facts::older());
        f.answers = { false };
        for (int i = 1; i <= 2; ++i) {
            f.start();
            f.pass(5000);
            CHECK(f.live() && f.facadeStarts == i);
            f.stop();
            f.pass(2000);
        }
        CHECK(f.counts(1, 0, 0));
    });
    scenario("T13b", "guard: the person's own Connect is still offered the update after automatic starts", [&] {
        MacService f(Facts::current());
        f.served();
        f.reapplyBypass();
        f.pass(5000);
        f.stop();
        f.pass(2000);
        f.svc = Facts::older();
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 1, 1) && f.live() && !f.svc.outdated);
    });
    const std::vector<std::pair<const char *, Facts>> unusable = {
        { "incompatible", { true, true, true, false, false, true } },
        { "missing", { false, false, true } },
        { "pending", { true, true, true, true } },
        { "stopped", Facts::stopped() },
    };
    for (const auto &s : unusable)
        scenario("T14", qPrintable(QStringLiteral("guard: automatic start, the service is %1: asks as before").arg(QLatin1String(s.first))), [&] {
            MacService f(Facts::current());
            f.served();
            f.answers = { false };
            f.svc = s.second;
            f.serviceLost();
            f.pass(30000);
            CHECK(f.counts(1, 0, 0) && f.facadeStarts == 0 && !f.m_wantConnected && f.stepFree());
        });
    scenario("T15", "the field defect with nobody at the Mac: the attempt begins, intent and lease as over a current service", [&] {
        QStringList records[2];
        for (const bool older : { false, true }) {
            MacService f(older ? Facts::older() : Facts::current());
            f.adoptLive();
            f.underDialog = [&] { f.pass(90000); }; // nobody answers for 90 s
            f.answers = { false };
            f.sleepAndWake(night);
            f.recordFrom = f.clock;
            f.record.clear();
            int startsInTime = -1, dialogsInTime = -1;
            MacService::QTimer::singleShot(60000, &f, [&] { // the fixed interval: a minute from the wake, whatever is open
                startsInTime = f.facadeStarts;
                dialogsInTime = f.D();
                records[int(older)] = f.record;
            });
            f.pass(61000);
            CHECK(startsInTime == 1 && dialogsInTime == 0);
        }
        CHECK(records[0].filter(QStringLiteral("lease 1")).size() >= 25);
        CHECK(records[0].filter(QStringLiteral("attempt 1")).size() == 1);
        // The intent and the lease alone are equal on the tree of before the fix too (the lease is renewed under the
        // dialog); what fails there is the attempt: it does not begin until somebody answers.
        const QRegularExpression held(QStringLiteral(" (lease|want) "));
        CHECK(records[0].filter(held) == records[1].filter(held));
        CHECK(records[0] == records[1]);
    });

    // ---- Review of the plan, F1: the service is read again after the answer -----------------------------------------
    for (const bool accept : { true, false }) {
        const char *how = accept ? "accept" : "decline";
        scenario(accept ? "F1a" : "F1b", qPrintable(QStringLiteral("the service recovers under the repair dialog of Connect, %1").arg(QLatin1String(how))), [&] {
            MacService f(Facts::stopped());
            f.answers = { accept };
            f.underDialog = [&] { f.svc = Facts::current(); f.pass(1000); };
            f.start();
            f.pass(30000);
            CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && f.stepFree());
        });
        scenario(accept ? "F1c" : "F1d", qPrintable(QStringLiteral("a pending install is healed under the first dialog of Connect, %1").arg(QLatin1String(how))), [&] {
            MacService f({ true, true, true, /*pending=*/true });
            f.answers = { accept };
            f.underDialog = [&] { f.svc = Facts::current(); f.pass(1000); };
            f.start();
            f.pass(30000);
            CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && f.stepFree());
        });
    }
    scenario("F1e", "the update is not needed any more at the answer, accept", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.svc = Facts::current(); f.pass(1000); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1);
    });
    scenario("F1f", "the older service became incompatible under the dialog: the required dialog follows, not inside", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.svc.incompatible = true; };
        f.start();
        f.pass(20000);
        CHECK(f.counts(2, 1, 1) && !f.dialogs.first().required && f.dialogs.last().required && f.appRestarts == 1);
    });
    scenario("F1h", "an automatic start asks over a stopped older service, which comes up under the dialog, accept", [&] {
        MacService f(Facts::current());
        f.served();
        f.svc = { true, false, true };
        f.underDialog = [&] { f.svc.running = true; f.pass(1000); };
        f.serviceLost();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && f.svc.outdated);
    });
    scenario("F1g", "the Scanner's update is not needed any more at the answer, accept", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.svc = Facts::current(); f.start(); f.pass(1000); };
        f.scannerEnsureService();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.scanResults == QStringList{ QStringLiteral("ok") });
        CHECK(f.live() && f.facadeStarts == 1 && f.stepFree());
    });

    // ---- Review of the plan, F2: the answer to the update of a start that is over installs nothing -------------------
    scenario("F2a", "adopted, then the service lost under the update dialog, accept", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] {
            f.native(Vpn::Connected);
            f.pass(1000);
            f.serviceLost();
            f.pass(1000);
        };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && f.svc.outdated && f.stepFree());
        CHECK(!f.m_svcUpgradeDeclined);
    });
    scenario("F2b", "a whole sleep and wake under the update dialog, accept", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.sleepAndWake(night); f.pass(3000); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && f.svc.outdated && f.stepFree());
    });
    scenario("F2d", "... and the lost service stays stopped: the old answer installs nothing, the automatic start asks itself", [&] {
        MacService f(Facts::older());
        f.answers = { true, false };
        f.underDialog = [&] {
            f.native(Vpn::Connected);
            f.pass(1000);
            f.svc.running = false;
            f.serviceLost();
            f.pass(1000);
        };
        f.start();
        f.pass(20000);
        CHECK(f.counts(2, 0, 0) && f.facadeStarts == 0 && !f.m_wantConnected && f.stepFree());
    });
    scenario("F2c", "... and the person taps Connect again before the answer: one dialog, it installs", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.sleepAndWake(night); f.pass(3000); f.start(); f.pass(1000); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 1, 1) && f.live() && f.facadeStarts == 1);
    });

    // ---- Review of the plan, F4: the repair of the Scanner's button after a failed wait ------------------------------
    struct ScanCase {
        const char *name, *what;
        bool accept, connectWaits;
        std::function<void(MacService &)> under;
        int installs;
        const char *result;
        bool live;
    };
    const auto recovers = [](MacService &f) { f.svc = Facts::current(); f.pass(1000); };
    const auto adopted = [](MacService &f) { f.svc = Facts::current(); f.native(Vpn::Connected); f.pass(1000); };
    const auto adoptedStale = [](MacService &f) { f.native(Vpn::Connected); f.pass(1000); }; // the process check lags
    const std::vector<ScanCase> scan = {
        { "F4a", "guard: accept", true, false, nullptr, 1, "ok", false },
        { "F4b", "guard: accept, a Connect waits", true, true, nullptr, 1, "ok", true },
        { "F4c", "guard: decline", false, false, nullptr, 0, "declined", false },
        { "F4d", "guard: decline, a Connect waits: it ends", false, true, nullptr, 0, "declined", false },
        { "F4e", "the service recovers under the dialog, accept, a Connect waits", true, true, recovers, 0, "ok", true },
        { "F4f", "the service recovers under the dialog, decline, a Connect waits", false, true, recovers, 0, "ok", true },
        { "F4g", "a tunnel is adopted under the dialog, accept", true, false, adopted, 0, "ok", true },
        { "F4h", "a tunnel is adopted under the dialog, decline", false, false, adopted, 0, "ok", true },
        { "F4i", "... and the service still reads stopped, accept", true, false, adoptedStale, 0, "vpn_on", true },
        { "F4j", "... and the service still reads stopped, decline", false, false, adoptedStale, 0, "declined", true },
    };
    for (const ScanCase &c : scan)
        scenario(c.name, qPrintable(QStringLiteral("the Scanner's repair: %1").arg(QLatin1String(c.what))), [&] {
            MacService f(Facts::stopped());
            f.answers = { c.accept };
            if (c.under)
                f.underDialog = [&] { c.under(f); };
            f.scannerEnsureService();
            if (c.connectWaits)
                f.start();
            f.pass(30000);
            CHECK(f.counts(1, c.installs, c.installs) && f.dialogs.first().repair);
            CHECK(f.scanResults == QStringList{ QLatin1String(c.result) } && f.stepFree() && !f.m_busy);
            CHECK(f.live() == c.live && f.m_wantConnected == c.live && f.m_tunnel.downs == 0);
            CHECK(f.facadeStarts == int(c.live && c.connectWaits));
        });

    // ---- Review of the diff, round 1 (25.12.2026) --------------------------------------------------------------------
    const Facts stoppedOlder{ true, false, true };
    scenario("R1a", "a person's Connect over a stopped older service, which comes up under the dialog, decline", [&] {
        MacService f(stoppedOlder);
        f.answers = { false };
        f.underDialog = [&] { f.svc.running = true; f.pass(1000); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && f.count("intent_off") == 0 && f.stepFree());
        CHECK(f.m_svcUpgradeDeclined); // the same dialog, the same answer: Connect does not ask again in this session
    });
    scenario("R1b", "... an unfinished install heals into the older service under the repair dialog, decline", [&] {
        MacService f({ true, true, true, /*pending=*/true });
        f.answers = { false };
        f.underDialog = [&] { f.svc = Facts::older(); f.pass(1000); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && f.count("intent_off") == 0 && f.m_svcUpgradeDeclined);
    });
    scenario("R1c", "guard: ... an automatic start, decline: connects, the person's next Connect is still offered the update", [&] {
        MacService f(Facts::current());
        f.served();
        f.answers = { false };
        f.svc = stoppedOlder;
        f.underDialog = [&] { f.svc.running = true; f.pass(1000); };
        f.serviceLost();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && !f.m_svcUpgradeDeclined);
    });
    // The wait gave up on a "pending" service; under the repair dialog launchd starts it again (its start window, as
    // macServicePendingNow says it), and it heals its marker a little later.
    const auto unfinished = [](MacService &f) { // the state at the end of the first wait: pending, not starting
        f.svc = { true, false, false, /*pending=*/true, /*starting=*/true };
        MacService::QTimer::singleShot(4000, &f, [&f] { f.svc.starting = false; });
    };
    const auto startsAgain = [](MacService &f) {
        f.svc.running = f.svc.starting = true;
        MacService::QTimer::singleShot(3000, &f, [&f] { f.svc = Facts::current(); });
    };
    for (const bool scanner : { false, true })
        for (const bool accept : { true, false }) {
            const QString name = QStringLiteral("R2%1").arg(QLatin1Char("abcd"[int(scanner) * 2 + int(!accept)]));
            const QString what = QStringLiteral("the service enters its start window under the repair dialog of %1, %2")
                                     .arg(scanner ? QStringLiteral("the Scanner (a Connect waits)") : QStringLiteral("Connect"),
                                          accept ? QStringLiteral("accept") : QStringLiteral("decline"));
            scenario(qPrintable(name), qPrintable(what), [&] {
                MacService f(Facts::current());
                unfinished(f);
                f.answers = { accept };
                f.underDialog = [&] { startsAgain(f); };
                if (scanner)
                    f.scannerEnsureService();
                f.start();
                f.pass(30000);
                CHECK(f.counts(1, 0, 0) && f.dialogs.first().repair);
                CHECK(f.live() && f.facadeStarts == 1 && f.count("intent_off") == 0 && f.stepFree() && !f.m_busy);
                CHECK(!scanner || f.scanResults == QStringList{ accept ? QStringLiteral("ok") : QStringLiteral("declined") });
            });
        }
    for (const bool scanner : { false, true })
        scenario(scanner ? "R2f" : "R2e", scanner ? "... the Scanner, accept, that start fails too: offered again, then installed"
                                                  : "... Connect, accept, that start fails too: offered again, then installed", [&] {
            MacService f(Facts::current());
            unfinished(f);
            f.underDialog = [&] {
                f.svc.starting = true;
                MacService::QTimer::singleShot(4000, &f, [&f] { f.svc.starting = false; });
            };
            if (scanner)
                f.scannerEnsureService();
            else
                f.start();
            f.pass(40000);
            CHECK(f.counts(2, 1, 1) && f.stepFree() && f.live() == !scanner);
            CHECK(!scanner || f.scanResults == QStringList{ QStringLiteral("ok") });
        });
    scenario("R2g", "guard: a service that reads \"starting\" for ever: it is asked about, accept installs", [&] {
        MacService f({ true, true, false, /*pending=*/true, /*starting=*/true });
        f.start();
        f.pass(30000);
        CHECK(f.counts(1, 1, 1) && f.live() && f.facadeStarts == 1);
    });
    // The preparation belongs to the start it was made for.
    scenario("R3a", "adopted under the dialog: the preparation ends with the request, the next start prepares again", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.native(Vpn::Connected); f.pass(1000); };
        f.start();
        f.pass(5000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.preparations == 1 && !f.m_startPrepared);
        f.serviceLost();
        f.pass(5000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && f.preparations == 2);
    });
    scenario("R3b", "... adopted and lost under the dialog", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.native(Vpn::Connected); f.pass(1000); f.serviceLost(); f.pass(1000); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && f.preparations == 2);
    });
    scenario("R4", "a start while the tunnel is Reconnecting, then the service lost with the uplink there", [&] {
        MacService f(Facts::older());
        f.answers = { false };
        f.adoptLive();
        f.native(Vpn::Reconnecting);
        f.start();
        f.serviceLost();
        f.pass(5000);
        CHECK(f.counts(0, 0, 0) && f.live() && f.facadeStarts == 1);
    });
    scenario("R5", "a declined update goes on from a queued reconcile(), not in the call that opened the dialog", [&] {
        MacService f(Facts::older());
        f.answers = { false };
        int startsUnderDialog = -1;
        f.underDialog = [&] { startsUnderDialog = f.facadeStarts; };
        f.start();
        f.pass(5000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && startsUnderDialog == 0);
        CHECK(f.count("svc_answer reconcile accepted=0 intent_on=1") == 1);
    });
    // No question while nothing may start: the wait for launchd ends in a dark wake, or while the app leaves.
    scenario("R6a", "sleep during the wait of Connect: no dialog until the wake, then one", [&] {
        MacService f(Facts::stopped());
        f.start();
        f.pass(1000);
        f.noteSleepSignal(SleepSignal::WillSleep);
        f.pass(20000);
        CHECK(f.counts(0, 0, 0) && f.stepFree() && f.m_wantConnected);
        f.noteSleepSignal(SleepSignal::DidWake);
        f.pass(20000);
        CHECK(f.counts(1, 1, 1) && f.live() && f.facadeStarts == 1);
    });
    scenario("R6b", "... during the wait of the Scanner's button", [&] {
        MacService f(Facts::stopped());
        f.scannerEnsureService();
        f.pass(1000);
        f.noteSleepSignal(SleepSignal::WillSleep);
        f.pass(20000);
        CHECK(f.counts(0, 0, 0) && f.stepFree() && f.scanResults == QStringList{ QStringLiteral("busy") });
    });
    scenario("R6c", "the app leaves during the wait: no dialog", [&] {
        MacService f(Facts::stopped());
        f.start();
        f.pass(1000);
        f.m_exiting = true;
        f.pass(20000);
        CHECK(f.counts(0, 0, 0) && f.facadeStarts == 0);
    });
    // An accepted repair that was not carried out is not "already offered": the wake asks again instead of an error.
    for (const bool afterWait : { false, true })
        scenario(afterWait ? "R6e" : "R6d", afterWait ? "sleep under the repair dialog after a wait, accept before the wake"
                                                      : "sleep under the first repair dialog, accept before the wake", [&] {
            MacService f(afterWait ? Facts::stopped() : Facts{ true, true, true, /*pending=*/true });
            f.underDialog = [&] { f.noteSleepSignal(SleepSignal::WillSleep); };
            f.start();
            f.pass(20000);
            CHECK(f.counts(1, 0, 0) && f.facadeStarts == 0 && f.m_wantConnected);
            f.noteSleepSignal(SleepSignal::DidWake);
            f.pass(20000);
            CHECK(f.counts(2, 1, 1) && f.live() && f.facadeStarts == 1 && f.count("intent_off") == 0);
        });
    scenario("R7", "a tunnel adopted under the repair dialog of Connect is still being checked: the orb stays busy", [&] {
        MacService f(Facts::stopped());
        f.underDialog = [&] { f.native(Vpn::Connected); };
        bool seen = false;
        f.start();
        for (int i = 0; i < 100 && !seen; ++i) {
            f.pass(100);
            if (f.D() == 1 && f.m_engine.isVerifying()) {
                seen = true;
                CHECK(f.m_busy);
            }
        }
        f.pass(20000);
        CHECK(seen && f.counts(1, 0, 0) && f.live() && !f.m_busy);
    });
    scenario("R8a", "Stop ends a Connect that nothing has served", [&] {
        MacService f(Facts::older());
        f.start();
        f.stop();
        CHECK(f.m_startOrigin != MacService::StartOrigin::User);
        f.pass(5000);
        CHECK(f.counts(0, 0, 0) && f.facadeStarts == 0);
    });
    scenario("R8b", "guard: Stop and Connect again under the dialog, accept: the person's start, it installs", [&] {
        MacService f(Facts::older());
        f.underDialog = [&] { f.stop(); f.pass(1000); f.start(); f.pass(1000); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 1, 1) && f.live() && f.facadeStarts == 1);
    });
    scenario("R8c", "guard: a declined install leaves the intent off; a pending wake retry does not ask for an update", [&] {
        MacService f({ false, false, true });
        f.answers = { false };
        f.start();
        f.pass(5000);
        CHECK(f.counts(1, 0, 0) && !f.m_wantConnected);
        f.svc = Facts::older();
        f.m_wakeRestartPending = true;
        f.wakeKick();
        f.pass(5000);
        CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1);
    });
    // The resets that the ones above would hide: neither a loss nor an optional update is involved here.
    scenario("R9a", "Stop under the dialog of a missing service, accept: no password", [&] {
        MacService f({ false, false, true });
        f.underDialog = [&] { f.stop(); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.facadeStarts == 0 && !f.m_wantConnected && f.stepFree());
    });
    for (const bool overLive : { false, true })
        scenario(overLive ? "R9c" : "R9b", overLive ? "a start over a tunnel that is up, then a change restarts it"
                                                    : "tap, a live tunnel is adopted, then a change restarts it", [&] {
            MacService f(Facts::older());
            f.answers = { false };
            if (overLive)
                f.adoptLive();
            f.start();
            if (!overLive)
                f.native(Vpn::Connected);
            f.pass(1000);
            CHECK(f.live() && f.D() == 0 && f.facadeStarts == 0);
            f.reapplyBypass();
            f.pass(5000);
            CHECK(f.counts(0, 0, 0) && f.live() && f.facadeStarts == 1);
        });

    // ---- Review of the diff, round 2 (25.12.2026): one rule for the four answers (macServiceStepAfterAnswer) ----------
    // Rule 2: the service began to start between the worker's last poll and the facade's step - nobody is asked.
    for (const bool scanner : { false, true })
        for (const bool heals : { true, false }) {
            const QString name = QStringLiteral("S1%1").arg(QLatin1Char("abcd"[int(!heals) * 2 + int(scanner)]));
            const QString what = QStringLiteral("the service begins to start after the last poll of %1%2")
                                     .arg(scanner ? QStringLiteral("the Scanner's wait (a Connect waits)") : QStringLiteral("Connect's wait"),
                                          heals ? QString() : QStringLiteral(", that start fails too: asked once, installed"));
            scenario(qPrintable(name), qPrintable(what), [&] {
                MacService f(Facts::current());
                unfinished(f);
                f.afterLastPoll = [&] {
                    if (heals)
                        return startsAgain(f);
                    f.svc.running = f.svc.starting = true;
                    MacService::QTimer::singleShot(4000, &f, [&f] { f.svc.running = f.svc.starting = false; });
                };
                if (scanner)
                    f.scannerEnsureService();
                f.start();
                f.pass(40000);
                CHECK(f.counts(int(!heals), int(!heals), int(!heals)) && f.workers == (heals ? 2 : 3));
                CHECK(f.live() && f.facadeStarts == 1 && f.count("intent_off") == 0 && f.stepFree() && !f.m_busy);
                CHECK(!scanner || f.scanResults == QStringList{ QStringLiteral("ok") });
            });
        }
    scenario("S1f", "the service enters its start window under the Scanner's first repair dialog, accept: the button waits", [&] {
        MacService f({ true, false, false, /*pending=*/true });
        f.underDialog = [&] { startsAgain(f); };
        f.scannerEnsureService();
        CHECK(f.m_scanSvcBusy);
        f.pass(30000);
        CHECK(f.counts(1, 0, 0) && f.stepFree() && f.scanResults == QStringList{ QStringLiteral("ok") });
    });
    // A "no" to the repair while the service came up older but working is a declined update - of a person's start only.
    for (const bool person : { true, false })
        scenario(person ? "S2a" : "S2b", person ? "the wait fails, the service recovers older under the repair dialog, decline: no second question"
                                                : "guard: ... an automatic start: connects, the decline is not remembered", [&] {
            MacService f(person ? Facts::stopped() : Facts::current());
            if (!person) {
                f.served();
                f.svc = Facts::stopped();
                f.serviceLost();
            }
            f.answers = { false };
            f.underDialog = [&] { f.svc = Facts::older(); f.pass(1000); };
            if (person)
                f.start();
            f.pass(20000);
            CHECK(f.counts(1, 0, 0) && f.dialogs.first().repair && f.m_svcUpgradeDeclined == person);
            CHECK(f.live() && f.facadeStarts == 1 && f.count("intent_off") == 0 && f.stepFree());
        });
    for (const bool afterWait : { true, false })
        scenario(afterWait ? "S2c" : "S2d", afterWait ? "... the Scanner's repair after a wait, a Connect waits, decline"
                                                      : "... the Scanner's first repair dialog, a Connect waits, decline", [&] {
            MacService f(afterWait ? Facts::stopped() : Facts{ true, false, true, /*pending=*/true });
            f.answers = { false };
            f.underDialog = [&] { f.svc = Facts::older(); f.start(); f.pass(1000); };
            f.scannerEnsureService();
            f.pass(20000);
            CHECK(f.counts(1, 0, 0) && f.dialogs.first().repair && f.m_svcUpgradeDeclined);
            CHECK(f.live() && f.facadeStarts == 1 && f.scanResults == QStringList{ QStringLiteral("declined") } && f.stepFree());
        });
    // Rule 3: the network is lost under the dialog and the answer comes in the same turn: the start is parked already,
    // the queued reconcile() that ends the person's origin has not run.
    for (const bool accept : { true, false })
        scenario(accept ? "S3a" : "S3b", accept ? "the network lost under the update dialog, accept in the same turn"
                                                : "guard: ... decline: remembered, connects when the network is back", [&] {
            MacService f(Facts::older());
            f.answers = { accept };
            f.underDialog = [&] {
                f.setUplink(false);
                f.native(Vpn::Disconnected);
                CHECK(f.m_waitUplink && f.m_startOrigin == MacService::StartOrigin::User);
            };
            f.start();
            f.pass(20000);
            CHECK(f.counts(1, 0, 0) && f.facadeStarts == 0 && f.m_wantConnected && f.stepFree());
            f.setUplink(true);
            f.pass(5000);
            CHECK(f.counts(1, 0, 0) && f.live() && f.facadeStarts == 1 && f.m_svcUpgradeDeclined == !accept);
        });
    scenario("S3c", "guard: ... under the dialog of a missing service, accept: installed, the start waits for the network", [&] {
        MacService f({ false, false, true });
        f.underDialog = [&] { f.setUplink(false); f.native(Vpn::Disconnected); };
        f.start();
        f.pass(20000);
        CHECK(f.counts(1, 1, 1) && f.facadeStarts == 0 && f.m_wantConnected);
        f.setUplink(true);
        f.pass(5000);
        CHECK(f.counts(1, 1, 1) && f.live() && f.facadeStarts == 1);
    });
    // The button's answer: "vpn_on" asks to disconnect, so only a tunnel that is there says it.
    struct HeldCase {
        const char *name, *what;
        bool afterWait, tunnel;
        const char *result;
    };
    for (const HeldCase &c : { HeldCase{ "S4a", "sleep under the Scanner's update dialog, accept", false, false, "busy" },
                               HeldCase{ "S4b", "sleep under the Scanner's repair dialog after a wait, accept", true, false, "busy" },
                               HeldCase{ "S4c", "guard: a tunnel adopted, then sleep under the Scanner's update dialog, accept", false, true, "vpn_on" } })
        scenario(c.name, c.what, [&] {
            MacService f(c.afterWait ? Facts::stopped() : Facts::older());
            f.underDialog = [&] {
                if (c.tunnel) {
                    f.native(Vpn::Connected);
                    f.pass(1000);
                }
                f.noteSleepSignal(SleepSignal::WillSleep);
            };
            f.scannerEnsureService();
            f.pass(20000);
            CHECK(f.counts(1, 0, 0) && f.stepFree() && f.scanResults == QStringList{ QLatin1String(c.result) });
        });
    scenario("S4d", "... and the service begins to start under it: nothing waits in the sleep, accept", [&] {
        MacService f({ true, false, false, /*pending=*/true });
        f.underDialog = [&] { startsAgain(f); f.noteSleepSignal(SleepSignal::WillSleep); };
        f.scannerEnsureService();
        f.pass(20000);
        CHECK(f.counts(1, 0, 0) && f.workers == 0 && f.stepFree() && f.scanResults == QStringList{ QStringLiteral("busy") });
    });

    // ---- Review of the diff, round 3 (25.12.2026): the waits of one step are bounded (macServicePlan, two) ------------
    // "starting" is all the facade sees: a young process and one whose age cannot be read look the same. A wait takes 5 s.
    const Facts startsForEver{ true, true, false, /*pending=*/true, /*starting=*/true };
    const auto tap = [](MacService &f, bool scanner) { scanner ? f.scannerEnsureService() : f.start(); };
    const auto name = [](const char *n, bool scanner) { return QByteArray(n) + (scanner ? "s" : "c"); };
    const auto what = [](const char *w, bool scanner) { return QByteArray(scanner ? "the Scanner: " : "Connect: ") + w; };
    for (const bool s : { false, true }) {
        scenario(name("U1", s), what("the wait fails, the service starts under the repair dialog, accept: one more wait, no install", s), [&] {
            MacService f(Facts::stopped());
            f.underDialog = [&] { f.svc.pending = true; startsAgain(f); };
            tap(f, s);
            f.pass(5000);
            CHECK(f.D() == 1 && f.workers == 2 && f.passwords == 0);
            f.pass(30000);
            CHECK(f.counts(1, 0, 0) && f.workers == 2 && f.stepFree() && f.live() == !s);
            CHECK(!s || f.scanResults == QStringList{ QStringLiteral("ok") });
        });
        scenario(name("U2", s), what("a service that starts for ever: two waits, one question, decline, nothing after it", s), [&] {
            MacService f(startsForEver);
            f.answers = { false };
            tap(f, s);
            f.pass(4900);
            CHECK(f.D() == 0 && f.workers == 1);
            f.pass(5000);
            CHECK(f.D() == 0 && f.workers == 2);
            f.pass(200);
            CHECK(f.counts(1, 0, 0) && f.dialogs.first().repair && f.workers == 2);
            f.pass(120000);
            CHECK(f.counts(1, 0, 0) && f.workers == 2 && f.stepFree() && !f.m_wantConnected && !f.m_busy && f.facadeStarts == 0);
            CHECK(!s || f.scanResults == QStringList{ QStringLiteral("declined") });
        });
        scenario(name("U3", s), what("... accept: installed after the second wait", s), [&] {
            MacService f(startsForEver);
            tap(f, s);
            f.pass(9900);
            CHECK(f.D() == 0 && f.passwords == 0 && f.workers == 2);
            f.pass(30000);
            CHECK(f.counts(1, 1, 1) && f.workers == 3 && f.stepFree() && f.live() == !s);
        });
        scenario(name("U4", s), what("guard: ... it comes up during the second wait: no question", s), [&] {
            MacService f(startsForEver);
            tap(f, s);
            f.pass(7000);
            f.svc = Facts::current();
            f.pass(30000);
            CHECK(f.counts(0, 0, 0) && f.workers == 2 && f.stepFree() && f.live() == !s);
        });
        scenario(name("U5", s), what("... it comes up under the question, accept: not reinstalled", s), [&] {
            MacService f(startsForEver);
            f.underDialog = [&] { f.svc = Facts::current(); };
            tap(f, s);
            f.pass(30000);
            CHECK(f.counts(1, 0, 0) && f.workers == 2 && f.stepFree() && f.live() == !s);
        });
        scenario(name("U6", s), what("... the next tap is a step of its own: two waits and a question again", s), [&] {
            MacService f(startsForEver);
            f.answers = { false };
            tap(f, s);
            f.pass(30000);
            CHECK(f.counts(1, 0, 0) && f.workers == 2);
            tap(f, s);
            f.pass(9900);
            CHECK(f.counts(1, 0, 0) && f.workers == 4);
            f.pass(30000);
            CHECK(f.counts(2, 0, 0) && f.workers == 4 && f.stepFree());
        });
        scenario(name("U7", s), what("... sleep during the second wait: no question before the wake", s), [&] {
            MacService f(startsForEver);
            tap(f, s);
            f.pass(7000);
            f.noteSleepSignal(SleepSignal::WillSleep);
            f.pass(60000);
            CHECK(f.counts(0, 0, 0) && f.workers == 2 && f.stepFree() && f.m_wantConnected == !s);
            f.noteSleepSignal(SleepSignal::DidWake);
            f.pass(30000);
            CHECK(f.counts(int(!s), int(!s), int(!s)) && f.workers == (s ? 2 : 5) && f.stepFree() && f.live() == !s);
        });
    }
    for (const bool s : { false, true }) {
        const auto startsAndFails = [](MacService &f) { f.svc.pending = f.svc.running = f.svc.starting = true; };
        scenario(name("U10", s), what("a start under the question that never ends: one more wait, asked again, accept: installed", s), [&] {
            MacService f(Facts::stopped());
            f.underDialog = [&] { startsAndFails(f); };
            tap(f, s);
            f.pass(40000);
            CHECK(f.counts(2, 1, 1) && f.workers == 3 && f.stepFree() && f.live() == !s);
        });
        scenario(name("U11", s), what("sleep during the first wait: the second does not begin in the sleep", s), [&] {
            MacService f(startsForEver);
            tap(f, s);
            f.pass(2000);
            f.noteSleepSignal(SleepSignal::WillSleep);
            f.pass(60000);
            CHECK(f.counts(0, 0, 0) && f.workers == 1 && f.stepFree());
        });
    }
    scenario("U12", "Connect: the network lost and a start under the question, decline: waited for, not asked again, then off", [&] {
        MacService f(Facts::stopped());
        f.answers = { false };
        f.underDialog = [&] {
            f.setUplink(false);
            f.native(Vpn::Disconnected);
            f.svc.pending = f.svc.running = f.svc.starting = true;
        };
        f.start();
        f.pass(7000);
        CHECK(f.D() == 1 && f.workers == 2 && f.m_busy); // the orb shows the wait
        f.pass(60000);
        CHECK(f.counts(1, 0, 0) && f.workers == 2 && f.stepFree() && !f.m_wantConnected && !f.m_busy);
    });
    for (const bool s : { false, true })
        scenario(name("U13", s), what("guard: the service is removed during the wait: no repair is asked", s), [&] {
            MacService f(startsForEver);
            MacService::QTimer::singleShot(3000, &f, [&f] { f.svc = { false, false, true }; });
            tap(f, s);
            f.pass(30000);
            CHECK(f.counts(int(!s), int(!s), int(!s)) && (s || !f.dialogs.first().repair) && f.stepFree() && f.live() == !s);
            CHECK(!s || f.scanResults == QStringList{ QStringLiteral("busy") });
        });
    scenario("U14", "Stop during the first wait: no second one", [&] {
        MacService f(startsForEver);
        f.start();
        f.pass(2000);
        f.stop();
        f.pass(60000);
        CHECK(f.counts(0, 0, 0) && f.workers == 1 && f.stepFree() && !f.m_wantConnected && !f.m_busy);
    });
    scenario("U8", "Stop during the second wait: no question, and the step ends with it", [&] {
        MacService f(startsForEver);
        f.start();
        f.pass(7000);
        f.stop();
        f.pass(60000);
        CHECK(f.counts(0, 0, 0) && f.workers == 2 && f.stepFree() && !f.m_wantConnected && !f.m_busy);
    });
    scenario("U9", "a Connect under the Scanner's step over a service that starts for ever, decline: it ends with the step", [&] {
        MacService f(startsForEver);
        f.answers = { false };
        f.scannerEnsureService();
        f.start();
        f.pass(120000);
        CHECK(f.counts(1, 0, 0) && f.workers == 2 && f.stepFree() && !f.m_wantConnected);
        CHECK(f.scanResults == QStringList{ QStringLiteral("declined") });
    });
    g_service = nullptr;
}

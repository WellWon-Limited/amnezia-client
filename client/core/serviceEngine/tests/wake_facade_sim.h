// AVPN - the wake probe of the facade (CONNECT-INVARIANTS §18; owner's Mac 04.12-23.12.2026): scenarios of
// facade_engine_check.cpp, which includes this file (it uses its CHECK and its pool of three servers).
// The production handlers (wake_macos.inc / wake_windows.inc: AvpnEngineQml.cpp as each system compiles it, cut out by
// build_facade_engine.sh) run against the real ServiceEngine. Simulated: the clock, the event loop, the network request
// of the probe, the platform's tunnel and the facade's start; nothing of the wake path is copied here.
#pragma once

struct WakeSim {
    // --- the names the production code uses -----------------------------------------------------------------------
    struct Vpn {
        enum ConnectionState { Unknown, Disconnected, Preparing, Connecting, Connected, Disconnecting, Reconnecting, Error };
    };
    enum class Op { None, Starting, Stopping };
    static inline qint64 clock = 1'800'000'000'000LL;
    struct QDateTime {
        static qint64 currentMSecsSinceEpoch() { return clock; }
    };
    struct Due {
        qint64 at;
        std::function<void()> run;
    };
    struct QTimer {
        static void singleShot(int ms, WakeSim *s, std::function<void()> f) { s->timers << Due{ clock + ms, std::move(f) }; }
    };
    struct Stoppable {
        void stop() { }
        void cancel() { }
        bool isActive() const { return false; }
    };
    struct QSettings {
        void setValue(const QLatin1String &, const QVariant &) { }
    };
    struct QNetworkRequest {
        enum Attribute { HttpStatusCodeAttribute };
        int timeoutMs = 0;
        explicit QNetworkRequest(const QUrl &) { }
        void setTransferTimeout(int ms) { timeoutMs = ms; }
    };
    struct QNetworkReply {
        enum NetworkError { NoError, Failed };
        std::function<void()> done;
        qint64 sentAt = 0;
        int timeoutMs = 0;
        int code = 0; // the HTTP answer; 0 = none (the transfer timeout)
        bool answered = false;
        void finished() { }
        void deleteLater() { }
        NetworkError error() const { return code ? NoError : Failed; }
        QVariant attribute(QNetworkRequest::Attribute) const { return code; }
    };
    struct Nam {
        std::vector<std::unique_ptr<QNetworkReply>> sent;
        QNetworkReply *head(const QNetworkRequest &r)
        {
            sent.push_back(std::make_unique<QNetworkReply>());
            sent.back()->sentAt = clock;
            sent.back()->timeoutMs = r.timeoutMs;
            return sent.back().get();
        }
    };
    template <typename F>
    void connect(QNetworkReply *r, void (QNetworkReply::*)(), WakeSim *, F f) { r->done = f; }
    struct VpnConnection {
        int vanilla = 0;
        void reconnectToVpn() { ++vanilla; }
    };
    struct QMetaObject {
        static void invokeMethod(VpnConnection *c, void (VpnConnection::*m)(), Qt::ConnectionType) { (c->*m)(); }
    };
    struct QNetworkInformation {
        enum class Reachability { Unknown, Disconnected, Online };
    };
    struct Sentinel {
        void noteSuspended() { }
        void noteResumed() { }
    };
    struct Detector {
        void noteConnectFailure() { }
    };
    struct ConfigSvc {
        void noteNetworkChanged() { }
    };
    static constexpr const char *kPathLedgerSettingsKey = "ledger";
    static QString tr(const char *s) { return QString::fromUtf8(s); }

    struct Tunnel : ITunnelControl {
        WakeSim *f = nullptr;
        QStringList ups;
        int downs = 0;
        TunnelResult up(const Subscription &, const SubscriptionNode &n) override
        {
            ups << n.nodeId;
            f->raised();
            return TunnelResult::success();
        }
        TunnelStats readStats() override { return {}; }
        bool rebindSocket() override { return false; }
        void down() override
        {
            ++downs;
            f->lowered();
        }
        template <typename F>
        void runAfterUpstreamRelease(F run) { run(); }
    };

    // --- the facade's members --------------------------------------------------------------------------------------
    ServiceEngine m_engine;
    Tunnel m_tunnel;
    SystemAwake m_systemAwake;
    TeardownLatch m_latch;
    IntentEpoch m_intentEpoch;
    ExactRowRequest m_exactReq;
    WakeProbePlan m_wakeProbePlan;
    Nam nam;
    VpnConnection conn;
    Nam *m_nam = &nam;
    VpnConnection *m_conn = &conn;
    Sentinel *m_ruSentinel = nullptr;
    Stoppable *m_probe = nullptr;
    Detector *m_whitelistDetector = nullptr;
    ConfigSvc *m_configSvc = nullptr;
    Stoppable m_watchdog, m_healthTimer, m_pauseTimer, m_statusRetryTimer, m_liveSessionTimer;
    Vpn::ConnectionState m_lastTunnelState = Vpn::Unknown;
    Op m_op = Op::None;
    bool m_opInFlight = false, m_wantConnected = false, m_needsRestart = false, m_busy = false, m_paused = false;
    bool m_waitUplink = false, m_resumeOnNewNetwork = false, m_adoptedNoProto = false, m_exactRestoreReconnectNow = false;
    bool m_wakeProbing = false, m_wakeRestartPending = false;
    bool m_userIntentKnown = false, m_wasConnected = false, m_liveSessionPending = false;
    int m_wakeProbeAttempt = 0, m_wakeProbeEpoch = 0, m_wakeProbeHold = 0, m_wakeTries = 0, m_verifyEpoch = 0;
    int m_stopRetries = 0, m_statusRequestAttempts = 0, m_attemptCheckedShown = 0, m_attemptTotalShown = 0;
    quint64 m_intentSerial = 0, m_judgedAttempt = 0, m_notStartedAttempt = 0, m_resumeNetworkGen = 0;
    qint64 m_restartRequestedMs = -1, m_lastOwnOpMs = 0;
    QString m_restartOrigin, m_pendingProfileId;
    path::FailReason m_retryFailure = path::FailReason::None;
    bool m_componentLost = false; // the service (the daemon) is gone: explains the next loss
#include "start_origin.inc" // AvpnEngineQml.h: StartOrigin, m_startOrigin, m_attemptOrigin, endPersonStart()

    // --- what the wake path only calls ----------------------------------------------------------------------------
    void reliabilityEvent(const QString &s) { journal << s; }
    void changed() { }
    void notice(const QString &) { }
    void error(const QString &) { }
    void kickBootstrap() { }
    void invalidateNetworkMeasurements() { }
    void syncControlPlaneEdge(bool) { }
    void syncAttemptBgHold() { }
    void syncRestartGuard() { }
    void startDataPathVerification() { }
    virtual void cancelStartPreparation() { }
    void cancelSeatFirst() { }
    void armWatchdog(int) { }
    void awaitNativeStatus() { }
    void driveUnconfirmedStop(const char *) { }
    void endExactRowRequest(bool) { }
    void endScanRowRequest(const QString &, const char *) { }
    void endScanRowRequestNotStarted() { }
    void restoreChoiceBeforeRow(const ExactRowRequest &) { }
    void Avpn_recordGuiIntent(bool) { }
    void daemonDirectDeactivate() { ++directDeactivates; }
    QString appLang() const { return {}; }
    QString choiceJournal() const { return {}; }
    QVariantMap currentNode() const { return {}; }
    bool uplinkUp() const { return uplink; }
    static ObservedTunnel observedTunnelOf(Vpn::ConnectionState s)
    {
        return s == Vpn::Connected    ? ObservedTunnel::Connected
             : s == Vpn::Disconnected ? ObservedTunnel::Disconnected
             : s == Vpn::Error        ? ObservedTunnel::Error
             : s == Vpn::Unknown      ? ObservedTunnel::Unknown
                                      : ObservedTunnel::Transitional;
    }
    void syncIntent()
    {
        IntentValue v;
        v.wanted = m_wantConnected;
        m_intentEpoch.set(v);
        m_engine.setIntentEpoch(m_intentEpoch.epoch);
    }
    void scanNotifyNetwork()
    {
        path::NetworkObservation home;
        home.medium = path::NetMedium::Wifi;
        home.gateway = QStringLiteral("192.168.1.1");
        home.subnet = QStringLiteral("192.168.1.0/24");
        m_engine.observeNetwork(path::withPhysicalUplink(home, UplinkMonitor::instance()->authoritative(), uplink));
    }
    // guardedStart past its preparation (and past the service step: service_facade_sim.h)
    virtual void guardedStart()
    {
        ++facadeStarts;
        m_adoptedNoProto = false;
        m_op = Op::Starting;
        m_opInFlight = true;
        m_needsRestart = false;
        QString err;
        if (!m_engine.connect(err))
            settleOperation("attempt_not_started");
        syncAttempt();
    }
    virtual void reconcile() = 0;
    virtual void settleOperation(const char *why) = 0;
    virtual bool syncAttempt() = 0;
    virtual void endWakeProbeChain() = 0;
    virtual void transitionTick() = 0;
    virtual void onUplinkChanged(bool up) = 0;
    virtual void onReachability(QNetworkInformation::Reachability r) = 0;

    // --- the simulation --------------------------------------------------------------------------------------------
    QList<Due> timers;
    QStringList journal;
    bool uplink = true;
    bool serversAnswer = true;    // a raised leg comes up and carries data
    bool everWakeRestart = false; // the facade's wake restart was seen armed after any step
    int facadeStarts = 0;
    int directDeactivates = 0;
    qint64 sinceTick = 0, dueClock = 0;
    int dueAtOnce = 0;
    quint64 turn = 0; // queued calls run so far: what runs in one call has the same number

    WakeSim(bool authoritative, bool retryOn)
    {
        TuningStore::set({}, { { QStringLiteral("rebind_heal"), false }, { platformSwitchKey(kFailoverRetrySwitch), retryOn } },
                         {}, {});
        UplinkMonitor::instance()->strict = authoritative;
        m_tunnel.f = this;
        m_engine.setTunnel(&m_tunnel);
        m_engine.setNowMsForTest([] { return clock; });
        m_engine.setAttemptTimingsForTest(path::AttemptTimings{});
        QString err;
        CHECK(m_engine.loadSubscription(subJson3(7), err));
        scanNotifyNetwork();
        syncIntent();
    }
    virtual ~WakeSim() = default;
    // The Connected case of applyNativeState (service_facade_sim.h runs the production lines, with the adoption).
    virtual void nativeConnected(bool ourStopPendingBefore)
    {
        Q_UNUSED(ourStopPendingBefore)
        m_engine.onTunnelConnected();
        m_wakeRestartPending = false;
        m_wakeTries = 0;
    }
    // What applyNativeState does with a loss (service_facade_sim.h runs the production lines).
    virtual void lossEffects(LossClass loss, const QString &)
    {
        if (loss == LossClass::External) {
            m_wantConnected = false;
            reliabilityEvent(QStringLiteral("intent_off why=external_loss"));
        } else if (loss == LossClass::NoNetwork && m_wantConnected) {
            m_waitUplink = true;
        }
    }
    // AvpnEngineQml::applyNativeState, the part the wake path meets (its call of endWakeProbeChain and the reset of the
    // wake restart on Connected are held by check_system_sleep_wiring.sh)
    void native(Vpn::ConnectionState s)
    {
        const QString before = m_engine.debugSnapshot().state;
        const bool ours = m_op != Op::None;
        const bool ourStopPendingBefore = m_latch.awaitingStopConfirm;
        observeTunnelState(m_latch, observedTunnelOf(m_lastTunnelState), observedTunnelOf(s), /*errorProvesTeardown=*/true);
        m_lastTunnelState = s;
        if (s == Vpn::Connected) {
            nativeConnected(ourStopPendingBefore);
        } else if (s == Vpn::Disconnected) {
            m_engine.onTunnelDisconnected();
            endWakeProbeChain();
            const QString est = m_engine.debugSnapshot().state;
            const LossClass loss = classifyLoss(ours, engineOwnTransitionState(est) ? est : before,
                                                m_engine.attemptRunning(), std::exchange(m_componentLost, false), uplink);
            lossEffects(loss, before);
        }
        settleOperation("native_terminal");
        syncAttempt();
        QTimer::singleShot(0, this, [this]() { reconcile(); });
    }
    void raised()
    {
        if (!serversAnswer)
            return;
        const int up = int(m_tunnel.ups.size());
        QTimer::singleShot(400, this, [this, up] {
            if (m_engine.state() != EngineState::Connecting || int(m_tunnel.ups.size()) != up)
                return;
            native(Vpn::Connected);
            QTimer::singleShot(200, this, [this] {
                if (m_engine.isVerifying() && m_engine.verifySucceeded(80))
                    syncAttempt();
                m_busy = m_engine.attemptRunning();
            });
        });
    }
    void lowered()
    {
        QTimer::singleShot(300, this, [this] { native(Vpn::Disconnected); });
    }
    void seen()
    {
        everWakeRestart = everWakeRestart || m_wakeRestartPending
            || (m_needsRestart && m_restartOrigin == QLatin1String("wake"));
    }
    void runDue()
    {
        for (int i = 0; i < timers.size();) {
            if (timers.at(i).at > clock) {
                ++i;
                continue;
            }
            const std::function<void()> run = timers.takeAt(i).run;
            dueAtOnce = clock == dueClock ? dueAtOnce + 1 : 0;
            dueClock = clock;
            if (dueAtOnce > 20000) { // the code queues itself for ever at one moment: a failure, not a hang that eats memory
                fprintf(stderr, "FAIL: an endless loop of queued calls\n");
                fflush(nullptr);
                std::_Exit(3);
            }
            ++turn;
            run();
            seen();
            i = 0;
        }
    }
    // The time passes: the event loop, the probe's transfer timeout, the facade's 500 ms transition tick.
    void pass(qint64 ms)
    {
        runDue();
        for (qint64 t = 0; t < ms; t += 100) {
            clock += 100;
            for (int i = 0; i < probes(); ++i)
                if (!probe(i).answered && clock >= probe(i).sentAt + probe(i).timeoutMs)
                    answer(i, 0);
            runDue();
            sinceTick += 100;
            if (sinceTick >= 500) {
                sinceTick = 0;
                transitionTick();
                seen();
                runDue();
            }
        }
    }
    int probes() const { return int(nam.sent.size()); }
    QNetworkReply &probe(int i) { return *nam.sent[size_t(i)]; }
    void answer(int i, int code)
    {
        probe(i).answered = true;
        probe(i).code = code;
        probe(i).done();
        seen();
        runDue();
    }
    void lastProbeAlive() { answer(probes() - 1, 204); }
    // The physical network goes away / returns: the monitor's event, then the system's reachability notification.
    void setUplink(bool up)
    {
        uplink = up;
        scanNotifyNetwork();
        onUplinkChanged(up);
        onReachability(up ? QNetworkInformation::Reachability::Online : QNetworkInformation::Reachability::Disconnected);
        seen();
        runDue();
    }
    int count(const char *needle) const
    {
        int n = 0;
        for (const QString &l : journal)
            n += l.contains(QLatin1String(needle)) ? 1 : 0;
        return n;
    }
    bool live() const
    {
        return m_engine.state() == EngineState::Connected && m_lastTunnelState == Vpn::Connected && m_wantConnected;
    }
    // Connected on server 9; the choice is Auto (the session's own path is the one that worked here).
    void connectLive()
    {
        m_wantConnected = true;
        syncIntent();
        m_engine.setUserChoice(path::UserChoice::exactPath(QStringLiteral("9")));
        m_lastTunnelState = Vpn::Disconnected;
        reconcile();
        pass(1500);
        m_engine.setUserChoice(path::UserChoice::automatic());
        CHECK(live() && m_tunnel.ups == QStringList{ QStringLiteral("9") });
        journal.clear();
        facadeStarts = 0;
        everWakeRestart = false;
    }
};

// Another recovery of the engine (a health DEAD, a provider that asks to leave) replaces the session under a probe
// chain: the tunnel goes down and a new one is up within a second. Returns the stops sent so far.
template <typename F>
static int replaceSession(F &f)
{
    CHECK(f.m_engine.wakeSessionLost(QStringLiteral("other")));
    f.syncAttempt();
    f.pass(1000);
    CHECK(f.live() && f.m_tunnel.ups.size() == 2 && !f.m_wakeProbing);
    return f.m_tunnel.downs;
}
// ... and nothing of the old chain acts on it: past the old request's timeout and every retry.
template <typename F>
static void replacementUntouched(F &f, int probes, int downs)
{
    f.pass(30000);
    CHECK(f.live() && f.m_tunnel.downs == downs && f.m_tunnel.ups.size() == 2 && f.probes() == probes);
    CHECK(f.count("wake_lost") == 1 && f.count("wake_lost node=9 why=other") == 1 && f.count("guarded_stop") == 0);
    CHECK(!f.everWakeRestart && f.facadeStarts == 0 && !f.m_wakeProbing);
}

// The person switches the VPN off and on: the old tunnel goes down, a new session is up and checked in about a second.
template <typename F>
static void toggleOffOn(F &f)
{
    f.stop();
    f.pass(400);
    CHECK(f.m_lastTunnelState == F::Vpn::Disconnected && !f.m_wakeProbing);
    f.m_wantConnected = true; // start(): the intent, then the ordinary reconcile
    f.syncIntent();
    f.reconcile();
    f.pass(700);
    CHECK(f.live() && f.m_tunnel.ups.size() == 2 && f.m_tunnel.downs == 1 && f.facadeStarts == 1);
}
// A chain that is `started` ms old when the person toggles leaves nothing behind: its timers and its request act on
// nothing, and a networkChanged of the new session starts a chain of its own - not joined to the dead one, by the normal
// plan, with all its probes - whose verdict is the only one.
template <typename F>
static void toggledUnderChain(F &f, int started)
{
    f.pass(started);
    const int probes = f.probes(), chains = f.count("wake_probe plan=");
    toggleOffOn(f);
    const bool requestOnTheWay = probes > 0 && !f.probe(probes - 1).answered;
    f.onDaemonNetworkChanged();
    CHECK(f.count("wake_probe plan=") == chains + 1 && f.count("wake_probe plan=normal asleep_s=-1") >= 1);
    f.pass(2400); // no timer of the old chain sends a probe meanwhile
    CHECK(f.probes() == probes && f.m_wakeProbing);
    f.pass(200);
    CHECK(f.probes() == probes + 1 && f.probe(probes).timeoutMs == 2500);
    f.pass(2 * 4000); // the second and the third probe: the old chain's attempts do not count
    CHECK(f.probes() == probes + 3 && f.m_tunnel.downs == 1 && f.count("wake_lost") == 0);
    CHECK(!requestOnTheWay || f.probe(probes - 1).answered);
    f.lastProbeAlive();
    f.pass(30000);
    CHECK(f.live() && f.probes() == probes + 3 && f.m_tunnel.downs == 1 && f.m_tunnel.ups.size() == 2);
    CHECK(f.count("wake_lost") == 0 && !f.everWakeRestart && f.facadeStarts == 1 && !f.m_wakeProbing);
}

struct MacWake : WakeSim {
    explicit MacWake(bool retryOn = true, bool live = true) : WakeSim(/*authoritative=*/true, retryOn)
    {
        if (live)
            connectLive();
    }
#include "wake_macos.inc"
    void sleepFor(qint64 ms)
    {
        noteSleepSignal(SleepSignal::WillSleep);
        clock += ms;
        noteSleepSignal(SleepSignal::DidWake);
        seen();
    }
};

struct WindowsWake : WakeSim {
    explicit WindowsWake(bool retryOn = true) : WakeSim(/*authoritative=*/false, retryOn) { connectLive(); }
    static constexpr bool heldBySystemSleep(SleepHeld) { return false; }
#include "wake_windows.inc"
};

// Every desktop: the service's wakeup / networkChanged keep the normal schedule (2.5 s, then three probes of 2.5 s,
// 1.5 s apart: 13 s to the verdict, 22.5 s until 31.12.2026), and the verdict goes to the owner of the session.
template <typename F>
static void wakeScenarios()
{
    const bool mac = std::is_same<F, MacWake>::value;
    { // alive: nothing is touched
        F f;
        f.onDaemonNetworkChanged();
        f.pass(2600);
        CHECK(f.probes() == 1 && f.probe(0).timeoutMs == 2500);
        CHECK(f.count("wake_probe plan=normal asleep_s=-1 uplink=1") == 1);
        f.lastProbeAlive();
        f.pass(30000);
        CHECK(f.live() && f.probes() == 1 && f.m_tunnel.downs == 0 && !f.everWakeRestart);
    }
    { // dead: three probes, then the engine's failover - exactly once, no field of the facade's wake restart, 9 again
        F f;
        f.onDaemonWakeup();
        f.onDaemonNetworkChanged(); // the pair of one wake: one chain
        f.pass(2500 + 3 * 2500 + 2 * 1500 - 100);
        CHECK(f.probes() == 3 && f.m_tunnel.downs == 0 && f.count("wake_lost") == 0);
        f.pass(2000);
        CHECK(f.count("wake_lost node=9 why=wake_probe") == 1);
        CHECK(f.count("live_lost node=9 outcome=inconclusive tunnel_gone=0 failover=1 why=wake_probe") == 1);
        CHECK(f.live() && f.m_tunnel.ups == (QStringList{ QStringLiteral("9"), QStringLiteral("9") }) && f.m_tunnel.downs == 1);
        CHECK(!f.everWakeRestart && f.facadeStarts == 0 && f.count("guarded_stop") == 0 && f.count("intent_off") == 0);
        f.pass(60000);
        CHECK(f.count("wake_lost") == 1 && f.probes() == 3 && f.live() && !f.m_busy);
    }
    { // an exact server: the facade's own restart, as before
        F f;
        f.m_engine.setUserChoice(path::UserChoice::exactPath(QStringLiteral("9")));
        f.onDaemonWakeup();
        f.pass(24000);
        CHECK(f.count("wake_lost") == 0 && f.everWakeRestart && f.count("guarded_stop why=reconcile_restart:wake") == 1);
        f.pass(2000);
        CHECK(f.facadeStarts == 1 && f.live() && !f.m_wakeRestartPending);
    }
    { // the verdict while an attempt of the engine is in flight: nothing (macOS drops such a chain a step earlier)
        F f;
        f.onDaemonWakeup();
        f.pass(2600);
        CHECK(f.probes() == 1 && f.m_engine.wakeSessionLost(QStringLiteral("other")));
        CHECK(f.m_engine.inTransition() && !f.m_engine.ownerHoldsLiveSession());
        const int downs = f.m_tunnel.downs;
        f.wakeTunnelDead();
        f.seen();
        CHECK(!f.everWakeRestart && f.m_tunnel.downs == downs && f.m_engine.attemptRunning());
        CHECK(!f.m_engine.wakeSessionLost(QStringLiteral("again")));
        f.pass(3000);
        CHECK(f.live() && f.facadeStarts == 0 && !f.everWakeRestart);
    }
    // Review R1: the session is replaced while the chain is at its delay (500 ms), has its request on the way (2600), or
    // waits before a retry (2500 + 2500 + 500).
    for (const int at : { 500, 2600, 5500 }) {
        F f;
        f.onDaemonWakeup();
        f.pass(at);
        const int probes = f.probes();
        CHECK(probes == (at < 2500 ? 0 : 1) && f.m_wakeProbing);
        const int downs = replaceSession(f);
        CHECK(at != 2600 || !f.probe(0).answered); // the old request is still on the way
        replacementUntouched(f, probes, downs);
    }
    { // ... and a chain of the new session runs undisturbed by the old request's late failure
        F f;
        f.onDaemonWakeup();
        f.pass(2600);
        const int downs = replaceSession(f);
        f.pass(1000);
        f.onDaemonNetworkChanged(); // its probe is due after the old request's timeout
        f.pass(2400);
        CHECK(f.probe(0).answered && f.probes() == 1 && f.m_wakeProbing);
        f.pass(200);
        CHECK(f.probes() == 2);
        f.lastProbeAlive();
        replacementUntouched(f, 2, downs);
    }
    // Review R1, the person's toggle: at the start delay, with the request on the way, in the wait before a retry.
    for (const int started : { 300, 2600, 5500 }) {
        F f;
        f.onDaemonWakeup();
        toggledUnderChain(f, started);
    }
    // Review R3: wake_probe_retries is read at every failure - a config that comes during the chain applies to it.
    {
        F f;
        f.onDaemonWakeup();
        f.pass(2600);
        TuningStore::set({ { QStringLiteral("wake_probe_retries"), 0.0 } },
                         { { QStringLiteral("rebind_heal"), false }, { platformSwitchKey(kFailoverRetrySwitch), true } }, {}, {});
        f.pass(4000);
        CHECK(f.count("wake_lost node=9 why=wake_probe") == 1 && f.probes() == 1);
    }
    // The recovery finds nothing with the uplink up: kept and retried with the switch on, the visible refusal with one
    // attempt armed for the next network with it off - never the bare drop of 14.12.
    for (const bool retryOn : { true, false }) {
        F f(retryOn);
        f.serversAnswer = false;
        f.onDaemonWakeup();
        f.pass(24000);
        for (int i = 0; i < 600 && f.m_engine.attemptRunning(); ++i)
            f.pass(100);
        CHECK(f.count("wake_lost") == 1 && !f.m_engine.attemptRunning() && !f.everWakeRestart);
        CHECK(f.count("intent_kept why=failover_retry") == int(retryOn));
        CHECK(f.m_wantConnected == retryOn && f.m_engine.failoverRetryWaiting() == retryOn);
        CHECK(f.count("intent_off why=attempt_failed") == int(!retryOn));
        CHECK(f.count("resume_on_new_network armed") == int(!retryOn));
        if (retryOn) {
            f.serversAnswer = true;
            f.pass(35000);
            CHECK(f.live() && f.count("failover_retry ended why=connected") == 1);
        }
    }
    // Review R4: the network goes away under the recovery and returns, the start that comes with it runs to its end and
    // no server answers. The retry switch on - kept, a retry armed; off - the intent is dropped as before the hand-over
    // (the start with the uplink is an ordinary one), nothing armed. Without an authoritative uplink (Windows) no episode
    // opened at the wait, so the switch does not reach this start.
    for (const bool retryOn : { true, false }) {
        F f(retryOn);
        f.serversAnswer = false;
        f.onDaemonWakeup();
        for (int i = 0; i < 300 && f.count("wake_lost") == 0; ++i)
            f.pass(100);
        f.setUplink(false);
        for (int i = 0; i < 600 && f.m_engine.attemptRunning(); ++i)
            f.pass(100);
        CHECK(!f.m_engine.attemptRunning() && f.m_wantConnected && f.m_waitUplink && f.facadeStarts == 0);
        CHECK(f.count("intent_kept why=attempt_failed_no_uplink") == 1);
        f.pass(5000);
        const int ups = int(f.m_tunnel.ups.size());
        f.setUplink(true);
        f.pass(1400);
        CHECK(f.facadeStarts == 0);
        f.pass(200);
        CHECK(f.facadeStarts == 1 && f.m_engine.attemptRunning() && int(f.m_tunnel.ups.size()) > ups);
        for (int i = 0; i < 600 && f.m_engine.attemptRunning(); ++i)
            f.pass(100);
        const bool kept = retryOn && mac;
        CHECK(!f.m_engine.attemptRunning() && f.m_wantConnected == kept && f.m_engine.failoverRetryWaiting() == kept);
        CHECK(f.count("intent_kept why=failover_retry round=1 delay_ms=30000 reason=nothing_proven") == int(kept));
        CHECK(f.count("intent_off why=attempt_failed reason=nothing_proven") == int(!kept));
        CHECK(f.count("resume_on_new_network armed") == 0);
        CHECK(!f.everWakeRestart && f.count("guarded_stop") == 0 && f.count("wake_lost") == 1);
        f.serversAnswer = true;
        f.pass(35000);
        CHECK(f.live() == kept && f.facadeStarts == 1 + int(kept) && !f.everWakeRestart);
    }
    // Plan addendum A2, overlapping events: the pair of the same wake comes again while the recovery runs; it finds
    // nothing (or loses the network under it); the uplink returns; the person presses Stop; one more network event.
    for (const bool uplinkLostUnderIt : { false, true }) {
        F f;
        f.serversAnswer = false;
        f.onDaemonWakeup();
        for (int i = 0; i < 300 && f.count("wake_lost") == 0; ++i)
            f.pass(100);
        CHECK(f.count("wake_lost") == 1 && f.m_engine.attemptRunning());
        const int probes = f.probes();
        f.onDaemonWakeup();
        f.onDaemonNetworkChanged();
        f.pass(1000);
        f.onDaemonWakeup();
        f.onDaemonNetworkChanged();
        f.pass(500);
        if (uplinkLostUnderIt)
            f.setUplink(false);
        for (int i = 0; i < 600 && f.m_engine.attemptRunning(); ++i)
            f.pass(100);
        CHECK(f.count("wake_lost") == 1 && f.facadeStarts == 0 && !f.everWakeRestart && f.count("guarded_stop") == 0);
        CHECK(!mac || f.probes() == probes); // macOS: no chain beside an attempt; elsewhere a chain may look, never act
        CHECK(!f.m_engine.attemptRunning() && f.m_wantConnected && f.count("intent_off") == 0);
        // Without an authoritative uplink (Windows) the engine is not told that the network went away: the attempt ends
        // "nothing proven", the facade waits for the uplink, and no episode is open (ServiceEngine: only "no network"
        // opens one at a wait) - the rule of 12.12, not of the wake path.
        const bool episode = mac || !uplinkLostUnderIt;
        CHECK(f.m_engine.failoverRetryEpisode() == episode && (episode || f.m_waitUplink));
        if (!uplinkLostUnderIt)
            f.setUplink(false);
        f.pass(1000);
        f.setUplink(true);
        f.pass(500); // inside the settle time of the start that comes with the network
        const int ups = int(f.m_tunnel.ups.size());
        f.stop();
        f.pass(200);
        f.setUplink(false);
        f.setUplink(true);
        f.onDaemonNetworkChanged();
        f.onDaemonWakeup();
        f.pass(300000);
        CHECK(!f.m_wantConnected && int(f.m_tunnel.ups.size()) == ups && f.facadeStarts == 0 && !f.m_engine.attemptRunning());
        CHECK(!f.everWakeRestart && !f.m_needsRestart && !f.m_engine.failoverRetryEpisode());
        CHECK(f.count("failover_retry ended why=person") == int(episode) && f.count("wake_lost") == 1);
    }
}

// macOS: the awake edge knows the length of the sleep.
static void macWakeScenarios()
{
    const qint64 night = 8LL * 3600 * 1000;
    { // a short sleep keeps the schedule of before
        MacWake f;
        f.sleepFor(179'000);
        f.pass(2600);
        CHECK(f.count("wake_probe plan=normal asleep_s=179 uplink=1") == 1 && f.probe(0).timeoutMs == 2500);
        f.pass(4000);
        CHECK(f.count("wake_lost") == 0 && f.m_wakeProbing); // a retry is due
    }
    { // a long sleep, the session survived: its first answer, nothing is touched
        MacWake f;
        f.sleepFor(night);
        f.onDaemonWakeup();         // "has powered on" of the same wake
        f.onDaemonNetworkChanged(); // ... and its BSSID: joined, the long plan stays
        f.pass(2600);
        CHECK(f.count("wake_probe plan=long asleep_s=28800 uplink=1") == 1 && f.count("wake_probe plan=") == 1);
        CHECK(f.probes() == 1 && f.probe(0).timeoutMs == 2500);
        f.lastProbeAlive();
        f.pass(30000);
        CHECK(f.live() && f.probes() == 1 && f.m_tunnel.downs == 0);
    }
    { // a long sleep, the session is dead: handed over 5 s after the wake by one probe, up again on the same server
        MacWake f;
        f.sleepFor(night);
        f.pass(4900);
        CHECK(f.probes() == 1 && f.count("wake_lost") == 0);
        f.pass(200);
        CHECK(f.count("wake_lost node=9") == 1);
        f.pass(2000);
        CHECK(f.live() && f.probes() == 1 && f.m_tunnel.ups.last() == QLatin1String("9") && !f.everWakeRestart);
    }
    for (const int started : { 300, 2600 }) { // ... and the person's toggle under the long plan
        MacWake f;
        f.sleepFor(night);
        toggledUnderChain(f, started);
        CHECK(f.count("wake_probe plan=long") == 1 && f.count("wake_probe plan=normal") == 1);
    }
    { // review R1 with the long plan: its one request is on the way when the session is replaced
        MacWake f;
        f.sleepFor(night);
        f.pass(2600);
        const int downs = replaceSession(f);
        CHECK(f.probes() == 1 && !f.probe(0).answered);
        replacementUntouched(f, 1, downs);
    }
    // Wi-Fi is not back yet when the probe is due (12.12 02:23), or goes away while it runs (plan addendum A1): no
    // verdict; one probe 1.5 s after the uplink returned decides.
    for (const bool duringTheProbe : { false, true })
        for (const bool alive : { false, true }) {
            MacWake f;
            const int before = int(duringTheProbe);
            f.sleepFor(night);
            if (duringTheProbe)
                f.pass(3000);
            f.setUplink(false);
            f.pass(9000);
            CHECK(f.probes() == before && f.count("wake_probe held why=no_uplink") == 1);
            CHECK(f.count("wake_lost") == 0 && !f.everWakeRestart && f.m_tunnel.downs == 0 && f.m_wakeProbing);
            f.onDaemonNetworkChanged(); // joined
            f.setUplink(true);
            f.pass(1000);
            f.setUplink(false); // a short return does not count: the settle time runs from the last one
            f.setUplink(true);
            f.pass(1400);
            CHECK(f.probes() == before);
            f.pass(200);
            CHECK(f.probes() == before + 1);
            if (alive)
                f.lastProbeAlive();
            f.pass(2600);
            CHECK(f.count("wake_lost") == int(!alive));
            f.pass(3000);
            CHECK(f.live() && !f.everWakeRestart && f.probes() == before + 1);
            CHECK(f.m_tunnel.downs == int(!alive) && f.facadeStarts == 0);
        }
    { // the next sleep ends a chain that waits; its own edge starts a new one
        MacWake f;
        f.setUplink(false);
        f.sleepFor(night);
        f.pass(3000);
        CHECK(f.count("wake_probe held") == 1);
        f.noteSleepSignal(SleepSignal::WillSleep);
        CHECK(!f.m_wakeProbing && f.m_wakeProbeHold == 0);
        f.setUplink(true); // Wi-Fi associates in a dark wake
        f.pass(10000);
        CHECK(f.probes() == 0 && f.count("wake_lost") == 0);
        f.noteSleepSignal(SleepSignal::DidWake);
        f.pass(2600);
        CHECK(f.probes() == 1);
    }
    { // the person switches off while a chain waits: it is gone with its session
        MacWake f;
        f.setUplink(false);
        f.sleepFor(night);
        f.pass(3000);
        CHECK(f.m_wakeProbeHold == 1);
        f.stop();
        f.pass(1000);
        CHECK(f.m_wakeProbeHold == 0 && !f.m_wakeProbing && !f.m_wantConnected);
        f.setUplink(true);
        f.pass(10000);
        CHECK(f.probes() == 0 && f.m_tunnel.ups.size() == 1);
    }
    { // a tunnel adopted without a protocol (§19): the facade's stop, which also reaches the service directly
        MacWake f;
        f.m_adoptedNoProto = true;
        f.sleepFor(night);
        f.pass(7500);
        CHECK(f.count("wake_lost") == 0 && f.directDeactivates == 1);
        CHECK(f.count("guarded_stop why=reconcile_restart:wake") == 1 && f.facadeStarts == 1 && f.live());
    }
    { // 14.12 through the facade's restart (this path today): the uplink is up, nothing answers - the intent is dropped
      // and nothing is armed. The control of the "finds nothing" cases of wakeScenarios.
        MacWake f;
        f.m_adoptedNoProto = true;
        f.serversAnswer = false;
        f.sleepFor(night);
        f.pass(60000);
        CHECK(!f.m_wantConnected && f.count("intent_off why=attempt_failed reason=nothing_proven") == 1);
        CHECK(f.count("intent_kept") == 0 && f.count("resume_on_new_network armed") == 0);
    }
}

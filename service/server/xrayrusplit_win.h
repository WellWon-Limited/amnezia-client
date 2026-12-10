#ifndef XRAYRUSPLIT_WIN_H
#define XRAYRUSPLIT_WIN_H

// AVPN (release 148, plan rel-148/plans/win-ru-split.md; CONNECT-INVARIANTS §15, §22 item 9): the RU split of the
// Windows service's Xray session - own and provider nodes. The client's XrayProtocol::setupRouting hands the session's
// IPv4 RU ranges to enablePeerTraffic under avpn::winxray::rangesKey(); this object seeds them after that call returns,
// the way Windows AmneziaWG does (Daemon::startDeferredExclusions): chunks of 64 on a 0 ms timer, in each the kill
// switch's WFP permit first (only with the kill switch on), then the exclusion routes of a WindowsRouteMonitor bound to
// the session's tun adapter (one bulk window, the uplink followed on every route change, the orphan purge by signature).
// The decision itself is the client's (RuSplitPolicy.h); the seeding state machine is avpn::winxray::Seeder.
//
// The session ends with stop(): xrayStart (a new core), xrayStop, clearSavedRoutes (the client's Disconnected / Error),
// the next enablePeerTraffic and the service's quit - its queued ticks made stale, its permits and routes removed (a
// refused permit removal is kept and asked again at every later stop). A crashed
// service leaves no filter (the WFP session is dynamic); its routes are purged at the next service start.

#include <QJsonObject>
#include <QObject>
#include <QTimer>

#include <memory>

#include "../client/core/protocols/xrayWinRuSplit.h"

class WindowsRouteMonitor;

class XrayRuSplitWin final : public QObject
{
public:
    static XrayRuSplitWin &instance();

    // From KillSwitch::enablePeerTraffic (Windows): a new session's ranges (none = no split; the previous session ends
    // either way). vpnAdapterIndex = the session's tun adapter (its exclusion routes never point into it).
    // peerFirewallOk = WindowsFirewall::enablePeerTraffic committed (true without the kill switch): refused -> no seeding.
    void startSession(const QJsonObject &config, int vpnAdapterIndex, bool killSwitch, bool peerFirewallOk);
    void stop(const char *why);
    // Follow-up review of PR #27 (F1): the session's seeding for xrayRuntimeStatus (avpn::winxray::splitStatus).
    QJsonObject status() const;

    // The service's start: the exclusion routes a crashed service left (AmneziaWG's or Xray's - one signature) go.
    static void purgeOrphansAtServiceStart();

private:
    XrayRuSplitWin();
    void finished();
    void dropMonitor();

    WindowsRouteMonitor *m_monitor = nullptr;
    std::unique_ptr<avpn::winxray::Seeder> m_seeder;
    std::unique_ptr<avpn::winxray::SeederLoop> m_loop;
    qint64 m_startedMs = 0;
};

#endif // XRAYRUSPLIT_WIN_H

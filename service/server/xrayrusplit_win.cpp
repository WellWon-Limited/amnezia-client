// AVPN (release 148, plan rel-148/plans/win-ru-split.md): the RU split of the Windows service's Xray session - see
// xrayrusplit_win.h. Windows only (service/server/CMakeLists.txt, WIN32 sources).
#include "xrayrusplit_win.h"

// clang-format off
#include <WS2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
// clang-format on

#include <QDateTime>
#include <QDebug>
#include <QJsonObject>

#include "killswitch.h"
#include "../client/mozilla/shared/ipaddress.h"
#include "../client/platforms/windows/daemon/windowsfirewall.h"
#include "../client/platforms/windows/daemon/windowsroutemonitor.h"

XrayRuSplitWin &XrayRuSplitWin::instance()
{
    // Never destroyed: its timer and route monitor must not outlive the event loop in a static destructor (the
    // service's quit stops the session first - LocalServer).
    static XrayRuSplitWin *s = new XrayRuSplitWin();
    return *s;
}

XrayRuSplitWin::XrayRuSplitWin()
{
    avpn::winxray::SeederOps ops;
    ops.beginBulk = [this]() {
        if (m_monitor)
            m_monitor->beginBulkExclusion();
    };
    ops.endBulk = [this]() {
        if (m_monitor)
            m_monitor->endBulkExclusion();
    };
    ops.permit = [](const QStringList &chunk) {
        WindowsFirewall *fw = WindowsFirewall::create(KillSwitch::instance());
        return fw && fw->allowExcludedTrafficChunk(chunk, avpn::winxray::permitKey());
    };
    ops.route = [this](const QString &range) { return m_monitor && m_monitor->addExclusionRoute(IPAddress(range)); };
    // Review F4: the removal's result is the Seeder's - a refused one keeps the permits tracked for the next stop.
    ops.removePermits = []() {
        WindowsFirewall *fw = WindowsFirewall::create(KillSwitch::instance());
        return fw && fw->disablePeerTraffic(avpn::winxray::permitKey());
    };
    ops.removeRoutes = [this]() { dropMonitor(); };
    m_seeder = std::make_unique<avpn::winxray::Seeder>(std::move(ops));
    // One chunk per event-loop turn, as Daemon's m_exclusionSeedTimer: IPC calls and the route monitor's notifications
    // run between two chunks (§15: a chunk is shorter than the 250 ms poll of the AmneziaWG handshake). A shot queued
    // before a stop or a new session is stale and does nothing (review F6, SeederLoop).
    m_loop = std::make_unique<avpn::winxray::SeederLoop>(
            *m_seeder, [this](std::function<void()> fn) { QTimer::singleShot(0, this, std::move(fn)); },
            [this]() { finished(); });
}

void XrayRuSplitWin::startSession(const QJsonObject &config, int vpnAdapterIndex, bool killSwitch, bool peerFirewallOk)
{
    stop("new session");
    if (!config.contains(avpn::winxray::rangesKey()))
        return;
    if (!avpn::winxray::seedAllowed(killSwitch, peerFirewallOk)) {
        // Review F3: the kill switch's peer transaction was refused - no RU permit or route on top of it.
        qWarning() << "[xray] RU split: the kill switch's peer filters were refused - no range seeded, full tunnel";
        return;
    }
    const QStringList ranges = avpn::winxray::acceptRanges(config);
    if (ranges.isEmpty()) {
        qWarning() << "[xray] RU split: the ranges were refused (not IPv4 CIDRs or too many) - full tunnel";
        return;
    }
    // The tun adapter's LUID: the exclusion routes are computed from every route NOT into it - the session's tunnel
    // routes (1.0.0.0/8 ... 128.0.0.0/1 via tun2) must never be their next hop.
    NET_LUID luid {};
    if (vpnAdapterIndex <= 0 || ConvertInterfaceIndexToLuid(NET_IFINDEX(vpnAdapterIndex), &luid) != NO_ERROR || luid.Value == 0) {
        qWarning() << "[xray] RU split: no LUID for the tun adapter" << vpnAdapterIndex << "- full tunnel";
        return;
    }
    // Its constructor purges the exclusion routes a crashed process left (the AmneziaWG rule, §15).
    m_monitor = new WindowsRouteMonitor(luid.Value, this);
    m_startedMs = QDateTime::currentMSecsSinceEpoch();
    qInfo().noquote() << "[xray] RU split: seeding" << ranges.size() << "ranges on the uplink, kill switch permits"
                      << (killSwitch ? "on" : "off");
    if (m_seeder->start(ranges, killSwitch))
        m_loop->kick();
    else
        dropMonitor();
}

QJsonObject XrayRuSplitWin::status() const
{
    return avpn::winxray::splitStatus(*m_seeder);
}

void XrayRuSplitWin::finished()
{
    if (!m_seeder->active())
        return;
    const qint64 ms = QDateTime::currentMSecsSinceEpoch() - m_startedMs;
    if (m_seeder->refused())
        qWarning().noquote() << "[xray] RU split: a permit chunk was refused - seeding stopped at" << m_seeder->routed()
                             << "of" << m_seeder->total() << "(the rest stays in the tunnel)," << ms << "ms";
    else
        qInfo().noquote() << "[xray] RU split: ranges on the uplink" << m_seeder->routed() << "of" << m_seeder->total()
                          << "permits" << m_seeder->permitted() << "in" << ms << "ms";
}

void XrayRuSplitWin::stop(const char *why)
{
    // A session, its routes or permits a refused removal left (F4: asked again here, at every session end and start).
    if (!m_seeder->active() && !m_monitor && !m_seeder->permitsHeld())
        return;
    const int routed = m_seeder->routed();
    const int pending = m_seeder->pending();
    m_seeder->stop(); // ends the generation (a queued shot is stale), closes the bulk window, removes permits and routes
    dropMonitor();
    qInfo().noquote() << "[xray] RU split: session ended -" << why << "- routes removed" << routed << "pending" << pending;
    if (m_seeder->permitsHeld())
        qWarning().noquote() << "[xray] RU split: the permits' removal was refused - kept, asked again at the next session end or start";
}

void XrayRuSplitWin::dropMonitor()
{
    if (!m_monitor)
        return;
    m_monitor->flushExclusionRoutes();
    delete m_monitor; // its destructor cancels the route notifications
    m_monitor = nullptr;
}

void XrayRuSplitWin::purgeOrphansAtServiceStart()
{
    // The purge is the route monitor's constructor (purgeOrphanExclusionRoutes); nothing else of it is kept.
    delete new WindowsRouteMonitor(0, nullptr);
}

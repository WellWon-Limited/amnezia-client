#pragma once
// Release 148 (plan rel-148/plans/win-ru-split.md; CONNECT-INVARIANTS §15, §22 item 9): the RU split of an Xray session
// on the Windows service - own and provider nodes. Before 148 Windows Xray was a full tunnel (split_off=platform): RU
// sites that refuse foreign addresses hung there while own AmneziaWG bypassed them.
//
// The mechanism is the one Windows AmneziaWG uses (Daemon::startDeferredExclusions / seedExclusionChunk, BUG-12):
// after the tunnel is up the service seeds the session's IPv4 RU ranges in chunks of 64 - first the kill switch's WFP
// permit of the chunk (its own short transaction), then the exclusion routes (WindowsRouteMonitor, one bulk window,
// the uplink followed, orphans purged by signature). Nothing of it runs inside a synchronous IPC call.
//
// The client never sends the split shape (splitTunnelType 2 + sites) to the Windows kill switch: enableKillSwitch would
// call allowAllTraffic() (every filter wiped, a strict block included) and enablePeerTraffic would permit every site in
// ONE transaction (~16 s on ~8,700 ranges). It sends the full-tunnel shape - the 147 filter set - and the ranges under
// kRangesKey, which only a service with the seeder reads (an older one: today's full tunnel).
//
// Pure (QtCore + QtNetwork), header-only: the client's xrayProtocol.cpp, the service's xrayrusplit_win.cpp and the host
// test tests/win_xray_ru_split_check.cpp.

#include <QHostAddress>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QSet>
#include <QString>
#include <QStringList>

#include <functional>
#include <utility>

namespace avpn::winxray {

inline QString rangesKey() { return QStringLiteral("avpnRuSplitRanges"); }
inline QString permitKey() { return QStringLiteral("avpn-xray-ru-split"); } // the WFP peer key of the session's permits
constexpr int kChunkSize = 64;     // as Daemon's EXCLUSION_CHUNK_SIZE: one chunk is shorter than the 250 ms poll (§15)
constexpr int kMaxRanges = 20000;  // the seed is ~8,700 IPv4 ranges; more is not a seed - nothing is placed
constexpr int kMinPrefix = 8;      // the seed's widest range is a /13; a wider one would send a large part of the net direct
constexpr int kFullTunnelType = 0; // amnezia::RouteMode::VpnAllSites
constexpr int kExceptSitesType = 2; // amnezia::RouteMode::VpnAllExceptSites

// The session's IPv4 RU ranges: splitTunnelSites of a VpnAllExceptSites start (VpnConnection::appendSplitTunnelingConfig:
// the engine's seed, never_bypass filtered, the control plane and tunnel API hosts carved out). IPv6 is dropped: the
// session stops IPv6 routing (StopRoutingIpv6).
inline QStringList bypassRanges(const QJsonObject &rawConfig)
{
    QStringList out;
    if (rawConfig.value(QStringLiteral("splitTunnelType")).toInt() != kExceptSitesType)
        return out;
    QSet<QString> seen;
    for (const QJsonValue &v : rawConfig.value(QStringLiteral("splitTunnelSites")).toArray()) {
        const QString r = v.toString().trimmed();
        if (!r.isEmpty() && !r.contains(QLatin1Char(':')) && !seen.contains(r)) {
            seen.insert(r);
            out << r;
        }
    }
    return out;
}

// The config of enableKillSwitch for a Windows Xray session: the full-tunnel shape whatever the split mode, so the
// service never calls allowAllTraffic() for it (KillSwitch::enableKillSwitch, splitTunnelType != 0).
inline QJsonObject killSwitchConfig(QJsonObject config)
{
    if (config.value(QStringLiteral("splitTunnelType")).toInt() == kExceptSitesType) {
        config.insert(QStringLiteral("splitTunnelType"), kFullTunnelType);
        config.insert(QStringLiteral("splitTunnelSites"), QJsonArray());
    }
    return config;
}

// The config of enablePeerTraffic: the full-tunnel shape (the service's synchronous loop gets no site) plus the ranges
// the service seeds in chunks after it returns. No ranges (resolvers' routes failed, IPv4 list empty) = no key = full
// tunnel for this session.
inline QJsonObject peerTrafficConfig(QJsonObject config, const QStringList &ranges)
{
    config = killSwitchConfig(std::move(config));
    config.remove(rangesKey());
    if (!ranges.isEmpty())
        config.insert(rangesKey(), QJsonArray::fromStringList(ranges));
    return config;
}

// Whether the service may seed a session's ranges once enablePeerTraffic has run (review F3): with the kill switch on
// only if WindowsFirewall::enablePeerTraffic committed the session's peer filters. A refused peer transaction (the
// firewall has already turned the kill switch off by then) seeds nothing - the session stays a full tunnel, as 147.
inline bool seedAllowed(bool killSwitch, bool peerFirewallOk) { return !killSwitch || peerFirewallOk; }

// The service's reading of the key (IPC input): IPv4 addresses or CIDRs from /kMinPrefix to /32 only, duplicates once.
// Anything else in the list, or more than kMaxRanges entries, refuses the whole list - the session stays a full tunnel.
inline QStringList acceptRanges(const QJsonObject &config)
{
    QStringList out;
    const QJsonValue v = config.value(rangesKey());
    if (!v.isArray())
        return out;
    const QJsonArray a = v.toArray();
    if (a.size() > kMaxRanges)
        return {};
    QSet<QString> seen;
    for (const QJsonValue &e : a) {
        if (!e.isString())
            return {};
        const QString s = e.toString().trimmed();
        const QPair<QHostAddress, int> net = s.contains(QLatin1Char('/'))
                ? QHostAddress::parseSubnet(s)
                : qMakePair(QHostAddress(s), 32);
        if (net.first.isNull() || net.first.protocol() != QAbstractSocket::IPv4Protocol || net.second < kMinPrefix || net.second > 32)
            return {};
        if (!seen.contains(s)) {
            seen.insert(s);
            out << s;
        }
    }
    return out;
}

// What the seeder does to the system - the Windows service binds these to WindowsRouteMonitor and WindowsFirewall.
struct SeederOps {
    std::function<void()> beginBulk;                    // WindowsRouteMonitor::beginBulkExclusion
    std::function<void()> endBulk;                      // WindowsRouteMonitor::endBulkExclusion
    std::function<bool(const QStringList &)> permit;    // WindowsFirewall::allowExcludedTrafficChunk(chunk, permitKey())
    std::function<bool(const QString &)> route;         // WindowsRouteMonitor::addExclusionRoute
    std::function<bool()> removePermits;                // WindowsFirewall::disablePeerTraffic(permitKey()): committed?
    std::function<void()> removeRoutes;                 // the session's route monitor flushed and deleted
};

// One session's deferred seeding. start() opens the bulk window; each tick() places one chunk (permit, then routes) and
// says whether another is due; the last chunk closes the window. stop() ends the session whatever its state: no tick
// after it, the window closed, its permits and routes removed. A refused permit ends the seeding (the routes so far keep
// their permits; the rest stays in the tunnel - fail-closed, §15) but not the session: stop() still cleans it.
// A refused permit removal (review F4) keeps the permits tracked: every later stop() - and so every start() - asks
// again until the removal is committed. Every stop() also ends the session's generation: a tick scheduled before it
// is stale (SeederLoop).
class Seeder
{
public:
    explicit Seeder(SeederOps ops) : m_ops(std::move(ops)) { }

    // A new session: the previous one is stopped first. Returns whether a tick is due.
    bool start(const QStringList &ranges, bool permits)
    {
        stop();
        if (ranges.isEmpty())
            return false;
        m_pending = ranges;
        m_total = int(ranges.size());
        m_permits = permits;
        m_session = true;
        m_ops.beginBulk();
        m_bulkOpen = true;
        return true;
    }

    bool tick()
    {
        if (!m_session || m_pending.isEmpty()) {
            closeBulk();
            return false;
        }
        const QStringList chunk = m_pending.mid(0, kChunkSize);
        m_pending = m_pending.mid(int(chunk.size()));
        // Permit first, then the route: the reverse order would leave an address routed past the tunnel without its
        // permit for a moment, and the kill switch drops it (§15).
        if (m_permits) {
            if (!m_ops.permit(chunk)) {
                m_refused = true;
                m_pending.clear();
                closeBulk();
                return false;
            }
            m_permitted += int(chunk.size());
            m_anyPermit = true;
        }
        for (const QString &r : chunk) {
            if (m_ops.route(r))
                ++m_routed;
        }
        if (m_pending.isEmpty()) {
            closeBulk();
            return false;
        }
        return true;
    }

    void stop()
    {
        const bool had = m_session;
        ++m_generation;
        m_pending.clear();
        closeBulk();
        // Only a committed removal forgets the permits (F4): a refused one is asked again at the next stop.
        if (m_anyPermit && m_ops.removePermits())
            m_anyPermit = false;
        if (had)
            m_ops.removeRoutes();
        m_session = false;
        m_permits = false;
        m_refused = false;
        m_total = 0;
        m_routed = 0;
        m_permitted = 0;
    }

    bool active() const { return m_session; }
    bool permitsHeld() const { return m_anyPermit; } // permits placed and not yet removed (a refused removal included)
    quint64 generation() const { return m_generation; }
    bool seeding() const { return m_session && !m_pending.isEmpty(); }
    bool refused() const { return m_refused; }
    int total() const { return m_total; }
    int routed() const { return m_routed; }
    int permitted() const { return m_permitted; }
    int pending() const { return int(m_pending.size()); }

private:
    void closeBulk()
    {
        if (m_bulkOpen) {
            m_bulkOpen = false;
            m_ops.endBulk();
        }
    }

    SeederOps m_ops;
    QStringList m_pending;
    bool m_session = false;
    bool m_permits = false;
    bool m_bulkOpen = false;
    bool m_anyPermit = false;
    bool m_refused = false;
    int m_total = 0;
    int m_routed = 0;
    int m_permitted = 0;
    quint64 m_generation = 0;
};

// Drives a Seeder on the event loop: one chunk per 0 ms single shot, as Daemon's m_exclusionSeedTimer (§15: IPC calls
// and the route monitor's notifications run between two chunks). Every shot carries the generation of the session
// that scheduled it (review F6): a shot that outlived its session - a stop or a new start came first - does nothing,
// so it neither seeds the next session nor starts a second chain of ticks beside that session's own. The service binds
// post to QTimer::singleShot(0, ...); the host test binds it to a queue it delivers itself.
class SeederLoop
{
public:
    using Post = std::function<void(std::function<void()>)>;

    SeederLoop(Seeder &seeder, Post post, std::function<void()> finished)
        : m_seeder(seeder), m_post(std::move(post)), m_finished(std::move(finished))
    {
    }

    // The current session's next chunk on the next event-loop turn.
    void kick()
    {
        const quint64 g = m_seeder.generation();
        m_post([this, g]() { step(g); });
    }

private:
    void step(quint64 g)
    {
        if (g != m_seeder.generation())
            return; // a stale shot of an ended session
        if (m_seeder.tick())
            kick();
        else if (m_finished)
            m_finished();
    }

    Seeder &m_seeder;
    Post m_post;
    std::function<void()> m_finished;
};

// Follow-up review of PR #27 (F1): what the service did with the session's ranges, for the client's applied result. The
// service puts it into xrayRuntimeStatus under splitStatusKey() (XrayRuSplitWin::status); startSession runs inside
// enablePeerTraffic, so right after that call it says whether the seeding started: a refused peer transaction (kill
// switch), refused ranges or no tun adapter LUID leave no session.
inline QString splitStatusKey() { return QStringLiteral("avpn_ru_split"); }

inline QJsonObject splitStatus(const Seeder &s)
{
    return QJsonObject{{QStringLiteral("session"), s.active()},
                       {QStringLiteral("total"), s.total()},
                       {QStringLiteral("routed"), s.routed()},
                       {QStringLiteral("refused"), s.refused()}};
}

// The service accepted the session's ranges and seeds them (no route may be placed yet): for the client's journal only.
inline bool splitSeeding(const QJsonObject &runtimeStatus)
{
    const QJsonObject s = runtimeStatus.value(splitStatusKey()).toObject();
    return s.value(QStringLiteral("session")).toBool() && s.value(QStringLiteral("total")).toInt() > 0
        && !s.value(QStringLiteral("refused")).toBool();
}

// The client's reading: RU routes are really on the uplink - a seeding session that has placed at least one route and
// had no permit refused (final follow-up review, F1: a session accepted but not yet seeded, or one whose first deferred
// permit was refused, has no route). A status without the key (an older service) = not placed - the caption never claims
// what nobody confirmed. The client reads it right after enablePeerTraffic (no route yet: not placed) and on every stats
// poll of the running session (VpnConnectionTunnelControl::pollXrayRuntimeStatus), so it follows the seeding live.
inline bool splitPlaced(const QJsonObject &runtimeStatus)
{
    const QJsonObject s = runtimeStatus.value(splitStatusKey()).toObject();
    return s.value(QStringLiteral("session")).toBool() && s.value(QStringLiteral("total")).toInt() > 0
        && s.value(QStringLiteral("routed")).toInt() > 0 && !s.value(QStringLiteral("refused")).toBool();
}

} // namespace avpn::winxray

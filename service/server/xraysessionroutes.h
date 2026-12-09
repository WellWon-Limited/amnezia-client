#ifndef AVPN_XRAYSESSIONROUTES_H
#define AVPN_XRAYSESSIONROUTES_H

// AVPN (release 148, macOS: RU ranges left behind by an Xray session). The routes an Xray session places through the
// service (IpcServer::routeAddList -> RouterMac: the RU ranges of the split on the uplink gateway, ~8,700 of them, and
// the session's tunnel and resolver routes) belong to that session of the SERVICE and end with it - the way the
// AmneziaWG daemon inside the same service owns its exclusion routes (MacosRouteMonitor: removed on deactivate,
// whoever asked for it).
//
// Before: the only end of those routes was the app's VpnConnection, on its Disconnected/Error state, as a
// fire-and-forget clearSavedRoutes. On Quit the app ends the session on the VpnConnection thread and the thread
// stops right after: the waited teardown calls (xrayStop and the rest) reach the service, the unwaited
// clearSavedRoutes never leaves the process (Mac mini, 5.1.117 (147), 09.12: 8,674 RU ranges on the physical gateway
// after Quit, across a relaunch, until a later session ended). A service restart lost the list (RouterMac keeps it
// in memory only) and with it any way to remove them.
//
// Now (one owner, every end of a session):
//  - add      : only a route the table does not hold yet is the session's. A prefix already in the table (a user's
//               route, someone else's, whatever its gateway) is skipped: not added, not recorded, never deleted -
//               RouterMac's list never names it either. What is new is recorded durably first (an intent log, as
//               tribe_scan.h's Xray pair), then added. No record, no route past the tunnel: a record that cannot be
//               written (or a table that cannot be read) leaves the session without them - a full tunnel, logged -
//               and only routes via the session's own tunnel gateway (they go with its utun) are still placed. The
//               record's cap bounds what is added, not only what is written.
//  - core stop: the service's xrayStop IS the session's end (explicit disconnect, app quit, and the lost-client
//               teardown of a crashed app all end there) - its routes are removed there;
//  - core start over a session that never stopped: that session's routes go before the new one places its own
//               (a range left on an old gateway would keep the new one out: the kernel refuses a second route to
//               the same prefix);
//  - clear    : the app's clearSavedRoutes. It names no session, and it may come late - after the next session
//               started and placed its routes (VpnConnection's Disconnected of the previous one): while a core session
//               is open its routes are not the clear's (they end at that session's stop); with no core open it
//               removes what is left;
//  - service start: the record of a previous instance is recovered off the constructor (in batches on the service's
//               thread, IPC answering between them); any call that places or ends routes finishes it first. A
//               recorded route still in the table via the recorded gateway is ours and deleted; one gone, or now via
//               another gateway, is forgotten, never deleted.
// A record entry leaves the record only when its route is proven gone (absent from the table read after the removal)
// or not ours (another gateway holds the prefix). A failed table read or removal keeps it for the next stop / start /
// service start, at most kSessionRouteRemoveTries passes (counted in the record) - then it is forgotten, logged.
// A network change re-applies the ranges through the session's rebuild (the app's wake check / reconnect stops the
// session - its ranges end here - and the next session places them on the new gateway).
//
// Pure (QtCore + QtNetwork's QHostAddress, header-only): service/server/tests/xray_session_routes_check.cpp
// (build_xray_session_routes.sh); call sites - client/core/serviceEngine/tests/check_mac_xray_routes_owner_wiring.sh.

#include <QByteArray>
#include <QDebug>
#include <QPair>
#include <QHash>
#include <QHostAddress>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include <functional>
#include <utility>

namespace avpn {

// One IPv4 route of a session: destination prefix and gateway (host order).
struct SessionRoute
{
    quint32 dst = 0;
    int prefix = 0; // 1..32 (never a default route)
    quint32 gateway = 0;

    bool operator==(const SessionRoute &o) const { return dst == o.dst && prefix == o.prefix && gateway == o.gateway; }
    quint64 key() const { return (quint64(dst) << 32) | (quint64(gateway) & 0xFFFFFFFFu); }
    QString cidr() const { return QHostAddress(dst).toString() + QLatin1Char('/') + QString::number(prefix); }
    QString gatewayText() const { return QHostAddress(gateway).toString(); }
};

inline size_t qHash(const SessionRoute &r, size_t seed = 0)
{
    return ::qHash(r.key(), seed) ^ size_t(r.prefix);
}

inline constexpr int kSessionRoutesMax = 65536;   // the record never names more (the RU seed is ~8,700)
inline constexpr int kSessionRouteRemoveTries = 3; // passes that failed to prove a recorded route gone, then forgotten
inline constexpr int kSessionRoutesRecoveryBatch = 256; // removals per turn of the service's event loop at its start

inline quint32 sessionRouteMask(int prefix)
{
    return prefix <= 0 ? 0u : (prefix >= 32 ? 0xFFFFFFFFu : 0xFFFFFFFFu << (32 - prefix));
}

// What RouterMac::routeAddList(gw, ips) places: IPv4 "a.b.c.d/n" or a host "a.b.c.d" via an IPv4 gateway. Anything
// RouterMac refuses (an IPv6 prefix, an empty or IPv6 gateway) and a default route are not routes of the session.
// The destination is masked to its prefix, as the kernel stores it; duplicates once.
inline QList<SessionRoute> sessionRoutesOf(const QString &gateway, const QStringList &ips)
{
    QList<SessionRoute> out;
    const QHostAddress gw(gateway.trimmed());
    if (gw.protocol() != QAbstractSocket::IPv4Protocol || gw.toIPv4Address() == 0)
        return out;
    QSet<SessionRoute> seen;
    for (const QString &raw : ips) {
        const QString s = raw.trimmed();
        const int slash = s.indexOf(QLatin1Char('/'));
        const QHostAddress a(slash < 0 ? s : s.left(slash));
        if (a.protocol() != QAbstractSocket::IPv4Protocol)
            continue;
        int prefix = 32;
        if (slash >= 0) {
            bool ok = false;
            prefix = s.mid(slash + 1).toInt(&ok);
            if (!ok || prefix < 1 || prefix > 32)
                continue;
        }
        const SessionRoute r{ a.toIPv4Address() & sessionRouteMask(prefix), prefix, gw.toIPv4Address() };
        if (!seen.contains(r)) {
            seen.insert(r);
            out << r;
        }
    }
    return out;
}

// The record: one line each, "route <dst hex> <prefix> <gateway hex>[ <failed passes>]".
inline QByteArray sessionRoutesRecord(const QList<SessionRoute> &routes, const QHash<SessionRoute, int> &tries = {})
{
    QByteArray out;
    out.reserve(routes.size() * 30);
    for (const SessionRoute &r : routes) {
        out += QByteArray("route ") + QByteArray::number(r.dst, 16) + ' ' + QByteArray::number(r.prefix) + ' '
               + QByteArray::number(r.gateway, 16);
        if (const int t = tries.value(r, 0); t > 0)
            out += ' ' + QByteArray::number(t);
        out += '\n';
    }
    return out;
}

// Only well-formed lines count (a torn or foreign record names nothing that could be deleted); bounded. `tries` gets
// the failed passes of each route that has any.
inline QList<SessionRoute> parseSessionRoutesRecord(const QByteArray &record, QHash<SessionRoute, int> *tries = nullptr)
{
    QList<SessionRoute> out;
    QSet<SessionRoute> seen;
    for (const QByteArray &line : record.split('\n')) {
        const QList<QByteArray> f = line.trimmed().split(' ');
        if ((f.size() != 4 && f.size() != 5) || f.at(0) != "route")
            continue;
        bool ok1 = false, ok2 = false, ok3 = false, ok4 = true;
        SessionRoute r;
        r.dst = f.at(1).toUInt(&ok1, 16);
        r.prefix = f.at(2).toInt(&ok2);
        r.gateway = f.at(3).toUInt(&ok3, 16);
        const int t = f.size() == 5 ? f.at(4).toInt(&ok4) : 0;
        if (!ok1 || !ok2 || !ok3 || !ok4 || t < 0 || r.prefix < 1 || r.prefix > 32 || r.gateway == 0
            || (r.dst & ~sessionRouteMask(r.prefix)) != 0 || seen.contains(r))
            continue;
        seen.insert(r);
        out << r;
        if (tries && t > 0)
            tries->insert(r, t);
        if (out.size() >= kSessionRoutesMax)
            break;
    }
    return out;
}

// The table as the owner reads it: one entry per unscoped IPv4 prefix -> its IPv4 gateway (0: a route without one,
// an interface route). The kernel keeps one unscoped route per prefix.
using SessionRouteTable = QHash<QPair<quint32, int>, quint32>;

inline SessionRouteTable sessionRouteTable(const QList<SessionRoute> &live)
{
    SessionRouteTable t;
    for (const SessionRoute &r : live)
        t.insert(qMakePair(r.dst, r.prefix), r.gateway);
    return t;
}

// A recorded route is in the table as ours: its prefix, via its gateway.
inline bool sessionRouteHeld(const SessionRouteTable &t, const SessionRoute &r)
{
    const auto it = t.constFind(qMakePair(r.dst, r.prefix));
    return it != t.constEnd() && it.value() == r.gateway;
}

// Service start: which recorded routes are ours to delete. `live` = the table's unscoped IPv4 routes. A recorded route
// present via the recorded gateway is ours (its session died with the previous instance); absent (a reboot, an
// interface that went away, a removal) or present via another gateway (someone else's now) - forgotten.
inline QList<SessionRoute> sessionRoutesToRecover(const QList<SessionRoute> &recorded, const QList<SessionRoute> &live)
{
    const SessionRouteTable table = sessionRouteTable(live);
    QList<SessionRoute> ours;
    for (const SessionRoute &r : recorded)
        if (sessionRouteHeld(table, r))
            ours << r;
    return ours;
}

// What RouterMac is given for a route (`route add -host` for a /32, as the app names hosts).
inline QString sessionRouteArg(const SessionRoute &r)
{
    return r.prefix == 32 ? QHostAddress(r.dst).toString() : r.cidr();
}

// The service's owner of the session's routes (IpcServer, macOS). Main thread only, like every QtRO slot.
class XraySessionRoutes
{
public:
    struct Ops
    {
        std::function<int(const QString &gateway, const QStringList &ips)> add; // Router::routeAddList
        std::function<bool()> clear;                    // Router::clearSavedRoutes (RouterMac's list: what add was given)
        std::function<bool(const SessionRoute &r)> remove; // one route
        std::function<bool(QList<SessionRoute> &live)> table; // the unscoped IPv4 routes; false = the table was not read
        std::function<bool(quint32 gateway)> endsWithTunnel;  // a route via this gateway goes with the session's utun
        std::function<QByteArray()> recordRead;
        std::function<bool(const QByteArray &bytes)> recordWrite; // "" removes the record
        std::function<void(std::function<void()>)> later;         // run on this thread after the pending events
    };

    explicit XraySessionRoutes(Ops ops) : m_ops(std::move(ops)) {}

    // IpcServer::routeAddList. Returns how many of the asked routes the table holds now (a prefix that was there
    // already counts, as RouterMac counted it).
    int add(const QString &gateway, const QStringList &ips)
    {
        finishRecovery();
        const QList<SessionRoute> asked = sessionRoutesOf(gateway, ips);
        if (asked.isEmpty())
            return 0;
        QList<SessionRoute> live;
        if (!readTable(live)) {
            qWarning().noquote() << "[xray] routes: the routing table was not read -" << asked.size()
                                 << "routes via" << gateway << "not placed";
            return 0;
        }
        const SessionRouteTable table = sessionRouteTable(live);
        const QSet<SessionRoute> pendingSet(m_pending.cbegin(), m_pending.cend());
        QSet<SessionRoute> adopted;
        int inPlace = 0;
        int foreign = 0;
        QList<SessionRoute> fresh;
        for (const SessionRoute &r : asked) {
            if (m_set.contains(r)) {
                ++inPlace;
                continue;
            }
            if (table.contains(qMakePair(r.dst, r.prefix))) {
                ++inPlace;
                if (sessionRouteHeld(table, r) && pendingSet.contains(r)) {
                    adopted.insert(r); // a route of an earlier session not yet proven gone: ours, it ends with this one
                    m_tries.remove(r);
                    m_set.insert(r);
                    m_list << r;
                } else {
                    ++foreign; // there before us: never ours
                }
                continue;
            }
            fresh << r;
        }
        if (!adopted.isEmpty())
            m_pending.removeIf([&](const SessionRoute &r) { return adopted.contains(r); });
        if (foreign > 0)
            qInfo().noquote() << "[xray] routes:" << foreign << "of" << asked.size() << "via" << gateway
                              << "already in the table - left as they are, not the session's";
        const qsizetype room = qMax<qsizetype>(0, kSessionRoutesMax - m_list.size() - m_pending.size());
        if (fresh.size() > room) {
            qWarning().noquote() << "[xray] routes:" << (fresh.size() - room) << "over the record's cap - not placed";
            fresh.resize(room);
        }
        if (fresh.isEmpty())
            return inPlace;

        const bool viaTunnel = m_ops.endsWithTunnel && m_ops.endsWithTunnel(fresh.first().gateway);
        bool recorded = false;
        if (!m_unrecorded) {
            recorded = write(sessionRoutesRecord(m_list + fresh + m_pending, m_tries));
            if (!recorded)
                m_unrecorded = true; // the rest of this session places nothing past the tunnel
        }
        if (!recorded && !viaTunnel) {
            qWarning().noquote() << "[xray] routes: the record was not written -" << fresh.size() << "routes via"
                                 << gateway << "not placed, full tunnel for this session";
            return inPlace;
        }
        QStringList args;
        args.reserve(fresh.size());
        for (const SessionRoute &r : fresh) {
            m_set.insert(r);
            m_list << r;
            args << sessionRouteArg(r);
        }
        return inPlace + (m_ops.add ? m_ops.add(gateway, args) : 0);
    }

    // IpcServer::clearSavedRoutes - the app's, on its Disconnected / Error. It names no session: while a core session
    // is open (a late clear of the previous one) that session's routes stay - they end at its stop; what an earlier
    // pass left is retried either way.
    bool clear()
    {
        finishRecovery();
        if (m_coreOpen) {
            qInfo().noquote() << "[xray] routes: a clear while a session is open - its" << m_list.size()
                              << "routes stay until its stop";
            return retryPending();
        }
        return endAll();
    }

    // IpcServer::xrayStart, before the core starts: `previousOpen` = the service's ledger still holds a session that
    // never stopped - its routes end before the new session places its own. What an earlier pass left is retried.
    void onCoreStart(bool previousOpen)
    {
        finishRecovery();
        if (previousOpen || m_coreOpen)
            endAll();
        else
            retryPending();
        m_coreOpen = true;
    }

    // IpcServer::xrayStop: the session is over, whoever ended it.
    void onCoreStop()
    {
        m_coreOpen = false;
        endAll();
    }

    // Service start (IpcServer's constructor): the routes a previous instance recorded and left are removed later,
    // in batches, on this thread; a call that places or ends routes finishes it first.
    void startRecovery()
    {
        const QByteArray bytes = m_ops.recordRead ? m_ops.recordRead() : QByteArray();
        if (bytes.isEmpty())
            return;
        m_tries.clear();
        m_pending = parseSessionRoutesRecord(bytes, &m_tries);
        m_recovery = Recovery::Read;
        m_recoveryQueue.clear();
        m_recoveryAt = 0;
        m_recoveryRemoved = 0;
        if (m_pending.isEmpty()) {
            finishRecoveryPass(); // a torn record: nothing it names could be ours
            return;
        }
        scheduleRecovery();
    }

    // Runs the rest of the recovery now (the next session's routes must not meet the previous instance's).
    void finishRecovery()
    {
        while (m_recovery != Recovery::Idle)
            recoveryStep();
    }

    bool recovering() const { return m_recovery != Recovery::Idle; }
    int recorded() const { return int(m_list.size()); }
    int pending() const { return int(m_pending.size()); }
    bool recordOk() const { return m_recordOk; }
    int recoveredRemoved() const { return m_recoveryRemoved; }

private:
    enum class Recovery { Idle, Read, Remove, Verify };

    bool write(const QByteArray &bytes)
    {
        m_recordOk = m_ops.recordWrite ? m_ops.recordWrite(bytes) : false;
        return m_recordOk;
    }
    void writeRecord()
    {
        if (!write(m_list.isEmpty() && m_pending.isEmpty() ? QByteArray()
                                                           : sessionRoutesRecord(m_list + m_pending, m_tries)))
            qWarning().noquote() << "[xray] routes: the record was not written";
    }
    bool readTable(QList<SessionRoute> &live) const { return m_ops.table && m_ops.table(live); }

    // A pass that did not prove these gone: kept for the next one, or forgotten after kSessionRouteRemoveTries.
    void keepFailed(const QList<SessionRoute> &failed)
    {
        int forgotten = 0;
        for (const SessionRoute &r : failed) {
            const int t = m_tries.value(r, 0) + 1;
            if (t >= kSessionRouteRemoveTries) {
                m_tries.remove(r);
                ++forgotten;
                continue;
            }
            m_tries.insert(r, t);
            m_pending << r;
        }
        if (!failed.isEmpty())
            qWarning().noquote() << "[xray] routes:" << (failed.size() - forgotten) << "not proven removed - kept for the next pass;"
                                 << forgotten << "forgotten after" << kSessionRouteRemoveTries << "passes";
    }

    // Removes what is still ours of `routes` and keeps in m_pending only what is not proven gone.
    void settle(const QList<SessionRoute> &routes)
    {
        QList<SessionRoute> live;
        if (!readTable(live)) {
            keepFailed(routes);
            return;
        }
        QList<SessionRoute> held;
        {
            const SessionRouteTable table = sessionRouteTable(live);
            for (const SessionRoute &r : routes)
                if (sessionRouteHeld(table, r))
                    held << r; // absent, or via another gateway (not ours any more): forgotten
        }
        for (const SessionRoute &r : held)
            if (m_ops.remove)
                m_ops.remove(r);
        if (held.isEmpty())
            return;
        verify(held);
    }

    // After the removals: what the table still holds as ours stays recorded.
    void verify(const QList<SessionRoute> &removed)
    {
        QList<SessionRoute> live;
        if (!readTable(live)) {
            keepFailed(removed);
            return;
        }
        const SessionRouteTable table = sessionRouteTable(live);
        QList<SessionRoute> left;
        for (const SessionRoute &r : removed)
            if (sessionRouteHeld(table, r))
                left << r;
            else
                m_tries.remove(r);
        keepFailed(left);
    }

    // The end of every route the owner knows: the session's (RouterMac's list goes with them) and what earlier passes
    // left. True when the table holds none of them any more.
    bool endAll()
    {
        finishRecovery();
        const bool cleared = m_ops.clear ? m_ops.clear() : true;
        QList<SessionRoute> all = m_list + m_pending;
        m_list.clear();
        m_set.clear();
        m_pending.clear();
        m_unrecorded = false;
        settle(all);
        writeRecord();
        return cleared && m_pending.isEmpty();
    }

    bool retryPending()
    {
        finishRecovery();
        if (m_pending.isEmpty())
            return true;
        const QList<SessionRoute> pending = std::exchange(m_pending, {});
        settle(pending);
        writeRecord();
        return m_pending.isEmpty();
    }

    void scheduleRecovery()
    {
        if (!m_ops.later) {
            finishRecovery();
            return;
        }
        const quint64 epoch = m_recoveryEpoch;
        m_ops.later([this, epoch]() {
            if (epoch != m_recoveryEpoch || m_recovery == Recovery::Idle)
                return;
            recoveryStep();
            if (m_recovery != Recovery::Idle)
                scheduleRecovery();
        });
    }

    void recoveryStep()
    {
        switch (m_recovery) {
        case Recovery::Idle:
            return;
        case Recovery::Read: {
            QList<SessionRoute> live;
            if (!readTable(live)) {
                keepFailed(std::exchange(m_pending, {}));
                finishRecoveryPass();
                return;
            }
            m_recoveryQueue = sessionRoutesToRecover(m_pending, live);
            m_recovery = m_recoveryQueue.isEmpty() ? Recovery::Verify : Recovery::Remove;
            return;
        }
        case Recovery::Remove: {
            const qsizetype end = qMin(m_recoveryQueue.size(), m_recoveryAt + kSessionRoutesRecoveryBatch);
            for (; m_recoveryAt < end; ++m_recoveryAt)
                if (m_ops.remove)
                    m_ops.remove(m_recoveryQueue.at(m_recoveryAt));
            if (m_recoveryAt >= m_recoveryQueue.size())
                m_recovery = Recovery::Verify;
            return;
        }
        case Recovery::Verify: {
            const QList<SessionRoute> queue = std::exchange(m_recoveryQueue, {});
            QHash<SessionRoute, int> tries;
            for (const SessionRoute &r : queue)
                if (m_tries.contains(r))
                    tries.insert(r, m_tries.value(r));
            m_tries = tries; // what the first read did not find as ours is forgotten
            m_pending.clear();
            verify(queue);
            m_recoveryRemoved = int(queue.size() - m_pending.size());
            finishRecoveryPass();
            return;
        }
        }
    }

    void finishRecoveryPass()
    {
        m_recovery = Recovery::Idle;
        ++m_recoveryEpoch;
        writeRecord();
        qInfo().noquote() << "[xray] routes of an earlier service instance's session: removed" << m_recoveryRemoved
                          << "- kept for a later pass" << m_pending.size();
    }

    Ops m_ops;
    QList<SessionRoute> m_list;     // the open session's (and, with no core open, whatever the app placed)
    QSet<SessionRoute> m_set;
    QList<SessionRoute> m_pending;  // earlier sessions' routes not proven gone
    QHash<SessionRoute, int> m_tries; // failed passes of m_pending's routes
    bool m_coreOpen = false;
    bool m_unrecorded = false;      // a record write failed in this session: nothing more past the tunnel
    bool m_recordOk = true;
    Recovery m_recovery = Recovery::Idle;
    QList<SessionRoute> m_recoveryQueue;
    qsizetype m_recoveryAt = 0;
    quint64 m_recoveryEpoch = 0;
    int m_recoveryRemoved = 0;
};

} // namespace avpn

#endif // AVPN_XRAYSESSIONROUTES_H

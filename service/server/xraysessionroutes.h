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
//  - add      : the routes are recorded durably first (an intent log, as tribe_scan.h's Xray pair), then added;
//  - clear    : the app's clearSavedRoutes (explicit disconnect / error) - removed, record cleared;
//  - core stop: the service's xrayStop IS the session's end (explicit disconnect, app quit, and the lost-client
//               teardown of a crashed app all end there) - its routes are removed there;
//  - core start over a session that never stopped: that session's routes go before the new one places its own
//               (a range left on an old gateway would keep the new one out: the kernel refuses a second route to
//               the same prefix);
//  - service start: the record of a previous instance is recovered - a recorded route still in the table via the
//               recorded gateway is ours and deleted; one gone, or now via another gateway, is forgotten, never
//               deleted.
// A network change re-applies the ranges through the session's rebuild (the app's wake check / reconnect stops the
// session - its ranges end here - and the next session places them on the new gateway).
//
// Pure (QtCore + QtNetwork's QHostAddress, header-only): service/server/tests/xray_session_routes_check.cpp
// (build_xray_session_routes.sh); call sites - client/core/serviceEngine/tests/check_mac_xray_routes_owner_wiring.sh.

#include <QByteArray>
#include <QHash>
#include <QHostAddress>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include <functional>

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

inline constexpr int kSessionRoutesMax = 65536; // the record never names more (the RU seed is ~8,700)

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

// The record: one line each, "route <dst hex> <prefix> <gateway hex>".
inline QByteArray sessionRoutesRecord(const QList<SessionRoute> &routes)
{
    QByteArray out;
    out.reserve(routes.size() * 28);
    for (const SessionRoute &r : routes)
        out += QByteArray("route ") + QByteArray::number(r.dst, 16) + ' ' + QByteArray::number(r.prefix) + ' '
               + QByteArray::number(r.gateway, 16) + '\n';
    return out;
}

// Only well-formed lines count (a torn or foreign record names nothing that could be deleted); bounded.
inline QList<SessionRoute> parseSessionRoutesRecord(const QByteArray &record)
{
    QList<SessionRoute> out;
    QSet<SessionRoute> seen;
    for (const QByteArray &line : record.split('\n')) {
        const QList<QByteArray> f = line.trimmed().split(' ');
        if (f.size() != 4 || f.at(0) != "route")
            continue;
        bool ok1 = false, ok2 = false, ok3 = false;
        SessionRoute r;
        r.dst = f.at(1).toUInt(&ok1, 16);
        r.prefix = f.at(2).toInt(&ok2);
        r.gateway = f.at(3).toUInt(&ok3, 16);
        if (!ok1 || !ok2 || !ok3 || r.prefix < 1 || r.prefix > 32 || r.gateway == 0
            || (r.dst & ~sessionRouteMask(r.prefix)) != 0 || seen.contains(r))
            continue;
        seen.insert(r);
        out << r;
        if (out.size() >= kSessionRoutesMax)
            break;
    }
    return out;
}

// Service start: which recorded routes are ours to delete. `live` = the table's unscoped IPv4 gateway routes. A
// recorded route present via the recorded gateway is ours (its session died with the previous instance); absent (a
// reboot, an interface that went away, a removal) or present via another gateway (someone else's now) - forgotten.
inline QList<SessionRoute> sessionRoutesToRecover(const QList<SessionRoute> &recorded, const QList<SessionRoute> &live)
{
    QSet<SessionRoute> table;
    for (const SessionRoute &r : live)
        table.insert(r);
    QList<SessionRoute> ours;
    for (const SessionRoute &r : recorded)
        if (table.contains(r))
            ours << r;
    return ours;
}

// The service's owner of the session's routes (IpcServer, macOS). Main thread only, like every QtRO slot.
class XraySessionRoutes
{
public:
    struct Ops
    {
        std::function<int(const QString &gateway, const QStringList &ips)> add; // Router::routeAddList
        std::function<bool()> clear;                                           // Router::clearSavedRoutes
        std::function<bool(const SessionRoute &r)> remove;                     // one route (recovery only)
        std::function<QByteArray()> recordRead;
        std::function<bool(const QByteArray &bytes)> recordWrite;              // "" removes the record
    };

    explicit XraySessionRoutes(Ops ops) : m_ops(std::move(ops)) {}

    // IpcServer::routeAddList. Recorded before the add: a service killed between the two leaves a record that names
    // more than the table holds, and the recovery deletes only what it finds there. A record that cannot be written
    // never fails the add (the session works; only a later service restart could not remove those routes).
    int add(const QString &gateway, const QStringList &ips)
    {
        bool grew = false;
        for (const SessionRoute &r : sessionRoutesOf(gateway, ips)) {
            if (m_set.contains(r) || m_list.size() >= kSessionRoutesMax)
                continue;
            m_set.insert(r);
            m_list << r;
            grew = true;
        }
        if (grew)
            m_recordOk = write(sessionRoutesRecord(m_list));
        return m_ops.add ? m_ops.add(gateway, ips) : 0;
    }

    // IpcServer::clearSavedRoutes (the app's Disconnected / Error, the lost-client teardown) and every end below.
    bool clear()
    {
        const bool ok = m_ops.clear ? m_ops.clear() : true;
        m_list.clear();
        m_set.clear();
        m_recordOk = write(QByteArray());
        return ok;
    }

    // IpcServer::xrayStart, before the core starts: `previousOpen` = the service's ledger still holds a session that
    // never stopped - its routes end before the new session places its own.
    void onCoreStart(bool previousOpen)
    {
        if (previousOpen)
            clear();
    }

    // IpcServer::xrayStop: the session is over, whoever ended it.
    void onCoreStop() { clear(); }

    // Service start, before any session: the routes a previous instance recorded and left. Returns how many were
    // deleted. The record is emptied either way (what could not be deleted is not ours to retry forever).
    int recover(const QList<SessionRoute> &live)
    {
        const QByteArray bytes = m_ops.recordRead ? m_ops.recordRead() : QByteArray();
        if (bytes.isEmpty())
            return 0;
        int removed = 0;
        for (const SessionRoute &r : sessionRoutesToRecover(parseSessionRoutesRecord(bytes), live))
            removed += (m_ops.remove && m_ops.remove(r)) ? 1 : 0;
        write(QByteArray());
        return removed;
    }

    int recorded() const { return int(m_list.size()); }
    bool recordOk() const { return m_recordOk; }

private:
    bool write(const QByteArray &bytes) { return m_ops.recordWrite ? m_ops.recordWrite(bytes) : false; }

    Ops m_ops;
    QList<SessionRoute> m_list;
    QSet<SessionRoute> m_set;
    bool m_recordOk = true;
};

} // namespace avpn

#endif // AVPN_XRAYSESSIONROUTES_H

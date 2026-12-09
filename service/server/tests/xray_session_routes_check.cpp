// AVPN service/server - the routes of an Xray session are the service session's (xraysessionroutes.h, release 148).
// Field data (Mac mini, 5.1.117 (147), 09.12, ~/avpn-build/rel-147/logs/mac-upgrade-test.log): own Xray with the RU
// split, app Quit -> tun2socks, utun, pf and DNS torn down, 8,674 RU ranges left on the physical gateway (8,679 routes
// via 192.168.0.1 against a baseline of 5), across a relaunch, until a later session ended; the service log shows the
// app's xrayStop and no clearSavedRoutes.
//
// FakeService below is the service's side as ipc/ipcserver.cpp drives it: RouterMac (a list of what it added; a
// delete names the route and its gateway) over a kernel table (one route per prefix: a second add of the same prefix
// is refused, EEXIST), and the durable record. `owner = false` is the 147 service (no session owner): the scenarios
// that end with leftover routes there are the field failure, reproduced; with the owner they end at the baseline.
// The app's side is the order of its IPC calls per path (client/core/protocols/xrayProtocol.cpp endSession,
// client/vpnConnection.cpp onConnectionStateChanged, ipc/ipcserver.cpp onProcessControllerLost).
// Build and run: service/server/tests/build_xray_session_routes.sh
#include "../xraysessionroutes.h"

#include <QHash>
#include <QPair>

#include <cstdio>
#include <memory>

static int g_failed = 0;
static int g_total = 0;

#define CHECK(expr)                                                                                 \
    do {                                                                                            \
        ++g_total;                                                                                  \
        if (!(expr)) {                                                                              \
            ++g_failed;                                                                             \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #expr);                       \
        }                                                                                           \
    } while (0)

using avpn::SessionRoute;
using avpn::XraySessionRoutes;

namespace {

const QString kGwA = QStringLiteral("192.168.0.1");  // the Wi-Fi the session started on
const QString kGwB = QStringLiteral("10.20.0.1");    // the network after a change
const QString kOther = QStringLiteral("172.16.5.1"); // someone else's gateway
const QString kTunGw = QStringLiteral("10.33.0.2");  // utun22

// A slice of the RU seed: /16s from 95.0.0.0 on - distinct prefixes, enough to stand for the ~8,700.
QStringList ruRanges(int n)
{
    QStringList out;
    for (int i = 0; i < n; ++i)
        out << QStringLiteral("%1.%2.0.0/16").arg(95 + i / 256).arg(i % 256);
    return out;
}

struct Kernel
{
    QHash<QPair<quint32, int>, quint32> table; // (dst, prefix) -> gateway

    bool add(const SessionRoute &r)
    {
        const auto k = qMakePair(r.dst, r.prefix);
        if (table.contains(k))
            return false; // EEXIST: the route already there stays as it is
        table.insert(k, r.gateway);
        return true;
    }
    bool remove(const SessionRoute &r)
    {
        const auto k = qMakePair(r.dst, r.prefix);
        if (!table.contains(k) || table.value(k) != r.gateway)
            return false; // ESRCH
        table.remove(k);
        return true;
    }
    int via(const QString &gw) const
    {
        const quint32 g = QHostAddress(gw).toIPv4Address();
        int n = 0;
        for (auto it = table.constBegin(); it != table.constEnd(); ++it)
            n += it.value() == g ? 1 : 0;
        return n;
    }
    QList<SessionRoute> live() const
    {
        QList<SessionRoute> out;
        for (auto it = table.constBegin(); it != table.constEnd(); ++it)
            out << SessionRoute{ it.key().first, it.key().second, it.value() };
        return out;
    }
};

// One service instance (its memory dies with it; the kernel and the disk do not).
struct FakeService
{
    Kernel *kernel;
    QByteArray *disk;
    bool owner;
    bool diskFails = false;
    bool ledgerOpen = false;
    QList<SessionRoute> routerMacAdded; // RouterMac::m_addedRoutes
    std::unique_ptr<XraySessionRoutes> routes;

    FakeService(Kernel *k, QByteArray *d, bool withOwner) : kernel(k), disk(d), owner(withOwner)
    {
        XraySessionRoutes::Ops ops;
        ops.add = [this](const QString &gw, const QStringList &ips) { return routerAdd(gw, ips); };
        ops.clear = [this] { return routerClear(); };
        ops.remove = [this](const SessionRoute &r) { return kernel->remove(r); };
        ops.recordRead = [this] { return *disk; };
        ops.recordWrite = [this](const QByteArray &b) {
            if (diskFails)
                return false;
            *disk = b;
            return true;
        };
        routes = std::make_unique<XraySessionRoutes>(ops);
        if (owner) // IpcServer's constructor
            routes->recover(kernel->live());
    }

    // RouterMac::routeAddList: `route add` per entry, recorded whatever the kernel answered.
    int routerAdd(const QString &gw, const QStringList &ips)
    {
        int n = 0;
        for (const SessionRoute &r : avpn::sessionRoutesOf(gw, ips)) {
            kernel->add(r);
            routerMacAdded << r;
            ++n;
        }
        return n;
    }
    bool routerClear()
    {
        int n = 0;
        for (const SessionRoute &r : routerMacAdded)
            n += kernel->remove(r) ? 1 : 0;
        const bool ok = n == routerMacAdded.size();
        routerMacAdded.clear();
        return ok;
    }

    // ---- the IPC slots, as ipc/ipcserver.cpp handles them ------------------------------------------------------
    int routeAddList(const QString &gw, const QStringList &ips) { return owner ? routes->add(gw, ips) : routerAdd(gw, ips); }
    bool clearSavedRoutes() { return owner ? routes->clear() : routerClear(); }
    void xrayStart()
    {
        if (owner)
            routes->onCoreStart(ledgerOpen);
        ledgerOpen = true;
    }
    void xrayStop()
    {
        ledgerOpen = false;
        if (owner)
            routes->onCoreStop();
    }
};

// XrayProtocol::start + setupRouting in the split mode (the calls that reach the service, in order).
void sessionUp(FakeService &s, const QString &uplinkGw, const QStringList &ranges)
{
    s.xrayStart();
    s.routeAddList(kTunGw, { "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2",
                             "128.0.0.0/1" });
    s.routeAddList(kTunGw, { "1.1.1.1", "8.8.8.8" });
    s.routeAddList(uplinkGw, ranges);
}

// The tun device goes with the session (RouterMac::deleteTun is a no-op; the kernel drops the utun's routes itself).
void tunGone(Kernel &k)
{
    const quint32 tun = QHostAddress(kTunGw).toIPv4Address();
    for (auto it = k.table.begin(); it != k.table.end();)
        it = it.value() == tun ? k.table.erase(it) : std::next(it);
}

// The app's end of a session, per path.
void explicitDisconnect(FakeService &s) // XrayProtocol::stop -> teardown (waited) -> Disconnected -> clearSavedRoutes
{
    s.xrayStop();
    tunGone(*s.kernel);
    s.clearSavedRoutes();
}
void appQuit(FakeService &s) // the same stop on the VpnConnection thread, which ends before the unwaited request leaves
{
    s.xrayStop();
    tunGone(*s.kernel);
}
void appCrash(FakeService &s) // IpcServer::onProcessControllerLost, EndSessionThenChild
{
    s.xrayStop();
    tunGone(*s.kernel);
    s.clearSavedRoutes();
}

void recordFormat()
{
    const QList<SessionRoute> rs = avpn::sessionRoutesOf(kGwA, { "95.167.245.92/16", "95.167.0.0/16", "77.88.8.8",
                                                               "2a02:6b8::/32", "0.0.0.0/0", "10.0.0.0/33", "junk",
                                                               " 5.8.0.0/13 " });
    CHECK(rs.size() == 3); // masked to its prefix and once; host; trimmed - IPv6, default, bad prefix, junk dropped
    CHECK(rs.at(0) == (SessionRoute{ 0x5FA70000u, 16, 0xC0A80001u }));
    CHECK(rs.at(1) == (SessionRoute{ 0x4D580808u, 32, 0xC0A80001u }));
    CHECK(rs.at(2) == (SessionRoute{ 0x05080000u, 13, 0xC0A80001u }));
    CHECK(rs.at(0).cidr() == QStringLiteral("95.167.0.0/16") && rs.at(0).gatewayText() == kGwA);
    CHECK(avpn::sessionRoutesOf(QStringLiteral("fe80::1"), { "95.167.0.0/16" }).isEmpty()); // RouterMac refuses it
    CHECK(avpn::sessionRoutesOf(QString(), { "95.167.0.0/16" }).isEmpty());

    CHECK(avpn::parseSessionRoutesRecord(avpn::sessionRoutesRecord(rs)) == rs);
    const QList<SessionRoute> seed = avpn::sessionRoutesOf(kGwA, ruRanges(8674));
    CHECK(seed.size() == 8674 && avpn::parseSessionRoutesRecord(avpn::sessionRoutesRecord(seed)) == seed);
    CHECK(avpn::parseSessionRoutesRecord("garbage\nroute 5fa70000\nroute 5fa70001 16 c0a80001\nroute 5fa70000 0 c0a80001\n"
                                         "route 5fa70000 16 0\nroute 5fa70000 33 c0a80001\nhalf 0 c0a80001 7\n")
                  .isEmpty()); // torn, not masked, default, no gateway, bad prefix, a foreign line
}

// The field failure on the 147 service, and the same paths with the owner.
void endsOfASession()
{
    const QStringList ru = ruRanges(8674);
    for (const bool owner : { false, true }) {
        {
            Kernel k;
            QByteArray disk;
            FakeService s(&k, &disk, owner);
            sessionUp(s, kGwA, ru);
            CHECK(k.via(kGwA) == 8674);
            appQuit(s);
            if (!owner)
                CHECK(k.via(kGwA) == 8674); // 147: the ranges outlive the quit (the field log: 8,679 vs baseline 5)
            else
                CHECK(k.table.isEmpty() && disk.isEmpty()); // the session's end in the service removed them
            // ... and the relaunch without a connect changes nothing either way (a new app, the same service).
            CHECK(k.via(kGwA) == (owner ? 0 : 8674));
        }
        {
            Kernel k;
            QByteArray disk;
            FakeService s(&k, &disk, owner);
            sessionUp(s, kGwA, ru);
            explicitDisconnect(s);
            CHECK(k.table.isEmpty()); // both services: the app's clearSavedRoutes arrived (the owner had removed them)
            CHECK(!owner || disk.isEmpty());
        }
        {
            Kernel k;
            QByteArray disk;
            FakeService s(&k, &disk, owner);
            sessionUp(s, kGwA, ru);
            appCrash(s);
            CHECK(k.table.isEmpty());
        }
    }
}

// The service itself dies under a session (killed, crashed, replaced by an update): its memory goes, the kernel keeps
// the routes, the disk keeps the record.
void serviceRestart()
{
    const QStringList ru = ruRanges(500);
    for (const bool owner : { false, true }) {
        Kernel k;
        QByteArray disk;
        {
            FakeService dead(&k, &disk, owner);
            sessionUp(dead, kGwA, ru);
        }
        tunGone(k); // the core, tun2socks and the utun went with the service
        // Someone else now holds one prefix via another gateway, and one of ours is gone already (a removal).
        k.table.insert(qMakePair(0x5F000000u, 16), QHostAddress(kOther).toIPv4Address());
        k.table.remove(qMakePair(0x5F010000u, 16));
        FakeService next(&k, &disk, owner); // its constructor recovers
        if (!owner) {
            CHECK(k.via(kGwA) == 498); // 147: nothing knows them any more; the app's clear reaches an empty list
            next.clearSavedRoutes();
            CHECK(k.via(kGwA) == 498);
            continue;
        }
        CHECK(k.via(kGwA) == 0);   // ours: deleted
        CHECK(k.via(kOther) == 1); // someone else's at a recorded prefix: never touched
        CHECK(disk.isEmpty());     // the record is done with
        // The app saw the service go (failSession -> Error -> clearSavedRoutes): nothing left to remove, no harm.
        CHECK(next.clearSavedRoutes());
        CHECK(k.via(kOther) == 1);
    }
    {
        // Killed between the record and the add (intent log): the record names routes the table never got.
        Kernel k;
        QByteArray disk = avpn::sessionRoutesRecord(avpn::sessionRoutesOf(kGwA, ruRanges(10)));
        FakeService next(&k, &disk, true);
        CHECK(k.table.isEmpty() && disk.isEmpty());
    }
    {
        // A torn record names nothing that could be deleted, and is dropped.
        Kernel k;
        k.table.insert(qMakePair(0x5F000000u, 16), QHostAddress(kGwA).toIPv4Address());
        QByteArray disk = "route 5f00";
        FakeService next(&k, &disk, true);
        CHECK(k.via(kGwA) == 1 && disk.isEmpty());
    }
    {
        // The disk refuses the record: the session still gets its routes (only a later service death could not clean).
        Kernel k;
        QByteArray disk;
        FakeService s(&k, &disk, true);
        s.diskFails = true;
        CHECK(s.routeAddList(kGwA, ruRanges(3)) == 3);
        CHECK(k.via(kGwA) == 3 && !s.routes->recordOk());
        s.xrayStop();
        CHECK(k.table.isEmpty());
    }
}

// A start over a session whose stop never came (a provider switch or a failover that starts without a stop): the old
// session's ranges would keep the new gateway out - the kernel refuses a second route to the same prefix.
void startOverOpenSession()
{
    const QStringList ru = ruRanges(300);
    for (const bool owner : { false, true }) {
        Kernel k;
        QByteArray disk;
        FakeService s(&k, &disk, owner);
        sessionUp(s, kGwA, ru);
        tunGone(k);
        sessionUp(s, kGwB, ru); // no xrayStop in between
        if (!owner)
            CHECK(k.via(kGwA) == 300 && k.via(kGwB) == 0); // 147: RU sites go to the old gateway
        else
            CHECK(k.via(kGwA) == 0 && k.via(kGwB) == 300);
    }
}

// A network change: the app's wake check (or upstream's reconnect) rebuilds the session - stop, then start on the
// network as it is now. The new gateway gets every range, the old one none, also when the app's clearSavedRoutes is
// not sent (Quit in the window) or comes late.
void networkChange()
{
    const QStringList ru = ruRanges(1000);
    for (const bool owner : { false, true }) {
        Kernel k;
        QByteArray disk;
        FakeService s(&k, &disk, owner);
        sessionUp(s, kGwA, ru);
        // A quit during the change ended session 1 (its clearSavedRoutes never left the app); the next launch connects.
        appQuit(s);
        sessionUp(s, kGwB, ru);
        if (!owner) {
            CHECK(k.via(kGwA) == 1000 && k.via(kGwB) == 0); // 147: "RU sites route to a dead gateway"
            continue;
        }
        CHECK(k.via(kGwA) == 0 && k.via(kGwB) == 1000);
        // The reconnect path proper (stop, Disconnected's clearSavedRoutes, start): the same result, its clear harmless.
        explicitDisconnect(s);
        sessionUp(s, kGwA, ru);
        CHECK(k.via(kGwA) == 1000 && k.via(kGwB) == 0);
        appQuit(s);
        CHECK(k.table.isEmpty() && disk.isEmpty());
    }
}

} // namespace

int main()
{
    recordFormat();
    endsOfASession();
    serviceRestart();
    startOverOpenSession();
    networkChange();
    if (g_failed) {
        fprintf(stderr, "xray_session_routes_check: %d of %d checks FAILED\n", g_failed, g_total);
        return 1;
    }
    printf("xray_session_routes_check: all %d checks passed\n", g_total);
    return 0;
}

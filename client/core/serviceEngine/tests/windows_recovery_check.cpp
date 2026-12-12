// F8 (reliability audit 12.12.2026) - the pure rules of the Windows recovery lane:
//  - tunnelserviceend.h: a crash of the tunnel service is told apart from a stop;
//  - TunnelCrashPolicy.h: with the switch on a crash is a component loss, within a budget; off = as before;
//  - windowsnetworkpolicy.h: the physical default route ignores our own and virtual adapters; paired sleep/resume;
//  - PhysicalSubnetPick.h + path/NetworkKey.h: the network key of a Windows PC does not move when our tunnel adapters
//    come and go (replay of the prod journal of 11.12 17:05, Windows 5.1.118.148) - the rotation is not reset;
//  - tribesessionflags.h: the session's switches reach the service, absent = off.
// Build + run: tests/build_windows_recovery.sh
#include "../../../platforms/windows/daemon/tunnelserviceend.h"
#include "../../../platforms/windows/windowsnetworkpolicy.h"
#include "../../../daemon/tribesessionflags.h"
#include "../../protocols/TunnelCrashPolicy.h"
#include "../PhysicalSubnetPick.h"
#include "../path/NetworkKey.h"

#include <QHostAddress>
#include <cstdio>

using namespace avpn;

static int g_fail = 0, g_checks = 0;
static void check(bool ok, const char *what, int line)
{
    ++g_checks;
    if (!ok) {
        ++g_fail;
        std::fprintf(stderr, "FAIL line %d: %s\n", line, what);
    }
}
#define CHECK(cond, what) check((cond), (what), __LINE__)

// the name filter of the rule before (DebugSnapshot.h physicalIfaceNameVirtual), restated for this standalone test
static bool legacyNameVirtual(const QString &name)
{
    static const QStringList virt{QStringLiteral("utun"), QStringLiteral("ipsec"), QStringLiteral("ppp"), QStringLiteral("gif"),
                                  QStringLiteral("stf"), QStringLiteral("bridge"), QStringLiteral("awdl"), QStringLiteral("llw"),
                                  QStringLiteral("anpi"), QStringLiteral("ap"), QStringLiteral("lo"), QStringLiteral("vmenet"),
                                  QStringLiteral("tun"), QStringLiteral("tap"), QStringLiteral("wg"), QStringLiteral("feth")};
    for (const QString &v : virt)
        if (name.startsWith(v))
            return true;
    return false;
}

static quint32 ip(const char *s) { return QHostAddress(QString::fromLatin1(s)).toIPv4Address(); }

static SubnetIface iface(const char *name, const char *alias, SubnetIfaceType t, const char *addr, int prefix)
{
    SubnetIface i;
    i.name = QString::fromLatin1(name);
    i.alias = QString::fromLatin1(alias);
    i.type = t;
    i.upRunning = true;
    i.ipv4.append({ip(addr), prefix});
    return i;
}

static void testTunnelServiceEnd()
{
    CHECK(classifyTunnelServiceEnd(true, 4, 0, 0) == TunnelServiceEnd::Running, "running");
    CHECK(classifyTunnelServiceEnd(true, 1, 1067, 0) == TunnelServiceEnd::Crashed, "process aborted = crash");
    CHECK(classifyTunnelServiceEnd(true, 1, 1066, 3) == TunnelServiceEnd::Crashed, "tunnel.dll error 3 (Wintun) = crash");
    CHECK(classifyTunnelServiceEnd(true, 1, 1066, 0) == TunnelServiceEnd::Stopped, "specific code 0 = stop");
    CHECK(classifyTunnelServiceEnd(true, 1, 0, 0) == TunnelServiceEnd::Stopped, "clean stop (sc stop, shutdown)");
    CHECK(classifyTunnelServiceEnd(true, 3, 0, 0) == TunnelServiceEnd::Stopped, "stop pending, no error = stop");
    CHECK(classifyTunnelServiceEnd(false, 1, 1067, 0) == TunnelServiceEnd::Unknown, "status unreadable = unknown");
}

static void testTunnelCrashPolicy()
{
    TunnelCrashBudget b;
    CHECK(decideTunnelCrash(false, 1000, b) == TunnelCrashAction::AsBefore, "switch off = as before");
    CHECK(b.recoveriesMs.isEmpty(), "switch off spends no budget");
    const qint64 t0 = 1'000'000;
    CHECK(decideTunnelCrash(true, t0, b) == TunnelCrashAction::ComponentLoss, "1st crash = component loss");
    CHECK(decideTunnelCrash(true, t0 + 60'000, b) == TunnelCrashAction::ComponentLoss, "2nd");
    CHECK(decideTunnelCrash(true, t0 + 120'000, b) == TunnelCrashAction::ComponentLoss, "3rd");
    CHECK(decideTunnelCrash(true, t0 + 180'000, b) == TunnelCrashAction::AsBefore, "4th in 10 min = as before (shown)");
    CHECK(decideTunnelCrash(true, t0 + 600'001, b) == TunnelCrashAction::ComponentLoss, "the window slid: the 1st left it");
    TunnelCrashBudget clockBack;
    clockBack.recoveriesMs = {t0 + 10'000'000, t0 + 10'000'001, t0 + 10'000'002};
    CHECK(decideTunnelCrash(true, t0, clockBack) == TunnelCrashAction::ComponentLoss, "entries from the future are dropped");
}

static void testRouteWatch()
{
    const quint64 kEth = 0x6000001, kWifi = 0x47000002, kTribe = 0x83000005, kTun2 = 0x83000006, kHyperV = 0x6000009;
    DefaultRouteRow eth{kEth, 6, 25 + 10, QStringLiteral("192.168.0.1"), true, {}, {}};
    DefaultRouteRow wifi{kWifi, 71, 25 + 50, QStringLiteral("10.0.0.1"), true, {}, {}};
    DefaultRouteRow tribe{kTribe, kIfTypePropVirtual, 0 + 5, QString(), true, {}, {}};
    DefaultRouteRow tun2{kTun2, kIfTypePropVirtual, 0, QString(), true, {}, {}};
    DefaultRouteRow tunnelType{0x99, kIfTypeTunnel, 1, QString(), true, {}, {}};
    DefaultRouteRow ethDown = eth;
    ethDown.interfaceUp = false;

    const QString keyEth = physicalDefaultRouteKey({eth}, 0);
    CHECK(!keyEth.isEmpty(), "ethernet default route has a key");
    CHECK(physicalDefaultRouteKey({tribe, eth, tun2, tunnelType}, kTribe) == keyEth, "our tunnels never win");
    CHECK(physicalDefaultRouteKey({tribe, eth}, 0) == keyEth, "Wintun skipped by type even without its LUID");
    CHECK(physicalDefaultRouteKey({eth, wifi}, 0) == keyEth, "lowest metric wins");
    CHECK(physicalDefaultRouteKey({ethDown, wifi}, 0) == physicalDefaultRouteKey({wifi}, 0), "a down interface is skipped");
    CHECK(physicalDefaultRouteKey({tribe, tun2}, kTribe).isEmpty(), "only tunnels = no physical route");

    RouteWatchState st;
    CHECK(!routeWatchObserve(st, keyEth), "first reading = baseline");
    CHECK(!routeWatchObserve(st, physicalDefaultRouteKey({tribe, eth}, kTribe)), "our tunnel up = no change");
    CHECK(!routeWatchObserve(st, physicalDefaultRouteKey({eth, tun2}, kTribe)), "provider tun2 up = no change");
    CHECK(routeWatchObserve(st, physicalDefaultRouteKey({ethDown, wifi}, 0)), "cable unplugged, Wi-Fi takes over = change");
    CHECK(routeWatchObserve(st, keyEth), "cable back = change");
    CHECK(!routeWatchObserve(st, QString()), "offline: nothing to report yet");
    CHECK(routeWatchObserve(st, keyEth), "the same network after a time without any = change (probe decides)");
    CHECK(!routeWatchObserve(st, keyEth), "repeated reading = no change");

    // review F5: adapters typed Ethernet that are not the uplink
    DefaultRouteRow tap{0x6000010, 6, 1, QString(), true, QStringLiteral("00:FF:9A:11:22:33"), QStringLiteral("Ethernet 3")};
    CHECK(physicalDefaultRouteKey({tap, eth}, kTribe) == keyEth, "a TAP-Windows adapter with a lower metric never wins");
    CHECK(physicalDefaultRouteKey({tap, eth}, kTribe) != physicalDefaultRouteKey({tap, ethDown, wifi}, kTribe),
          "behind a TAP adapter the Ethernet-to-Wi-Fi handoff is still seen");
    DefaultRouteRow hyperv{kHyperV, 6, 1, QStringLiteral("172.27.80.1"), true, QStringLiteral("00:15:5D:01:02:03"),
                           QStringLiteral("vEthernet (External)")};
    CHECK(physicalDefaultRouteKey({hyperv, eth}, kTribe) == keyEth, "a VM host adapter only when nothing else has a route");
    CHECK(!physicalDefaultRouteKey({hyperv}, kTribe).isEmpty(), "a Hyper-V external switch as the only uplink still counts");

    // review F3 (Sol) / F2, F4 (Neon): the state follows the route always, the report needs the session's switch
    RouteWatchState w;
    CHECK(!routeWatchStep(w, true, keyEth, false), "service start, no session: baseline Ethernet");
    const QString keyWifi = physicalDefaultRouteKey({ethDown, wifi}, kTribe);
    CHECK(routeWatchStep(w, true, keyWifi, true), "the first reading of a session already on Wi-Fi = change (not baseline)");
    CHECK(!routeWatchStep(w, true, keyEth, false), "a change with no session is tracked, not reported");
    CHECK(!routeWatchStep(w, true, keyEth, true), "the next session starts from the current route: no stale change");
    CHECK(!routeWatchStep(w, false, QString(), true), "route table unreadable: nothing reported");
    CHECK(!routeWatchStep(w, true, keyEth, true), "...and nothing corrupted: the same route is no change");
}

static void testPowerPairing()
{
    PowerPairState legacy;
    CHECK(powerEventWakes(legacy, kPbtApmResumeSuspend, false), "off: RESUMESUSPEND wakes (as before)");
    CHECK(!powerEventWakes(legacy, kPbtApmResumeAutomatic, false), "off: RESUMEAUTOMATIC ignored (as before)");

    PowerPairState st;
    CHECK(!powerEventWakes(st, kPbtApmSuspend, true), "suspend");
    CHECK(powerEventWakes(st, kPbtApmResumeAutomatic, true), "automatic resume after a suspend wakes");
    CHECK(!powerEventWakes(st, kPbtApmResumeSuspend, true), "the input resume of the same sleep is a duplicate");
    CHECK(!powerEventWakes(st, kPbtApmResumeAutomatic, true), "an automatic resume without a new suspend: nothing");
    CHECK(powerEventWakes(st, kPbtApmResumeSuspend, true), "an input resume without a seen suspend still wakes");
    CHECK(!powerEventWakes(st, kPbtApmSuspend, true), "suspend 2");
    CHECK(powerEventWakes(st, kPbtApmResumeSuspend, true), "input resume first wakes");
    CHECK(!powerEventWakes(st, kPbtApmResumeAutomatic, true), "then the automatic one is no second wake");
}

static void testNetworkIdentityReplay()
{
    // A PC on a cable (the journal of 11.12: medium wired all along), adapters in the order Windows lists them.
    const SubnetIface eth = iface("ethernet_32769", "Ethernet", SubnetIfaceType::Ethernet, "192.168.0.23", 24);
    const SubnetIface tun2 = iface("ethernet_32771", "tun2", SubnetIfaceType::Virtual, "198.18.0.1", 15);   // tun2socks
    const SubnetIface tribe = iface("ethernet_32772", "TribeVPN", SubnetIfaceType::Virtual, "10.8.1.7", 32); // Wintun
    const SubnetIface hyperv = iface("ethernet_32775", "vEthernet (Default Switch)", SubnetIfaceType::Ethernet, "172.27.80.1", 20);
    SubnetIface apipa = iface("ethernet_32780", "Ethernet 2", SubnetIfaceType::Ethernet, "169.254.10.4", 16);

    const QString kind = QStringLiteral("ethernet");
    // The legacy rule as it was (switch off): the adapter first in the list wins - the bug.
    const QString legacyIdle = pickPhysicalSubnet({eth}, kind, false, legacyNameVirtual);
    const QString legacyProvider = pickPhysicalSubnet({tun2, eth}, kind, false, legacyNameVirtual);
    const QString legacyAwg = pickPhysicalSubnet({tribe, eth}, kind, false, legacyNameVirtual);
    CHECK(legacyIdle != legacyProvider && legacyIdle != legacyAwg && legacyProvider != legacyAwg,
          "switch off reproduces the prod flip A -> B -> C (documents the bug)");

    // The Windows rule: one subnet whatever our adapters do.
    const QString idle = pickPhysicalSubnet({eth}, kind, true, legacyNameVirtual);
    CHECK(idle == QStringLiteral("192.168.0.0/24"), "the cable's subnet");
    CHECK(pickPhysicalSubnet({tun2, eth}, kind, true, legacyNameVirtual) == idle, "provider leg (tun2 first) = same key");
    CHECK(pickPhysicalSubnet({tribe, eth}, kind, true, legacyNameVirtual) == idle, "AmneziaWG leg (TribeVPN first) = same key");
    SubnetIface tribeAsEth = tribe;
    tribeAsEth.type = SubnetIfaceType::Ethernet; // a Qt build that reports Wintun as Ethernet: caught by alias and /32
    CHECK(pickPhysicalSubnet({tribeAsEth, eth}, kind, true, legacyNameVirtual) == idle, "Wintun typed Ethernet still skipped");
    SubnetIface tun2AsOther = tun2;
    tun2AsOther.type = SubnetIfaceType::Other;
    CHECK(pickPhysicalSubnet({tun2AsOther, eth}, kind, true, legacyNameVirtual) == idle, "tun2 by alias");
    CHECK(pickPhysicalSubnet({apipa, eth}, kind, true, legacyNameVirtual) == idle, "169.254 skipped");
    CHECK(pickPhysicalSubnet({hyperv, eth}, kind, true, legacyNameVirtual) == idle,
          "a Hyper-V vEthernet listed first does not name the key while a physical adapter has an address");
    SubnetIface hypervByMac = hyperv;
    hypervByMac.alias = QStringLiteral("Ethernet 4");
    hypervByMac.hwAddr = QStringLiteral("00:15:5d:01:02:03");
    CHECK(pickPhysicalSubnet({hypervByMac, eth}, kind, true, legacyNameVirtual) == idle, "Hyper-V by its MAC prefix");
    CHECK(pickPhysicalSubnet({hyperv}, kind, true, legacyNameVirtual) == QStringLiteral("172.27.80.0/20"),
          "a Hyper-V external switch as the only uplink still names the key (last resort)");
    SubnetIface tap = iface("ethernet_32790", "Ethernet 3", SubnetIfaceType::Ethernet, "10.211.1.6", 24);
    tap.hwAddr = QStringLiteral("00:FF:9A:11:22:33");
    CHECK(pickPhysicalSubnet({tap, eth}, kind, true, legacyNameVirtual) == idle, "a TAP-Windows adapter never names the key");
    SubnetIface vbox = iface("ethernet_32791", "VirtualBox Host-Only Network", SubnetIfaceType::Ethernet, "192.168.56.1", 24);
    vbox.hwAddr = QStringLiteral("0A:00:27:00:00:05");
    CHECK(pickPhysicalSubnet({vbox, eth}, kind, true, legacyNameVirtual) == idle, "a VirtualBox host-only adapter is last");
    int chosen = -2;
    pickPhysicalSubnet({tribe, tun2, eth}, kind, true, legacyNameVirtual, &chosen);
    CHECK(chosen == 2, "the chosen adapter is reported for the log");
    pickPhysicalSubnet({tribe}, kind, true, legacyNameVirtual, &chosen);
    CHECK(chosen == -1, "nothing chosen = -1");
    const SubnetIface wifi = iface("wireless_32768", "Wi-Fi", SubnetIfaceType::Wifi, "10.0.0.5", 24);
    CHECK(pickPhysicalSubnet({eth, wifi}, QStringLiteral("wifi"), true, legacyNameVirtual) == QStringLiteral("10.0.0.0/24"),
          "kind wifi prefers the Wi-Fi adapter");
    CHECK(pickPhysicalSubnet({wifi}, kind, true, legacyNameVirtual) == QStringLiteral("10.0.0.0/24"),
          "no adapter of the kind: the first physical one");
    CHECK(pickPhysicalSubnet({tribe, tun2}, kind, true, legacyNameVirtual).isEmpty(), "only tunnels: no subnet");
    CHECK(pickPhysicalSubnet({eth}, QStringLiteral("cellular"), true, legacyNameVirtual).isEmpty(), "not wifi/ethernet: none");

    // The generation owner: the journal's sequence of adapter states, through the key.
    using path::NetMedium;
    using path::NetworkObservation;
    using path::NetworkTracker;
    auto obs = [&](const QList<SubnetIface> &l, bool rule) {
        NetworkObservation o;
        o.medium = NetMedium::Ethernet;
        o.subnet = pickPhysicalSubnet(l, kind, rule, legacyNameVirtual);
        return o;
    };
    const QList<QList<SubnetIface>> journal{{eth},       {tun2, eth}, {eth}, {tun2, eth}, {eth},
                                            {tribe, eth}, {eth},       {tun2, eth}};
    NetworkTracker before, after;
    int changesBefore = 0, changesAfter = 0;
    for (const auto &l : journal) {
        changesBefore += before.observe(obs(l, false)) ? 1 : 0;
        changesAfter += after.observe(obs(l, true)) ? 1 : 0;
    }
    CHECK(changesBefore == 8, "switch off: every leg was a new network (8 generations, as the journal shows)");
    CHECK(changesAfter == 1, "Windows rule: one network for the whole attempt - the rotation is never reset");
}

static void testSessionFlags()
{
    QJsonObject on;
    on.insert(QLatin1String(kSessionKeyNetworkWatch), true);
    CHECK(parseTribeSessionFlags(on).networkWatch, "key true = on");
    CHECK(!parseTribeSessionFlags(QJsonObject()).networkWatch, "absent (older app) = off");
    QJsonObject wrong;
    wrong.insert(QLatin1String(kSessionKeyNetworkWatch), QStringLiteral("true"));
    CHECK(!parseTribeSessionFlags(wrong).networkWatch, "a non-boolean value = off");
    QJsonObject json;
    insertTribeSessionFlags(json, [](const char *) { return true; });
#if defined(Q_OS_WIN)
    CHECK(json.value(QLatin1String(kSessionKeyNetworkWatch)).toBool(), "Windows: the switch is passed");
    CHECK(json.value(QLatin1String(kSessionKeyTunnelCrashRecover)).toBool(), "Windows: the crash switch is passed");
#else
    CHECK(!json.contains(QLatin1String(kSessionKeyNetworkWatch)), "not Windows: the network watch is not passed");
#endif
    // review F2/F4: a switch that is off leaves the activate message as before (no key at all)
    QJsonObject off;
    insertTribeSessionFlags(off, [](const char *) { return false; });
    CHECK(off.isEmpty(), "switches off: the activate message gains no key");
    QJsonObject crashOn;
    crashOn.insert(QLatin1String(kSessionKeyTunnelCrashRecover), true);
    CHECK(parseTribeSessionFlags(crashOn).tunnelCrashRecover && !parseTribeSessionFlags(crashOn).networkWatch,
          "crash key true = crash recovery on, independent of the network watch");
    CHECK(!parseTribeSessionFlags(QJsonObject()).tunnelCrashRecover, "crash key absent = off (the generic code as before)");
}

int main()
{
    testTunnelServiceEnd();
    testTunnelCrashPolicy();
    testRouteWatch();
    testPowerPairing();
    testNetworkIdentityReplay();
    testSessionFlags();
    std::printf("windows_recovery_check: %d checks, %d failed\n", g_checks, g_fail);
    if (g_fail == 0)
        std::printf("ALL OK\n");
    return g_fail == 0 ? 0 : 1;
}

// AVPN (волна-3, 2026-09-28): фолбэк UplinkMonitor для платформ без nw_path_monitor —
// QNetworkInformation (Windows/Linux/iOS). Не авторитетен: при поднятом VPN может
// показывать «online» по самому туннелю; решения о намерении на нём принимаются мягче.
// 5.1.108: physicalUp() here is strict - unknown reachability or a non-physical medium = no.
// Android (review round 20 R1): authoritative - the set of PHYSICAL networks with internet (NET_CAPABILITY_NOT_VPN)
// the Kotlin side already keeps (NetworkState.kt ScanAppNetwork / PhysicalUplink), told as it changes. The
// QNetworkInformation fallback watched the default network of our UID - our own VPN while it exists - and said
// "down" on every teardown of our tunnel. QNetworkInformation stays only when that source cannot be registered.
#include "UplinkMonitor.h"

#include <QCoreApplication>
#include <QDebug>
#include <QNetworkInformation>
#if defined(Q_OS_ANDROID)
#include <QJniEnvironment>
#include <QJniObject>
#include <QtCore/qcoreapplication_platform.h>
#include <atomic>
#endif
#if defined(Q_OS_WIN)
// Windows (5.1.113 (143), PC 30.11.2026): the source of vpnDefault() - is this app's traffic entering our adapter
// (WinAppPath.h). The order of the SDK headers matters: winsock2 before windows.h.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <QNetworkInterface>
#include <atomic>
#include <cstring>
#include <vector>
#include "WinAppPath.h"
#endif

namespace avpn {

#if defined(Q_OS_ANDROID)
namespace {
constexpr char kPhysicalSourceClass[] = "org/amnezia/vpn/util/net/ScanAppNetwork";
constexpr char kVpnDefaultClass[] = "org/amnezia/vpn/util/net/VpnDefaultNetwork";
// Set before the watch starts: the callback thread never runs instance()'s static initialisation (start() runs
// inside it).
std::atomic<UplinkMonitor *> g_physicalMonitor{nullptr};

// ScanAppNetwork.onPhysicalUplink: the ConnectivityManager callback thread.
void JNICALL onPhysicalUplink(JNIEnv *, jobject, jboolean up)
{
    UplinkMonitor::postPhysicalUp(up == JNI_TRUE);
}

// VpnDefaultNetwork.onVpnDefault: the ConnectivityManager callback thread.
void JNICALL onVpnDefault(JNIEnv *, jobject, jboolean vpn)
{
    UplinkMonitor::postVpnDefault(vpn == JNI_TRUE);
}
} // namespace

void UplinkMonitor::postVpnDefault(bool vpn)
{
    UplinkMonitor *m = g_physicalMonitor.load();
    if (!m)
        return;
    QMetaObject::invokeMethod(m, [m, vpn]() {
        const int was = m->m_vpnDefault;
        m->m_vpnDefault = vpn ? 1 : 0;
        if (was != m->m_vpnDefault)
            emit m->vpnDefaultChanged(vpn);
    }, Qt::QueuedConnection);
}

void UplinkMonitor::startVpnDefault()
{
    g_physicalMonitor.store(this);
    const JNINativeMethod methods[] = {
        {"onVpnDefault", "(Z)V", reinterpret_cast<void *>(onVpnDefault)},
    };
    QJniEnvironment env;
    if (!env.registerNativeMethods(kVpnDefaultClass, methods, 1)) {
        env.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
        qWarning() << "[uplink] no VPN default-network source in the Kotlin half - the data check starts as before";
        return;
    }
    const QJniObject context = QNativeInterface::QAndroidApplication::context();
    if (!context.isValid())
        return;
    const jint initial = QJniObject::callStaticMethod<jint>(kVpnDefaultClass, "watch", "(Landroid/content/Context;)I",
                                                            context.object());
    if (env.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent))
        return;
    m_vpnDefault = int(initial) >= -2 && int(initial) <= 1 ? int(initial) : -2;
    qInfo() << "[uplink] VPN default-network source, initial" << m_vpnDefault;
}

void UplinkMonitor::postPhysicalUp(bool up)
{
    UplinkMonitor *m = g_physicalMonitor.load();
    if (!m)
        return;
    QMetaObject::invokeMethod(m, [m, up]() { m->setUp(up); }, Qt::QueuedConnection); // to the monitor's thread
}

// true = the physical set is the source (m_up set from its initial value); false = no source, keep the fallback.
bool UplinkMonitor::startPhysical()
{
    g_physicalMonitor.store(this);
    const JNINativeMethod methods[] = {
        {"onPhysicalUplink", "(Z)V", reinterpret_cast<void *>(onPhysicalUplink)},
    };
    QJniEnvironment env;
    if (!env.registerNativeMethods(kPhysicalSourceClass, methods, 1)) {
        env.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
        qWarning() << "[uplink] no physical source in the Kotlin half - QNetworkInformation fallback";
        return false;
    }
    const QJniObject context = QNativeInterface::QAndroidApplication::context();
    if (!context.isValid())
        return false;
    const jint initial = QJniObject::callStaticMethod<jint>(kPhysicalSourceClass, "watchUplink",
                                                            "(Landroid/content/Context;)I", context.object());
    const PhysicalSourceStart how = env.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent)
                                        ? PhysicalSourceStart::NoSource
                                        : physicalSourceStart(int(initial));
    if (how == PhysicalSourceStart::NoSource) {
        qWarning() << "[uplink] physical source not started - QNetworkInformation fallback";
        return false;
    }
    m_authoritative = true;
    m_up = how == PhysicalSourceStart::Up;
    qInfo() << "[uplink] physical source, initial" << (initial == 1 ? "up" : initial == 0 ? "down" : "unknown");
    return true;
}
#endif

#if defined(Q_OS_WIN)
namespace {
// Set while the monitor lives; the notification threads never touch the monitor itself - they post one reading to
// the application object, which re-reads this pointer on its own thread.
std::atomic<UplinkMonitor *> g_appPathMonitor{nullptr};
std::atomic<bool> g_appPathPosted{false}; // one reading per burst of notifications
std::atomic<quint64> g_appPathLuid{0};    // our adapter's LUID as last read (0 = not known)

void postAppPathRead()
{
    if (g_appPathPosted.exchange(true))
        return;
    QCoreApplication *app = QCoreApplication::instance();
    if (!app) {
        g_appPathPosted.store(false);
        return;
    }
    QMetaObject::invokeMethod(app, []() {
        g_appPathPosted.store(false);
        if (UplinkMonitor *m = g_appPathMonitor.load())
            m->refreshVpnDefault();
    }, Qt::QueuedConnection);
}

VOID WINAPI onAppPathInterface(PVOID, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE)
{
    postAppPathRead();
}

VOID WINAPI onAppPathAddress(PVOID, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE)
{
    postAppPathRead();
}

VOID WINAPI onAppPathRoute(PVOID, PMIB_IPFORWARD_ROW2 row, MIB_NOTIFICATION_TYPE)
{
    if (row && !winRouteChangeMatters(row->DestinationPrefix.PrefixLength, row->InterfaceLuid.Value,
                                      g_appPathLuid.load()))
        return; // an exclusion route of the RU split on the physical interface: nothing for this app's default path
    postAppPathRead();
}

bool adapterHasDns(quint64 luid)
{
    const ULONG flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST
                        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    ULONG size = 16 * 1024;
    std::vector<unsigned char> buf;
    for (int tries = 0; tries < 3; ++tries) {
        buf.resize(size);
        auto *list = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
        const ULONG r = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, list, &size);
        if (r == ERROR_BUFFER_OVERFLOW)
            continue;
        if (r != NO_ERROR)
            return false;
        for (const IP_ADAPTER_ADDRESSES *a = list; a; a = a->Next) {
            if (a->Luid.Value == luid)
                return a->FirstDnsServerAddress != nullptr;
        }
        return false;
    }
    return false;
}

// What the system would do with an ordinary socket of this app right now (WinAppPath.h, in the order it reads them).
WinAppPathFacts readWinAppPathFacts(quint64 *luidOut)
{
    WinAppPathFacts f;
    *luidOut = 0;
    static const QByteArray guidBytes = winTunnelAdapterGuidBytes(QString::fromLatin1(kWinTunnelAdapterName));
    if (guidBytes.size() != int(sizeof(GUID)))
        return f;
    GUID guid;
    std::memcpy(&guid, guidBytes.constData(), sizeof(GUID));
    NET_LUID luid;
    if (ConvertInterfaceGuidToLuid(&guid, &luid) != NO_ERROR)
        return f;
    f.adapterFound = true;
    *luidOut = luid.Value;

    MIB_IF_ROW2 ifRow;
    std::memset(&ifRow, 0, sizeof(ifRow));
    ifRow.InterfaceLuid = luid;
    if (GetIfEntry2(&ifRow) == NO_ERROR)
        f.adapterUp = ifRow.OperStatus == IfOperStatusUp && ifRow.MediaConnectState == MediaConnectStateConnected;

    SOCKADDR_INET dst;
    std::memset(&dst, 0, sizeof(dst));
    dst.Ipv4.sin_family = AF_INET;
    if (InetPtonA(AF_INET, kWinAppPathProbeV4, &dst.Ipv4.sin_addr) == 1) {
        MIB_IPFORWARD_ROW2 best;
        SOCKADDR_INET src;
        std::memset(&best, 0, sizeof(best));
        std::memset(&src, 0, sizeof(src));
        if (GetBestRoute2(nullptr, 0, nullptr, &dst, 0, &best, &src) == NO_ERROR) {
            f.routeFound = true;
            f.routeIntoAdapter = best.InterfaceLuid.Value == luid.Value;
            if (f.routeIntoAdapter) {
                MIB_UNICASTIPADDRESS_ROW a;
                InitializeUnicastIpAddressEntry(&a);
                a.InterfaceLuid = luid;
                a.Address = src;
                if (GetUnicastIpAddressEntry(&a) == NO_ERROR)
                    f.sourcePreferred = a.DadState == IpDadStatePreferred;
            }
        }
    }
    f.dnsOnAdapter = adapterHasDns(luid.Value);
    return f;
}
} // namespace

bool UplinkMonitor::winTunnelAdapterUp()
{
    // AWG can be up before its routes and DNS are ready. Xray uses a separate Wintun adapter.
    quint64 luid = 0;
    if (readWinAppPathFacts(&luid).adapterUp)
        return true;
    for (const auto &adapter : QNetworkInterface::allInterfaces()) {
        if (adapter.flags().testFlag(QNetworkInterface::IsUp)
            && adapter.humanReadableName().compare(QStringLiteral("tun2"), Qt::CaseInsensitive) == 0)
            return true;
    }
    return false;
}

void UplinkMonitor::startAppPath()
{
    g_appPathMonitor.store(this);
    HANDLE h[3] = {nullptr, nullptr, nullptr};
    const bool ok = NotifyIpInterfaceChange(AF_INET, onAppPathInterface, nullptr, FALSE, &h[0]) == NO_ERROR
                    && NotifyUnicastIpAddressChange(AF_INET, onAppPathAddress, nullptr, FALSE, &h[1]) == NO_ERROR
                    && NotifyRouteChange2(AF_INET, onAppPathRoute, nullptr, FALSE, &h[2]) == NO_ERROR;
    if (!ok) {
        for (HANDLE x : h) {
            if (x)
                CancelMibChangeNotify2(x);
        }
        g_appPathMonitor.store(nullptr);
        qWarning() << "[uplink] no app-path source (route notifications refused) - the data check starts as before";
        return; // m_vpnDefault stays -2: no source
    }
    for (int i = 0; i < 3; ++i)
        m_appPathNotify[i] = h[i];
    m_vpnDefault = -1;
    refreshVpnDefault();
    qInfo() << "[uplink] app-path source, adapter" << winGuidText(winTunnelAdapterGuidBytes(QString::fromLatin1(kWinTunnelAdapterName)))
            << "initial" << m_appPathReason;
}

int UplinkMonitor::refreshVpnDefault()
{
    if (m_vpnDefault == -2)
        return m_vpnDefault; // no source
    quint64 luid = 0;
    const WinAppPath p = decideWinAppPath(readWinAppPathFacts(&luid));
    g_appPathLuid.store(luid);
    m_appPathReason = QLatin1String(winAppPathName(p));
    const int was = m_vpnDefault;
    m_vpnDefault = winVpnDefault(p);
    if (was != m_vpnDefault) {
        qInfo() << "[uplink] app path" << m_appPathReason;
        emit vpnDefaultChanged(m_vpnDefault == 1);
    }
    return m_vpnDefault;
}
#endif

UplinkMonitor *UplinkMonitor::instance()
{
    static UplinkMonitor *s_instance = new UplinkMonitor(QCoreApplication::instance());
    return s_instance;
}

UplinkMonitor::UplinkMonitor(QObject *parent) : QObject(parent)
{
    start();
}

UplinkMonitor::~UplinkMonitor()
{
#if defined(Q_OS_WIN)
    g_appPathMonitor.store(nullptr);
    for (void *&h : m_appPathNotify) {
        if (h)
            CancelMibChangeNotify2(static_cast<HANDLE>(h));
        h = nullptr;
    }
#endif
}

namespace {
UplinkReach reachOf(QNetworkInformation::Reachability r)
{
    switch (r) {
    case QNetworkInformation::Reachability::Disconnected: return UplinkReach::Disconnected;
    case QNetworkInformation::Reachability::Local:        return UplinkReach::Local;
    case QNetworkInformation::Reachability::Site:         return UplinkReach::Site;
    case QNetworkInformation::Reachability::Online:       return UplinkReach::Online;
    default:                                              return UplinkReach::Unknown;
    }
}
UplinkMedium mediumOf(const QNetworkInformation *ni)
{
    if (!ni->supports(QNetworkInformation::Feature::TransportMedium))
        return UplinkMedium::Unknown;
    switch (ni->transportMedium()) {
    case QNetworkInformation::TransportMedium::Ethernet:  return UplinkMedium::Ethernet;
    case QNetworkInformation::TransportMedium::WiFi:      return UplinkMedium::WiFi;
    case QNetworkInformation::TransportMedium::Cellular:  return UplinkMedium::Cellular;
    case QNetworkInformation::TransportMedium::Bluetooth: return UplinkMedium::Bluetooth;
    default:                                              return UplinkMedium::Unknown;
    }
}
} // namespace

void UplinkMonitor::start()
{
#if defined(Q_OS_ANDROID)
    startVpnDefault(); // independent of the physical source below
    if (startPhysical())
        return;
#endif
#if defined(Q_OS_WIN)
    startAppPath(); // independent of the QNetworkInformation fallback below
#endif
    if (!QNetworkInformation::loadDefaultBackend())
        return; // m_up stays true (lenient), m_physicalUp stays false (unknown = no)
    auto *ni = QNetworkInformation::instance();
    if (!ni)
        return;
    m_up = ni->reachability() != QNetworkInformation::Reachability::Disconnected;
    m_physicalUp = fallbackPhysicalUp(reachOf(ni->reachability()), mediumOf(ni));
    const auto refreshPhysical = [this, ni]() {
        m_physicalUp = fallbackPhysicalUp(reachOf(ni->reachability()), mediumOf(ni));
    };
    connect(ni, &QNetworkInformation::reachabilityChanged, this, [this, refreshPhysical](QNetworkInformation::Reachability r) {
        refreshPhysical();
        setUp(r != QNetworkInformation::Reachability::Disconnected);
    });
    connect(ni, &QNetworkInformation::transportMediumChanged, this, [refreshPhysical](QNetworkInformation::TransportMedium) {
        refreshPhysical();
    });
}

void UplinkMonitor::setUp(bool up, int)
{
    if (m_up == up)
        return;
    m_up = up;
    qInfo() << "[uplink]" << (up ? "up" : "down") << (m_authoritative ? "(physical)" : "(QNetworkInformation)");
    emit changed(up);
}

} // namespace avpn

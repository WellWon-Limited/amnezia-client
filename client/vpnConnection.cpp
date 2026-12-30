#include "vpnConnection.h"
#include "core/serviceEngine/DebugSnapshot.h" // AVPN (волна-3): decideReconnectWatchdog

#include <QDebug>
#include <QEventLoop>
#include <QFile>
#include <QHostInfo>
#include <QJsonObject>
#include <QObject>
#include <QSharedPointer>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <core/configurators/openVpnConfigurator.h>
#include <core/configurators/wireguardConfigurator.h>

#ifdef AMNEZIA_DESKTOP
    #include "core/utils/ipcClient.h"
    #include <core/protocols/wireGuardProtocol.h>
    #include <core/protocols/xrayProtocol.h> // AVPN (round mac-D3): setServiceLostHandler
    #include <QRemoteObjectPendingCallWatcher>
#endif

#ifdef Q_OS_ANDROID
    #include "platforms/android/android_controller.h"
    #include <QThread>

#endif

#if defined(Q_OS_IOS) || defined(MACOS_NE)
    #include "platforms/ios/ios_controller.h"
    #include "platforms/ios/IosNativePolicy.h" // AVPN (floor 19.11): statusPollIntervalMs
#endif

#include "core/serviceEngine/CidrValidate.h" // AVPN: IPv6-CIDR для split-фильтра (header-only)
#include "core/serviceEngine/RouteBudget.h"  // AVPN «Доступ к сайтам РФ»: the seed's counts for the service's log
#include "core/serviceEngine/TuningStore.h" // AVPN backend-first-3 (Task 8): status_poll_ms (header-only)
#include "core/utils/networkUtilities.h"
#include "core/utils/serverConfigUtils.h"
#include "vpnConnection.h"

using namespace ProtocolUtils;

#ifdef AMNEZIA_DESKTOP
namespace {
// AVPN (round mac-B, test Mac 25.11.2026: three crashes, SIGSEGV at 0x30 in QMetaObject::activate under
// QIODevice::channelReadyRead of a socket on this thread). VpnConnection::setConnectionState runs INSIDE the protocol's
// callback - for AmneziaWG inside LocalSocketController::readData, the readyRead of the daemon socket. Upstream waited
// for the service's replies there (QRemoteObjectPendingReply::waitForFinished = a nested event loop on this thread),
// and that loop ran the queued disconnectFromVpn / connectToVpn of the next step: the protocol, its controller and the
// daemon socket were deleted while the socket was still emitting readyRead (app log: «Connected» -> «Deactivating»
// 4 ms later inside the wait -> the last line «Successfully flushed DNS» -> the crash). The rule: no event loop is
// ever spun inside a protocol's callback, so a protocol is destroyed only by a command event of its own
// (connectToVpn / disconnectFromVpn), never under its own stack. The requests go out in the same order as before
// (the service handles them in order); only their results are logged when they come.
// AVPN: Windows uses the same nonblocking callback path. A cancel during flushDns could release the protocol.
void logIpcResult(QObject *ctx, QRemoteObjectPendingReply<bool> reply, const char *ok, const char *failed)
{
#if defined(Q_OS_MACOS) || defined(Q_OS_WIN)
    auto *watcher = new QRemoteObjectPendingCallWatcher(reply, ctx);
    QObject::connect(watcher, &QRemoteObjectPendingCallWatcher::finished, ctx,
                     [ok, failed](QRemoteObjectPendingCallWatcher *call) {
                         if (call->error() == QRemoteObjectPendingCall::NoError && call->returnValue().toBool())
                             qDebug() << ok;
                         else
                             qWarning() << failed;
                         call->deleteLater();
                     });
#else
    Q_UNUSED(ctx)
    if (reply.waitForFinished() && reply.returnValue())
        qDebug() << ok;
    else
        qWarning() << failed;
#endif
}

// The service's interface for the protocol callbacks. macOS and Windows: as it is now, never waited for - IpcClient::Interface()
// calls waitForSource, which spins an event loop while the service restarts (review M1: the same door); a service that
// is not up gets nothing, as after upstream's 1 s wait. Other desktops: upstream's IpcClient::withInterface.
template <typename Func>
void withInterfaceNow(Func func)
{
#if defined(Q_OS_MACOS) || defined(Q_OS_WIN)
    const QSharedPointer<IpcInterfaceReplica> iface = IpcClient::InterfaceIfReady();
    if (iface.isNull()) {
        qWarning() << "VpnConnection::onConnectionStateChanged: the service is not running - nothing sent";
        return;
    }
    func(iface);
#else
    IpcClient::withInterface(func);
#endif
}
#ifdef Q_OS_WIN
// AVPN: failSession has already ended this Xray and Error queued its route cleanup.
// A start error reported only by VpnConnection still needs the actual protocol stop.
bool failedXrayAlreadyStopped(VpnProtocol *protocol)
{
    return dynamic_cast<XrayProtocol *>(protocol) && protocol->connectionState() == Vpn::Error;
}
#endif
} // namespace
#endif

VpnConnection::VpnConnection(SecureServersRepository* serversRepository, SecureAppSettingsRepository* appSettingsRepository, QObject *parent)
    : QObject(parent),
      m_serversRepository(serversRepository),
      m_appSettingsRepository(appSettingsRepository),
      m_checkTimer(this),
      m_connectionState(Vpn::ConnectionState::Disconnected)
{
#if defined(Q_OS_IOS) || defined(MACOS_NE)
    m_checkTimer.setInterval(qBound(250, (int)avpn::TuningStore::numberOr(QStringLiteral("status_poll_ms"), 1000), 5000)); // AVPN: server-tunable
    connect(IosController::Instance(), &IosController::connectionStateChanged, this, &VpnConnection::setConnectionState);
    connect(IosController::Instance(), &IosController::bytesChanged, this, &VpnConnection::onBytesChanged);
    // Polling belongs to the observer lifetime: Settings/Shortcuts can start without connectToVpn.
    connect(&m_checkTimer, &QTimer::timeout, IosController::Instance(), &IosController::checkStatus);
#endif
#ifdef Q_OS_ANDROID
    // AVPN (round 58 review, finding 3; phone 26.11, T1): the service reports a live session this object has no protocol
    // for - Connect, Stop in the app (the protocol is dropped at the end of every disconnect), then the notification's
    // «Подключиться» or the tile: the CONNECTED edge reached nobody and the app showed «Connect» over a working VPN. An
    // attempt of ours always has its protocol (connectToVpn creates it before the service is asked to start), so a
    // CONNECTED without one is never our attempt's: the protocol is wired back the way the first snapshot does
    // (restoreConnection) and the fact goes on as a native Connected - the engine's one Adopt rule decides (the attempt
    // owner first: onTunnelConnected; else tryAdoptObservedTunnel with the person's-will test). The copy of this CONNECTED
    // that AndroidController queues to the new protocol (connectionStateChanged) is the same state and is dropped there.
    connect(AndroidController::instance(), &AndroidController::vpnStateChanged, this,
            [this](AndroidController::ConnectionState state) {
                if (state != AndroidController::ConnectionState::CONNECTED || !m_vpnProtocol.isNull())
                    return;
                restoreConnection();
                if (m_vpnProtocol)
                    m_vpnProtocol->setConnectionState(Vpn::ConnectionState::Connected);
            });
#endif
}

VpnConnection::~VpnConnection()
{
}

void VpnConnection::onBytesChanged(quint64 receivedBytes, quint64 sentBytes)
{
    if (m_reconnectProbing)
        m_reconnectProbeAnswered = true; // AVPN (волна-3): демон ответил на status — жив
    emit bytesChanged(receivedBytes, sentBytes);
}

// AVPN (round mac-D3): queued from the facade on this thread, so it reaches the service in order with the stops this thread
// sends (disconnectFromVpn). The reply is not awaited: a lost renewal only shortens the lease (8 s), never blocks a stop.
void VpnConnection::syncKillSwitchHold(bool intentOn, const QStringList &controlPlaneAddrs)
{
#if defined(Q_OS_MACOS) && !defined(MACOS_NE)
    static constexpr int kHoldTtlMs = 8000;
    const bool killSwitchOn = m_appSettingsRepository && m_appSettingsRepository->isKillSwitchEnabled();
    const int ttl = (intentOn && killSwitchOn) ? kHoldTtlMs : 0;
    if (ttl != m_killSwitchHoldSent)
        qInfo().noquote() << "[killswitch] hold" << (ttl > 0 ? "on" : "off") << "intent=" << intentOn
                          << "kill_switch=" << killSwitchOn << "control_plane=" << controlPlaneAddrs.size();
    m_killSwitchHoldSent = ttl;
    IpcClient::withInterface([ttl, controlPlaneAddrs](QSharedPointer<IpcInterfaceReplica> iface) {
        iface->setKillSwitchHold(ttl, ttl > 0 ? controlPlaneAddrs : QStringList());
    });
#else
    Q_UNUSED(intentOn);
    Q_UNUSED(controlPlaneAddrs);
#endif
}

void VpnConnection::onKillSwitchModeChanged(bool enabled)
{
#ifdef AMNEZIA_DESKTOP
    IpcClient::withInterface([enabled](QSharedPointer<IpcInterfaceReplica> iface){
        QRemoteObjectPendingReply<bool> reply = iface->refreshKillSwitch(enabled);
        if (reply.waitForFinished() && reply.returnValue())
            qDebug() << "VpnConnection::onKillSwitchModeChanged: Killswitch refreshed";
        else
            qWarning() << "VpnConnection::onKillSwitchModeChanged: Failed to execute remote refreshKillSwitch call";
    });
#endif
}

void VpnConnection::onConnectionStateChanged(Vpn::ConnectionState state)
{
#ifdef AMNEZIA_DESKTOP
    if (!m_serversRepository || !m_appSettingsRepository) {
        qCritical() << "VpnConnection::onConnectionStateChanged: repositories not initialized";
        return;
    }

    const QString defaultServerId = m_serversRepository->defaultServerId();
    DockerContainer container = DockerContainer::None;
    switch (m_serversRepository->serverKind(defaultServerId)) {
    case serverConfigUtils::ConfigType::SelfHostedAdmin: {
        const auto cfg = m_serversRepository->selfHostedAdminConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::SelfHostedUser: {
        const auto cfg = m_serversRepository->selfHostedUserConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::Native: {
        const auto cfg = m_serversRepository->nativeConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV2:
    case serverConfigUtils::ConfigType::AmneziaFreeV3:
    case serverConfigUtils::ConfigType::ExternalPremium: {
        const auto cfg = m_serversRepository->apiV2Config(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV1:
    case serverConfigUtils::ConfigType::AmneziaFreeV2:
        break;
    case serverConfigUtils::ConfigType::Invalid:
    default:
        break;
    }
    // AVPN (волна «как апстрим»): сервера Tribe в репозитории нет — берём контейнер коннекта.
    // macOS и Windows: там ветка «не-AWG» — чистый шум (RouterMac::routeAdd / RouterWin::routeAddList
    // отвергают пустой шлюз, routeDeleteList с пустым шлюзом ничего не удаляет; маршруты байпаса
    // ставит демон — монитор на macOS, bulk-окно §15 на Windows). Linux не трогаем без замера.
#ifdef Q_OS_WIN
    // AVPN: the selected default can use a different protocol from the live tunnel.
    if (m_connectContainer != DockerContainer::None)
        container = m_connectContainer;
#elif defined(Q_OS_MACOS)
    if (container == DockerContainer::None)
        container = m_connectContainer;
#endif

    // AVPN (round mac-B): this runs inside the protocol's callback - no event loop here (logIpcResult, withInterfaceNow)
    withInterfaceNow([&](QSharedPointer<IpcInterfaceReplica> iface) {
        switch (state) {
            case Vpn::ConnectionState::Connected: {
                iface->resetIpStack();

                logIpcResult(this, iface->flushDns(), "VpnConnection::onConnectionStateChanged: Successfully flushed DNS",
                             "VpnConnection::onConnectionStateChanged: Failed to flush DNS");

                if (!ContainerUtils::isAwgContainer(container) && container != DockerContainer::WireGuard) {
                    QString dns1 = m_vpnConfiguration.value(configKey::dns1).toString();
                    QString dns2 = m_vpnConfiguration.value(configKey::dns2).toString();

#ifdef Q_OS_MACOS
                    // AVPN (release 147, RU split on every transport): an Xray session places its own split routes in
                    // XrayProtocol::setupRouting (full tunnel + the RU ranges on the physical gateway) before it reports
                    // Connected - the generic branch below would send its resolvers and the RU ranges a second time past
                    // the tunnel. In its split mode it also places its resolvers' tunnel routes itself, BEFORE the
                    // ranges (review round 2, F2); otherwise they are added here, as before.
                    const bool avpnXrayOwnsSplit = dynamic_cast<XrayProtocol *>(m_vpnProtocol.data()) != nullptr;
                    const bool avpnXrayPlacedDns = avpnXrayOwnsSplit
                            && m_vpnConfiguration.value(configKey::splitTunnelType).toInt() == int(amnezia::RouteMode::VpnAllExceptSites);
                    if (avpnXrayOwnsSplit ? !avpnXrayPlacedDns : (!m_appSettingsRepository->isSitesSplitTunnelingEnabled() || m_appSettingsRepository->routeMode() != amnezia::RouteMode::VpnAllExceptSites)) {
                        iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << dns1 << dns2);
                    }
#elif defined(Q_OS_WIN)
                    // AVPN (release 148, plan rel-148/plans/win-ru-split.md): a Windows Xray session's RU ranges are seeded
                    // by the service after enablePeerTraffic (XrayProtocol::setupRouting, xrayWinRuSplit.h); in its split
                    // mode it also placed its resolvers' tunnel routes before them. The generic branch below would add
                    // the sites through RouterWin a second time and route the session's display server past the tunnel.
                    // Only that split mode (review F1): an Xray session in any other mode ("VPN only for selected sites"
                    // included - its sites are this branch's addSitesRoutes) and every other Windows protocol: as 147.
                    const bool avpnXrayOwnsSplit = dynamic_cast<XrayProtocol *>(m_vpnProtocol.data()) != nullptr
                            && m_vpnConfiguration.value(configKey::splitTunnelType).toInt() == int(amnezia::RouteMode::VpnAllExceptSites);
                    const bool avpnXrayPlacedDns = avpnXrayOwnsSplit;
                    if (!avpnXrayPlacedDns)
                        iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << dns1 << dns2);
#else
                    const bool avpnXrayOwnsSplit = false;
                    iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << dns1 << dns2);
#endif

                    if (!avpnXrayOwnsSplit && m_appSettingsRepository->isSitesSplitTunnelingEnabled()) { // AVPN: avpnXrayOwnsSplit
                        iface->routeDeleteList(m_vpnProtocol->vpnGateway(), QStringList() << "0.0.0.0");
                        RouteMode routeMode = m_appSettingsRepository->routeMode();
                        if (routeMode == amnezia::RouteMode::VpnOnlyForwardSites) {
                            QTimer::singleShot(1000, m_vpnProtocol.data(),
                                               [this, routeMode]() { addSitesRoutes(m_vpnProtocol->vpnGateway(), routeMode); });
                        } else if (routeMode == amnezia::RouteMode::VpnAllExceptSites) {
                            iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << "0.0.0.0/1");
                            iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << "128.0.0.0/1");

                            iface->routeAddList(m_vpnProtocol->routeGateway(), QStringList() << remoteAddress());
#ifdef Q_OS_MACOS
                            iface->routeAddList(m_vpnProtocol->routeGateway(), QStringList() << dns1 << dns2);
#endif
                            addSitesRoutes(m_vpnProtocol->routeGateway(), routeMode);
                        }
                    }
                }
            } break;
            case Vpn::ConnectionState::Disconnected:
            case Vpn::ConnectionState::Error: {
                const auto flushNames = [&] {
                    logIpcResult(this, iface->flushDns(), "VpnConnection::onConnectionStateChanged: Successfully flushed DNS",
                                 "VpnConnection::onConnectionStateChanged: Failed to flush DNS");
                };
#ifndef Q_OS_MACOS
                flushNames();
#endif
                logIpcResult(this, iface->clearSavedRoutes(),
                             "VpnConnection::onConnectionStateChanged: Successfully cleared saved routes",
                             "VpnConnection::onConnectionStateChanged: Failed to clear saved routes");
#ifdef Q_OS_MACOS
                // AVPN (release 157): after the routes, as the service's own teardown does. The flush makes mDNSResponder ask
                // again at once: with the tunnel's routes still there it opened its next connection into the dead tunnel
                // and every name on the Mac waited for it (Mac mini, 30.12: 22.244 flush, 22.248 connect, 22.257 routes gone).
                flushNames();
#endif
            } break;
            default:
                break;
        }
    });
#endif

#if defined(Q_OS_IOS) || defined(MACOS_NE)
    if (state == Vpn::ConnectionState::Connected ||
        state == Vpn::ConnectionState::Connecting ||
        state == Vpn::ConnectionState::Reconnecting) {
        // AVPN (Task 8): перечитать интервал перед стартом — в конструкторе конфиг ещё мог не
        // примениться (numberOr => вкомпиленный 1000), здесь уже свежий TuningStore-снапшот.
        // AVPN (floor 19.11): a start in flight (Connecting) polls fast, so the AmneziaWG handshake is seen
        // within ~0.1 s instead of up to 1 s (IosNativePolicy.h::statusPollIntervalMs); every other state - the
        // normal cadence.
        const int normalPollMs = qBound(250, (int)avpn::TuningStore::numberOr(QStringLiteral("status_poll_ms"), 1000), 5000); // AVPN: server-tunable
        const int pollMs = avpn_ios::statusPollIntervalMs(state == Vpn::ConnectionState::Connecting, normalPollMs);
        if (!m_checkTimer.isActive() || m_checkTimer.interval() != pollMs) {
            m_checkTimer.setInterval(pollMs);
            m_checkTimer.start();
        }
    } else {
        m_checkTimer.stop();
    }
#endif
}

const QString &VpnConnection::remoteAddress() const
{
    return m_remoteAddress;
}

void VpnConnection::setRepositories(SecureServersRepository* serversRepository, SecureAppSettingsRepository* appSettingsRepository)
{
    m_serversRepository = serversRepository;
    m_appSettingsRepository = appSettingsRepository;
}

void VpnConnection::addSitesRoutes(const QString &gw, amnezia::RouteMode mode)
{
#ifdef AMNEZIA_DESKTOP
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::addSitesRoutes: repositories not initialized";
        return;
    }

    QStringList ips;
    QStringList sites;
    const QVariantMap &m = m_appSettingsRepository->vpnSites(mode);
    for (auto i = m.constBegin(); i != m.constEnd(); ++i) {
        if (NetworkUtilities::checkIpSubnetFormat(i.key())) {
            ips.append(i.key());
        } else {
            const QStringList siteIps = SecureAppSettingsRepository::siteIpList(i.value());
            for (const QString &ip : siteIps) {
                if (NetworkUtilities::checkIpSubnetFormat(ip)) {
                    ips.append(ip);
                }
            }
            sites.append(i.key());
        }
    }
    ips.removeDuplicates();

#ifdef Q_OS_WIN
    // AVPN: this can also run inline in the Connected callback.
    withInterfaceNow([&](QSharedPointer<IpcInterfaceReplica> iface) {
#else
    IpcClient::withInterface([&](QSharedPointer<IpcInterfaceReplica> iface) {
#endif
        iface->routeAddList(gw, ips);
    });

    auto remainingLookups = QSharedPointer<int>::create(sites.size());
    auto needFlush = QSharedPointer<bool>::create(false);

    // re-resolve domains
    for (const QString &site : sites) {
        const auto &cbResolv = [this, site, gw, mode, ips, remainingLookups, needFlush](const QHostInfo &hostInfo) {
            QStringList resolvedIps;
            for (const QHostAddress &addr : hostInfo.addresses()) {
                if (addr.protocol() == QAbstractSocket::NetworkLayerProtocol::IPv4Protocol) {
                    resolvedIps.append(addr.toString());
                }
            }
            resolvedIps.removeDuplicates();
            qDebug() << "[SplitTunneling] addSitesRoutes resolved" << site << "->" << resolvedIps;

            QStringList newIps;
            for (const QString &ip : resolvedIps) {
                if (!ips.contains(ip)) {
                    IpcClient::withInterface([gw, ip](QSharedPointer<IpcInterfaceReplica> iface) {
                        iface->routeAddList(gw, QStringList() << ip);
                    });
                    newIps.append(ip);
                }
            }

            if (!newIps.isEmpty()) {
                m_appSettingsRepository->addVpnSite(mode, site, newIps);
                *needFlush = true;
            }

            if (--(*remainingLookups) > 0)
                return;

            if (!*needFlush)
                return;

            // Async flush: never waitForFinished() here — that re-enters the event loop and
            // can re-enter this QHostInfo callback until the stack overflows (0xc00000fd).
            IpcClient::withInterface([this](QSharedPointer<IpcInterfaceReplica> iface) {
                QRemoteObjectPendingReply<bool> reply = iface->flushDns();
                auto *watcher = new QRemoteObjectPendingCallWatcher(reply, this);
                QObject::connect(watcher, &QRemoteObjectPendingCallWatcher::finished, this,
                        [](QRemoteObjectPendingCallWatcher *call) {
                            if (call->error() != QRemoteObjectPendingCall::NoError
                                || !call->returnValue().toBool()) {
                                qWarning() << "VpnConnection::addSitesRoutes: Failed to flush DNS";
                            }
                            call->deleteLater();
                        });
            });
        };
        QHostInfo::lookupHost(site, this, cbResolv);
    }
#endif
}

QSharedPointer<VpnProtocol> VpnConnection::vpnProtocol() const
{
    return m_vpnProtocol;
}

void VpnConnection::disconnectSlots()
{
    if (m_vpnProtocol) {
        m_vpnProtocol->disconnect();
    }
}

ErrorCode VpnConnection::lastError() const
{
#ifdef Q_OS_ANDROID
    return ErrorCode::AndroidError;
#endif

    if (m_vpnProtocol.isNull()) {
        return ErrorCode::InternalError;
    }

    return m_vpnProtocol.data()->lastError();
}

Vpn::ConnectionState VpnConnection::connectionState() const
{
    return m_connectionState;
}

void VpnConnection::connectToVpn(const QString &serverId, DockerContainer container, const QJsonObject &vpnConfiguration)
{
#ifdef Q_OS_WIN
    m_connectServerId = serverId; // AVPN: the selected default can change before Connected.
#endif
    if (!m_appSettingsRepository || !m_serversRepository) {
        qCritical() << "VpnConnection::connectToVpn: repositories not initialized";
        setConnectionState(Vpn::ConnectionState::Error);
        return;
    }

    qDebug() << QString("Trying to connect to VPN, server id is %1, container is %2, route mode is")
                        .arg(serverId)
                        .arg(ContainerUtils::containerToString(container))
             << m_appSettingsRepository->routeMode();

    m_remoteAddress = NetworkUtilities::getIPAddress(vpnConfiguration.value(configKey::hostName).toString());
    m_connectContainer = container; // AVPN (волна «как апстрим»): см. vpnConnection.h
    setConnectionState(Vpn::ConnectionState::Connecting);

    m_vpnConfiguration = vpnConfiguration;

#ifdef AMNEZIA_DESKTOP
    if (m_vpnProtocol) {
        disconnect(m_vpnProtocol.data(), &VpnProtocol::protocolError, this, &VpnConnection::vpnProtocolError);
        // AVPN (2×deactivate fix, 2026-07-10): stop()/reset() старого протокола синхронно эмитят
        // транзитный Disconnected — он приходил ПОСЛЕ уже выставленного Connecting, движок принимал
        // его за терминал и передёргивал старт заново (второй deactivate/activate на один клик,
        // лишний цикл протокола). Глотаем ТОЛЬКО это синхронное эхо (флаг строго вокруг вызовов);
        // любой асинхронный Disconnected по-прежнему доходит.
        m_swallowTransitionalDisconnected = true;
#ifdef Q_OS_WIN
        if (!failedXrayAlreadyStopped(m_vpnProtocol.data())) // AVPN
            m_vpnProtocol->stop();
#else
        m_vpnProtocol->stop();
#endif
        m_vpnProtocol.reset();
        m_swallowTransitionalDisconnected = false;
    }
    appendKillSwitchConfig();
#endif

    appendSplitTunnelingConfig();

#if !defined(Q_OS_ANDROID) && !defined(Q_OS_IOS) && !defined(MACOS_NE)
    m_vpnProtocol.reset(VpnProtocol::factory(container, m_vpnConfiguration));
    if (!m_vpnProtocol) {
        setConnectionState(Vpn::ConnectionState::Error);
        return;
    }
    m_vpnProtocol->prepare();
#elif defined Q_OS_ANDROID
    androidVpnProtocol = createDefaultAndroidVpnProtocol();
    createAndroidConnections();

    m_vpnProtocol.reset(androidVpnProtocol);
#elif defined Q_OS_IOS || defined(MACOS_NE)
    Proto proto = ContainerUtils::defaultProtocol(container);
    if (!IosController::Instance()->connectVpn(proto, m_vpnConfiguration))
        setConnectionState(Vpn::ConnectionState::Error);
    // AVPN (аудит N5): UniqueConnection — путь Error→повторный connectToVpn не проходит через
    // disconnectFromVpn (там единственный disconnect этого коннекта) → дубликаты копились.
    connect(&m_checkTimer, &QTimer::timeout, IosController::Instance(), &IosController::checkStatus,
            Qt::UniqueConnection);
    return;
#endif

    createProtocolConnections();

    if (ErrorCode err = m_vpnProtocol->start(); err != ErrorCode::NoError) {
#ifdef Q_OS_WIN
        if (!failedXrayAlreadyStopped(m_vpnProtocol.data())) // AVPN: failSession already sent Error.
            setConnectionState(Vpn::ConnectionState::Error);
#else
        setConnectionState(Vpn::ConnectionState::Error);
#endif
        emit vpnProtocolError(err);
    }
}

void VpnConnection::createProtocolConnections()
{
    connect(m_vpnProtocol.data(), &VpnProtocol::protocolError, this, &VpnConnection::vpnProtocolError);
    connect(m_vpnProtocol.data(), &VpnProtocol::connectionStateChanged, this, &VpnConnection::setConnectionState);
    connect(m_vpnProtocol.data(), SIGNAL(bytesChanged(quint64, quint64)), this, SLOT(onBytesChanged(quint64, quint64)));

#ifdef AMNEZIA_DESKTOP
    IpcClient::withInterface([this](QSharedPointer<IpcInterfaceReplica> rep) {
        connect(rep.data(), &IpcInterfaceReplica::networkChanged, this, &VpnConnection::reconnectToVpn, Qt::QueuedConnection);
        connect(rep.data(), &IpcInterfaceReplica::wakeup, this, &VpnConnection::reconnectToVpn, Qt::QueuedConnection);
    });
    // AVPN (волна-4): сокет демона оборвался сам — потеря компонента (см. ControllerImpl::daemonSocketLost).
    if (auto *wg = qobject_cast<WireguardProtocol *>(m_vpnProtocol.data()))
        connect(wg, &WireguardProtocol::daemonSocketLost, this, &VpnConnection::daemonLost);
    // AVPN (desktop AWG live stats): the daemon's status replies go on to the engine's adapter tagged with the session of
    // the request (the reply itself carries none; a new connect makes a new protocol, so older replies cannot follow).
    if (auto *wg = qobject_cast<WireguardProtocol *>(m_vpnProtocol.data())) {
        connect(wg, &WireguardProtocol::liveStatsSampled, this,
                [this](quint64 rxBytes, quint64 txBytes, bool hasHandshake, qint64 handshakeMs) {
                    emit awgLiveStats(m_awgLiveStatsSession, rxBytes, txBytes, hasHandshake, handshakeMs);
                });
    }
    // AVPN (round mac-D3): the service gone under an Xray session is the same component loss (the facade keeps the
    // intent and reconnects - AvpnEngineQml daemonLost -> LossClass::Component), not an external one that drops it.
    if (auto *xray = dynamic_cast<XrayProtocol *>(m_vpnProtocol.data()))
        xray->setServiceLostHandler([this]() { emit daemonLost(); });
#endif
}

void VpnConnection::appendKillSwitchConfig()
{
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::appendKillSwitchConfig: repositories not initialized";
        return;
    }

    m_vpnConfiguration.insert(configKey::killSwitchOption, QVariant(m_appSettingsRepository->isKillSwitchEnabled()).toString());
    m_vpnConfiguration.insert(configKey::allowedDnsServers, QVariant(m_appSettingsRepository->getAllowedDnsServers()).toJsonValue());
}

void VpnConnection::appendSplitTunnelingConfig()
{
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::appendSplitTunnelingConfig: repositories not initialized";
        return;
    }

    bool allowSiteBasedSplitTunneling = true;

    // this block is for old native configs and for old self-hosted configs
    auto protocolName = m_vpnConfiguration.value(configKey::vpnProto).toString();
    if (protocolName == ProtocolUtils::protoToString(Proto::Awg) || protocolName == ProtocolUtils::protoToString(Proto::WireGuard)) {
        allowSiteBasedSplitTunneling = false;
        auto configData = m_vpnConfiguration.value(protocolName + "_config_data").toObject();
        if (configData.value(configKey::allowedIps).isString()) {
            QJsonArray allowedIpsJsonArray = QJsonArray::fromStringList(configData.value(configKey::allowedIps).toString().split(", "));
            configData.insert(configKey::allowedIps, allowedIpsJsonArray);
            m_vpnConfiguration.insert(protocolName + "_config_data", configData);
        } else if (configData.value(configKey::allowedIps).isUndefined()) {
            auto nativeConfig = configData.value(configKey::config).toString();
            auto nativeConfigLines = nativeConfig.split("\n");
            for (auto &line : nativeConfigLines) {
                auto allowedIpsString = line.split("=", Qt::KeepEmptyParts);
                if (allowedIpsString.size() >= 2 && allowedIpsString.first().trimmed() == QStringLiteral("AllowedIPs")) {
                    QJsonArray allowedIpsJsonArray;
                    const QString allowedIps = allowedIpsString.mid(1).join(QStringLiteral("=")).trimmed();
                    for (const QString &allowedIp : allowedIps.split(",", Qt::SkipEmptyParts)) {
                        allowedIpsJsonArray.append(allowedIp.trimmed());
                    }
                    configData.insert(configKey::allowedIps, allowedIpsJsonArray);
                    m_vpnConfiguration.insert(protocolName + "_config_data", configData);
                    break;
                }
            }
        }

        if (configData.value(configKey::persistentKeepAlive).isUndefined()) {
            auto nativeConfig = configData.value(configKey::config).toString();
            auto nativeConfigLines = nativeConfig.split("\n");
            for (auto &line : nativeConfigLines) {
                auto persistentKeepaliveString = line.split("=", Qt::KeepEmptyParts);
                if (persistentKeepaliveString.size() >= 2
                        && persistentKeepaliveString.first().trimmed() == QStringLiteral("PersistentKeepalive")) {
                    configData.insert(configKey::persistentKeepAlive,
                                      persistentKeepaliveString.mid(1).join(QStringLiteral("=")).trimmed());
                    m_vpnConfiguration.insert(protocolName + "_config_data", configData);
                    break;
                }
            }
        }

        QJsonArray allowedIpsJsonArray = configData.value(configKey::allowedIps).toArray();
        if (allowedIpsJsonArray.contains("0.0.0.0/0") && allowedIpsJsonArray.contains("::/0")) {
            allowSiteBasedSplitTunneling = true;
        }
    }

    amnezia::RouteMode routeMode = amnezia::RouteMode::VpnAllSites;
    QJsonArray sitesJsonArray;
    if (m_appSettingsRepository->isSitesSplitTunnelingEnabled()) {
        routeMode = m_appSettingsRepository->routeMode();

        if (allowSiteBasedSplitTunneling) {
            QStringList sites;
            const QVariantMap &m = m_appSettingsRepository->vpnSites(routeMode);
            for (auto i = m.constBegin(); i != m.constEnd(); ++i) {
                if (NetworkUtilities::checkIpSubnetFormat(i.key())) {
                    sites.append(i.key());
                }
#if defined(Q_OS_IOS) || defined(Q_OS_ANDROID) || defined(MACOS_NE)
                // AVPN (IPv6 split): checkIpSubnetFormat — IPv4-only и молча выбрасывал 2174 v6-префикса
                // ru_prefixes.h, при том что туннель забирает ::/0 → на dual-stack операторах AAAA-трафик
                // рунета шёл В туннель (загран-IP) при включённом «АвтоVPN». iOS (IPAddressRange →
                // ipv6ExcludedRoutes) и Android (InetNetwork/excludeRoute) v6 переваривают. Desktop-путь
                // НЕ гейтим: localsocketcontroller хардкодит isIpv6:false — v6 туда слать нельзя,
                // пока демон-тракт не научен (там остаётся прежнее v4-only поведение).
                // Встроено в новую апстрим-структуру f73697d3 (siteIpList/QStringList): v6-ключ — сразу,
                // v6-значения — из списка IP резолва ниже.
                else if (avpn::isIpv6Cidr(i.key())) {
                    sites.append(i.key());
                }
#endif
                else {
                    const QStringList siteIps = SecureAppSettingsRepository::siteIpList(i.value());
                    for (const QString &ip : siteIps) {
                        if (NetworkUtilities::checkIpSubnetFormat(ip)) {
                            sites.append(ip);
                        }
#if defined(Q_OS_IOS) || defined(Q_OS_ANDROID) || defined(MACOS_NE)
                        else if (avpn::isIpv6Cidr(ip)) {
                            sites.append(ip);
                        }
#endif
                    }
                }
            }
            sites.removeDuplicates();
            for (const auto &site : sites) {
                sitesJsonArray.append(site);
            }

            if (sitesJsonArray.isEmpty()) {
                routeMode = amnezia::RouteMode::VpnAllSites;
            } else if (routeMode == amnezia::RouteMode::VpnOnlyForwardSites) {
                // Allow traffic to Amnezia DNS
                sitesJsonArray.append(m_vpnConfiguration.value(configKey::dns1).toString());
                sitesJsonArray.append(m_vpnConfiguration.value(configKey::dns2).toString());
            }
        }
    }

    m_vpnConfiguration.insert(configKey::splitTunnelType, routeMode);
    m_vpnConfiguration.insert(configKey::splitTunnelSites, sitesJsonArray);

    amnezia::AppsRouteMode appsRouteMode = amnezia::AppsRouteMode::VpnAllApps;
    QJsonArray appsJsonArray;
    if (m_appSettingsRepository->isAppsSplitTunnelingEnabled()) {
        appsRouteMode = m_appSettingsRepository->appsRouteMode();

        auto apps = m_appSettingsRepository->vpnApps(appsRouteMode);
        for (const auto &app : apps) {
            appsJsonArray.append(app.appPath.isEmpty() ? app.packageName : app.appPath);
        }

        if (appsJsonArray.isEmpty()) {
            appsRouteMode = amnezia::AppsRouteMode::VpnAllApps;
        }
    }

    m_vpnConfiguration.insert(configKey::appSplitTunnelType, appsRouteMode);
    m_vpnConfiguration.insert(configKey::splitTunnelApps, appsJsonArray);
#if defined(Q_OS_ANDROID)
    // AVPN «Доступ к сайтам РФ» (RouteBudget.h): the seed's list size before the cut and the route budget, for the
    // service's one line at each tunnel build ("bypass apps excluded=.. routes applied=.. of <total> budget=<N>").
    // Counts only; the service ignores them otherwise.
    m_vpnConfiguration.insert(QStringLiteral("avpnBypassRoutesTotal"), avpn::RouteBudgetInputs::lastSeedTotal());
    m_vpnConfiguration.insert(QStringLiteral("avpnBypassRouteBudget"), avpn::RouteBudgetInputs::lastSeedBudget());
#endif

    qDebug() << QString("Site split tunneling is %1, route mode is %2")
                        .arg(m_appSettingsRepository->isSitesSplitTunnelingEnabled() ? "enabled" : "disabled")
                        .arg(routeMode);
    qDebug() << QString("App split tunneling is %1, route mode is %2")
                        .arg(m_appSettingsRepository->isAppsSplitTunnelingEnabled() ? "enabled" : "disabled")
                        .arg(appsRouteMode);
}

#ifdef Q_OS_ANDROID
void VpnConnection::ensureAndroidProtocol()
{
    if (m_vpnProtocol.isNull())
        restoreConnection();
}

void VpnConnection::restoreConnection()
{
    createAndroidConnections();

    m_vpnProtocol.reset(androidVpnProtocol);

    createProtocolConnections();
}

void VpnConnection::createAndroidConnections()
{
    androidVpnProtocol = createDefaultAndroidVpnProtocol();

    connect(AndroidController::instance(), &AndroidController::connectionStateChanged, androidVpnProtocol,
            &AndroidVpnProtocol::setConnectionState);
    connect(AndroidController::instance(), &AndroidController::statisticsUpdated, androidVpnProtocol, &AndroidVpnProtocol::setBytesChanged);
}

AndroidVpnProtocol *VpnConnection::createDefaultAndroidVpnProtocol()
{
    return new AndroidVpnProtocol(m_vpnConfiguration);
}
#endif
#ifndef Q_OS_ANDROID
void VpnConnection::ensureAndroidProtocol() {}
#endif

QString VpnConnection::bytesPerSecToText(quint64 bytes)
{
    double mbps = bytes * 8 / 1e6;
    return QString("%1 %2").arg(QString::number(mbps, 'f', 2)).arg(tr("Mbps")); // Mbit/s
}

void VpnConnection::reconnectToVpn() {
    if (m_vpnProtocol.isNull())
        return;

    if (m_connectionState != Vpn::ConnectionState::Connected) {
        qWarning() << QString("Reconnect triggered on %1 during inappropriate state: %2; ignoring slot")
                              .arg(QMetaEnum::fromType<Vpn::ConnectionState>().valueToKey(m_connectionState));
        return;
    }

    qDebug() << "Reconnect triggered. Reconnecting to the server";

    setConnectionState(Vpn::ConnectionState::Reconnecting);

    // AVPN (IPC-stall fix, 2026-07-10, КОРЕНЬ «клик Connect мёртв до перезапуска приложения» на
    // Windows): маска Reconnecting глотает Disconnected (swallow в setConnectionState — нужен для
    // транзитного эха stop() и «disconnected»-ответа демона на deactivate). Но если демон умирает
    // В ОКНЕ реконнекта (рестарт/переустановка сервиса под живым GUI — networkChanged от гаснущего
    // демона и триггерит этот слот), терминальный сигнал не приходит НИКОГДА: m_connectionState
    // застревал в Reconnecting навсегда, reconcile-машина вечно ждала терминала (промежуточное
    // состояние, её сторож не взведён — операция не её). Сторож: не вышли из Reconnecting за 20с
    // (штатный реконнект — секунды; iOS-хендшейк-окно 12с сюда не ходит, слот десктоп-only) →
    // честный Disconnected, машина разблокирована, подключение — вручную (§13, авто-коннекта нет).
    // AVPN (волна-3, 2026-09-28): сторож больше не рисует «Отключено» вслепую. Разбор Mac 26–28.09:
    // 4 из 4 срабатываний были при ЖИВОМ демоне, который ждал рукопожатия в сети без default route
    // (blockAll держался, а UI показывал OFF и §13 снимал намерение). Теперь: 20 с → спросить демона
    // (status); ответил — остаёмся в Reconnecting как апстрим (перевзвод ≤ 3 раз); молчит 3 с —
    // мёртв → Disconnected + daemonLost() (движок держит намерение и ждёт службу).
    const quint64 generation = ++m_reconnectGeneration;
    m_reconnectRearms = 0;
    armReconnectWatchdog(generation);

    m_vpnProtocol->stop();
    if (ErrorCode err = m_vpnProtocol->start(); err != ErrorCode::NoError) {
#ifdef Q_OS_WIN
        if (!failedXrayAlreadyStopped(m_vpnProtocol.data())) // AVPN: failSession already sent Error.
            setConnectionState(Vpn::ConnectionState::Error);
#else
        setConnectionState(Vpn::ConnectionState::Error);
#endif
        emit vpnProtocolError(err);
    }
}

void VpnConnection::disconnectFromVpn()
{
#if defined(Q_OS_IOS) || defined(MACOS_NE)
    // iOS/macOS NE use IosController directly; m_vpnProtocol is not set there.
    // AVPN: НЕ эмитим синхронный Disconnected — реальный придёт из IosController (disconnectVpn эмитит
    // Disconnected сразу, если гасить нечего; иначе stopTunnel → vpnStatusDidChange → Disconnected). Так
    // реконнект на новый сервер НЕ стартует, пока старый туннель не дошёл до Disconnected (как в Amnezia;
    // иначе старт поверх Disconnecting → «Operation not permitted» → Network Error при смене сервера).
    setConnectionState(Vpn::ConnectionState::Disconnecting);
    IosController::Instance()->disconnectVpn();
    return;
#endif

    if (m_vpnProtocol.isNull()) {
        setConnectionState(Vpn::ConnectionState::Disconnected);
        return;
    }

    setConnectionState(Vpn::ConnectionState::Disconnecting);

#ifdef Q_OS_ANDROID
    auto *const connection = new QMetaObject::Connection;
    *connection = connect(AndroidController::instance(), &AndroidController::vpnStateChanged, this,
                          [this, connection](AndroidController::ConnectionState state) {
                              if (state == AndroidController::ConnectionState::DISCONNECTED) {
                                  setConnectionState(Vpn::ConnectionState::Disconnected);
                                  disconnect(*connection);
                                  delete connection;
                              } else if (state == AndroidController::ConnectionState::CONNECTED) {
                                  // AVPN (android3 runs a, f, 21.11): the service reports a running tunnel instead of the
                                  // stop - the stop never reached it (or it brought the session up again). This listener
                                  // ends; the protocol is wired back and the fact goes on by the constructor's listener
                                  // (connected first, so it has already run: a CONNECTED without a protocol, round 58
                                  // review finding 3) - the engine adopts the session or stops it (review R2).
                                  disconnect(*connection);
                                  delete connection;
                              }
                          });
#endif

#ifdef Q_OS_WIN
    if (failedXrayAlreadyStopped(m_vpnProtocol.data())) {
        // AVPN: acknowledge the queued user stop without running the terminal route effects again.
        m_connectionState = Vpn::Disconnected;
        emit connectionStateChanged(m_connectionState);
        emit nativeStateObserved(Vpn::Disconnected, false, m_connectServerId); // AVPN
    } else
#endif
    {
        m_vpnProtocol->stop();
    }

#if !defined(Q_OS_ANDROID) && !defined(AMNEZIA_DESKTOP)
    m_vpnProtocol->deleteLater();
#endif

    m_vpnProtocol = nullptr;
}

// AVPN (desktop AWG live stats): see vpnConnection.h. Runs on this object's thread (queued by the adapter's poll).
void VpnConnection::requestAwgLiveStats(quint64 session)
{
#ifdef AMNEZIA_DESKTOP
    if (auto *wg = qobject_cast<WireguardProtocol *>(m_vpnProtocol.data())) {
        m_awgLiveStatsSession = session;
        wg->requestStatus();
    }
#else
    Q_UNUSED(session)
#endif
}

void VpnConnection::armReconnectWatchdog(quint64 generation)
{
#ifndef AMNEZIA_DESKTOP
    Q_UNUSED(generation) // reconnectToVpn/§16-сторож — только десктоп с демоном (iOS/Android/NE не сюда)
#else
    QTimer::singleShot(20000, this, [this, generation]() {
        if (generation != m_reconnectGeneration)
            return;  // начался следующий реконнект — это не наше окно
        if (m_connectionState != Vpn::ConnectionState::Reconnecting)
            return;
        m_reconnectProbing = true;
        m_reconnectProbeAnswered = false;
        if (auto *wg = qobject_cast<WireguardProtocol *>(m_vpnProtocol.data()))
            wg->requestStatus();
        QTimer::singleShot(3000, this, [this, generation]() {
            if (generation != m_reconnectGeneration || !m_reconnectProbing)
                return;
            m_reconnectProbing = false;
            if (m_connectionState != Vpn::ConnectionState::Reconnecting)
                return;
            switch (avpn::decideReconnectWatchdog(m_reconnectProbeAnswered, m_reconnectRearms)) {
            case avpn::ReconnectWatchdog::Rearm:
                ++m_reconnectRearms;
                qInfo() << "reconnect watchdog: daemon alive, still Reconnecting — rearm" << m_reconnectRearms;
                armReconnectWatchdog(generation);
                return;
            case avpn::ReconnectWatchdog::ForceDisconnectedAlive:
                qWarning() << "reconnect watchdog: daemon alive but no terminal after rearms — forcing Disconnected";
                break;
            case avpn::ReconnectWatchdog::ForceDisconnectedDead:
                qWarning() << "reconnect watchdog: daemon did not answer status — forcing Disconnected (daemon lost)";
                emit daemonLost();
                break;
            }
            m_connectionState = Vpn::ConnectionState::Disconnected;  // выйти из свалло-состояния ДО set
            setConnectionState(Vpn::ConnectionState::Disconnected);
        });
    });
#endif
}

void VpnConnection::setConnectionState(Vpn::ConnectionState state) {
    onConnectionStateChanged(state);

#if !defined(Q_OS_IOS) && !defined(MACOS_NE)
    // AVPN: этот swallow — ТОЛЬКО для десктопного onReconnect() (protocol stop→start под маской
    // Reconnecting: транзитный Disconnected от stop() не должен ронять UI). На iOS/NE Reconnecting
    // эмитит IosController в окне handshake-ретраев (12–24с), и настоящий Disconnected от ОС
    // (NE убит/jetsam, другой VPN перехватил туннель, выключили в Настройках iOS) ОБЯЗАН дойти до
    // reconcile-машины: проглоченный сигнал оставлял m_connectionState в Reconnecting навсегда —
    // reconcile вечно ждал терминала, кнопка Connect была мертва до перезапуска приложения.
    // Состояние туннеля от ОС всегда авторитетно (CONNECT-INVARIANTS §7/§13).
    if (state == Vpn::Disconnected && m_connectionState == Vpn::Reconnecting)
        return;
    // AVPN (2×deactivate fix): синхронное эхо stop() старого протокола в connectToVpn — глотаем
    // строго на время вызова (см. флаг). Ловушку «застряли в Reconnecting навсегда» закрывает
    // 20с-сторож в reconnectToVpn().
    if (state == Vpn::Disconnected && m_swallowTransitionalDisconnected)
        return;
#endif

    m_connectionState = state;
#ifdef Q_OS_WIN
    // AVPN: only the protocol's own failure follows endSession. A controller refusal
    // (for example during seat acquisition) is not evidence that a tunnel ended.
    const bool tunnelEnded = state == Vpn::Disconnected
            || (state == Vpn::Error && sender() == m_vpnProtocol.data() && failedXrayAlreadyStopped(m_vpnProtocol.data()));
#endif
    emit connectionStateChanged(state);
#ifdef Q_OS_WIN
    emit nativeStateObserved(state, tunnelEnded, m_connectServerId); // AVPN
#endif
}

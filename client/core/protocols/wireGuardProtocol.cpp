#include <QCoreApplication>
#include <QFileInfo>
#include <QProcess>
#include <QTcpSocket>
#include <QThread>

#include "wireGuardProtocol.h"
#include "core/utils/networkUtilities.h"

#include "mozilla/localsocketcontroller.h"
#include "core/serviceEngine/TuningStore.h"
#include "TunnelCrashPolicy.h"

#include <QDateTime>

WireguardProtocol::WireguardProtocol(const QJsonObject &configuration, QObject *parent)
    : VpnProtocol(configuration, parent)
{
    m_impl.reset(new LocalSocketController());
    connect(m_impl.get(), &ControllerImpl::connected, this,
            [this](const QString &pubkey, const QDateTime &connectionTimestamp) {
                setConnectionState(Vpn::ConnectionState::Connected);
            });
    connect(m_impl.get(), &ControllerImpl::statusUpdated, this,
            [this](const QString& serverIpv4Gateway,
                   const QString& deviceIpv4Address, uint64_t txBytes,
                   uint64_t rxBytes) {
                const QString previousGateway = m_vpnGateway;
                const QString previousLocal = m_vpnLocalAddress;

                if (!serverIpv4Gateway.isEmpty()) {
                    m_vpnGateway = serverIpv4Gateway;
                }
                if (!deviceIpv4Address.isEmpty()) {
                    m_vpnLocalAddress = deviceIpv4Address;
                }

                if ((!m_vpnGateway.isEmpty() && m_vpnGateway != previousGateway) ||
                    (!m_vpnLocalAddress.isEmpty() && m_vpnLocalAddress != previousLocal)) {
                    emit tunnelAddressesUpdated(m_vpnGateway, m_vpnLocalAddress);
                }
            });

    connect(m_impl.get(), &ControllerImpl::daemonSocketLost, this, &WireguardProtocol::daemonSocketLost);
    // AVPN (desktop AWG live stats): the daemon's cumulative counters + handshake time of a "status" reply, passed on
    // unchanged (VpnConnection -> VpnConnectionTunnelControl; the gate is DesktopAwgStats.h). statusUpdated above keeps
    // the upstream behaviour (addresses only).
    connect(m_impl.get(), &ControllerImpl::liveStatsUpdated, this,
            [this](uint64_t txBytes, uint64_t rxBytes, bool hasHandshake, qint64 handshakeMs) {
                emit liveStatsSampled(quint64(rxBytes), quint64(txBytes), hasHandshake, handshakeMs);
            });
    connect(m_impl.get(), &ControllerImpl::disconnected, this,
            [this]() { setConnectionState(Vpn::ConnectionState::Disconnected); });
    // AVPN (F8, 12.12.2026): a crash of the Windows tunnel service under the live session. With the server switch on
    // (and within the budget) it is the same component loss as a lost daemon socket - the engine keeps the intent and
    // starts a new attempt - instead of an external stop that turned the VPN off (TunnelCrashPolicy.h).
    connect(m_impl.get(), &ControllerImpl::tunnelServiceCrashed, this, [this]() {
        static avpn::TunnelCrashBudget budget; // across sessions: a tunnel service that keeps crashing is shown
#if defined(Q_OS_WIN)
        const bool flagOn = avpn::TuningStore::flag(QString::fromLatin1(avpn::kTunnelCrashRecoverFlag), false);
#elif defined(Q_OS_MACOS)
        const bool flagOn = true; // 31.12.2026: amneziawg-go died; before this nobody told the app and it sat in a dead session
#else
        const bool flagOn = false;
#endif
        const avpn::TunnelCrashAction action =
            avpn::decideTunnelCrash(flagOn, QDateTime::currentMSecsSinceEpoch(), budget);
        qInfo().noquote() << "[tunnel-crash] tunnel service crashed: flag=" << flagOn << "recoveries_in_window="
                          << budget.recoveriesMs.size() << "action="
                          << (action == avpn::TunnelCrashAction::ComponentLoss ? "component_loss" : "as_before");
        if (action == avpn::TunnelCrashAction::ComponentLoss)
            emit daemonSocketLost();
    });
    m_impl->initialize(nullptr, nullptr);
}

WireguardProtocol::~WireguardProtocol()
{
    WireguardProtocol::stop();
    QThread::msleep(200);
}

void WireguardProtocol::stop()
{
    stopMzImpl();
    return;
}

ErrorCode WireguardProtocol::startMzImpl()
{
    QString protocolName = m_rawConfig.value("protocol").toString();
    QJsonObject vpnConfigData = m_rawConfig.value(protocolName + "_config_data").toObject();
    vpnConfigData[configKey::hostName] = NetworkUtilities::getIPAddress(vpnConfigData.value(configKey::hostName).toString());
    m_rawConfig.insert(protocolName + "_config_data", vpnConfigData);
    m_rawConfig[configKey::hostName] = NetworkUtilities::getIPAddress(m_rawConfig[configKey::hostName].toString());

    m_impl->activate(m_rawConfig);
    return ErrorCode::NoError;
}

ErrorCode WireguardProtocol::stopMzImpl()
{
    if (m_impl) // AVPN (BUG-6): released to the daemon at quit - nothing to stop from here
        m_impl->deactivate();
    return ErrorCode::NoError;
}

// AVPN (BUG-6, macOS, round mac-B: quit with AmneziaWG connected tore the tunnel down - the app's teardown destroyed
// this protocol and ~WireguardProtocol's stop() sent "deactivate", although ~AmneziaApplication no longer calls
// disconnectFromVpn). The controller goes without a word to the daemon: ~LocalSocketController closes the socket, the
// daemon keeps the interface, the next launch adopts it (probeDaemonTunnelOnStartup).
void WireguardProtocol::releaseSessionToDaemon()
{
    if (!m_impl)
        return;
    m_impl->disconnect(this);
    m_impl.reset();
}


ErrorCode WireguardProtocol::start()
{
    return startMzImpl();
}

// AVPN (волна-3): см. wireGuardProtocol.h.
void WireguardProtocol::requestStatus()
{
    if (m_impl)
        m_impl->checkStatus();
}

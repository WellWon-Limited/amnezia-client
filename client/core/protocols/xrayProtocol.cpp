#include "xrayProtocol.h"

#include "core/protocols/TunnelCrashGate.h" // AVPN (31.12.2026)
#include "core/protocols/protocolUtils.h"
#include "core/utils/constants/configKeys.h"
#include "core/utils/constants/protocolConstants.h"
#include "core/utils/ipcClient.h"
#include "core/utils/networkUtilities.h"
#include "core/utils/serialization/serialization.h"
#include "ipc.h"

#include <QCryptographicHash>
#include <QJsonDocument>
#include <QTimer>
#include <QJsonObject>
#include <QNetworkInterface>
#include <QRegularExpression>
#include <QThread>
#include <QtCore/qlogging.h>
#include <QtCore/qobjectdefs.h>
#include <QtCore/qprocess.h>

#include <exception>
#include <utility>

#include "core/serviceEngine/DirectSplitList.h" // AVPN (review of PR #27, F1): the applied RU split of this session

#ifdef Q_OS_MACOS
static const QString tunName = "utun22";
#else
static const QString tunName = "tun2";
#endif

#ifdef Q_OS_WIN
#include "core/protocols/xrayWinRuSplit.h" // AVPN (release 148): the RU split of a Windows Xray session

// AVPN (upstream nodes, release C): the envelope of an upstream (provider) node says so in
// tribeSessionMetadata.upstream (serviceEngine XrayConfigBuilder::buildUpstream).
static bool avpnUpstreamSession(const QJsonObject &rawConfig)
{
    return rawConfig.value(QStringLiteral("tribeSessionMetadata")).toObject().value(QStringLiteral("upstream")).toInt() == 1;
}

// AVPN (upstream nodes, release C): the default-route interface (the service's own choice for the core's
// sockets); no such interface -> the route lookup as for an own node. The peer rules keep vpnServer =
// 192.0.2.1: the service appends it to its permits and needs a valid address; a TEST-NET-1 permit is inert,
// and the core's sockets need none (the firewall permits Tribe-service.exe by app id).
static int avpnUpstreamUplinkIndex(const QString &displayHost)
{
    const int idx = NetworkUtilities::getGatewayAndIface().second.index();
    return idx > 0 ? idx : NetworkUtilities::AdapterIndexTo(QHostAddress(displayHost));
}
#endif

#ifdef Q_OS_MACOS
// AVPN (release 147, RU split on every transport; CONNECT-INVARIANTS §22 item 9): the session's RU ranges - the
// splitTunnelSites of a VpnAllExceptSites start (VpnConnection::appendSplitTunnelingConfig: the engine's seed,
// never_bypass filtered, the control plane and tunnel API hosts carved out). IPv4 only: the session drops IPv6
// (StopRoutingIpv6) and RouterMac takes IPv4 routes only.
static QStringList avpnXrayBypassRanges(const QJsonObject &rawConfig)
{
    QStringList out;
    for (const QJsonValue &v : rawConfig.value(amnezia::configKey::splitTunnelSites).toArray()) {
        const QString r = v.toString().trimmed();
        if (!r.isEmpty() && !r.contains(QLatin1Char(':')))
            out << r;
    }
    out.removeDuplicates();
    return out;
}

// AVPN (release 147): the IPv4 gateway of the uplink now (the service pins the core's sockets to the same default-route
// interface at xrayStart). Review round 2 (F3): never an older one - the gateway taken at construction belongs to the
// network of that moment, and a network change during the start would put the RU ranges on a gateway that is gone. No
// IPv4 gateway now = no RU ranges now (the session is a full tunnel); the next network change places them
// (avpnPlacePendingBypass), as the AmneziaWG daemon's route monitor does.
static QString avpnXrayUplinkGateway()
{
    const QString gw = NetworkUtilities::getGatewayAndIface().first;
    return QHostAddress(gw).protocol() == QAbstractSocket::IPv4Protocol ? gw : QString();
}

// AVPN (release 147, review round 2 F2): the session's resolvers as host routes - the addresses updateResolvers set on
// the tun (dns1, dns2 unless the Amnezia DNS). IPv4 only (RouterMac).
static QStringList avpnXrayDnsHosts(const QList<QHostAddress> &dns)
{
    QStringList out;
    for (const QHostAddress &a : dns) {
        if (a.protocol() == QAbstractSocket::IPv4Protocol && !out.contains(a.toString()))
            out << a.toString();
    }
    return out;
}
#endif

#ifdef Q_OS_WIN
// AVPN (release 148, plan rel-148/plans/win-ru-split.md): the session's resolvers as /32 host routes into the tunnel -
// placed before the service seeds any RU range, so a resolver inside a range (77.88.8.8) never answers past the tunnel
// (the macOS round 2 F2 rule). IPv4 only (RouterWin).
static QStringList avpnXrayWinDnsHosts(const QList<QHostAddress> &dns)
{
    QStringList out;
    for (const QHostAddress &a : dns) {
        if (a.protocol() == QAbstractSocket::IPv4Protocol && !out.contains(a.toString()))
            out << a.toString();
    }
    return out;
}
#endif

XrayProtocol::XrayProtocol(const QJsonObject &configuration, QObject *parent) : VpnProtocol(configuration, parent)
{
    m_vpnGateway = amnezia::protocols::xray::defaultLocalAddr;
    m_vpnLocalAddress = amnezia::protocols::xray::defaultLocalAddr;
    m_routeGateway = NetworkUtilities::getGatewayAndIface().first;

    m_routeMode = static_cast<amnezia::RouteMode>(configuration.value(amnezia::configKey::splitTunnelType).toInt());
    m_remoteAddress = NetworkUtilities::getIPAddress(m_rawConfig.value(amnezia::configKey::hostName).toString());

    const QString primaryDns = configuration.value(amnezia::configKey::dns1).toString();
    m_dnsServers.push_back(QHostAddress(primaryDns));
    if (primaryDns != amnezia::protocols::dns::amneziaDnsIp) {
        const QString secondaryDns = configuration.value(amnezia::configKey::dns2).toString();
        m_dnsServers.push_back(QHostAddress(secondaryDns));
    }

    QJsonObject xrayConfiguration = configuration.value(ProtocolUtils::key_proto_config_data(Proto::Xray)).toObject();
    if (xrayConfiguration.isEmpty()) {
        xrayConfiguration = configuration.value(ProtocolUtils::key_proto_config_data(Proto::SSXray)).toObject();
    }

    if (xrayConfiguration.isEmpty()) {
        qWarning() << "Xray config wrapper is empty";
        m_xrayConfig = {};
    }

    m_xrayConfig = QJsonDocument::fromJson(xrayConfiguration.value(amnezia::configKey::config).toString().toUtf8()).object();
    if (m_xrayConfig.isEmpty()) {
        qWarning() << "Xray config string is not a valid JSON object";
        m_xrayConfig = {};
    }
}

XrayProtocol::~XrayProtocol()
{
    qDebug() << "XrayProtocol::~XrayProtocol()";
    // AVPN: the session ends with the object, but nothing is emitted from a destructor - a receiver may be the
    // VpnConnection that is being destroyed itself.
    endSession(false);
}

ErrorCode XrayProtocol::start()
{
    qDebug() << "XrayProtocol::start()";
    const quint64 session = ++m_session; // AVPN: see the header
#ifdef Q_OS_WIN
    // AVPN: the first wait in withInterface can itself dispatch a replacement.
    const QPointer<XrayProtocol> owner(this);
    const auto startFailed = [owner, session](ErrorCode error) {
        if (!owner || owner->m_session != session)
            return ErrorCode::NoError;
        owner->failSession(error);
        // failSession sent Error. Keep the synchronous diagnostic only if no stop superseded it.
        return owner && owner->connectionState() == Vpn::Error ? error : ErrorCode::NoError;
    };
#else
    m_sessionOpen = true;
#endif

    // Inject SOCKS5 auth into the inbound before starting xray.
    // Re-uses existing credentials if the config already has them (e.g. imported config).
    amnezia::serialization::inbounds::InboundCredentials creds;
    try {
        creds = amnezia::serialization::inbounds::EnsureInboundAuth(m_xrayConfig);
    } catch (const std::exception &e) {
        qCritical() << "EnsureInboundAuth failed:" << e.what();
#ifdef Q_OS_WIN
        return startFailed(ErrorCode::InternalError);
#else
        return ErrorCode::InternalError;
#endif
    }
    m_socksUser = creds.username;
    m_socksPassword = creds.password;
    m_socksPort = creds.port;

    QString xrayConfigStr = QJsonDocument(m_xrayConfig).toJson(QJsonDocument::Compact);
    if (xrayConfigStr.isEmpty()) {
        qCritical() << "Xray config is empty";
#ifdef Q_OS_WIN
        return startFailed(ErrorCode::XrayExecutableCrashed);
#else
        return ErrorCode::XrayExecutableCrashed;
#endif
    }

    // Fix fingerprint: old configs may contain "Mozilla/5.0" which xray-core rejects.
    // Replace with the correct default at runtime so stale stored configs still work.
    if (xrayConfigStr.contains("Mozilla/5.0", Qt::CaseInsensitive)) {
        xrayConfigStr.replace("Mozilla/5.0", amnezia::protocols::xray::defaultFingerprint,
                              Qt::CaseInsensitive);
        qDebug() << "XrayProtocol: patched legacy fingerprint to"
                 << amnezia::protocols::xray::defaultFingerprint;
    }

    // Fix inbound listen address: old configs may use "10.33.0.2" which doesn't exist
    // until TUN is created. xray must listen on 127.0.0.1 so tun2socks can connect.
    if (xrayConfigStr.contains(amnezia::protocols::xray::defaultLocalAddr)) {
        xrayConfigStr.replace(amnezia::protocols::xray::defaultLocalAddr,
                              amnezia::protocols::xray::defaultLocalListenAddr);
        qDebug() << "XrayProtocol: patched legacy inbound listen address to 127.0.0.1";
    }

#ifdef Q_OS_WIN
    const ErrorCode result = IpcClient::withInterface(
#else
    return IpcClient::withInterface(
#endif
            [&](QSharedPointer<IpcInterfaceReplica> iface) {
#ifdef Q_OS_WIN
                if (!owner || m_session != session)
                    return ErrorCode::NoError;
                m_sessionOpen = true; // AVPN: the service can own a core from this request onward.
#endif
                const QPointer<XrayProtocol> self(this); // AVPN
                auto xrayStart = iface->xrayStart(xrayConfigStr);
                const bool started = xrayStart.waitForFinished() && xrayStart.returnValue();
                // AVPN: the wait ran the event loop - a stop that came meanwhile has ended this start.
                if (!self || m_session != session)
                    return ErrorCode::NoError;
                if (!started) {
                    qCritical() << "Failed to start xray";
                    return ErrorCode::XrayExecutableCrashed;
                }
                return startTun2Socks(session);
            },
            []() { return ErrorCode::AmneziaServiceConnectionFailed; });
#ifdef Q_OS_WIN
    // AVPN: even a failed process replica can follow a successful xrayStart.
    return result == ErrorCode::NoError ? result : startFailed(result);
#endif
}

void XrayProtocol::stop()
{
    qDebug() << "XrayProtocol::stop()";
    endSession(true);
}

// AVPN (review F1): a failure of the running session ends it and reports the error - only when this object
// outlived the teardown (its IPC waits run the event loop; a disconnect delivered there destroys the protocol).
void XrayProtocol::failSession(ErrorCode error)
{
#ifdef Q_OS_WIN
    // AVPN: Error already confirms the stop on desktop. Disconnected would release a switch and
    // run route cleanup a second time when Error follows it.
    if (endSession(false))
#else
    if (endSession(true))
#endif
        setLastError(error);
}

#ifdef Q_OS_MACOS
// AVPN (release 147, review round 2 F3): a split session that started without an IPv4 uplink gateway is a full tunnel;
// the service's next network change places its RU ranges on the gateway that network brings (once; still none - the
// next change). The ranges are the session's: the service removes them at its end (release 148, xraysessionroutes.h).
void XrayProtocol::avpnPlacePendingBypass(quint64 session)
{
    if (m_session != session || !m_avpnBypassPending)
        return;
    const QString uplinkGw = avpnXrayUplinkGateway();
    if (uplinkGw.isEmpty())
        return;
    m_avpnBypassPending = false;
    QObject::disconnect(m_avpnNetworkChanged);
    const QStringList ranges = avpnXrayBypassRanges(m_rawConfig);
    const QPointer<XrayProtocol> self(this);
    IpcClient::withInterface([&](QSharedPointer<IpcInterfaceReplica> iface) {
        auto bypass = iface->routeAddList(uplinkGw, ranges);
        const bool done = bypass.waitForFinished();
        if (!self || m_session != session)
            return;
        qInfo().noquote() << "[xray] RU split: ranges on the uplink gateway after a network change"
                          << (done ? bypass.returnValue() : -1) << "of" << ranges.size();
        if (done && bypass.returnValue() > 0) // AVPN (review of PR #27, F1): placed late - the fact turns true now
            avpn::RuSplitAppliedStore::set(avpn::RuSplitApplied::Applied);
    });
}
#endif

bool XrayProtocol::endSession(bool reportDisconnected)
{
    // AVPN (macOS quit and crash 24.11.2026): the session ends here, first of all for its own continuations
    // (reads, routing, retries) and for the tun2socks replica - its signals used to reach this object while
    // the teardown below waited on the service, and its finished handler re-entered stop(). The service is torn
    // down once per started session: a second stop (~XrayProtocol after a failover stop) only reports
    // Disconnected; it used to stop the core twice.
    ++m_session;
#ifdef Q_OS_WIN
    const quint64 ending = m_session; // AVPN: a stop delivered by Disconnected supersedes this failure.
#endif
    const bool tearDown = std::exchange(m_sessionOpen, false);
#ifdef Q_OS_MACOS
    m_avpnBypassPending = false; // AVPN (release 147, F3): no RU ranges for a session that is over
    QObject::disconnect(m_avpnNetworkChanged);
#endif
    if (m_tun2socksReader) {
        m_tun2socksReader->stop();
        m_tun2socksReader->deleteLater();
        m_tun2socksReader = nullptr;
    }
    if (m_tun2socksProcess)
        QObject::disconnect(m_tun2socksProcess.data(), nullptr, this, nullptr);

    const QPointer<XrayProtocol> self(this);
    if (tearDown) {
#ifdef Q_OS_WIN
        // AVPN: all five calls affect the service's current session. Queue them in order on the
        // same replica before processing any events, including a stop that releases a pending switch.
        // After that point this owner can only observe replies, never stop the replacement.
        if (const auto iface = IpcClient::InterfaceIfReady()) {
            auto disableKillSwitch = iface->disableKillSwitch();
            auto startRoutingIpv6 = iface->StartRoutingIpv6();
            auto restoreResolvers = iface->restoreResolvers();
            auto deleteTun = iface->deleteTun(tunName);
            auto xrayStop = iface->xrayStop();
            if (!xrayStop.waitForFinished() || !xrayStop.returnValue())
                qWarning() << "Failed to stop xray";
            if (!disableKillSwitch.returnValue())
                qWarning() << "Failed to disable killswitch";
            if (!startRoutingIpv6.returnValue())
                qWarning() << "Failed to start routing ipv6";
            if (!restoreResolvers.returnValue())
                qWarning() << "Failed to restore resolvers";
            if (!deleteTun.returnValue())
                qWarning() << "Failed to delete tun";
        } else {
            qWarning() << "XrayProtocol: service unavailable during stop";
        }
#else
        IpcClient::withInterface([](QSharedPointer<IpcInterfaceReplica> iface) {
            auto disableKillSwitch = iface->disableKillSwitch();
            if (!disableKillSwitch.waitForFinished() || !disableKillSwitch.returnValue())
                qWarning() << "Failed to disable killswitch";

            auto StartRoutingIpv6 = iface->StartRoutingIpv6();
            if (!StartRoutingIpv6.waitForFinished() || !StartRoutingIpv6.returnValue())
                qWarning() << "Failed to start routing ipv6";

            auto restoreResolvers = iface->restoreResolvers();
            if (!restoreResolvers.waitForFinished() || !restoreResolvers.returnValue())
                qWarning() << "Failed to restore resolvers";

            auto deleteTun = iface->deleteTun(tunName);
            if (!deleteTun.waitForFinished() || !deleteTun.returnValue())
                qWarning() << "Failed to delete tun";

            auto xrayStop = iface->xrayStop();
            if (!xrayStop.waitForFinished() || !xrayStop.returnValue())
                qWarning() << "Failed to stop xray";
        });
#endif
        if (!self)
            return false; // AVPN: destroyed by a call the waits above delivered
    }

#ifdef Q_OS_WIN
    // AVPN: a nested stop already took the old process. Leave any replacement alone.
    if (m_session != ending)
        return false;
#endif
    if (m_tun2socksProcess) {
        // AVPN: taken out first - a stop that a wait below delivers finds nothing left to end.
        const QSharedPointer<IpcProcessInterfaceReplica> process = std::exchange(m_tun2socksProcess, {});
        // AVPN (macOS quit 24.11.2026): terminate() + close() end the child in the service (SIGTERM, then
        // QProcess::close: SIGKILL and reap) - nothing is awaited from the child. One bounded round trip
        // (waitForFinished(0) returns at once in the service) only makes sure both requests left this process
        // before the replica and its socket go. The former waitForFinished(1000) ran on the main thread on quit
        // (~XrayProtocol after the VpnConnection thread had stopped): no reply could come, the default 30 s
        // passed, and the kill() after it never left this process - tun2socks stayed as an orphan of the
        // service. A replica of another thread cannot send at all, so it is not used. On macOS/Linux the
        // service ends the child itself when this process's connection to it closes (IpcServer::onProcessControllerLost).
        // AVPN (round mac-D2): a replica that lost its source (the service is gone) has no one to send to.
        if (QThread::currentThread() == process->thread() && process->isReplicaValid()) {
#ifdef Q_OS_WIN
            // AVPN: the service ends tun2socks in order whichever request comes (IpcServerProcess::endInOrder).
            // Dropping the replica immediately can discard both queued requests.
            process->kill();
#else
            process->terminate();
#endif
            process->close();
            auto delivered = process->waitForFinished(0);
            delivered.waitForFinished(tun2socksStopReplyMs);
        }
    }
    if (!self)
        return false; // AVPN: destroyed by a call the wait above delivered

#ifdef Q_OS_WIN
    if (m_session != ending)
        return false; // AVPN: another stop ran while delivering kill/close.
#endif
    if (reportDisconnected)
        setConnectionState(Vpn::ConnectionState::Disconnected);
#ifdef Q_OS_WIN
    // AVPN: direct receivers can stop or release this protocol before failSession reports Error.
    return self && self->m_session == ending;
#else
    return true;
#endif
}

ErrorCode XrayProtocol::startTun2Socks(quint64 session)
{
    const QPointer<XrayProtocol> self(this); // AVPN
    QSharedPointer<IpcProcessInterfaceReplica> process = IpcClient::CreatePrivilegedProcess();
    // AVPN: creating the replica waits on the service (the event loop runs): a stop that came meanwhile has
    // ended this session - the replica is dropped unstarted, the service has no child for it.
    if (!self || m_session != session)
        return ErrorCode::NoError;
#ifdef Q_OS_WIN
    const bool ready = process && process->waitForSource();
    if (!self || m_session != session)
        return ErrorCode::NoError;
    if (!ready) {
#else
    if (!process || !process->waitForSource()) {
#endif
        return ErrorCode::AmneziaServiceConnectionFailed;
    }
    if (m_tun2socksReader) { // AVPN: the reader of the previous tun2socks of this session (a retry)
        m_tun2socksReader->stop();
        m_tun2socksReader->deleteLater();
    }
    m_tun2socksProcess = process;
    m_tun2socksStackUp = false;

    const QString proxyUrl = QString("socks5://%1:%2@127.0.0.1:%3").arg(m_socksUser, m_socksPassword, QString::number(m_socksPort));

    m_tun2socksProcess->setProgram(PermittedProcess::Tun2Socks);
    m_tun2socksProcess->setArguments({ "-device", QString("tun://%1").arg(tunName), "-proxy", proxyUrl });

    // AVPN (macOS crash 24.11.2026): one read in flight, no nested event loop (tun2socksOutputReader.h).
    m_tun2socksReader = new avpn::ProcessStderrReader(
            m_tun2socksProcess.data(),
            [this, session](const QList<QByteArray> &lines) { onTun2SocksLines(session, lines); }, this);

    connect(
            m_tun2socksProcess.data(), &IpcProcessInterfaceReplica::finished, this,
            [this, session](int exitCode, QProcess::ExitStatus exitStatus) {
                onTun2SocksFinished(session, exitCode, exitStatus);
            },
            Qt::QueuedConnection);
    // AVPN (round mac-D2): the service itself gone (killed or crashed; launchd starts a new one that holds no session).
    // tun2socks ends with it, but its `finished` can no longer reach this app: the replica losing its source is that
    // end. Before, the app kept showing Connected while traffic left the Mac directly (device round D2: kill -9 of
    // Tribe-service under own Xray and a provider session - egress RU for 40+ s, a provider seat kept).
    connect(
            m_tun2socksProcess.data(), &QRemoteObjectReplica::stateChanged, this,
            [this, session](QRemoteObjectReplica::State state, QRemoteObjectReplica::State oldState) {
                onTun2SocksReplicaState(session, state, oldState);
            },
            Qt::QueuedConnection);

    m_tun2socksProcess->start();
    return ErrorCode::NoError;
}

void XrayProtocol::onTun2SocksLines(quint64 session, const QList<QByteArray> &lines)
{
    if (m_session != session)
        return;
    // AVPN: the proxy URL carries the per-session socks credentials; the log keeps only the scheme.
    static const QRegularExpression socksUserInfo(QStringLiteral("socks5://[^@\\s\"]*@"));
    bool stackUp = false;
    for (const QByteArray &raw : lines) {
        const QString line = QString::fromUtf8(raw);
        if (!line.contains("[TCP]") && !line.contains("[UDP]"))
            qDebug() << "[tun2socks]:" << QString(line).replace(socksUserInfo, QStringLiteral("socks5://"));
        if (line.contains("[STACK] tun://") && line.contains("<-> socks5://"))
            stackUp = true;
    }
    // AVPN: the routing is set up once per tun2socks process. The output is still read after that (the former
    // disconnect named readyReadStandardOutput and never took effect): the service's QProcess drains the pipe
    // into memory whether anyone reads it or not, and a read empties that buffer.
    if (!stackUp || m_tun2socksStackUp)
        return;
    m_tun2socksStackUp = true;
    const QPointer<XrayProtocol> self(this);
    const ErrorCode res = setupRouting(session);
    if (!self || m_session != session)
        return; // stopped (or destroyed) while the routing was being set up
    if (res != ErrorCode::NoError) {
        failSession(res);
    } else {
        setConnectionState(Vpn::ConnectionState::Connected);
    }
}

void XrayProtocol::onTun2SocksReplicaState(quint64 session, QRemoteObjectReplica::State state,
                                           QRemoteObjectReplica::State oldState)
{
    if (m_session != session || !m_tun2socksProcess)
        return;
    // Valid -> Suspect: the connection to the source (the service's process object) is lost. Every other move (the
    // first Valid, a SignatureMismatch at start) is not the end of a running session.
    if (!(oldState == QRemoteObjectReplica::Valid && state == QRemoteObjectReplica::Suspect))
        return;
    qWarning() << "XrayProtocol: the service holding this session is gone (tun2socks replica lost its source) - the session ends";
    if (m_serviceLost)
        m_serviceLost(); // round mac-D3: a component loss, told before the Error state below
    // Its core, tun2socks and kill switch went with it, and a new service holds nothing of this session: no teardown
    // calls (the first of them waited the 30 s default on the dead connection while Connected stayed on screen).
    m_sessionOpen = false;
    failSession(ErrorCode::AmneziaServiceConnectionFailed);
}

void XrayProtocol::onTun2SocksFinished(quint64 session, int exitCode, QProcess::ExitStatus exitStatus)
{
    if (m_session != session || !m_tun2socksProcess)
        return;
    // Check stdout for "resource busy" — the TUN device was not yet released
    // by the previous tun2socks instance. Retry after a short delay.
    // AVPN: read without waiting - a wait here ran the event loop inside this queued slot.
    auto *watcher = new QRemoteObjectPendingCallWatcher(m_tun2socksProcess->readAllStandardOutput(), this);
    connect(watcher, &QRemoteObjectPendingCallWatcher::finished, this,
            [this, watcher, session, exitCode, exitStatus](QRemoteObjectPendingCallWatcher *) {
                watcher->deleteLater();
                const bool resourceBusy = watcher->error() == QRemoteObjectPendingCall::NoError
                        && watcher->returnValue().toByteArray().contains("resource busy");
                onTun2SocksExit(session, resourceBusy, exitCode, exitStatus);
            });
}

void XrayProtocol::onTun2SocksExit(quint64 session, bool resourceBusy, int exitCode, QProcess::ExitStatus exitStatus)
{
    if (m_session != session)
        return;
    if (resourceBusy && m_tun2socksRetryCount < maxTun2SocksRetries) {
        m_tun2socksRetryCount++;
        qWarning() << QString("Tun2socks: TUN resource busy, retrying (%1/%2) in %3ms...")
                              .arg(m_tun2socksRetryCount)
                              .arg(maxTun2SocksRetries)
                              .arg(tun2socksRetryDelayMs);
        QTimer::singleShot(tun2socksRetryDelayMs, this, [this, session]() {
            if (m_session != session)
                return;
            const QPointer<XrayProtocol> self(this);
            const ErrorCode err = startTun2Socks(session);
            if (!self || m_session != session)
                return;
            if (err != ErrorCode::NoError)
                failSession(err);
        });
        return;
    }

    m_tun2socksRetryCount = 0;

    if (exitStatus == QProcess::ExitStatus::CrashExit) {
        qCritical() << "Tun2socks process crashed!";
    } else {
        qCritical() << QString("Tun2socks process was closed with %1 exit code").arg(exitCode);
    }
    // AVPN (31.12.2026): our own process died under the running session - not the person's stop (TunnelCrashGate.h). Told
    // before the Error state, as for a lost service. A failure while the session is starting stays the attempt's own.
    if (connectionState() == Vpn::Connected && m_serviceLost && avpn::tunnelCrashIsComponentLoss("tun2socks"))
        m_serviceLost();
    failSession(ErrorCode::Tun2SockExecutableCrashed);
}

ErrorCode XrayProtocol::setupRouting(quint64 session)
{
    return IpcClient::withInterface(
            [this, session](QSharedPointer<IpcInterfaceReplica> iface) -> ErrorCode {
                // AVPN: each wait below runs the event loop; a stop that came during one has torn the session
                // down already (its calls are queued after ours on the same connection) - the next step would
                // put the kill switch, DNS or routes back on a session that is over.
                const QPointer<XrayProtocol> self(this);
                const auto ended = [&]() { return !self || m_session != session; };
#ifdef Q_OS_WIN
                // AVPN (upstream nodes, release C): a provider session has no single server - hostName is the
                // display constant 192.0.2.1 and the real dial addresses live inside the Xray config. Its uplink
                // is the default-route interface, the one Tribe-service pins every core socket to
                // (service/server/xray.cpp Xray::startXray -> IP_UNICAST_IF), not a route lookup of a
                // documentation address. Own nodes: unchanged.
                const int inetAdapterIndex = avpnUpstreamSession(m_rawConfig)
                    ? avpnUpstreamUplinkIndex(m_remoteAddress)
                    : NetworkUtilities::AdapterIndexTo(QHostAddress(m_remoteAddress));
#endif
                auto createTun = iface->createTun(tunName, amnezia::protocols::xray::defaultLocalAddr);
                if (!createTun.waitForFinished() || !createTun.returnValue()) {
                    qCritical() << "Failed to assign IP address for TUN";
                    return ErrorCode::InternalError;
                }

                // AVPN (31.12.2026): on macOS the resolvers of the session come LAST, when their way into the tunnel is
                // open. Set here, as upstream does, they are asked at once: past the tunnel in clear while there are no
                // routes yet, and then in vain behind the kill switch, after which the system backs off - the first names
                // of a new session took up to 13 s. A change of the resolvers makes macOS send every waiting question
                // again, so the names asked meanwhile are answered as soon as the tunnel can. Windows keeps the place: the
                // adapter's metric set there is read by the routes below (dnsutilswindows.cpp preferInterface).
                const auto setResolvers = [&]() {
                    auto updateResolvers = iface->updateResolvers(tunName, m_dnsServers);
                    if (updateResolvers.waitForFinished() && updateResolvers.returnValue())
                        return ErrorCode::NoError;
                    qCritical() << "Failed to set DNS resolvers for TUN";
                    return ErrorCode::InternalError;
                };
#ifndef Q_OS_MACOS
                if (ended()) return ErrorCode::NoError; // AVPN
                if (const ErrorCode dns = setResolvers(); dns != ErrorCode::NoError)
                    return dns;
#endif

#ifdef Q_OS_WIN
                if (ended()) return ErrorCode::NoError; // AVPN: updateResolvers ran the event loop.
                int vpnAdapterIndex = -1;
                QList<QNetworkInterface> netInterfaces = QNetworkInterface::allInterfaces();
                for (auto &netInterface : netInterfaces) {
                    for (auto &address : netInterface.addressEntries()) {
                        if (m_vpnLocalAddress == address.ip().toString())
                            vpnAdapterIndex = netInterface.index();
                    }
                }
#else
                static const int vpnAdapterIndex = 0;
#endif
                if (ended()) return ErrorCode::NoError; // AVPN
                const bool killSwitchEnabled = QVariant(m_rawConfig.value(configKey::killSwitchOption).toString()).toBool();
                if (killSwitchEnabled) {
                    if (vpnAdapterIndex != -1) {
                        QJsonObject config = m_rawConfig;
                        config.insert("vpnServer", m_remoteAddress);
#ifdef Q_OS_WIN
                        // AVPN (release 148): the full-tunnel shape in the split mode too - the Windows kill switch
                        // calls allowAllTraffic() for any split type != 0; the RU ranges' permits are the service's
                        // chunked seeding (xrayWinRuSplit.h).
                        config = avpn::winxray::killSwitchConfig(config);
#endif

                        auto enableKillSwitch = IpcClient::Interface()->enableKillSwitch(config, vpnAdapterIndex);
                        if (!enableKillSwitch.waitForFinished() || !enableKillSwitch.returnValue()) {
                            qCritical() << "Failed to enable killswitch";
                            return ErrorCode::InternalError;
                        }
                    } else
                        qWarning() << "Failed to get vpnAdapterIndex. Killswitch disabled";
                }

                if (ended()) return ErrorCode::NoError; // AVPN
#ifdef Q_OS_MACOS
                // AVPN (release 147, RU split on every transport): the macOS service's Xray session with the RU split
                // (VpnAllExceptSites) is a full tunnel plus the RU ranges on the physical gateway - the way the
                // AmneziaWG daemon excludes them. Before 147 this mode put no route into the tunnel at all, so the
                // engine forced the split off for desktop Xray. The routes are this session's in the service
                // (release 148, service/server/xraysessionroutes.h): recorded there, removed at the session's end
                // (xrayStop - stop, quit, a lost client; or a start over a session that never stopped) and at the next
                // service start after a service that died under it. VpnConnection's clearSavedRoutes is no longer the
                // only end: on Quit it never left the app.
                const bool avpnFullTunnelRoutes = m_routeMode == amnezia::RouteMode::VpnAllSites
                        || m_routeMode == amnezia::RouteMode::VpnAllExceptSites;
#elif defined(Q_OS_WIN)
                // AVPN (release 148, plan rel-148/plans/win-ru-split.md): the Windows service's Xray session with the RU
                // split is a full tunnel plus the RU ranges the service seeds after enablePeerTraffic (exclusion routes
                // on the uplink, the AmneziaWG mechanism) - before 148 the engine forced the split off here.
                const bool avpnFullTunnelRoutes = m_routeMode == amnezia::RouteMode::VpnAllSites
                        || m_routeMode == amnezia::RouteMode::VpnAllExceptSites;
#else
                const bool avpnFullTunnelRoutes = m_routeMode == amnezia::RouteMode::VpnAllSites;
#endif
                if (avpnFullTunnelRoutes) {
                    static const QStringList subnets = { "1.0.0.0/8",  "2.0.0.0/7",  "4.0.0.0/6",  "8.0.0.0/5",
                                                         "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1" };

                    auto routeAddList = iface->routeAddList(m_vpnGateway, subnets);
                    if (!routeAddList.waitForFinished() || routeAddList.returnValue() != subnets.count()) {
                        qCritical() << "Failed to set routes for TUN";
                        return ErrorCode::InternalError;
                    }
                }
#ifdef Q_OS_MACOS
                // AVPN (release 147): the RU ranges, more specific than every tunnel route above, leave by the
                // physical gateway. A failure here never fails the start: a range without its route simply stays in
                // the tunnel (today's full tunnel), and the line says how many were placed.
                // Review round 2 (F2): the resolvers' host routes into the tunnel come FIRST and are checked - a
                // resolver inside an RU range (77.88.8.8) would otherwise answer foreign names past the tunnel from
                // the moment the ranges are in until Connected. They failed: no RU ranges, the session stays a full
                // tunnel. (VpnConnection's Connected no longer adds them for this mode.)
                if (m_routeMode == amnezia::RouteMode::VpnAllExceptSites) {
                    if (ended()) return ErrorCode::NoError; // AVPN
                    const QStringList dnsHosts = avpnXrayDnsHosts(m_dnsServers);
                    bool dnsInTunnel = true;
                    if (!dnsHosts.isEmpty()) {
                        auto dnsRoutes = iface->routeAddList(m_vpnGateway, dnsHosts);
                        const bool done = dnsRoutes.waitForFinished();
                        if (ended()) return ErrorCode::NoError; // AVPN
                        dnsInTunnel = done && dnsRoutes.returnValue() == dnsHosts.size();
                    }
                    const QStringList ranges = avpnXrayBypassRanges(m_rawConfig);
                    const QString uplinkGw = avpnXrayUplinkGateway();
                    // AVPN (review of PR #27, F1): the engine's «sites go direct» fact follows what is placed here
                    avpn::RuSplitAppliedStore::set(avpn::RuSplitApplied::NotApplied);
                    if (!dnsInTunnel) {
                        qWarning().noquote() << "[xray] RU split: off for this session - the resolvers' tunnel routes failed";
                    } else if (ranges.isEmpty()) {
                        qWarning().noquote() << "[xray] RU split: no routes placed - no IPv4 ranges";
                    } else if (uplinkGw.isEmpty()) {
                        // F3: full tunnel now; the next network change places the ranges on the gateway it brings.
                        qWarning().noquote() << "[xray] RU split: no IPv4 uplink gateway - full tunnel until the next network change";
                        m_avpnBypassPending = true;
                        QObject::disconnect(m_avpnNetworkChanged);
                        m_avpnNetworkChanged = QObject::connect(iface.data(), &IpcInterfaceReplica::networkChanged, this,
                                                                [this, session]() { avpnPlacePendingBypass(session); });
                    } else {
                        auto bypass = iface->routeAddList(uplinkGw, ranges);
                        const bool done = bypass.waitForFinished();
                        if (ended()) return ErrorCode::NoError; // AVPN
                        qInfo().noquote() << "[xray] RU split: ranges on the uplink gateway" << (done ? bypass.returnValue() : -1)
                                          << "of" << ranges.size();
                        if (done && bypass.returnValue() > 0) // AVPN (PR #27 F1)
                            avpn::RuSplitAppliedStore::set(avpn::RuSplitApplied::Applied);
                    }
                }
#endif

#ifdef Q_OS_WIN
                // AVPN (release 148): the split mode's resolvers into the tunnel FIRST and checked; failed -> no RU ranges
                // go to the service below (the session stays a full tunnel). VpnConnection's Connected no longer adds
                // them for this mode (it did, after the fact, for every Windows session).
                if (ended()) return ErrorCode::NoError; // AVPN: routeAddList may have delivered a stop.
                bool avpnWinDnsInTunnel = true;
                if (m_routeMode == amnezia::RouteMode::VpnAllExceptSites) {
                    const QStringList dnsHosts = avpnXrayWinDnsHosts(m_dnsServers);
                    if (!dnsHosts.isEmpty()) {
                        auto dnsRoutes = iface->routeAddList(m_vpnGateway, dnsHosts);
                        const bool done = dnsRoutes.waitForFinished();
                        if (ended()) return ErrorCode::NoError; // AVPN
                        avpnWinDnsInTunnel = done && dnsRoutes.returnValue() == dnsHosts.size();
                    }
                }
#endif

                if (ended()) return ErrorCode::NoError; // AVPN
                auto StopRoutingIpv6 = iface->StopRoutingIpv6();
                if (!StopRoutingIpv6.waitForFinished() || !StopRoutingIpv6.returnValue()) {
                    qCritical() << "Failed to disable IPv6 routing";
                    return ErrorCode::InternalError;
                }

#ifdef Q_OS_MACOS
                if (ended()) return ErrorCode::NoError; // AVPN
                if (const ErrorCode dns = setResolvers(); dns != ErrorCode::NoError)
                    return dns;
#endif

#ifdef Q_OS_WIN
                if (ended()) return ErrorCode::NoError; // AVPN
                if (inetAdapterIndex != -1 && vpnAdapterIndex != -1) {
                    QJsonObject config = m_rawConfig;
                    config.insert("inetAdapterIndex", inetAdapterIndex);
                    config.insert("vpnAdapterIndex", vpnAdapterIndex);
                    config.insert("vpnGateway", m_vpnGateway);
                    config.insert("vpnServer", m_remoteAddress);
                    // AVPN (release 148): the full-tunnel shape (no synchronous permit loop in the service) plus the
                    // session's IPv4 RU ranges under their own key: the service seeds them after this call returns, in
                    // chunks - WFP permit, then the exclusion route (Daemon's BUG-12 path). No ranges = full tunnel.
                    const QStringList avpnRanges = avpnWinDnsInTunnel ? avpn::winxray::bypassRanges(m_rawConfig) : QStringList();
                    if (!avpnWinDnsInTunnel)
                        qWarning().noquote() << "[xray] RU split: off for this session - the resolvers' tunnel routes failed";
                    else if (m_routeMode == amnezia::RouteMode::VpnAllExceptSites)
                        qInfo().noquote() << "[xray] RU split: ranges handed to the service for the uplink" << avpnRanges.size();
                    config = avpn::winxray::peerTrafficConfig(config, avpnRanges);

                    auto enablePeerTraffic = iface->enablePeerTraffic(config);
                    if (!enablePeerTraffic.waitForFinished() || !enablePeerTraffic.returnValue()) {
                        qCritical() << "Failed to enable peer traffic";
                        return ErrorCode::InternalError;
                    }
                    if (ended()) return ErrorCode::NoError; // AVPN: enablePeerTraffic may have delivered a stop.
                    // AVPN (review of PR #27, F1 + follow-ups): the engine's fact follows what the SERVICE did with the
                    // ranges - startSession ran inside enablePeerTraffic: a refused peer transaction (kill switch), refused
                    // ranges or no adapter LUID left no seeding session. Applied only once routes are really placed: right
                    // here the seeding has not run yet (not applied); VpnConnectionTunnelControl::pollXrayRuntimeStatus
                    // follows it from then on (a refused deferred permit = not applied). No ranges handed = a full tunnel.
                    if (m_routeMode == amnezia::RouteMode::VpnAllExceptSites) {
                        bool placed = false;
                        bool seeding = false;
                        if (!avpnRanges.isEmpty()) {
                            auto split = iface->xrayRuntimeStatus(QString());
                            const bool done = split.waitForFinished();
                            if (ended()) return ErrorCode::NoError; // AVPN: never publish an old session's split status.
                            if (done) {
                                placed = avpn::winxray::splitPlaced(split.returnValue());
                                seeding = avpn::winxray::splitSeeding(split.returnValue());
                            }
                        }
                        if (!avpnRanges.isEmpty() && !seeding)
                            qWarning().noquote() << "[xray] RU split: the service seeds no range for this session - full tunnel";
                        avpn::RuSplitAppliedStore::set(placed ? avpn::RuSplitApplied::Applied : avpn::RuSplitApplied::NotApplied);
                    }
                } else {
                    qWarning() << "Failed to get adapter indexes. Split-tunneling disabled";
                    if (m_routeMode == amnezia::RouteMode::VpnAllExceptSites) // AVPN (PR #27 F1)
                        avpn::RuSplitAppliedStore::set(avpn::RuSplitApplied::NotApplied);
                }
#endif
                return ErrorCode::NoError;
            },
            []() { return ErrorCode::AmneziaServiceConnectionFailed; });
}

#include "localserver.h"

#include <QCoreApplication>
#include <QDebug>
#include <QFileInfo>
#include <QLocalServer>
#include <QLocalSocket>
#include <QObject>
#include <QSharedPointer>
#include <QString>

#include <memory> // AVPN (F9): std::make_shared in newConnection (all platforms)

#include "ipc.h"
#include "killswitch.h"
#include "logger.h"

#ifdef Q_OS_WIN
    #include "tapcontroller_win.h"
    #include "xrayrusplit_win.h" // AVPN (release 148): the RU split of the Xray session
#endif

#ifdef Q_OS_MACOS
    #include <QDateTime>
    #include <QTimer>
    #include <unistd.h>

    #include "../../client/platforms/macos/daemon/dnsutilsmacos.h" // AVPN (release 157): DNS left by an earlier session
    #include "../../client/core/serviceEngine/MacServiceDiag.h" // AVPN (release 148): the start record, the ready probe
    #include "../../client/core/serviceEngine/MacServiceSelfProbe.h" // AVPN (release 149, review F1): the own round trip
#endif

namespace {
// AVPN (release 148, device 205): the service says how its start went, in a file the app reads without root and the
// installer reads as the proof of the new instance (deploy/tribe/tribe-svc-install.sh wait_answer; MacServiceDiag.h).
// Best effort: a missing or unwritable directory costs the record, never the start.
void avpnStartRecord(const char *stage, const QString &detail = QString())
{
#ifdef Q_OS_MACOS
    const QString path = QString::fromLatin1(avpn::kMacServiceStartFile);
    if (!avpn::writeMacServiceStartRecord(path, avpn::macServiceStartRecord(QString::fromLatin1(stage), detail, ::getpid(),
                                                                          QDateTime::currentMSecsSinceEpoch())))
        qWarning() << "[svc] start record not written:" << stage;
#else
    Q_UNUSED(stage)
    Q_UNUSED(detail)
#endif
}

#ifdef Q_OS_MACOS
// AVPN (release 148, review F1): the installer's proof of THIS instance is a round trip, not a file. Started only after
// the IPC socket listens and the daemon initialised (the end of LocalServer's constructor); it answers one request line
// "ready?" with "ready pid=<pid>" while the IPC socket still listens (MacServiceDiag.h macServiceReadyReply), on this
// event loop - the one that serves the app. A root-only socket (UserAccessOption) in the root-owned state directory:
// no other user can connect or plant it. Best effort: a probe that cannot listen costs the install's proof (the
// installer then reports "no answer"), never the service.
bool avpnServeReadyProbe(QObject *owner, QLocalServer *ipc)
{
    const QString path = QString::fromLatin1(avpn::kMacServiceReadyProbe);
    QDir().mkpath(QFileInfo(path).absolutePath());
    QLocalServer::removeServer(path); // a previous instance's socket (only root can create one there)
    auto *probe = new QLocalServer(owner);
    probe->setSocketOptions(QLocalServer::UserAccessOption);
    if (!probe->listen(path)) {
        qWarning() << "[svc] ready probe not listening:" << probe->errorString();
        delete probe;
        return false;
    }
    QObject::connect(probe, &QLocalServer::newConnection, probe, [probe, ipc]() {
        while (QLocalSocket *s = probe->nextPendingConnection()) {
            QObject::connect(s, &QLocalSocket::disconnected, s, &QObject::deleteLater);
            QTimer::singleShot(3000, s, [s]() { // a client that never sends its line
                s->abort();
                s->deleteLater();
            });
            QObject::connect(s, &QLocalSocket::readyRead, s, [s, ipc]() {
                if (!s->canReadLine()) {
                    if (s->bytesAvailable() > 64)
                        s->abort();
                    return;
                }
                const QByteArray line = s->readLine(64);
                s->write(avpn::macServiceReadyReply(line, ::getpid(), ipc && ipc->isListening()));
                s->flush();
                s->disconnectFromServer();
            });
        }
    });
    return true;
}

// AVPN (release 149): what this instance was started from - the installed binary's inode (0: not the installed service,
// a build run from elsewhere never heals; the installer replaces the binary with a new inode before it stages a new
// payload) and the token of the install staged at its start (review F3: VERSION.staged; the heal commits only over
// "pending:<that token>", so an older instance never commits over a newer install's marker).
quint64 g_avpnBinaryInodeAtStart = 0;
QString g_avpnInstallTokenAtStart;
void avpnNoteBinaryAtStart()
{
    const QString installed = QString::fromLatin1(avpn::kMacServiceInstallDir) + QLatin1Char('/')
        + QString::fromLatin1(avpn::kMacServiceBinaryName);
    if (QCoreApplication::applicationFilePath() != installed)
        return;
    g_avpnBinaryInodeAtStart = avpn::macServiceFileInode(installed);
    g_avpnInstallTokenAtStart = avpn::macServiceStagedToken(QString::fromLatin1(avpn::kMacServiceInstallDir), /*owner=*/0);
}

// AVPN (release 149): this instance's first ready completes an install its installer did not see through (a slow first
// start outlived the installer's wait, or the installer was cut short after the bootstrap): "pending:<token>" becomes
// the payload's staged marker (MacServiceDiag.h healMacServiceMarker, a compare-and-swap on the token) - no new install,
// no administrator password. Called only from avpnSelfProbeThenReady once this instance's event loop has served its own
// ready request (review F1), before the "ready" record (the app reads the marker after the record). Returns the
// record's detail.
QString avpnHealMarker()
{
    const avpn::MacServiceHeal h = avpn::healMacServiceMarker(QString::fromLatin1(avpn::kMacServiceInstallDir), /*owner=*/0,
                                                              g_avpnBinaryInodeAtStart, g_avpnInstallTokenAtStart,
                                                              ::getppid() == 1);
    if (h.healed)
        qInfo() << "[svc] install completed at the service's first ready: VERSION" << h.marker;
    else if (h.why != QLatin1String("not_pending"))
        qWarning() << "[svc] VERSION stays pending:" << h.why;
    return h.healed ? QStringLiteral("healed_marker=") + h.marker : QStringLiteral("heal=") + h.why;
}

// AVPN (release 149, review F1): the "ready" record and the heal wait for a real round trip - this instance asks its own
// ready probe "ready?" over the socket, on this event loop (MacServiceSelfProbe.h); only "ready pid=<this pid>" heals.
// No answer within 10 s, another answer or an error: the record still says ready (the IPC listens, the daemon
// initialised), with the reason, and "pending" stays for the app's repair.
void avpnSelfProbeThenReady(QObject *owner)
{
    avpn::macServiceSelfProbe(owner, QString::fromLatin1(avpn::kMacServiceReadyProbe), ::getpid(), 10000,
                              [](bool served, const QString &detail) {
                                  avpnStartRecord("ready", served ? avpnHealMarker() : detail);
                              });
}
#endif
} // namespace

namespace {
Logger logger("WgDaemonServer");
}

LocalServer::LocalServer(QObject *parent) : QObject(parent),
    m_ipcServer(this)
{
#ifdef Q_OS_MACOS
    avpnNoteBinaryAtStart(); // AVPN (release 149): before anything else of this instance
#endif
    avpnStartRecord("starting"); // AVPN (release 148)
    // Create the server and listen outside of QtRO
    m_server = QSharedPointer<QLocalServer>(new QLocalServer(this));
    m_server->setSocketOptions(QLocalServer::WorldAccessOption);

    if (!m_server->listen(amnezia::getIpcServiceUrl())) {
        qDebug() << QString("Unable to start the server: %1.").arg(m_server->errorString());
        avpnStartRecord("listen_failed", m_server->errorString()); // AVPN (release 148)
        return;
    }

    QObject::connect(m_server.data(), &QLocalServer::newConnection, this, [this]() {
        qDebug() << "LocalServer new connection";
        QLocalSocket *socket = m_server->nextPendingConnection();
        if (!socket)
            return;
        // AVPN (F9, client/daemon/orphanwatchpolicy.h): an app process is connected to the service - the daemon's
        // watch of a session without an app waits while any such connection is open. The app keeps this connection
        // for its whole run (IpcClient), also when it adopted a daemon session without a daemon socket of its own.
        avpn::tribeDaemonAppAttached(true);
        auto released = std::make_shared<bool>(false);
        auto release = [released]() {
            if (!*released) {
                *released = true;
                avpn::tribeDaemonAppAttached(false);
            }
        };
        QObject::connect(socket, &QLocalSocket::disconnected, this, release);
        QObject::connect(socket, &QObject::destroyed, this, release);
        m_serverNode.addHostSideConnection(socket);

        if (!m_isRemotingEnabled) {
            m_isRemotingEnabled = true;
            m_serverNode.enableRemoting(&m_ipcServer);
            m_serverNode.enableRemoting(m_ipcServer.scanHost()); // AVPN (Scanner): IpcScanInterface
        }
    });

#ifdef Q_OS_MACOS
    DnsUtilsMacos::clearLeftovers(); // AVPN (release 157): before the daemon and any session (macdnsrestore.h)
#endif
#if defined(Q_OS_WIN) && !defined(AVPN_WIN7)
    // AVPN (release 148): the silent self-update endpoint - a named pipe of its own, not a QtRO source:
    // the service must know which client is connected (tribe_update_win.h).
    m_updateHost.listen();
#endif

    // Init Mozilla Wireguard Daemon
    if (!server.initialize()) {
        logger.error() << "Failed to initialize the server";
        avpnStartRecord("daemon_init_failed"); // AVPN (release 148)
        return;
    }

    m_networkWatcher.initialize();
    connect(&m_networkWatcher, &NetworkWatcher::networkChanged, &m_ipcServer, &IpcServer::networkChanged);
    connect(&m_networkWatcher, &NetworkWatcher::wakeup, &m_ipcServer, &IpcServer::wakeup);
    // AVPN (31.12.2026): the service renews the flow of its AmneziaWG session itself. The app only asks through the tunnel
    // 2.5 s later and took ~25 s to give a dead flow up (owner's Mac: every access point change that cut the VPN).
    connect(&m_networkWatcher, &NetworkWatcher::networkChanged, this, []() { avpn::tribeDaemonNetworkMoved(); });
    connect(&m_networkWatcher, &NetworkWatcher::wakeup, this, []() { avpn::tribeDaemonNetworkMoved(); });
    KillSwitch::instance()->init();
#ifdef Q_OS_WIN
    // AVPN (release 148): exclusion routes a crashed service left (an Xray session's RU split or AmneziaWG's) - its WFP
    // filters went with the process (dynamic session), its routes stay until purged by signature.
    XrayRuSplitWin::purgeOrphansAtServiceStart();
#endif

#ifdef Q_OS_LINUX
    // Signal handling for a proper shutdown.
    QObject::connect(qApp, &QCoreApplication::aboutToQuit,
                     []() { LinuxDaemon::instance()->deactivate(); });
#endif

#ifdef Q_OS_MAC
    // Signal handling for a proper shutdown.
    QObject::connect(qApp, &QCoreApplication::aboutToQuit,
                     []() { MacOSDaemon::instance()->deactivate(); });
#endif
#ifdef Q_OS_MACOS
    // AVPN (release 148, review F1): listening, daemon initialised. Release 149 (review F1): the heal and the "ready"
    // record wait for this instance's own ready round trip through its event loop (avpnSelfProbeThenReady) - the app
    // reads the marker after it sees "ready". A probe that cannot listen: the record at once, no heal.
    if (avpnServeReadyProbe(this, m_server.data()))
        avpnSelfProbeThenReady(this);
    else
        avpnStartRecord("ready", QStringLiteral("probe=not_listening"));
#else
    avpnStartRecord("ready"); // AVPN (release 148): the app's diagnostics (the installer's proof is the probe above)
#endif

#ifdef Q_OS_WIN
    // Signal handling for a proper shutdown.
    QObject::connect(qApp, &QCoreApplication::aboutToQuit,
                     []() { WindowsDaemon::instance()->deactivate(); });
    // AVPN (release 148): the Xray session's RU split leaves with the service.
    QObject::connect(qApp, &QCoreApplication::aboutToQuit, []() { XrayRuSplitWin::instance().stop("service quit"); });
#endif
}

LocalServer::~LocalServer()
{
    qDebug() << "Local server stopped";
}

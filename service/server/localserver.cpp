#include "localserver.h"

#include <QCoreApplication>
#include <QDebug>
#include <QFileInfo>
#include <QLocalServer>
#include <QLocalSocket>
#include <QObject>
#include <QSharedPointer>
#include <QString>

#include "ipc.h"
#include "killswitch.h"
#include "logger.h"

#ifdef Q_OS_WIN
    #include "tapcontroller_win.h"
#endif

#ifdef Q_OS_MACOS
    #include <QDateTime>
    #include <unistd.h>

    #include "../../client/core/serviceEngine/MacServiceDiag.h" // AVPN (release 148): the start record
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
} // namespace

namespace {
Logger logger("WgDaemonServer");
}

LocalServer::LocalServer(QObject *parent) : QObject(parent),
    m_ipcServer(this)
{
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
        m_serverNode.addHostSideConnection(m_server->nextPendingConnection());

        if (!m_isRemotingEnabled) {
            m_isRemotingEnabled = true;
            m_serverNode.enableRemoting(&m_ipcServer);
            m_serverNode.enableRemoting(m_ipcServer.scanHost()); // AVPN (Scanner): IpcScanInterface
        }
    });

    // Init Mozilla Wireguard Daemon
    if (!server.initialize()) {
        logger.error() << "Failed to initialize the server";
        avpnStartRecord("daemon_init_failed"); // AVPN (release 148)
        return;
    }

    m_networkWatcher.initialize();
    connect(&m_networkWatcher, &NetworkWatcher::networkChanged, &m_ipcServer, &IpcServer::networkChanged);
    connect(&m_networkWatcher, &NetworkWatcher::wakeup, &m_ipcServer, &IpcServer::wakeup);
    KillSwitch::instance()->init();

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
    avpnStartRecord("ready"); // AVPN (release 148): listening, daemon initialised - the installer's proof

#ifdef Q_OS_WIN
    // Signal handling for a proper shutdown.
    QObject::connect(qApp, &QCoreApplication::aboutToQuit,
                     []() { WindowsDaemon::instance()->deactivate(); });
#endif
}

LocalServer::~LocalServer()
{
    qDebug() << "Local server stopped";
}

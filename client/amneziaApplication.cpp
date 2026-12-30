#include "amneziaApplication.h"
#ifdef AVPN_ENGINE_ENABLED
#include "core/serviceEngine/LaunchGuard.h" // AVPN (self-update v2)
#include "core/serviceEngine/NetAwait.h" // AVPN (android5): TribeNetworkAccessManager
#include "core/serviceEngine/QuitSessionPolicy.h" // AVPN (macOS quit, review M2)
#endif

#include <QClipboard>
#include <QFontDatabase>
#include <QLocalServer>
#include <QLocalSocket>
#include <QMimeData>
#include <QQuickItem>
#include <QQuickStyle>
#include <QResource>
#include <QStandardPaths>
#include <QTextDocument>
#include <QTimer>
#include <QTranslator>
#include <QEvent>
#include <QDir>
#include <QSettings>
#include <QtQuick/QQuickWindow>  
#include <QWindow>     

#include "core/controllers/updateController.h"
#include "core/protocols/qmlRegisterProtocols.h"
#include "logger.h"
#include "ui/controllers/qml/pageController.h"
#include "ui/models/installedAppsModel.h"
#include "ui/utils/mtProxyPublicHostInput.h"
#include "version.h"
#include "core/utils/appUiConfig.h"
#if defined(AMNEZIA_DESKTOP) && defined(Q_OS_MACOS)
#include "core/protocols/wireGuardProtocol.h" // AVPN (BUG-6 scope): the one session the daemon holds by itself
#endif

#include "platforms/ios/QRCodeReaderBase.h"

#ifdef AVPN_ENGINE_ENABLED
    #include "core/serviceEngine/AvpnDeepLinkBridge.h" // AVPN: диплинк tribe:// от вторичного инстанса (Win/Linux)
#endif
#ifdef Q_OS_IOS
    #include "platforms/ios/ioscontextmenu.h"
#endif

bool AmneziaApplication::m_forceQuit = false;

AmneziaApplication::AmneziaApplication(int &argc, char *argv[]) : AMNEZIA_BASE_CLASS(argc, argv),
      m_optAutostart({QStringLiteral("a"), QStringLiteral("autostart")}, QStringLiteral("System autostart")),
      m_optCleanup  ({QStringLiteral("c"), QStringLiteral("cleanup")}, QStringLiteral("Cleanup logs")),
      m_optConnect  ({QStringLiteral("connect")}, QStringLiteral("Connect to server by index on startup"), QStringLiteral("index")),
      m_optImport   ({QStringLiteral("import")}, QStringLiteral("Import configuration from data string"), QStringLiteral("data"))
{
    setDesktopFileName(QStringLiteral(APPLICATION_NAME));
    setQuitOnLastWindowClosed(false);

    // Fix config file permissions
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    {
        QSettings s(ORGANIZATION_NAME, APPLICATION_NAME);
        s.setValue("permFixed", true);
    }

    QString configLoc1 = QStandardPaths::standardLocations(QStandardPaths::ConfigLocation).first() + "/" + ORGANIZATION_NAME + "/"
            + APPLICATION_NAME + ".conf";
    QFile::setPermissions(configLoc1, QFileDevice::ReadOwner | QFileDevice::WriteOwner);

    QString configLoc2 = QStandardPaths::standardLocations(QStandardPaths::ConfigLocation).first() + "/" + ORGANIZATION_NAME + "/"
            + APPLICATION_NAME + "/" + APPLICATION_NAME + ".conf";
    QFile::setPermissions(configLoc2, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#endif

    m_settings = new SecureQSettings(ORGANIZATION_NAME, APPLICATION_NAME, this);
#ifdef AVPN_ENGINE_ENABLED
    // AVPN (android5 H1/H3): one connection pool per tunnel generation; a transition never waits for Qt's HTTP thread
    m_nam = new avpn::TribeNetworkAccessManager(this);
#else
    m_nam = new QNetworkAccessManager(this);
#endif
}

AmneziaApplication::~AmneziaApplication()
{
#ifdef AMNEZIA_DESKTOP
    if (m_vpnConnection && m_vpnConnectionThread.isRunning()) {
        QMetaObject::invokeMethod(m_vpnConnection.get(), "disconnectSlots", Qt::BlockingQueuedConnection);
#ifndef Q_OS_MACOS
        QMetaObject::invokeMethod(m_vpnConnection.get(), "disconnectFromVpn", Qt::BlockingQueuedConnection);
#else
        // AVPN (BUG-6, macOS): выход GUI НЕ гасит туннель — root-демон держит его (анти-«засветка»:
        // Cmd+Q/смахивание не рвёт сессии), при следующем запуске GUI адоптирует живой туннель
        // (probeDaemonTunnelOnStartup). Выключение VPN — только явной кнопкой в приложении.
        // Win/Linux оставлены как в апстриме (deactivate на выходе) до отдельной проверки.
        // AVPN (BUG-6 scope, owner's Mac 24.11.2026): that holds only for a session the daemon keeps by itself
        // (AmneziaWG: WireguardProtocol -> the daemon socket). Any other session - own Xray - is controlled by
        // this process (tun2socks is its child in the service; routes, DNS and the kill switch are set from
        // here) and the next launch cannot adopt it. Left to ~XrayProtocol after this thread had stopped, it
        // was torn down from the main thread except for tun2socks: the quit hung 30 s on the tun2socks replica
        // of the stopped thread and tun2socks stayed as an orphan. It ends here, on its own thread while that
        // thread still runs, as upstream ends every session on quit.
        // AVPN (round mac-B, test Mac 25.11.2026): the AmneziaWG session itself was torn down on quit all the same - the
        // protocol outlived this call and its destructor (stop() -> "deactivate") ran in the teardown. It is released to
        // the daemon here, on its own thread: the daemon socket closes without a deactivate (releaseSessionToDaemon).
        // Review M2: only a session that is UP is handed over; an attempt still in progress is ended (nobody would
        // finish it) - QuitSessionPolicy.h.
        VpnConnection *connection = m_vpnConnection.get();
        QMetaObject::invokeMethod(
                connection,
                [connection]() {
                    const QSharedPointer<VpnProtocol> protocol = connection->vpnProtocol();
#ifdef AVPN_ENGINE_ENABLED
                    auto *wg = qobject_cast<WireguardProtocol *>(protocol.data());
                    switch (avpn::quitSessionAction(!protocol.isNull(), wg != nullptr,
                                                    connection->connectionState() == Vpn::ConnectionState::Connected)) {
                    case avpn::QuitSessionAction::ReleaseToDaemon:
                        wg->releaseSessionToDaemon();
                        break;
                    case avpn::QuitSessionAction::EndSession:
                        connection->disconnectFromVpn();
                        break;
                    case avpn::QuitSessionAction::Nothing:
                        break;
                    }
#else
                    if (protocol) // the engine-off build is upstream: quit ends the session
                        connection->disconnectFromVpn();
#endif
                },
                Qt::BlockingQueuedConnection);
#endif
    }
#endif

    m_vpnConnectionThread.requestInterruption();
    m_vpnConnectionThread.quit();

    if (!m_vpnConnectionThread.wait(3000)) {
        m_vpnConnectionThread.terminate();
        m_vpnConnectionThread.wait(500);
    }

    if (m_engine) {
        delete m_engine;
    }
}

#ifdef Q_OS_ANDROID
namespace {
    static void clearQtCaches()
    {
        const QString cacheRoot = QStandardPaths::writableLocation(QStandardPaths::CacheLocation);
        if (!cacheRoot.isEmpty()) {
            QDir(cacheRoot + "/QtShaderCache").removeRecursively();
            QDir(cacheRoot + "/qmlcache").removeRecursively();
        }
    }
}
#endif

void AmneziaApplication::init()
{
    m_engine = new QQmlApplicationEngine;

    // dev hot-reload: если задан AVPN_QML_SRC, грузим QML с диска (qmlpreview видит файлы → live reload)
    const QByteArray qmlSrcEnv = qgetenv("AVPN_QML_SRC");
    const QUrl url = qmlSrcEnv.isEmpty()
        ? QUrl(QStringLiteral("qrc:/ui/qml/main2.qml"))
        : QUrl::fromLocalFile(QString::fromUtf8(qmlSrcEnv) + "/main2.qml");
    QObject::connect(
        m_engine, &QQmlApplicationEngine::objectCreated, this,
        [this, url](QObject *obj, const QUrl &objUrl) {
            if (!obj && url == objUrl) {
                QCoreApplication::exit(-1);
                return;
            }
#ifdef AVPN_ENGINE_ENABLED
            if (url == objUrl) // AVPN (self-update v2): главное окно создано — половина «жива»
                avpn::LaunchGuard::instance().onMainWindowCreated();
#endif
            // install filter on main window
            if (auto win = qobject_cast<QQuickWindow*>(obj)) {
                win->installEventFilter(this);
#ifdef Q_OS_ANDROID
                QObject::connect(win, &QQuickWindow::sceneGraphError,
                    [](QQuickWindow::SceneGraphError, const QString &msg) {
                        qWarning() << "Scene graph error (suppressed):" << msg;
                    });
                // Keep graphics context alive across hide/show cycles to avoid
                // eglSwapBuffers/makeCurrent being called on a context Android has reclaimed.
                win->setPersistentSceneGraph(true);
                win->setPersistentGraphics(true);
#endif
#if defined(Q_OS_ANDROID) || defined(Q_OS_IOS)
                win->show();
#else
                if (!m_coreController || !m_coreController->pageController()->shouldStartMinimized()) {
                    win->show();
                }
#endif
            }
        },
        Qt::QueuedConnection);

    m_engine->rootContext()->setContextProperty("Debug", &Logger::Instance());

#ifdef MACOS_NE
    m_engine->rootContext()->setContextProperty("IsMacOsNeBuild", true);
#else
    m_engine->rootContext()->setContextProperty("IsMacOsNeBuild", false);
#endif

#ifdef Q_OS_IOS
    m_engine->rootContext()->setContextProperty("IosContextMenu", new IosContextMenu(this));
#endif

    m_vpnConnection.reset(new VpnConnection(nullptr, nullptr));
    m_vpnConnection->moveToThread(&m_vpnConnectionThread);
    m_vpnConnectionThread.start();

    m_coreController.reset(new CoreController(m_vpnConnection, m_settings, m_engine));

    m_engine->addImportPath(QStringLiteral(APP_QML_IMPORT_PATH)); // AVPN: upstream define; our qmlSrcEnv override below
    if (!qmlSrcEnv.isEmpty())
        m_engine->addImportPath(QString::fromUtf8(qmlSrcEnv) + "/Modules/");

    if (m_parser.isSet(m_optImport)) {
        const QString data = m_parser.value(m_optImport);
        if (!data.isEmpty()) {
            if (m_coreController) {
                m_coreController->importConfigFromData(data);
            }
        }
    }

    m_engine->load(url);

    m_coreController->setQmlRoot();

#if CLIENT_ENABLE_APP_UPDATES
    m_coreController->checkForAppUpdates();
#endif

#ifdef Q_OS_WIN //TODO
    if (m_parser.isSet(m_optAutostart))
        m_coreController->pageController()->showOnStartup();
    else
        emit m_coreController->pageController()->raiseMainWindow();
#else
    m_coreController->pageController()->showOnStartup();
#endif
    if (m_raiseRequested) // AVPN: the person opened the app again while it was starting (startLocalServer)
        emit m_coreController->pageController()->raiseMainWindow();

// Android TextArea clipboard workaround
// Text from TextArea always has "text/html" mime-type:
// /qt/6.6.1/Src/qtdeclarative/src/quick/items/qquicktextcontrol.cpp:1865
// Next, html is created for this mime-type:
// /qt/6.6.1/Src/qtdeclarative/src/quick/items/qquicktextcontrol.cpp:1885
// And this html goes to the Androids clipboard, i.e. text from TextArea is always copied as richText:
// /qt/6.6.1/Src/qtbase/src/plugins/platforms/android/androidjniclipboard.cpp:46
// So we catch all the copies to the clipboard and clear them from "text/html"
#ifdef Q_OS_ANDROID
    connect(QGuiApplication::clipboard(), &QClipboard::dataChanged, []() {
        auto clipboard = QGuiApplication::clipboard();
        if (clipboard->mimeData()->hasHtml()) {
            clipboard->setText(clipboard->text());
        }
    });
#endif

    if (m_parser.isSet(m_optConnect)) {
        bool ok = false;
        int idx = m_parser.value(m_optConnect).toInt(&ok);
        if (ok) {
            QTimer::singleShot(0, this, [this, idx]() {
                if (m_coreController) {
                    m_coreController->openConnectionByIndex(idx);
                }
            });
        }
    }
}

void AmneziaApplication::registerTypes()
{
    qRegisterMetaType<ServerCredentials>("ServerCredentials");

    qRegisterMetaType<DockerContainer>("DockerContainer");
    using namespace amnezia::ProtocolEnumNS;
    qRegisterMetaType<TransportProto>("TransportProto");
    qRegisterMetaType<Proto>("Proto");
    qRegisterMetaType<ServiceType>("ServiceType");

    qmlRegisterType<QRCodeReader>("QRCodeReader", 1, 0, "QRCodeReader");

    m_containerProps.reset(new ContainerProps());
    qmlRegisterSingletonInstance("ContainerProps", 1, 0, "ContainerProps", m_containerProps.get());

    m_protocolProps.reset(new ProtocolProps());
    qmlRegisterSingletonInstance("ProtocolProps", 1, 0, "ProtocolProps", m_protocolProps.get());

    qmlRegisterSingletonType(QUrl("qrc:/ui/qml/Filters/ContainersModelFilters.qml"), "ContainersModelFilters", 1, 0,
                             "ContainersModelFilters");

    qmlRegisterType<InstalledAppsModel>("InstalledAppsModel", 1, 0, "InstalledAppsModel");

    qmlRegisterType<PublicHostInputValidator>("MtProxyConfig", 1, 0, "PublicHostInputValidator");
    qmlRegisterType<PublicHostInputValidator>("TelemtConfig", 1, 0, "PublicHostInputValidator");

    amnezia::declareQmlProtocolEnum();
    Vpn::declareQmlVpnConnectionStateEnum();
    PageLoader::declareQmlPageEnum();
    UpdateState::declareQmlUpdateStateEnum();
}

void AmneziaApplication::loadFonts()
{
    QQuickStyle::setStyle("Basic");

    QFontDatabase::addApplicationFont(":/fonts/pt-root-ui_vf.ttf");

    // AVPN: Tribe VPN design-system fonts (UI-DESIGN.md §2). QML reads them via Tribe/Theme.qml.
    QFontDatabase::addApplicationFont(":/fonts/Manrope-VariableFont_wght.ttf");
    QFontDatabase::addApplicationFont(":/fonts/Inter-VariableFont.ttf");
    QFontDatabase::addApplicationFont(":/fonts/JetBrainsMono-VariableFont_wght.ttf");
}

bool AmneziaApplication::parseCommands()
{
    m_parser.setApplicationDescription(APPLICATION_NAME);
    m_parser.addHelpOption();
    m_parser.addVersionOption();

    m_parser.addOption(m_optAutostart);
    m_parser.addOption(m_optCleanup);
    m_parser.addOption(m_optConnect);
    m_parser.addOption(m_optImport);
    
    m_parser.process(*this);

    if (m_parser.isSet(m_optCleanup)) {
        Logger::cleanUp();
        QTimer::singleShot(100, this, [this] { quit(); });
        exec();
        return false;
    }
    return true;
}

#if !defined(Q_OS_ANDROID) && !defined(Q_OS_IOS) && !defined(MACOS_NE)
void AmneziaApplication::startLocalServer() {
    // AVPN: must match main.cpp isAnotherInstanceRunning() — unique per-build name so our
    // fork and official Amnezia don't share the single-instance channel (was "AmneziaVPNInstance").
    const QString serverName(QStringLiteral(APPLICATION_NAME "Instance"));
    QLocalServer::removeServer(serverName);

    QLocalServer *server = new QLocalServer(this);
    server->listen(serverName);

    QObject::connect(server, &QLocalServer::newConnection, this, [server, this]() {
        if (server) {
            QLocalSocket *clientConnection = server->nextPendingConnection();
#ifdef AVPN_ENGINE_ENABLED
            // AVPN (перенос по QR): вторичный инстанс (Windows/Linux URL-протокол) шлёт сюда диплинк
            // tribe:// (main.cpp isAnotherInstanceRunning). Мгновенный deleteLater убил бы сокет ДО
            // прихода данных — читаем сразу + на readyRead; удаляем по disconnected или сторожем.
            if (clientConnection) {
                auto consume = [clientConnection]() {
                    const QByteArray data = clientConnection->readAll();
                    if (data.startsWith("tribe://") || data.contains("tribevpn.com/transfer"))
                        AvpnDeepLink_handleUrl(data.constData());
                };
                QObject::connect(clientConnection, &QLocalSocket::readyRead, clientConnection, consume);
                QObject::connect(clientConnection, &QLocalSocket::disconnected, clientConnection, &QObject::deleteLater);
                QTimer::singleShot(3000, clientConnection, &QObject::deleteLater); // сторож на молчуна
                consume(); // данные могли уже лежать в буфере
            }
#else
            if (clientConnection)
                clientConnection->deleteLater();
#endif
        }
        // AVPN: a second copy can knock while this one is still starting: init() waits for the service in a nested
        // event loop and there is no core yet (Windows, 30.12: the installer started the app twice, the first copy
        // crashed here and the second left as "already running"). init() answers such a knock when the window exists.
        m_raiseRequested = true;
        if (m_coreController && m_coreController->pageController())
            emit m_coreController->pageController()->raiseMainWindow(); //TODO
    });
}
#endif

bool AmneziaApplication::eventFilter(QObject *watched, QEvent *event)
{
    if (event->type() == QEvent::Close) {
#if defined(Q_OS_ANDROID) || defined(Q_OS_IOS)
        quit();
#else
        if (m_forceQuit) {
            quit();
        } else {
            if (m_coreController && m_coreController->pageController()) {
                m_coreController->pageController()->hideMainWindow();
            }
        }
#endif
        return true; // eat the close
    }
    // call base QObject::eventFilter
    return QObject::eventFilter(watched, event);
}

void AmneziaApplication::forceQuit()
{
    m_forceQuit = true;
    quit();
}

QQmlApplicationEngine *AmneziaApplication::qmlEngine() const
{
    return m_engine;
}

QNetworkAccessManager *AmneziaApplication::networkManager()
{
    return m_nam;
}

QClipboard *AmneziaApplication::getClipboard()
{
    return this->clipboard();
}

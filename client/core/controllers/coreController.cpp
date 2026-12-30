#include "coreController.h"

#include <QDirIterator>
#include <QTranslator>
#include <QTimer>
#ifdef AVPN_DESKTOP_TEST_CHANNEL // AVPN: the test command channel of desktop development builds
    #include "core/serviceEngine/DevControlApp.h"
#endif

#include "core/utils/selfhosted/sshSession.h"
#include "core/controllers/selfhosted/installController.h"
#include "core/controllers/selfhosted/importController.h"
#include "core/controllers/coreSignalHandlers.h"
#include "logger.h"
#include "secureQSettings.h"
#include "core/utils/appUiConfig.h"

#ifdef AVPN_ENGINE_ENABLED            // AVPN overlay
    #include "amneziaApplication.h"   // amnApp->networkManager()
    #include "core/serviceEngine/AvpnEngineQml.h"
    #include "core/serviceEngine/AvpnPushBridge.h" // AVPN (Task 9): мост пушей → QML
    #include "core/serviceEngine/TribeSupportChat.h" // AVPN (Support): чат поддержки → QML
    #include "core/serviceEngine/TribeJournal.h" // AVPN (волна-2): лог службы не гасить при включённом журнале
    #include "core/serviceEngine/AvpnDeepLinkBridge.h" // AVPN (Task 13): мост диплинка активации → QML
    #include "core/serviceEngine/AvpnIntentBridge.h" // AVPN (Task E): консьюмер «намерений» App Intent авто-паузы
    #include "core/serviceEngine/TribeHaptics.h" // AVPN (haptics): тактильный отклик → QML
    #include "core/serviceEngine/TribeScanner.h" // AVPN Scanner (lane L6b): the coordinator «Сканер» → QML
    #include "core/serviceEngine/ScanPathProberApi.h" // AVPN path engine stage 2: the race's probe host
    #include "core/serviceEngine/TribeNetInfo.h"      // AVPN: avpn::cellularGeneration (the Scanner's net_radio)
    #include "core/serviceEngine/TuningStore.h"       // AVPN: development-build flag overrides
    #include "core/serviceEngine/DevTools.h"          // AVPN: the control files of the test build
    #if defined(Q_OS_IOS)
        #include "core/serviceEngine/IosScanHost.h" // AVPN Scanner (lane L4): the probe host in the tunnel extension
        #if defined(AVPN_IOS_APP_SCAN_HOST)
            #include "core/serviceEngine/IosAppScanHost.h" // AVPN (path engine stage 0): the probe engine in the app
        #endif
    #endif
    #if defined(Q_OS_ANDROID)
        #include "core/serviceEngine/AndroidScanHost.h" // AVPN Scanner: :tribeScan
    #endif
    #if !defined(Q_OS_IOS) && !defined(Q_OS_ANDROID) && !defined(MACOS_NE) // AVPN Scanner (lanes L5/W3)
        #include "core/serviceEngine/DaemonScanHost.h" // the probe host in the root service (avpn.cmake: the same condition)
    #endif
#endif

#if defined(AVPN_ENGINE_ENABLED) && defined(Q_OS_MACOS) && !defined(MACOS_NE)
    #include "platforms/macos/TribeMenuBar.h" // AVPN: the menu bar of the desktop app
#endif

#if defined(Q_OS_ANDROID)
    #include "core/utils/installedAppsImageProvider.h"
    #include "platforms/android/android_controller.h"
#endif

#if defined(Q_OS_IOS)
    #include "platforms/ios/ios_controller.h"
    #include "core/utils/swiftBridge.h"
#endif

#ifdef AVPN_ENGINE_ENABLED // AVPN Scanner (lane L6b)
namespace {
// AVPN: the platform probe host of the Scanner, created by the engine only while features.scanner is on.
// iOS: IosScanHost (lane L4, avpn.cmake if(IOS)). macOS desktop / Windows (and the Linux desktop build):
// DaemonScanHost over the root service (lanes L5/W3, avpn.cmake NOT IOS AND NOT ANDROID AND NOT MACOS_NE).
// Elsewhere (Android until lane A3, the macOS NE build) no host: the Scanner shows NoScan.
// `caps` = what the coordinator's machine starts from before the host answers its first scan_caps.
void installScanHost(avpn::AvpnEngineQml *engine) // AVPN
{
#if defined(Q_OS_IOS) && defined(AVPN_IOS_APP_SCAN_HOST)
    // AVPN (path engine stage 0, option AVPN_IOS_APP_SCAN_HOST): probes in the app process, routed per scan
    // (IosAppScanHost.h); the control file's mode "off" restores the extension-only host.
    const bool appProbe = avpn::IosHybridScanHost::readControl().mode != avpn::IosAppScanMode::Off;
    engine->setScanHostFactory(appProbe ? avpn::iosAppScanKnownCaps() : avpn::iosScanKnownCaps(),
                               []() -> avpn::IScanHost * { return new avpn::IosHybridScanHost(); });
#elif defined(Q_OS_IOS)
    engine->setScanHostFactory(avpn::iosScanKnownCaps(), []() -> avpn::IScanHost * { return new avpn::IosScanHost(); });
#elif defined(Q_OS_ANDROID)
    // AVPN Scanner: :tribeScan can probe with the VPN off.
    engine->setScanHostFactory(avpn::androidScanKnownCaps(), []() -> avpn::IScanHost * { return new avpn::AndroidScanHost(); });
#elif !defined(MACOS_NE)
    avpn::ScanHostCaps desktop; // probes with the VPN off; the rest comes with the service's scan_caps
    desktop.needsVpn = false;
    engine->setScanHostFactory(desktop, []() -> avpn::IScanHost * {
        return new avpn::DaemonScanHost(avpn::DaemonScanHost::serviceTransport());
    });
#else
    engine->setScanHostFactory(avpn::ScanHostCaps(), nullptr);
#endif
}
} // namespace
#endif

CoreController::CoreController(const QSharedPointer<VpnConnection> &vpnConnection, SecureQSettings* settings,
                               QQmlApplicationEngine *engine, QObject *parent,
                               bool skipPlatformControllerInit)
    : QObject(parent), m_vpnConnection(vpnConnection), m_settings(settings), m_engine(engine)
{
    initRepositories();
    initCoreControllers();
    initModels();
    initControllers();
    initSignalHandlers();

    if (!skipPlatformControllerInit) {
        initAndroidController();
        initAppleController();
    }
    initLogging();

    m_translator = new QTranslator(this);
    if (m_appSettingsRepository) {
        updateTranslator(m_appSettingsRepository->getAppLanguage());
    }
}

void CoreController::setQmlContextProperty(const QString &name, QObject *value)
{
    if (m_engine) {
        m_engine->rootContext()->setContextProperty(name, value);
    }
}

void CoreController::initModels()
{
    m_containersModel = new ContainersModel(this);
    setQmlContextProperty("ContainersModel", m_containersModel);

    m_defaultServerContainersModel = new ContainersModel(this);
    setQmlContextProperty("DefaultServerContainersModel", m_defaultServerContainersModel);

    m_serversModel = new ServersModel(this);
    setQmlContextProperty("ServersModel", m_serversModel);

    m_languageModel = new LanguageModel(this);
    setQmlContextProperty("LanguageModel", m_languageModel);

    m_ipSplitTunnelingModel = new IpSplitTunnelingModel(this);
    setQmlContextProperty("IpSplitTunnelingModel", m_ipSplitTunnelingModel);

    m_allowedDnsModel = new AllowedDnsModel(this);
    setQmlContextProperty("AllowedDnsModel", m_allowedDnsModel);

    m_appSplitTunnelingModel = new AppSplitTunnelingModel(this);
    setQmlContextProperty("AppSplitTunnelingModel", m_appSplitTunnelingModel);

    m_protocolsModel = new ProtocolsModel(this);
    setQmlContextProperty("ProtocolsModel", m_protocolsModel);

    m_openVpnConfigModel = new OpenVpnConfigModel(this);
    setQmlContextProperty("OpenVpnConfigModel", m_openVpnConfigModel);

    m_wireGuardConfigModel = new WireGuardConfigModel(this);
    setQmlContextProperty("WireGuardConfigModel", m_wireGuardConfigModel);

    m_awgConfigModel = new AwgConfigModel(this);
    setQmlContextProperty("AwgConfigModel", m_awgConfigModel);

    m_xrayConfigModel = new XrayConfigModel(this);
    setQmlContextProperty("XrayConfigModel", m_xrayConfigModel);

    m_xrayConfigSnapshotsModel = new XrayConfigSnapshotsModel(m_appSettingsRepository, m_xrayConfigModel, this);
    setQmlContextProperty("XrayConfigSnapshotsModel", m_xrayConfigSnapshotsModel);

    m_torConfigModel = new TorConfigModel(this);
    setQmlContextProperty("TorConfigModel", m_torConfigModel);

#ifdef Q_OS_WINDOWS
    m_ikev2ConfigModel = new Ikev2ConfigModel(this);
    setQmlContextProperty("Ikev2ConfigModel", m_ikev2ConfigModel);
#endif

    m_sftpConfigModel = new SftpConfigModel(this);
    setQmlContextProperty("SftpConfigModel", m_sftpConfigModel);

    m_socks5ConfigModel = new Socks5ProxyConfigModel(this);
    setQmlContextProperty("Socks5ProxyConfigModel", m_socks5ConfigModel);

    m_mtProxyConfigModel = new MtProxyConfigModel(this);
    setQmlContextProperty("MtProxyConfigModel", m_mtProxyConfigModel);

    m_telemtConfigModel = new TelemtConfigModel(this);
    setQmlContextProperty("TelemtConfigModel", m_telemtConfigModel);

    m_tProxyConfigModel = new TProxyConfigModel(this);
    setQmlContextProperty("TProxyConfigModel", m_tProxyConfigModel);

    m_clientManagementModel = new ClientManagementModel(this);
    setQmlContextProperty("ClientManagementModel", m_clientManagementModel);

    m_apiServicesModel = new ApiServicesModel(this);
    setQmlContextProperty("ApiServicesModel", m_apiServicesModel);

    m_apiCountryModel = new ApiCountryModel(this);
    setQmlContextProperty("ApiCountryModel", m_apiCountryModel);

    m_apiSubscriptionPlansModel = new ApiSubscriptionPlansModel(this);
    setQmlContextProperty("ApiSubscriptionPlansModel", m_apiSubscriptionPlansModel);

    m_apiBenefitsModel = new ApiBenefitsModel(this);
    setQmlContextProperty("ApiBenefitsModel", m_apiBenefitsModel);

    m_apiAccountInfoModel = new ApiAccountInfoModel(this);
    setQmlContextProperty("ApiAccountInfoModel", m_apiAccountInfoModel);

    m_apiDevicesModel = new ApiDevicesModel(this);
    setQmlContextProperty("ApiDevicesModel", m_apiDevicesModel);

    m_newsModel = new NewsModel(m_appSettingsRepository, this);
    setQmlContextProperty("NewsModel", m_newsModel);
}

void CoreController::initRepositories()
{
    m_serversRepository = new SecureServersRepository(m_settings, this);
    m_appSettingsRepository = new SecureAppSettingsRepository(m_settings, this);

    if (m_vpnConnection) {
        m_vpnConnection->setRepositories(m_serversRepository, m_appSettingsRepository);
    }
}

void CoreController::initCoreControllers()
{
    m_serversController = new ServersController(m_serversRepository, m_appSettingsRepository, this);
    m_appSplitTunnelingController = new AppSplitTunnelingController(m_appSettingsRepository);
    m_usersController = new UsersController(m_serversRepository, this);
    m_ipSplitTunnelingController = new IpSplitTunnelingController(m_appSettingsRepository, this);
    m_allowedDnsController = new AllowedDnsController(m_appSettingsRepository);
    m_servicesCatalogController = new ServicesCatalogController(m_appSettingsRepository);
    m_subscriptionController = new SubscriptionController(m_serversRepository, m_appSettingsRepository);
    m_storePurchaseController = new StorePurchaseController(m_serversRepository, m_appSettingsRepository);
    m_newsController = new NewsController(m_appSettingsRepository, m_serversRepository);
    m_updateController = new UpdateController(m_appSettingsRepository, this);
    
    m_installController = new InstallController(m_serversRepository, m_appSettingsRepository, this);
    m_exportController = new ExportController(m_serversRepository, m_appSettingsRepository, this);
    m_importCoreController = new ImportController(m_serversRepository, m_appSettingsRepository, this);
    m_connectionController = new ConnectionController(m_serversRepository, m_appSettingsRepository, m_vpnConnection.get(), this);
    m_settingsController = new SettingsController(m_serversRepository, m_appSettingsRepository, this);
}

void CoreController::initControllers()
{
    m_connectionUiController = new ConnectionUiController(m_connectionController, m_serversController, this);
    setQmlContextProperty("ConnectionController", m_connectionUiController);

    if (m_engine) {
        m_focusController = new FocusController(m_engine, this);
        setQmlContextProperty("FocusController", m_focusController);
    }

    m_installUiController = new InstallUiController(m_installController, m_serversController, m_settingsController, m_protocolsModel, m_usersController,
                                                     m_awgConfigModel, m_wireGuardConfigModel, m_openVpnConfigModel, m_xrayConfigModel, m_torConfigModel,
#ifdef Q_OS_WINDOWS
                                                     m_ikev2ConfigModel,
#endif
                                                     m_sftpConfigModel, m_socks5ConfigModel, m_mtProxyConfigModel, m_telemtConfigModel,
                                                     m_tProxyConfigModel,
                                                     m_connectionController, this);
    setQmlContextProperty("InstallController", m_installUiController);

    m_importController = new ImportUiController(m_importCoreController, this);
    setQmlContextProperty("ImportController", m_importController);

    m_exportUiController = new ExportUiController(m_exportController, this);
    setQmlContextProperty("ExportController", m_exportUiController);

    m_languageUiController = new LanguageUiController(m_settingsController, m_languageModel, this);
    setQmlContextProperty("LanguageUiController", m_languageUiController);

    m_settingsUiController = new SettingsUiController(m_settingsController, m_serversController, this);
    setQmlContextProperty("SettingsController", m_settingsUiController);

#ifdef AVPN_ENGINE_ENABLED   // AVPN overlay: умный движок (пул/выбор/failover) + диагностика
    // Переиспользуем готовые объекты форка: VpnConnection, SecureAppSettingsRepository, networkManager.
    auto *avpnEngine = new avpn::AvpnEngineQml(m_vpnConnection.get(), m_appSettingsRepository,
                                               amnApp->networkManager(), this);
    setQmlContextProperty("TribeEngine", avpnEngine);

    // AVPN (haptics, спека 2026-07-11): семантический тактильный отклик для QML-слоя Tribe.
    setQmlContextProperty("TribeHaptics", new avpn::TribeHaptics(this));

    // AVPN (Task 9): мост пуш-уведомлений (APNs/FCM) → QML. На desktop/Android без пушей это просто
    // пустой счётчик. Натив-слой (iOS QtAppDelegate.mm) дёргает singleton instance() из своего потока.
    setQmlContextProperty("AvpnPush", avpn::AvpnPushBridge::instance());

    // AVPN (Support): движковая половина чата поддержки (PageSupportTribe) — поллинг
    // /v1/support/* + отправка текста/медиа. Пуш type=support → внеочередной фетч
    // (открыт чат → тред, закрыт → только счётчик; см. onSupportPush).
    auto *tribeSupport = new avpn::TribeSupportChat(amnApp->networkManager(), this);
    setQmlContextProperty("TribeSupport", tribeSupport);
    QObject::connect(avpn::AvpnPushBridge::instance(), &avpn::AvpnPushBridge::supportPushReceived,
                     tribeSupport, &avpn::TribeSupportChat::onSupportPush);

    // AVPN backend-first: чат поддержки живёт на том же активном edge, что и движок.
    tribeSupport->setBaseUrl(avpnEngine->apiBase());
    QObject::connect(avpnEngine, &avpn::AvpnEngineQml::apiBaseChanged,
                     tribeSupport, &avpn::TribeSupportChat::setBaseUrl);

    // AVPN Scanner (lane L6b, CONNECT-INVARIANTS §32): the coordinator «Сканер» (context property TribeScanner,
    // owned by the engine). It reaches the tunnel only through the engine's three guarded paths; its report
    // check goes into TribeSupport's queue. Switch features.scanner absent = nothing of it runs.
    avpnEngine->attachSupport(tribeSupport); // AVPN
#ifdef AVPN_DEV_TOOLS
    // AVPN (development builds only): tribe-dev-flags.json in the control dir (DevTools.h: Documents on iOS, the app's
    // files dir on Android) {"path_race": true, ...} forces client flags over the server's (TuningStore.h), e.g. the
    // probe race whose server switch is off.
    {
        const QMap<QString, bool> flags = avpn::devtools::readDevFlags();
        if (!flags.isEmpty()) {
            avpn::TuningStore::setDevFlags(flags);
            qWarning() << "[avpn dev] client flags forced by the control file:" << flags.keys();
        }
    }
#ifdef AVPN_DESKTOP_TEST_CHANNEL // AVPN: desktop development builds - the test command channel (DevControlApp.h)
    avpn::devctl::install(m_engine, this);
#endif
#endif
    installScanHost(avpnEngine);             // AVPN
    {
        avpn::TribeScanner::Deps scanDeps; // AVPN
        scanDeps.engine = avpnEngine->scanEngine();
        scanDeps.host = avpnEngine->scanHost();
        auto *tribeScanner = new avpn::TribeScanner(scanDeps, avpnEngine);
        avpnEngine->attachScanner(tribeScanner);
        tribeScanner->setRadioSource([]() { return avpn::cellularGeneration(); }); // view.net_radio (the engine's source)
        setQmlContextProperty("TribeScanner", tribeScanner);
#if defined(Q_OS_IOS) && defined(AVPN_IOS_APP_SCAN_HOST) && defined(AVPN_DEV_TOOLS)
        avpn::IosHybridScanHost::installAutorun(tribeScanner); // AVPN: debug run without UI taps (control file)
#endif
#if defined(Q_OS_ANDROID) && defined(AVPN_DEV_TOOLS)
        avpn::AndroidScanHost::installDevAutorun(tribeScanner); // AVPN: the emulator's run without UI taps (control file)
#endif
#if defined(AVPN_PATH_PROBER_FACADE) && ((defined(Q_OS_IOS) && defined(AVPN_IOS_APP_SCAN_HOST)) \
    || (!defined(Q_OS_IOS) && !defined(Q_OS_ANDROID) && !defined(MACOS_NE)))
        // AVPN path engine stage 2: the race's probe host over the Scanner's pipeline (ScanPathProber.h) - iOS only with
        // the in-app host (a race before a tunnel needs it), macOS / Windows over the service's host; elsewhere none
        // (the engine keeps stage-1 behaviour). The facade's hooks come with AVPN_PATH_PROBER_FACADE (AvpnEngineQml.h).
        {
            auto *prober = new avpn::ScanPathProber(avpnEngine->scanHost(), avpnEngine->scanEngine(), nullptr, avpnEngine);
            prober->adoptApi(std::make_unique<avpn::ScanApiRaceApi>(tribeScanner->api(), avpnEngine->scanEngine()));
            prober->hostBusy = [tribeScanner]() { return tribeScanner->hostScanRunning(); };
            prober->log = [](const QString &line) { qInfo().noquote() << "[avpn race]" << line; };
            prober->onResult = [avpnEngine](const avpn::path::ProbeStamp &stamp, avpn::path::PathOutcome outcome, qint64 bytes) {
                avpnEngine->pathProbeResult(stamp, outcome, bytes);
            };
            avpnEngine->attachPathProber(prober, [tribeScanner]() { return tribeScanner->raceBytesLeft(); },
                                         [tribeScanner](qint64 bytes) { tribeScanner->raceCharge(bytes); });
        }
#endif
    }

    // AVPN (store-flow E): пуш type=payment (бэк продлил подписку после оплаты) → мгновенный
    // рефреш /v1/subscription — бейдж и золотая CTA оживают сразу, на любой открытой вкладке.
    QObject::connect(avpn::AvpnPushBridge::instance(), &avpn::AvpnPushBridge::paymentPushReceived,
                     avpnEngine, &avpn::AvpnEngineQml::refreshSubscription);

    // AVPN (Task 13): мост обратного диплинка ПЕРЕНОСА (tribe://transfer / Universal Link) → QML.
    auto *avpnDeepLink = avpn::AvpnDeepLinkBridge::instance();
    setQmlContextProperty("AvpnDeepLink", avpnDeepLink);
    // Извлечённый из ссылки токен переноса → движок (POST /v1/transfer/redeem + РОТАЦИЯ токена).
    // У моста нет base URL / Identity / NAM, поэтому redeem делает движок.
    QObject::connect(avpnDeepLink, &avpn::AvpnDeepLinkBridge::transferRequested,
                     avpnEngine, &avpn::AvpnEngineQml::redeemTransfer);
    // AVPN: холодный старт по диплинку — ссылка могла прийти ДО этого connect (натив-слой iOS/
    // Android дёргает мост в своём темпе): сигнал ушёл в пустоту, токен остался в мосте. Забираем
    // его один раз и редимим сами (при busy движок сам отложит-ретраит — см. redeemTransfer).
    {
        const QString pendingTransfer = avpnDeepLink->takePendingTransferToken();
        if (!pendingTransfer.isEmpty())
            avpnEngine->redeemTransfer(pendingTransfer);
    }

    // AVPN (Task E): мост-консьюмер «намерений» фонового App Intent авто-паузы (Task 8). Сам движок
    // (AvpnEngineQml) уже connect-ится к pauseRequested/resumeRequested в конструкторе. Здесь лишь
    // ГАРАНТИРУЕМ создание singleton-моста до того, как натив-слой (Avpn_consumeIntentFlags при
    // foreground) его дёрнет. QML-доступ не нужен — это чисто натив→движок мост.
    (void)avpn::AvpnIntentBridge::instance();
#endif

    m_pageController = new PageController(m_serversController, m_settingsController, this);
    setQmlContextProperty("PageController", m_pageController);
#if defined(AVPN_ENGINE_ENABLED) && defined(Q_OS_MACOS) && !defined(MACOS_NE) // AVPN: the menu bar (TribeMenuBar.h)
    if (m_engine) { // after PageController: the menu shows and closes the window through it
        auto *tribeMenu = new avpn::TribeMenuBar(avpnEngine, m_pageController, m_engine, this);
        setQmlContextProperty("TribeMenu", tribeMenu);
        connect(this, &CoreController::translationsUpdated, tribeMenu, &avpn::TribeMenuBar::retranslate);
    }
#endif

    m_serversUiController = new ServersUiController(m_serversController, m_settingsController, m_serversModel, m_containersModel, m_defaultServerContainersModel, this);
    setQmlContextProperty("ServersUiController", m_serversUiController);

    m_ipSplitTunnelingUiController = new IpSplitTunnelingUiController(m_ipSplitTunnelingController, m_ipSplitTunnelingModel, this);
    setQmlContextProperty("IpSplitTunnelingController", m_ipSplitTunnelingUiController);

    m_allowedDnsUiController = new AllowedDnsUiController(m_allowedDnsController, m_allowedDnsModel, this);
    setQmlContextProperty("AllowedDnsController", m_allowedDnsUiController);

    m_appSplitTunnelingUiController = new AppSplitTunnelingUiController(m_appSplitTunnelingController, m_appSplitTunnelingModel, this);
    setQmlContextProperty("AppSplitTunnelingController", m_appSplitTunnelingUiController);

    m_systemController = new SystemController(this);
    setQmlContextProperty("SystemController", m_systemController);

    m_networkReachabilityController = new NetworkReachabilityController(this);
    setQmlContextProperty("NetworkReachabilityController", m_networkReachabilityController);
    setQmlContextProperty("NetworkReachability", m_networkReachabilityController);

    m_servicesCatalogUiController = new ServicesCatalogUiController(m_servicesCatalogController, m_apiServicesModel, this);
    setQmlContextProperty("ServicesCatalogUiController", m_servicesCatalogUiController);

    m_subscriptionUiController = new SubscriptionUiController(m_serversController, m_apiServicesModel, m_servicesCatalogController, m_subscriptionController,
                                                              m_storePurchaseController,
                                                              m_apiSubscriptionPlansModel, m_apiBenefitsModel, m_apiAccountInfoModel,
                                                              m_apiCountryModel, m_apiDevicesModel, m_settingsController,
                                                              m_connectionController, this);
    setQmlContextProperty("SubscriptionUiController", m_subscriptionUiController);

    m_apiNewsUiController = new ApiNewsUiController(m_newsModel, m_newsController, this);
    setQmlContextProperty("ApiNewsController", m_apiNewsUiController);

    m_updateUiController = new UpdateUiController(m_updateController, this);
    setQmlContextProperty("UpdateController", m_updateUiController);
}

void CoreController::initAndroidController()
{
#ifdef Q_OS_ANDROID
    if (!AndroidController::initLogging()) {
        qFatal("Android logging initialization failed");
    }
    AndroidController::instance()->setSaveLogs(m_appSettingsRepository->isSaveLogs());
    AndroidController::instance()->setScreenshotsEnabled(m_appSettingsRepository->isScreenshotsEnabled());

    if (!AndroidController::instance()->initialize()) {
        qFatal("Android controller initialization failed");
    }

    if (m_engine) {
        m_engine->addImageProvider(QLatin1String("installedAppImage"), new InstalledAppsImageProvider);
    }
#endif
}

void CoreController::initAppleController()
{
#ifdef Q_OS_IOS
    IosController::Instance()->initialize();
    QTimer::singleShot(0, this, [this]() { SWIFT_BRIDGE_NAMESPACE::toggleScreenshots(m_appSettingsRepository->isScreenshotsEnabled()); });
#endif
}

void CoreController::initLogging()
{
#if !defined(Q_OS_ANDROID) && !defined(Q_OS_IOS)
    // AVPN (волна-2, 2026-09-28): журнал тестирования уже включил лог службы (TribeJournal::setActive
    // → setServiceLogsEnabled(true)); выключенное «сохранять логи» через 130 мс гасило его обратно —
    // лог демона молчал сутками (/var/log/AVPN/Tribe-service.log с 16:08Z 28.09).
    bool enabled = m_appSettingsRepository->isSaveLogs();
#ifdef AVPN_ENGINE_ENABLED
    enabled = enabled || avpn::TribeJournal::active();
#endif
    if (enabled) {
        if (!Logger::init(false)) {
            qWarning() << "Initialization of debug subsystem failed";
        }
    }
    Logger::setServiceLogsEnabled(enabled);
#endif
}

void CoreController::initSignalHandlers()
{
    m_signalHandlers = new CoreSignalHandlers(this, this);
    m_signalHandlers->initAllHandlers();

    // Trigger initial update after handlers are connected
    m_serversUiController->updateModel();
    if (m_serversUiController->hasServersFromGatewayApi()) {
        m_apiNewsUiController->fetchNews(false);
    }

}

void CoreController::checkForAppUpdates()
{
    if (!m_appSettingsRepository->isAutoUpdateCheckEnabled()) {
        return;
    }
    m_updateController->checkForUpdates();
}

void CoreController::updateTranslator(const QLocale &locale)
{
    if (!m_translator->isEmpty()) {
        QCoreApplication::removeTranslator(m_translator);
    }

    QStringList availableTranslations;
    QDirIterator it(":/translations", QStringList(APP_TS_PREFIX "_*.qm"), QDir::Files);
    while (it.hasNext()) {
        availableTranslations << it.next();
    }

    // This code allow to load translation for the language only, without country code
    const QString lang = locale.name().split("_").first();
    const QString translationFilePrefix = QString(":/translations/" APP_TS_PREFIX "_") + lang;
    QString strFileName = QString(":/translations/" APP_TS_PREFIX "_%1.qm").arg(locale.name());
    for (const QString &translation : availableTranslations) {
        if (translation.contains(translationFilePrefix)) {
            strFileName = translation;
            break;
        }
    }

    if (m_translator->load(strFileName)) {
        QCoreApplication::installTranslator(m_translator);
    } else {
        if (m_translator->load(QString(":/translations/" APP_TS_PREFIX "_en.qm"))) {
            QCoreApplication::installTranslator(m_translator);
        }
    }

    // AVPN (i18n): второй транслятор — Tribe-слой (исходники строк русские, апстрим не трогаем).
    // ru = исходник (транслятор не нужен); en/es = tribe_<lang>.qm; прочие языки → tribe_en.qm.
    // .qm коммитятся (client/translations/tribe/, скрипт update-translations.sh), qrc — avpn.cmake.
    if (!m_tribeTranslator) {
        m_tribeTranslator = new QTranslator(this);
    }
    if (!m_tribeTranslator->isEmpty()) {
        QCoreApplication::removeTranslator(m_tribeTranslator);
    }
    if (lang != QLatin1String("ru")) {
        if (m_tribeTranslator->load(QStringLiteral(":/translations/tribe_%1.qm").arg(lang))
            || m_tribeTranslator->load(QStringLiteral(":/translations/tribe_en.qm"))) {
            QCoreApplication::installTranslator(m_tribeTranslator);
        }
    }

    if (m_engine) {
        m_engine->retranslate();
    }

    emit translationsUpdated();
    if (m_languageUiController) {
        emit websiteUrlChanged(m_languageUiController->getCurrentSiteUrl());
    }
}

void CoreController::setQmlRoot()
{
    if (m_engine && m_systemController) {
        m_systemController->setQmlRoot(m_engine->rootObjects().value(0));
    }
}

PageController* CoreController::pageController() const
{
    return m_pageController;
}

void CoreController::openConnectionByIndex(int serverIndex)
{
    const QString serverId =
        m_serversUiController ? m_serversUiController->getServerId(serverIndex) : QString();
    if (serverId.isEmpty()) {
        return;
    }
    if (m_serversController) {
        m_serversController->setDefaultServer(serverId);
    }
    m_connectionUiController->toggleConnection();
}

void CoreController::importConfigFromData(const QString &data)
{
    if (!m_importController)
        return;

    if (m_importController->extractConfigFromData(data)) {
        m_importController->importConfig();
    }
}

#include "ios_controller.h"
#include "SurvivalWire.h" // AVPN

#include <QDebug>
#include <QDateTime>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QThread>
#include <QEventLoop>
#include <QTimer>
#include <QUuid>
#include <memory>
#include <fcntl.h>    // AVPN (iOS data watch, 141): the lock of the watch plan file
#include <sys/file.h>
#include <unistd.h>
#include "AvpnIntentController.h"
#include "IosBackgroundArm.h" // AVPN (iOS data watch, 141): On-Demand arming in the background (pure)
#if defined(Q_OS_IOS)
#include "AvpnBackgroundGuard.h" // AVPN (iOS data watch, 141): background time by reason
#endif

#import "ios_controller_wrapper.h"
#import <os/lock.h> // AVPN: os_unfair_lock — владение m_currentTunnel (ревью 2026-07-11)
#import "core/utils/swiftBridge.h"
#include "core/serviceEngine/TuningStore.h" // AVPN backend-first (Task 6): xray_* NE timeouts + network_change_debounce_ms
#include "core/serviceEngine/IosAppScanHost.h" // AVPN (path engine): iosAwgLivePeerJson (pure)
#include "IosXrayTunables.h" // AVPN (upstream nodes): xray_tunables of the Xray envelope
#include <time.h>            // AVPN (upstream nodes): clock_gettime_nsec_np (sleep-proof clock)

const char* Action::start = "start";
const char* Action::restart = "restart";
const char* Action::stop = "stop";
const char* Action::getTunnelId = "getTunnelId";
const char* Action::getStatus = "status";
const char* Action::rebind = "rebind"; // AVPN BUG-4 auto-heal

const char* MessageKey::action = "action";
const char* MessageKey::tunnelId = "tunnelId";
const char* MessageKey::config = "config";
const char* MessageKey::errorCode = "errorCode";
const char* MessageKey::host = "host";
const char* MessageKey::port = "port";
const char* MessageKey::isOnDemand = "is-on-demand";
const char* MessageKey::SplitTunnelType = "SplitTunnelType";
const char* MessageKey::SplitTunnelSites = "SplitTunnelSites";

using namespace ProtocolUtils;

#if !MACOS_NE
static UIViewController* getViewController() {
    UIApplication *application = [UIApplication sharedApplication];

    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in application.connectedScenes) {
            if (scene.activationState != UISceneActivationStateForegroundActive) {
                continue;
            }

            if (![scene isKindOfClass:[UIWindowScene class]]) {
                continue;
            }

            UIWindowScene *windowScene = (UIWindowScene *)scene;

            for (UIWindow *window in windowScene.windows) {
                if (window.isKeyWindow && window.rootViewController) {
                    return window.rootViewController;
                }
            }

            for (UIWindow *window in windowScene.windows) {
                if (!window.isHidden && window.rootViewController) {
                    return window.rootViewController;
                }
            }
        }
    }

    for (UIWindow *window in application.windows) {
        if (window.isKeyWindow && window.rootViewController) {
            return window.rootViewController;
        }
    }

    for (UIWindow *window in application.windows) {
        if (window.rootViewController) {
            return window.rootViewController;
        }
    }

    return nil;
}
#endif

Vpn::ConnectionState iosStatusToState(NEVPNStatus status) {
  switch (status) {
    case NEVPNStatusInvalid:
        return Vpn::ConnectionState::Unknown;
    case NEVPNStatusDisconnected:
        return Vpn::ConnectionState::Disconnected;
    case NEVPNStatusConnecting:
        return Vpn::ConnectionState::Connecting;
    case NEVPNStatusConnected:
        return Vpn::ConnectionState::Connected;
    case NEVPNStatusReasserting:
        return Vpn::ConnectionState::Connecting;
    case NEVPNStatusDisconnecting:
        return Vpn::ConnectionState::Disconnecting;
    default:
        return Vpn::ConnectionState::Unknown;
}
}

namespace {
constexpr int kHandshakeTimeoutMs = 12000;
constexpr uint64_t kHandshakeRxThreshold = 4096;
constexpr int kHandshakeMaxTimeouts = 3;   // AVPN: столько таймаутов без рукопожатия → Error + stop (нода недоступна).
                                           // NB (аудит N9): полный цикл 3×12с достижим только для OS-инициированных
                                           // стартов (App Intent/Настройки iOS); app-старт ограничен сторожем
                                           // reconcile-машины 15с (AvpnEngineQml m_watchdog) — это осознанно.
bool isWireGuardBasedProto(amnezia::Proto proto) {
    return proto == amnezia::Proto::WireGuard || proto == amnezia::Proto::Awg;
}

// AVPN (волна AWG 3.1 + Xray, этап D3): xray-пути NE (VLESS/Reality через libxray + tun2socks).
// У них нет рукопожатия в смысле WG — handshakeChanged не эмитим (0 = «неизвестно», §17.1),
// rx/tx приходят из tunnel_runtime_status_v1 (PacketTunnelProvider+Xray.swift, счётчики
// tun-интерфейса hev-socks5-tunnel; строки, кумулятив).
bool isXrayBasedProto(amnezia::Proto proto) {
    return proto == amnezia::Proto::Xray || proto == amnezia::Proto::SSXray;
}

QString stringFromResponse(NSDictionary *response, NSString *key) {
    id value = response[key];
    if ([value isKindOfClass:[NSString class]]) {
        return QString::fromNSString((NSString *)value);
    }
    return QString();
}

// AVPN (upstream nodes, contract client-envelope-contract.md): the ObjC half of the envelope and the
// status decode; the decisions are IosNativePolicy.h (pure, IosNativePolicyTests.cpp).
long long upstreamClockMs() {
    // Keeps running while the device sleeps (contract section 7), like the extension's clock.
    return (long long)(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1000000ULL);
}

NSDictionary *upstreamLeaseDictionary(const avpn_ios::UpstreamLeaseEnvelope &l, long long expiresInMs) {
    NSMutableArray *tags = [NSMutableArray arrayWithCapacity:l.meterTags.size()];
    for (const std::string &t : l.meterTags) [tags addObject:[NSString stringWithUTF8String:t.c_str()]];
    return @{
        @"lease_id": [NSString stringWithUTF8String:l.leaseId.c_str()],
        @"renew_token": [NSString stringWithUTF8String:l.renewToken.c_str()],
        @"api_base": [NSString stringWithUTF8String:l.apiBase.c_str()],
        @"renew_after_s": @(l.renewAfterS),
        @"ttl_s": @(l.ttlS),
        @"expires_in_ms": @(expiresInMs < 0 ? 0 : expiresInMs),
        @"seq": @(l.seq),
        @"epoch": @(l.epoch),
        @"revision": @(l.revision),
        @"meter_scope": [NSString stringWithUTF8String:avpn_ios::upstreamEnvelopeScope(l.meterScope, l.meterTags).c_str()],
        @"meter_tags": tags,
    };
}

avpn_ios::UpstreamStatusFields upstreamStatusFromObject(id obj) {
    avpn_ios::UpstreamStatusFields f;
    if (![obj isKindOfClass:[NSDictionary class]]) return f;
    NSDictionary *d = (NSDictionary *)obj;
    f.present = true;
    auto text = [d](NSString *key) -> std::string {
        id v = d[key];
        return [v isKindOfClass:[NSString class]] ? std::string([(NSString *)v UTF8String] ?: "") : std::string();
    };
    auto number = [d](NSString *key, long long fallback) -> long long {
        id v = d[key];
        return [v isKindOfClass:[NSNumber class]] ? [(NSNumber *)v longLongValue] : fallback;
    };
    f.state = text(@"state");
    f.code = text(@"code");
    f.seq = number(@"seq", 0);
    f.renewedMsAgo = number(@"renewed_ms_ago", -1);
    f.expiresInMs = number(@"expires_in_ms", 0);
    f.revision = number(@"revision", 0);
    f.configChanged = [d[@"config_changed"] isKindOfClass:[NSNumber class]] && [d[@"config_changed"] boolValue];
    f.appliedBytes = number(@"applied_bytes", 0);
    f.shadowBytes = number(@"shadow_bytes", 0);
    f.meterScope = text(@"meter_scope");
    return f;
}

QVariantMap upstreamStatusMap(const avpn_ios::UpstreamStatusFields &f) {
    return {
        {QStringLiteral("state"), QString::fromStdString(f.state)},
        {QStringLiteral("code"), QString::fromStdString(f.code)},
        {QStringLiteral("seq"), qlonglong(f.seq)},
        {QStringLiteral("renewed_ms_ago"), qlonglong(f.renewedMsAgo)},
        {QStringLiteral("expires_in_ms"), qlonglong(f.expiresInMs)},
        {QStringLiteral("revision"), qlonglong(f.revision)},
        {QStringLiteral("config_changed"), f.configChanged},
        {QStringLiteral("applied_bytes"), qlonglong(f.appliedBytes)},
        {QStringLiteral("shadow_bytes"), qlonglong(f.shadowBytes)},
        {QStringLiteral("meter_scope"), QString::fromStdString(f.meterScope)},
    };
}

// AVPN backend-first (T20): handshake-пороги из rawConfig (numbers.handshake_timeout_ms /
// numbers.handshake_max_timeouts, засеяны VpnConnectionTunnelControl::up), фолбэк — константы
// выше. Пусто/не число → фолбэк (byte-for-byte старое поведение).
int intFromRawConfig(const QJsonObject &cfg, const char *key, int fallback) {
    const QJsonValue v = cfg.value(QLatin1String(key));
    return v.isDouble() ? v.toInt(fallback) : fallback;
}

uint64_t uint64FromResponse(NSDictionary *response, NSString *key, uint64_t fallback = 0) {
    id value = response[key];
    if (!value || value == [NSNull null]) {
        return fallback;
    }
    if ([value isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)value unsignedLongLongValue];
    }
    if ([value isKindOfClass:[NSString class]]) {
        const char *str = [(NSString *)value UTF8String];
        if (str && *str) {
            return strtoull(str, nullptr, 10);
        }
    }
    return fallback;
}

long long int64FromResponse(NSDictionary *response, NSString *key, long long fallback = 0) {
    id value = response[key];
    if (!value || value == [NSNull null]) {
        return fallback;
    }
    if ([value isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)value longLongValue];
    }
    if ([value isKindOfClass:[NSString class]]) {
        const char *str = [(NSString *)value UTF8String];
        if (str && *str) {
            return strtoll(str, nullptr, 10);
        }
    }
    return fallback;
}
}

namespace {
IosController* s_instance = nullptr;
}

IosController::IosController() : QObject()
{
    s_instance = this;
    m_iosControllerWrapper = [[IosControllerWrapper alloc] initWithCppController:this];

    [[NSNotificationCenter defaultCenter]
        removeObserver: (__bridge NSObject *)m_iosControllerWrapper];
    [[NSNotificationCenter defaultCenter]
        addObserver: (__bridge NSObject *)m_iosControllerWrapper selector:@selector(vpnStatusDidChange:) name:NEVPNStatusDidChangeNotification object:nil];
    [[NSNotificationCenter defaultCenter]
        addObserver: (__bridge NSObject *)m_iosControllerWrapper selector:@selector(vpnConfigurationDidChange:) name:NEVPNConfigurationChangeNotification object:nil];

}

void IosController::emitConnectionStateIfChanged(Vpn::ConnectionState state)
{
    if (m_lastEmittedState == state) {
        return;
    }
    emitConnectionStateForced(state);
}

void IosController::emitConnectionStateForced(Vpn::ConnectionState state)
{
    m_lastEmittedState = state;
#if defined(Q_OS_IOS)
    Avpn_recordLifecycle(QStringLiteral("os_state"), {{QStringLiteral("state"), int(state)},
        {QStringLiteral("session_generation"), m_sessionMetadata.value(QStringLiteral("generation"))},
        {QStringLiteral("operation_generation"), qulonglong(m_operationGeneration)},
        {QStringLiteral("request_id"), qulonglong(m_statusRequests.requestId())}});
#endif
    emit connectionStateChanged(state);
}

IosController* IosController::Instance() {
    if (!s_instance) {
        s_instance = new IosController();
    }

    return s_instance;
}

// AVPN (краш-фикс UAF, 2026-07-06): единственная точка владения m_currentTunnel. Без retain
// менеджер из autoreleased-массива loadAllFromPreferences жил только в кеше NE-фреймворка;
// после ночного фона кеш освобождался → m_checkTimer (QThread) → checkStatus →
// objc_msgSend(m_currentTunnel, 'connection') по трупу = SIGSEGV (AmneziaVPN-2026-07-06-091741.ips).
// AVPN (ревью 2026-07-11): владение m_currentTunnel — строго под локом. Гонка: checkStatus
// уходит на глобальную dispatch-очередь и читает менеджер с фонового треда, а быстрый реконнект
// (connectVpn → setCurrentTunnel(nil)) параллельно делает release на главном → UAF (тот же класс,
// что AmneziaVPN-2026-07-06-091741.ips). IosController — синглтон, статик-лок достаточен.
static os_unfair_lock s_tunnelOwnershipLock = OS_UNFAIR_LOCK_INIT;

// AVPN (ревью REV-2): фаза NE-сессии для решений натива (чистая логика — IosNativePolicy.h).
static avpn_ios::SessionPhase sessionPhase(NEVPNStatus status)
{
    switch (status) {
    case NEVPNStatusConnecting: return avpn_ios::SessionPhase::Starting;
    case NEVPNStatusConnected:
    case NEVPNStatusReasserting: return avpn_ios::SessionPhase::Live;
    case NEVPNStatusDisconnecting: return avpn_ios::SessionPhase::TearingDown;
    default: return avpn_ios::SessionPhase::Down;
    }
}

static NSString *managerIdentity(NETunnelProviderManager *manager)
{
    if (!manager) return nil;
    id proto = manager.protocolConfiguration;
    if (![proto isKindOfClass:[NETunnelProviderProtocol class]]) return nil;
    id identity = ((NETunnelProviderProtocol *)proto).providerConfiguration[@"tribeManagerId"];
    return [identity isKindOfClass:[NSString class]] ? (NSString *)identity : nil;
}

void IosController::setCurrentTunnel(NETunnelProviderManager *tunnel)
{
    // AVPN (C5/H7): каждый реконсил (configChange/foreground) отдаёт НОВЫЙ экземпляр менеджера того
    // же профиля. Раньше смена указателя инвалидировала ответ status, уже летящий от NE, — во время
    // роуминга это съедало подтверждение handshake. Тот же профиль (tribeManagerId) — та же сессия
    // наблюдения; поколение/заявки сбрасываем только при смене профиля. Новую NE-сессию того же
    // профиля отделяют connectVpn/disconnectVpn (явный ++m_statusGeneration) и не-Connected статус.
    // Вызывается только с Qt-потока (m_currentTunnel пишется только здесь же).
    NSString *oldIdentity = managerIdentity(m_currentTunnel);
    NSString *newIdentity = managerIdentity(tunnel);
    const bool sameProfile = oldIdentity && newIdentity && [oldIdentity isEqualToString:newIdentity];
    os_unfair_lock_lock(&s_tunnelOwnershipLock);
    if (tunnel == m_currentTunnel) {
        os_unfair_lock_unlock(&s_tunnelOwnershipLock);
        return;
    }
    NETunnelProviderManager *old = m_currentTunnel;
    [tunnel retain];
    m_currentTunnel = tunnel;
    if (!sameProfile) {
        ++m_statusGeneration;
        m_statusRequests.invalidate();
    }
    os_unfair_lock_unlock(&s_tunnelOwnershipLock);
    [old release]; // release ВНЕ лока (dealloc может дёргать KVO/колбэки)
}

NETunnelProviderManager *IosController::retainedCurrentTunnel()
{
    os_unfair_lock_lock(&s_tunnelOwnershipLock);
    NETunnelProviderManager *t = [m_currentTunnel retain];
    os_unfair_lock_unlock(&s_tunnelOwnershipLock);
    return t; // caller обязан release
}

QVariantMap IosController::sessionMetadata() const
{
    return m_sessionMetadata; // controller/engine share Qt affinity; all updates are marshalled here
}

NETunnelProviderManager *IosController::selectOurManager(NSArray<NETunnelProviderManager *> *managers)
{
    NETunnelProviderManager *selected = nil;
    int best = -1;
    NSString *currentId = ((NETunnelProviderProtocol *)m_currentTunnel.protocolConfiguration).providerConfiguration[@"tribeManagerId"];
    for (NETunnelProviderManager *manager in managers) {
        if (!isOurManager(manager)) continue;
        const NEVPNStatus status = manager.connection.status;
        int rank = (status == NEVPNStatusConnected || status == NEVPNStatusReasserting) ? 30 :
                   status == NEVPNStatusConnecting ? 20 : status == NEVPNStatusDisconnecting ? 10 : 0;
        NSString *identity = ((NETunnelProviderProtocol *)manager.protocolConfiguration).providerConfiguration[@"tribeManagerId"];
        if (currentId && [currentId isEqual:identity]) ++rank;
        if (rank > best) { selected = manager; best = rank; }
    }
    return selected;
}

// AVPN: never infer a saved rule from the mutable manager used to submit it.
static bool onDemandIntentOff();
#if defined(Q_OS_IOS)
static bool connectRule(NETunnelProviderManager *m)
{
    NEOnDemandRule *rule = m.onDemandRules.firstObject;
    return m.enabled && m.onDemandEnabled && m.onDemandRules.count == 1
        && [rule isKindOfClass:[NEOnDemandRuleConnect class]]
        && rule.interfaceTypeMatch == NEOnDemandRuleInterfaceTypeAny;
}

static bool survivalProfile(NETunnelProviderManager *m, const QString &identity, const QString &generation)
{
    NSDictionary *p = ((NETunnelProviderProtocol *)m.protocolConfiguration).providerConfiguration;
    NSDictionary *md = p[@"tribeSessionMetadata"];
    return !identity.isEmpty() && [managerIdentity(m) isEqual:identity.toNSString()]
        && p[@"xray"] && !p[@"upstream_lease"] && [md isKindOfClass:[NSDictionary class]]
        && !md[@"upstream"] && [md[@"keep_tunnel"] isEqual:@1] && [md[@"survival_version"] isEqual:@1]
        && !generation.isEmpty() && [md[@"generation"] isEqual:generation.toNSString()];
}
#endif

bool IosController::survivalSession() const
{
#if defined(Q_OS_IOS)
    return m_proto == amnezia::Proto::Xray && !m_sessionMetadata.contains("upstream")
        && m_sessionMetadata.value("keep_tunnel").toInt() == 1
        && m_sessionMetadata.value("survival_version").toInt() == 1;
#else
    return false;
#endif
}

bool IosController::survivalSwitch(bool pilot) const
{
    return avpn_ios::survivalSwitch(survivalSession(), !m_survivalRollback && avpn::TuningStore::iosSessionSurvival(), pilot);
}

bool IosController::survivalCapable() const
{
    return survivalSession() && !m_sessionRuntimeEnded
        && (m_sessionMetadata.value("survival_capability").toInt() & 1)
        && !m_sessionMetadata.value("configuration_generation").toString().isEmpty();
}

bool IosController::survivalArmed() const
{
#if defined(Q_OS_IOS)
    return survivalSession() && m_ruleIO == RuleIO::Ready && connectRule(m_currentTunnel)
        && survivalProfile(m_currentTunnel, QString::fromNSString(managerIdentity(m_currentTunnel)),
                           sessionConfigurationGeneration());
#else
    return false;
#endif
}

// Serialize the write and its observation. A newer command can replace the continuation,
// never the observation. Invalidate older loadAll snapshots before mutating this manager.
std::function<void()> IosController::saveSurvivalRule(NETunnelProviderManager *manager, std::function<void(bool)> finish)
{
    m_ruleIO = RuleIO::Saving;
    ++m_reconcileGeneration;
    m_reconcileScheduled = false;
    // The write and its read-back share one deadline. Late callbacks may
    // request a fresh observation, never complete a newer transaction.
    auto completed = std::make_shared<bool>(false);
    const auto complete = [this, completed, finish](bool read) {
        if (*completed) { requestReconcileStatus(); return; }
        *completed = true;
        auto next = std::move(m_afterRuleWrite);
        m_afterRuleWrite = {};
        m_ruleIO = read ? RuleIO::Ready : RuleIO::Unknown;
        finish(read);
        if (next) next();
        else if (!m_onDemandDisarmsInFlight) requestReconcileStatus();
    };
    [manager saveToPreferencesWithCompletionHandler:^(NSError *) {
        [manager retain];
        QMetaObject::invokeMethod(this, [this, manager, completed, complete] {
            if (*completed) requestReconcileStatus();
            else [manager loadFromPreferencesWithCompletionHandler:^(NSError *error) {
                const bool read = error == nil;
                QMetaObject::invokeMethod(this, [complete, read] { complete(read); }, Qt::QueuedConnection);
            }];
            [manager release];
        }, Qt::QueuedConnection);
    }];
    return [completed, complete] { if (!*completed) complete(false); };
}

bool IosController::survivalRecovering() const
{
    const auto phase = m_sessionMetadata.value("survival_phase").toString();
    return survivalCapable() && (phase == "recovering" || phase == "entering_hold");
}

bool IosController::claimTerminalHold()
{
    const QString runtime = m_sessionMetadata.value("generation").toString();
    const auto phase = m_sessionMetadata.value("survival_phase").toString();
    if (!survivalCapable() || (phase != "hold" && phase != "hold_failed")
        || runtime.isEmpty() || runtime == m_claimedHold || m_localStopRequested || onDemandIntentOff()
        || !m_currentTunnel || m_currentTunnel.connection.status != NEVPNStatusConnected) return false;
    m_claimedHold = runtime;
    return true;
}

void IosController::survivalConfigChanged(bool enabled)
{
    m_survivalRollback = !enabled;
    if (!enabled && survivalSession()) requestReconcileStatus();
}

void IosController::reconcileSurvival(NETunnelProviderManager *manager)
{
#if defined(Q_OS_IOS)
    const bool own = survivalSession();
    if (m_ruleIO == RuleIO::Saving) return;
    m_ruleIO = RuleIO::Ready;
    if (m_waitingForSystem && (!survivalArmed() || m_survivalRollback || onDemandIntentOff())) {
        m_waitingForSystem = false;
        if (!manager || manager.connection.status == NEVPNStatusDisconnected)
            emit disconnectReason(QStringLiteral("restoration_ended"), true);
    }
    if (!own || m_onDemandDisarmsInFlight) return;
    if (onDemandIntentOff() && (manager.onDemandRules.count || manager.onDemandEnabled
                                 || (!m_localStopRequested &&
                                     (sessionPhase(manager.connection.status) == avpn_ios::SessionPhase::Starting
                                      || sessionPhase(manager.connection.status) == avpn_ios::SessionPhase::Live))))
        stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop::IntentCleanup);
    else if (m_survivalRollback && (manager.onDemandRules.count || manager.onDemandEnabled))
        stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop::Rollback);
#endif
}

void IosController::restoreSessionMetadata(NETunnelProviderManager *manager)
{
    NETunnelProviderProtocol *proto = (NETunnelProviderProtocol *)manager.protocolConfiguration;
    NSDictionary *metadata = proto.providerConfiguration[@"tribeSessionMetadata"];
    QVariantMap restored;
    if ([metadata isKindOfClass:[NSDictionary class]] && [metadata[@"schema_version"] intValue] == 1) {
        NSData *data = [NSJSONSerialization dataWithJSONObject:metadata options:0 error:nil];
        restored = QJsonDocument::fromJson(QByteArray((const char *)data.bytes, data.length)).object().toVariantMap();
    }
    if (proto.providerConfiguration[@"xray"]) m_proto = amnezia::Proto::Xray;
    else if (proto.providerConfiguration[@"ovpn"]) m_proto = amnezia::Proto::OpenVpn;
    else m_proto = amnezia::Proto::Awg;
    // prefs identify configuration, runtime status identifies each NE run. AVPN (REV-4): runtime
    // поколение закончившейся сессии на новый запуск того же профиля (Настройки/Control Center) не
    // переносим — иначе до первого status-ответа новая сессия носила чужой ключ (множество
    // «погашено приложением», сопоставление записи NE о стопе).
    if (!m_sessionRuntimeEnded && !restored.isEmpty()
        && m_sessionMetadata.value(QStringLiteral("configuration_generation")) == restored.value(QStringLiteral("generation")))
        restored = m_sessionMetadata;
    if (m_sessionMetadata != restored) {
        m_sessionMetadata = restored;
        emit sessionMetadataChanged(restored);
    }
}

NSDictionary *IosController::providerMetadata()
{
    QJsonObject metadata = m_rawConfig.value(QStringLiteral("tribeSessionMetadata")).toObject();
    metadata.insert(QStringLiteral("generation"), QUuid::createUuid().toString(QUuid::WithoutBraces));
#if defined(Q_OS_IOS)
    if (!m_upstreamStart && metadata.value("survival_version").toInt() == 1)
        metadata.insert("survival_intent", m_operationIntentGeneration);
#endif
    // AVPN (upstream nodes, contract section 1): an upstream start says so in its metadata.
    if (m_upstreamStart) {
        metadata.insert(QStringLiteral("node_id"), QString::fromStdString(m_upstreamStart->nodeId));
        metadata.insert(QStringLiteral("proto"), QStringLiteral("xray"));
        metadata.insert(QStringLiteral("upstream"), 1);
        metadata.insert(QStringLiteral("profile_id"), QString::fromStdString(m_upstreamStart->profileId));
        metadata.insert(QStringLiteral("config_sha256"), QString::fromStdString(m_upstreamStart->configSha256));
    }
    const QByteArray encoded = QJsonDocument(metadata).toJson(QJsonDocument::Compact);
    NSDictionary *value = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:encoded.constData() length:encoded.size()] options:0 error:nil];
    return value ?: @{};
}

bool IosController::operationCurrent(uint64_t generation) const
{
    if (generation != m_operationGeneration || !m_connectPending) return false;
#if defined(Q_OS_IOS)
    return m_operationIntentGeneration == Avpn_currentIntentGeneration();
#else
    return true;
#endif
}

bool IosController::initialize()
{
    // Async errors are signals; returning a stack bool before loadAll completed was meaningless.
    requestReconcileStatus();
    return true;
}

void IosController::requestReconcileStatus()
{
    if (QThread::currentThread() != thread()) {
        QMetaObject::invokeMethod(this, [this] { requestReconcileStatus(); }, Qt::QueuedConnection);
        return;
    }
    scheduleReconcileLoad(0);
}

// AVPN (фикс-волна 2026-09-22, C1 — источник блокера §2.1): дедлайн/ошибка loadAllFromPreferences —
// это ОТСУТСТВИЕ наблюдения, а не терминал туннеля. Раньше здесь эмитился Error (при живой
// NE-сессии и холодном старте GUI) → фасад защёлкивал «ждём подтверждённый down» → иконка VPN
// есть, кнопка серая. Теперь: ничего не эмитим, повторяем с backoff (ограниченно), поздний ответ
// того же запроса принимаем; после исчерпания — честное «статус неизвестен» (только лог).
void IosController::scheduleReconcileLoad(int attempt)
{
    if (m_connectPending || m_reconcileScheduled || m_ruleIO == RuleIO::Saving) return;
    m_reconcileScheduled = true;
    const uint64_t request = ++m_reconcileGeneration;
    const uint64_t operation = m_operationGeneration;
    QTimer::singleShot(avpn_ios::nativeTimings().reconcileDeadlineMs, this, [this, request, attempt] {
        if (m_reconcileGeneration != request || !m_reconcileScheduled) return;
        m_reconcileScheduled = false; // запрос остаётся текущим: поздний ответ ещё применим
        qWarning() << "[ios lifecycle] preference reconciliation timed out, attempt" << attempt;
#if defined(Q_OS_IOS)
        Avpn_recordLifecycle(QStringLiteral("reconcile_timeout"), {{QStringLiteral("attempt"), attempt}});
#endif
        retryReconcileLater(request, attempt);
    });
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETunnelProviderManager *> *managers, NSError *error) {
        [managers retain]; [error retain];
        QMetaObject::invokeMethod(this, [this, managers, error, request, operation, attempt] {
            if (request == m_reconcileGeneration && operation == m_operationGeneration) {
                const bool deadlinePassed = !m_reconcileScheduled;
                m_reconcileScheduled = false;
                if (error) {
                    qWarning() << "[ios lifecycle] preference reconciliation failed" << error.code;
                    if (!deadlinePassed) retryReconcileLater(request, attempt); // иначе повтор уже взведён дедлайном
                } else {
                    ++m_reconcileGeneration; // ответ получен: взведённый повтор этого запроса гаснет
                    NETunnelProviderManager *manager = selectOurManager(managers);
                    if (manager) {
                        setCurrentTunnel(manager);
                        restoreSessionMetadata(manager);
                        reconcileSurvival(manager);
                        vpnStatusDidChange(manager.connection);
                    } else if (!m_currentTunnel || m_currentTunnel.connection.status == NEVPNStatusDisconnected ||
                               m_currentTunnel.connection.status == NEVPNStatusInvalid) {
                        setCurrentTunnel(nil);
                        restoreSessionMetadata(nil);
                        reconcileSurvival(nil);
                        // AVPN (C2): отсутствие профиля (первый запуск / профиль удалён) — НЕ решение
                        // пользователя выключить VPN: intentional=false, один раз на переход.
                        emitDisconnectReason(QStringLiteral("profile_missing"), false);
                        emitConnectionStateIfChanged(Vpn::ConnectionState::Disconnected);
                    } // Loaded no profile but an old session still active: never invent its terminal.
                }
            }
            [managers release]; [error release];
        }, Qt::QueuedConnection);
    }];
}

void IosController::retryReconcileLater(uint64_t request, int attempt)
{
    const int delay = avpn_ios::retryDelayMs(attempt);
    if (delay < 0) {
        qWarning() << "[ios lifecycle] OS tunnel status unknown after" << attempt + 1 << "reconcile attempts";
#if defined(Q_OS_IOS)
        Avpn_recordLifecycle(QStringLiteral("reconcile_status_unknown"), {{QStringLiteral("attempts"), attempt + 1}});
#endif
        return; // честно «неизвестно»: терминал не выдумываем, следующий внешний запрос начнёт заново
    }
    QTimer::singleShot(delay, this, [this, request, attempt] {
        // Более новый запрос, полученный ответ или смена операции — повтор не нужен.
        if (m_reconcileGeneration != request || m_reconcileScheduled || m_connectPending) return;
        scheduleReconcileLoad(attempt + 1);
    });
}

bool IosController::connectVpn(amnezia::Proto proto, const QJsonObject& configuration)
{
    if (QThread::currentThread() != thread()) {
        const uint64_t queuedOperation = ++m_operationGeneration;
        QMetaObject::invokeMethod(this, [this, proto, configuration, queuedOperation] {
            if (queuedOperation == m_operationGeneration) connectVpn(proto, configuration);
        }, Qt::QueuedConnection);
        return true;
    }
    if (m_ruleIO == RuleIO::Saving) {
        const uint64_t op = ++m_operationGeneration;
        auto previous = std::move(m_afterRuleWrite);
        m_afterRuleWrite = [this, op, proto, configuration, previous] {
            if (previous) previous();
            if (op == m_operationGeneration) connectVpn(proto, configuration);
        };
        return true;
    }
    const uint64_t operation = ++m_operationGeneration;
    m_waitingForSystem = false;
    ++m_reconcileGeneration;
    m_reconcileScheduled = false;
    m_connectPending = true;
    m_connectAwaitingTeardown = 0;
#if defined(Q_OS_IOS)
    m_operationIntentGeneration = Avpn_currentIntentGeneration();
#endif
    m_proto = proto;
    m_rawConfig = configuration;
    {
        // AVPN (path engine, device round 19.11): the peer of this start, for the in-app probe host beside it
        QJsonObject peer;
        int kind = 1;
        if (isWireGuardBasedProto(proto)) {
            const QJsonObject c = configuration.value(ProtocolUtils::key_proto_config_data(proto)).toObject();
            peer = avpn::iosAwgLivePeerJson(c.value(configKey::serverPubKey).toString(),
                                            c.value(configKey::hostName).toString(),
                                            c.value(configKey::port).toVariant().toInt());
            kind = peer.isEmpty() ? 0 : 2;
        }
        std::lock_guard<std::mutex> g(m_ownPeerLock);
        m_ownPeerKind = kind;
        m_ownPeer = peer;
    }
    // AVPN (upstream nodes): the armed upstream start belongs to this connect only when it names this
    // node and this is an Xray start; any other connect drops it (nothing of it leaks into AWG/own Xray).
    {
        std::lock_guard<std::mutex> lock(m_upstreamStartLock);
        m_upstreamStart.reset();
        if (m_upstreamStartArmed) {
            const std::string nodeId = configuration.value(QStringLiteral("tribeSessionMetadata")).toObject()
                                           .value(QStringLiteral("node_id")).toString().toStdString();
            if (proto == amnezia::Proto::Xray && nodeId == m_upstreamStartArmed->nodeId)
                m_upstreamStart = m_upstreamStartArmed;
            else
                qWarning() << "IosController::connectVpn : upstream start dropped (not this connect's node)";
            m_upstreamStartArmed.reset();
        }
    }
    m_lastUpstreamStatus = avpn_ios::UpstreamStatusFields();
    [m_serverAddress release];
    m_serverAddress = [configuration.value(configKey::hostName).toString().toNSString() copy];
    m_handshakeConfirmed = false;
    resetOnDemandProof(true); // build 147 (§27): the new session earns its own rule
    m_shownConnectedBeforeHandshake = false; // AVPN (owner test 06.11): our own start from here on
    m_lastAdoptedDeadCheck.clear(); // AVPN 5.1.109 (review R4): a new session journals its §25 inputs again
    m_handshakeAwaiting = false;
    m_handshakeTimer.invalidate();
    m_handshakeTimeouts = 0;
    m_statusRequests.invalidate();
    ++m_statusGeneration;
    m_rxBytes = m_txBytes = 0;
    m_lastXrayStartFailure.clear();
    m_lastXrayCoreLogTail.clear();
    m_lastEmittedState = Vpn::ConnectionState::Unknown;
    m_creatingProfile = false;
    setPermissionPromptPending(false);
    armConnectDeadline(operation, avpn_ios::nativeTimings().connectDeadlineMs);
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETunnelProviderManager *> *managers, NSError *error) {
        [managers retain]; [error retain];
        QMetaObject::invokeMethod(this, [this, managers, error, operation] {
            if (operationCurrent(operation)) {
                if (error) {
                    m_connectPending = false;
                    ++m_connectDeadlineToken;
                    emitConnectionStateIfChanged(Vpn::ConnectionState::Error);
                } else {
                    NETunnelProviderManager *manager = selectOurManager(managers);
                    const avpn_ios::ConnectOverExisting existing = manager
                        ? avpn_ios::decideConnectOverExisting(sessionPhase(manager.connection.status))
                        : avpn_ios::ConnectOverExisting::StartNew;
                    if (existing == avpn_ios::ConnectOverExisting::AwaitTeardown
                        || (existing == avpn_ios::ConnectOverExisting::AdoptLive && replaceSurvival(manager))) {
                        // AVPN (ревью REV-2): профиль гасится (стоп из Настроек/Shortcut, хвост нашего
                        // стопа). Он не живой: liveSessionFound здесь терял нажатие Connect (фасад ждал
                        // Connected, а приходил Disconnected = «внешний обрыв»). Ждём реальный
                        // Disconnected в пределах дедлайна коннекта и стартуем обычным путём.
                        setCurrentTunnel(manager);
                        m_currentTunnel.localizedDescription = @"Tribe VPN";
                        beginAwaitTeardown(operation);
                    } else if (existing == avpn_ios::ConnectOverExisting::AdoptLive) {
                        // AVPN (C3/K3): Connect застал СВОЙ живой профиль (Настройки/Shortcuts/Intent/прошлый
                        // запуск). Стартовать поверх нельзя, но и Error — ложь (туннель жив; Error защёлкивал
                        // фасад «ждём down» → серая кнопка при живой иконке). Снимаем заявку, восстанавливаем
                        // метаданные и говорим фасаду liveSessionFound() ДО реального статуса: он отменит
                        // свой старт и адоптирует следующий Connected.
                        setCurrentTunnel(manager);
                        m_connectPending = false;
                        ++m_connectDeadlineToken;
                        restoreSessionMetadata(manager);
                        reconcileSurvival(manager);
#if defined(Q_OS_IOS)
                        Avpn_recordLifecycle(QStringLiteral("live_session_found"), {{QStringLiteral("status"), int(manager.connection.status)},
                            {QStringLiteral("session_generation"), m_sessionMetadata.value(QStringLiteral("generation"))}});
#endif
                        emit liveSessionFound();
                        vpnStatusDidChange(manager.connection);
                    } else {
                        const bool creating = (manager == nil);
                        setCurrentTunnel(manager ?: [[[NETunnelProviderManager alloc] init] autorelease]);
                        m_currentTunnel.localizedDescription = @"Tribe VPN";
                        if (creating) {
                            // AVPN (C4): save НОВОГО профиля на первом запуске показывает системный диалог
                            // «Разрешить VPN»; 10-секундный дедлайн накрывал его и рвал коннект, пока
                            // пользователь читал диалог. Пока ждём save — только длинный потолок;
                            // обычный дедлайн взводится от completion save (startTunnel).
                            m_creatingProfile = true;
                            setPermissionPromptPending(true);
                            armConnectDeadline(operation, avpn_ios::nativeTimings().permissionPromptCapMs);
                        }
                        if (!configureSelectedTunnel()) {
                            m_connectPending = false;
                            ++m_connectDeadlineToken;
                            m_creatingProfile = false;
                            setPermissionPromptPending(false);
                            emitConnectionStateIfChanged(Vpn::ConnectionState::Error);
                        }
                    }
                }
            }
            [managers release]; [error release];
        }, Qt::QueuedConnection);
    }];
    return true;
}

void IosController::armConnectDeadline(uint64_t operation, int ms)
{
    const uint64_t token = ++m_connectDeadlineToken;
    QTimer::singleShot(ms, this, [this, operation, token] {
        if (token != m_connectDeadlineToken || m_operationGeneration != operation || !m_connectPending) return;
        ++m_operationGeneration; // save/load callbacks cannot start after the deadline
        m_connectPending = false;
        m_creatingProfile = false;
        setPermissionPromptPending(false);
        qWarning() << "[ios lifecycle] connect deadline";
#if defined(Q_OS_IOS)
        Avpn_recordLifecycle(QStringLiteral("connect_deadline"), {{QStringLiteral("operation_generation"), qulonglong(operation)}});
#endif
        emitConnectionStateIfChanged(Vpn::ConnectionState::Error);
        requestReconcileStatus();
    });
}

void IosController::setPermissionPromptPending(bool pending)
{
    if (m_permissionPromptPending == pending) return;
    m_permissionPromptPending = pending;
    emit permissionPromptPending(pending);
}

bool IosController::configureSelectedTunnel()
{
    switch (m_proto) {
    case amnezia::Proto::OpenVpn: return setupOpenVPN();
    case amnezia::Proto::WireGuard: return setupWireGuard();
    case amnezia::Proto::Awg: return setupAwg();
    case amnezia::Proto::Xray: return setupXray();
    case amnezia::Proto::SSXray: return setupSSXray();
    default: return false;
    }
}

void IosController::disconnectVpn()
{
    if (QThread::currentThread() != thread()) {
        const uint64_t queuedOperation = ++m_operationGeneration;
        QMetaObject::invokeMethod(this, [this, queuedOperation] {
            if (queuedOperation == m_operationGeneration) disconnectVpn();
        }, Qt::QueuedConnection);
        return;
    }
    // Start the stop deadline now. Only the preference read waits behind a write.
    ++m_operationGeneration;
    m_waitingForSystem = false;
    if (survivalSession()) {
        ++m_onDemandArmToken;
        m_onDemandChangePending = false;
    }
    ++m_reconcileGeneration;
    m_reconcileScheduled = false;
    m_connectPending = false;
    ++m_connectDeadlineToken;
    m_creatingProfile = false;
    setPermissionPromptPending(false);
    m_connectAwaitingTeardown = 0;
    markLocalStopRequested();
    ++m_statusGeneration;
    m_statusRequests.invalidate();

    // AVPN: если гасить нечего (нет менеджера / нет сессии / уже опущен) — эмитим Disconnected СРАЗУ,
    // чтобы движок не повис в ожидании. Если сессия ЖИВАЯ — только stopTunnel; РЕАЛЬНЫЙ Disconnected
    // прилетит из vpnStatusDidChange (его и ждёт reconcile перед реконнектом на новый сервер — это и есть
    // «как в Amnezia»: не стартуем новый туннель, пока старый не дошёл до Disconnected).
    // AVPN (C1): терминалы этих веток — напрямую (emitConnectionStateForced): движок после
    // disconnectFromVpn стоит в Disconnecting и должен получить ответ, даже если прошлый эмит
    // натива уже был Disconnected (дедуп ...IfChanged его проглатывал).
    if (!m_currentTunnel) {
        // A stopped GUI may not have discovered an active Settings/Intent session yet.
        discoverTunnelToStop(m_operationGeneration, 0);
        return;
    }
    if (![m_currentTunnel.connection isKindOfClass:[NETunnelProviderSession class]]) {
        m_localStopRequested = false; // гасить нечем — флаг не должен залипать до следующего обрыва
        emitConnectionStateForced(Vpn::ConnectionState::Error);
        return;
    }
    NEVPNStatus st = m_currentTunnel.connection.status;
    if (st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid) {
        m_localStopRequested = false;
        emitDisconnectReason(QStringLiteral("expected_app_stop"), false);
        emitConnectionStateForced(Vpn::ConnectionState::Disconnected);
        // On-Demand: туннель опущен, но правило может быть взведено (iOS погасила его сама и
        // вот-вот поднимет). «Выключить» обязано снять и правило.
        stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop::AppStopWasDown);
        return;
    }
    noteAppStopForCurrentSession();
    stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop::AppStop);
}

// On-Demand: намерение «выкл/пауза» в общем состоянии (приложение или команда из другого процесса).
static bool onDemandIntentOff()
{
#if defined(Q_OS_IOS)
    const QString action = Avpn_currentIntent().value(QStringLiteral("action")).toString();
    return action == QLatin1String("off") || action == QLatin1String("pause");
#else
    return false;
#endif
}

// On-Demand (2026-09-30): единственная точка стопа приложения. Правило может быть взведено —
// свежая загрузка профиля, снять, дождаться сохранения, потом stopTunnel; иначе iOS поднимет
// туннель заново. Правил в профиле нет — stopTunnel сразу, как раньше. Режимы — OnDemandStop.
void IosController::stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop mode)
{
    using avpn_ios::OnDemandStop;
    NETunnelProviderManager *tunnel = m_currentTunnel;
    if (!tunnel) return;
    if (m_ruleIO == RuleIO::Saving && mode != OnDemandStop::AppStop && mode != OnDemandStop::AppStopWasDown) return;
    bool roundTrip = false;
#if defined(Q_OS_IOS)
    roundTrip = avpn_ios::stopNeedsOnDemandDisarm(tunnel.onDemandEnabled, tunnel.onDemandRules.count > 0,
                                                  m_onDemandArmed, m_onDemandChangePending) || survivalSession();
#endif
    if (!roundTrip) {
        if (mode == OnDemandStop::AppStop) [(NETunnelProviderSession *)tunnel.connection stopTunnel];
        return;
    }
    const uint64_t operation = m_operationGeneration;
    const std::string stopGeneration = m_sessionMetadata.value(QStringLiteral("generation")).toString().toStdString();
    struct Progress { bool decided = false; bool stopPerformed = false; bool counted = true; std::function<void()> expire; };
    const auto progress = std::make_shared<Progress>();
    ++m_onDemandDisarmsInFlight;

    // Гасит сессию, если стоп ещё нужен. late — правило снялось уже ПОСЛЕ стопа по дедлайну:
    // сессия, которую iOS успела поднять по ещё взведённому правилу, — всё ещё наш стоп.
    const auto stopIfWanted = [this, operation, mode, progress](bool late) {
        if (mode == OnDemandStop::Rollback || mode == OnDemandStop::Retire) return;
        NETunnelProviderManager *current = m_currentTunnel;
        const bool wanted = mode == OnDemandStop::IntentCleanup ? onDemandIntentOff()
                                                                : operation == m_operationGeneration;
        const avpn_ios::SessionPhase phase =
                current ? sessionPhase(current.connection.status) : avpn_ios::SessionPhase::Down;
        if (!avpn_ios::stopAfterOnDemandDisarm(wanted, phase)) return;
        if (survivalSession() && mode == OnDemandStop::IntentCleanup) {
            if (m_localStopRequested) return;
            markLocalStopRequested();
            noteAppStopForCurrentSession();
        }
        if (late && progress->stopPerformed && survivalSession() && m_localStopRequested) return;
        if (mode != OnDemandStop::IntentCleanup && (mode == OnDemandStop::AppStopWasDown || late)) {
            markLocalStopRequested();
            noteAppStopForCurrentSession();
        }
        progress->stopPerformed = true;
        [(NETunnelProviderSession *)current.connection stopTunnel];
    };
    // Исход снятия. Первый вызов решает стоп; сохранение, дошедшее после дедлайна, — второй проход.
    const auto settle = [this, mode, progress, stopIfWanted](const char *how, bool disarmed) {
        const bool late = progress->decided;
        if (late && !disarmed) return;
        progress->decided = true;
#if defined(Q_OS_IOS)
        Avpn_recordLifecycle(disarmed ? QStringLiteral("on_demand_disarmed") : QStringLiteral("on_demand_disarm_failed"),
            {{QStringLiteral("how"), QString::fromLatin1(how)}, {QStringLiteral("mode"), int(mode)}, {QStringLiteral("late"), late}});
#endif
        if (!disarmed) qWarning() << "[ios lifecycle] on-demand disarm failed:" << how;
        stopIfWanted(late);
    };
    // Запрос к системному демону завершён (успехом или отказом): счётчик, отменённый стоп.
    const auto done = [this, operation, mode, progress, stopGeneration] {
        progress->expire = {};
        if (progress->counted) {
            progress->counted = false;
            --m_onDemandDisarmsInFlight;
        }
        if (mode == OnDemandStop::Rollback) {
            if (!m_survivalRollback && survivalCapable() && !survivalArmed()) armOnDemandForConfirmedSession();
            return;
        }
        if (mode == OnDemandStop::Retire || mode == OnDemandStop::IntentCleanup || progress->stopPerformed) return;
        if (operation == m_operationGeneration) return; // стоп актуален, просто гасить было нечего
        // Стоп отменён более новой операцией. Если это Connect, адоптировавший сессию (других
        // снятий в полёте нет — новый стоп шёл бы тем же путём), флаг стопа ей не принадлежит.
        if (m_onDemandDisarmsInFlight == 0) {
            m_localStopRequested = false;
            m_localStopInfo = {};
            m_disconnectGate.forgetAppStop(stopGeneration);
        }
        NETunnelProviderManager *current = m_currentTunnel;
        const bool connected = current && current.connection.status == NEVPNStatusConnected;
        if (m_ruleIO != RuleIO::Ready) return;
        if (avpn_ios::rearmAfterCancelledStop(progress->stopPerformed, avpn_ios::onDemandEarned(onDemandFacts()), connected))
            armOnDemandForConfirmedSession();
    };
    // Молчание демона не должно съесть стоп: по дедлайну гасим и с ещё взведённым правилом.
    QTimer::singleShot(avpn_ios::nativeTimings().reconcileDeadlineMs, this, [settle, progress] {
        settle("timeout", false);
        if (auto expire = std::move(progress->expire)) expire();
    });
    // Ответ не пришёл вовсе (демон убит посреди запроса): снятие перестаём считать «в полёте»,
    // иначе оно навсегда запретило бы взвод правила.
    QTimer::singleShot(5 * avpn_ios::nativeTimings().reconcileDeadlineMs, this, [this, progress] {
        if (auto expire = std::move(progress->expire)) expire();
        if (!progress->counted) return;
        progress->counted = false;
        --m_onDemandDisarmsInFlight;
    });
    // Свежая загрузка обязательна: (1) правило мог взвести другой процесс; (2) если туннель погас
    // из-за другого VPN-приложения, наш профиль уже не активный, а у экземпляра в памяти isEnabled
    // ещё YES — его сохранение отобрало бы «активный VPN» у чужого приложения. Отказ сохранения
    // (экземпляр устарел) — один повтор.
    const auto attempt = std::make_shared<std::function<void(int)>>();
    const bool removeRules = survivalSession();
    const QString identity = removeRules ? QString::fromNSString(managerIdentity(tunnel)) : QString();
    const QString configuration = sessionConfigurationGeneration();
    const auto stillCurrent = [this, operation, mode, removeRules, identity, configuration, tunnel] {
#if defined(Q_OS_IOS)
        if (removeRules)
            return operation == m_operationGeneration && survivalSession()
                && sessionConfigurationGeneration() == configuration
                && m_ruleIO != RuleIO::Saving && survivalProfile(tunnel, identity, configuration)
                && (mode != OnDemandStop::Rollback || m_survivalRollback)
                && (mode != OnDemandStop::IntentCleanup || onDemandIntentOff());
#endif
        return true;
    };
    const std::weak_ptr<std::function<void(int)>> weakAttempt = attempt;
    *attempt = [this, tunnel, settle, done, weakAttempt, removeRules, stillCurrent, progress](int round) {
        auto attempt = weakAttempt.lock();
        auto answered = std::make_shared<bool>(false);
        const auto loaded = [this, tunnel, settle, done, attempt, round, removeRules, stillCurrent, answered, progress](bool loadFailed) {
                if (*answered) return;
                *answered = true;
                const auto finish = [tunnel, done, attempt] { done(); [tunnel release]; *attempt = nullptr; };
                if (loadFailed) {
                    if (removeRules && !round && stillCurrent()) return (*attempt)(1);
                    settle("load_failed", false);
                    finish();
                    return;
                }
                if (!stillCurrent()) { finish(); return; }
                const bool recover = removeRules && m_ruleIO == RuleIO::Unknown;
                if (recover) m_ruleIO = RuleIO::Ready;
                if (!tunnel.onDemandEnabled && !(removeRules && tunnel.onDemandRules.count)) {
                    m_onDemandArmed = false;
                    settle("not_armed", true);
                    finish();
                    if (recover) requestReconcileStatus();
                    return;
                }
                tunnel.onDemandEnabled = NO;
                if (removeRules) {
                    tunnel.onDemandRules = nil;
                    progress->expire = saveSurvivalRule(tunnel, [tunnel, stillCurrent, settle, finish, attempt, round](bool read) {
                        const bool removed = read && !tunnel.onDemandEnabled && !tunnel.onDemandRules.count;
                        if (!removed && !round && stillCurrent()) return (*attempt)(1);
                        if (stillCurrent()) settle(removed ? "removed" : "unconfirmed", removed);
                        finish();
                    });
                    return;
                }
                [tunnel saveToPreferencesWithCompletionHandler:^(NSError *saveError) {
                    const bool saveFailed = saveError != nil;
                    QMetaObject::invokeMethod(this, [this, settle, finish, attempt, round, saveFailed] {
                        if (saveFailed && round == 0) {
                            (*attempt)(1);
                            return;
                        }
                        if (!saveFailed) m_onDemandArmed = false;
                        settle(saveFailed ? "save_failed" : (round ? "saved_retry" : "saved"), !saveFailed);
                        finish();
                    }, Qt::QueuedConnection);
                }];
        };
        if (removeRules) progress->expire = [loaded] { loaded(true); };
        [tunnel loadFromPreferencesWithCompletionHandler:^(NSError *loadError) {
            const bool failed = loadError != nil;
            QMetaObject::invokeMethod(this, [loaded, failed] { loaded(failed); }, Qt::QueuedConnection);
        }];
    };
    const auto begin = [attempt, tunnel] { [tunnel retain]; (*attempt)(0); };
    if (removeRules && m_ruleIO == RuleIO::Saving) {
        auto previous = std::move(m_afterRuleWrite);
        m_afterRuleWrite = [this, operation, previous, begin, done] {
            if (previous) previous();
            if (operation == m_operationGeneration) begin();
            else done();
        };
    } else begin();
}

// On-Demand (2026-09-30): рукопожатие подтверждено — сессия доказанно рабочая, взводим правило
// «подключать всегда». Дальше системную остановку туннеля (internalError при убийстве
// nesessionmanager, перезагрузка телефона) iOS чинит сама, без открытия приложения.
// Build 147 (plan ios-ondemand-xray, §27): "proven" is per transport (avpn_ios::onDemandEarned) - an own
// Xray session after data through the exit, bound to its profile's configuration generation; the rule is
// saved only onto the freshly loaded profile that earned it (freshProfileOnDemandEligible); an arming that
// did not happen (deadline, failed load, failed save) is tried again by the status poll (armRetryDue).
namespace {
#if defined(Q_OS_IOS)
avpn_ios::FreshProfile freshProfileOf(NETunnelProviderManager *tunnel)
{
    avpn_ios::FreshProfile p;
    NSDictionary *provider = ((NETunnelProviderProtocol *)tunnel.protocolConfiguration).providerConfiguration;
    p.hasXray = provider[@"xray"] != nil;
    p.hasOpenVpn = provider[@"ovpn"] != nil;
    p.hasWireGuard = provider[@"wireguard"] != nil;
    NSDictionary *metadata = provider[@"tribeSessionMetadata"];
    if ([metadata isKindOfClass:[NSDictionary class]]) {
        id keep = metadata[@"keep_tunnel"];
        p.keepTunnel = [keep respondsToSelector:@selector(intValue)] && [keep intValue] == 1;
        p.upstream = metadata[@"upstream"] != nil;
        id generation = metadata[@"generation"];
        if ([generation isKindOfClass:[NSString class]]) p.generation = [(NSString *)generation UTF8String];
    }
    return p;
}
#endif
} // namespace

QString IosController::sessionConfigurationGeneration() const
{
    return QString::fromStdString(avpn_ios::configurationGenerationOf(
        m_sessionMetadata.value(QStringLiteral("configuration_generation")).toString().toStdString(),
        m_sessionMetadata.value(QStringLiteral("generation")).toString().toStdString()));
}

avpn_ios::OnDemandSessionFacts IosController::onDemandFacts() const
{
    avpn_ios::OnDemandSessionFacts f;
    f.proto = isWireGuardBasedProto(m_proto) ? avpn_ios::OnDemandProto::WireGuard
              : m_proto == amnezia::Proto::Xray ? avpn_ios::OnDemandProto::Xray
                                                : avpn_ios::OnDemandProto::Other;
    f.handshakeConfirmed = m_handshakeConfirmed;
    // The switch as of NOW, from the store the connect read it from when it wrote `keep_tunnel` (review
    // round 2 F3: it used to be the value the facade passed on the last edge of the data level).
    f.xrayFlagOn = survivalSwitch(avpn::TuningStore::flag(QStringLiteral("ios_on_demand_xray"), false));
    if (survivalSession()) f.xrayFlagOn &= survivalCapable()
        && m_sessionMetadata.value("survival_capability").toInt() == AVPN_SURVIVAL_CAPABILITY;
    f.keepTunnel = m_sessionMetadata.value(QStringLiteral("keep_tunnel")).toInt() == 1;
    f.upstream = m_sessionMetadata.contains(QStringLiteral("upstream"));
    f.dataProven = m_dataProven;
    f.provenGeneration = m_dataProvenGeneration.toStdString();
    f.sessionGeneration = sessionConfigurationGeneration().toStdString();
    return f;
}

void IosController::resetOnDemandProof(bool sessionEnded)
{
    m_dataProven = false;
    m_dataProvenGeneration.clear();
    m_armFailures = 0;
    m_armLastAttemptMs = 0;
    if (sessionEnded) m_lastArmJournal.clear();
}

void IosController::noteSessionDataProven(bool proven)
{
    if (QThread::currentThread() != thread()) {
        QMetaObject::invokeMethod(this, [this, proven] { noteSessionDataProven(proven); }, Qt::QueuedConnection);
        return;
    }
    m_dataProven = proven;
    m_dataProvenGeneration = proven ? sessionConfigurationGeneration() : QString();
    // Only an Xray session is armed by this proof (AmneziaWG keeps its own trigger: the confirmed
    // handshake); a rule this process already holds armed is not loaded again on every edge.
    if (proven && m_proto == amnezia::Proto::Xray && (!ruleArmed() || survivalCapable()))
        armOnDemandForConfirmedSession();
}

void IosController::noteOnDemandArmFailure()
{
    ++m_armFailures;
    m_armLastAttemptMs = QDateTime::currentMSecsSinceEpoch();
    journalOnDemandArm("failed", onDemandFacts(), avpn_ios::armRetrySpent(m_armFailures) ? "retry_spent" : "");
}

void IosController::retryOnDemandArmIfDue()
{
#if defined(Q_OS_IOS)
    // Nothing failed, or an attempt is in flight: nothing to retry. Whether the retry is due and the session
    // still earned is decided where every attempt is (armOnDemandForConfirmedSession: armAttemptAllowed).
    if (m_armFailures <= 0 || m_onDemandChangePending) return;
    if (!avpn_ios::onDemandEarned(onDemandFacts())) return; // the proof is gone: nothing to arm now
    armOnDemandForConfirmedSession();
#endif
}

void IosController::journalOnDemandArm(const char *result, const avpn_ios::OnDemandSessionFacts &facts, const char *why)
{
    if (facts.proto == avpn_ios::OnDemandProto::Other) return; // never armed, nothing to tell
    const bool xray = facts.proto == avpn_ios::OnDemandProto::Xray;
    QString line = QStringLiteral("on_demand_arm result=%1 proto=%2 proof=%3")
                       .arg(QLatin1String(result), xray ? QStringLiteral("xray") : QStringLiteral("awg"),
                            xray ? QStringLiteral("data") : QStringLiteral("handshake"));
    if (why && *why) line += QStringLiteral(" why=%1").arg(QLatin1String(why));
    if (line == m_lastArmJournal) return; // one line per session and result
    m_lastArmJournal = line;
    emit onDemandBackgroundEvent(line);
}

void IosController::armOnDemandForConfirmedSession()
{
#if defined(Q_OS_IOS)
    if (m_ruleIO != RuleIO::Ready || (survivalSession() && m_onDemandDisarmsInFlight)) return;
    if (survivalSession() && m_sessionMetadata.value("survival_capability").toInt() != AVPN_SURVIVAL_CAPABILITY) {
        journalOnDemandArm("skipped", onDemandFacts(), "extension_capability");
        return;
    }
    if (survivalArmed() && Avpn_currentIntent().value("configuration_generation").toString() == sessionConfigurationGeneration()) return;
    NETunnelProviderManager *tunnel = m_currentTunnel;
    const bool connected = tunnel && tunnel.connection.status == NEVPNStatusConnected;
    const avpn_ios::OnDemandSessionFacts facts = onDemandFacts();
    const bool earned = avpn_ios::onDemandEarned(facts);
    if (!avpn_ios::shouldStartOnDemandArm(tunnel != nil, connected, earned,
                                          m_localStopRequested, m_onDemandChangePending)) {
        if (tunnel && connected && !earned) journalOnDemandArm("skipped", facts, avpn_ios::onDemandSkipReason(facts));
        return;
    }
    // Review round 2 (F8): the one budget of a session's arming attempts, here - in front of the load - for
    // every caller (the first proof, a new edge of the data level, the poll's retry, the re-arm after a
    // cancelled stop). An attempt it refuses is the poll's to make when it is due (retryOnDemandArmIfDue).
    if (!avpn_ios::armAttemptAllowed(m_armFailures, m_armLastAttemptMs, QDateTime::currentMSecsSinceEpoch(),
                                     avpn_ios::nativeTimings().armRetryGapMs))
        return;
    const uint64_t operation = m_operationGeneration;
    const bool verify = survivalSession();
    const QString identity = verify ? QString::fromNSString(managerIdentity(tunnel)) : QString();
    const QString command = verify ? Avpn_currentIntentGeneration() : QString();
    const auto matches = [this, tunnel, identity, command, generation = sessionConfigurationGeneration()] {
        return survivalCapable() && tunnel == m_currentTunnel && !command.isEmpty() && command == Avpn_currentIntentGeneration()
            && generation == sessionConfigurationGeneration() && !m_localStopRequested && !onDemandIntentOff()
            && [managerIdentity(m_currentTunnel) isEqual:identity.toNSString()]
            && isOurManager(tunnel) && tunnel.enabled && survivalProfile(tunnel, identity, generation);
    };
    const uint64_t token = ++m_onDemandArmToken;
    m_onDemandChangePending = true;
    // What the proof stands for: the freshly loaded profile must be of this transport and, for Xray, of this
    // very generation (review round 2 F5).
    const avpn_ios::OnDemandProto earnedBy = facts.proto;
    const bool xray = earnedBy == avpn_ios::OnDemandProto::Xray;
    const std::string provenGeneration = facts.provenGeneration;
    // Ответ демона может не прийти (его как раз и убивает jetsam): попытка не должна навсегда
    // запретить следующие.
    auto expiry = verify ? std::make_shared<std::function<void()>>() : nullptr;
    QTimer::singleShot(avpn_ios::nativeTimings().reconcileDeadlineMs, this, [this, token, expiry] {
        if (expiry && *expiry) return (*expiry)(); // also releases a queued OFF after token invalidation
        if (token != m_onDemandArmToken || !m_onDemandChangePending) return;
        m_onDemandChangePending = false;
        Avpn_recordLifecycle(QStringLiteral("on_demand_arm_timeout"), QVariantMap());
        noteOnDemandArmFailure(); // build 147: tried again by the status poll (armRetryDue)
    });
    [tunnel retain];
    [tunnel loadFromPreferencesWithCompletionHandler:^(NSError *loadError) {
        const bool loadFailed = loadError != nil;
        QMetaObject::invokeMethod(this, [this, tunnel, loadFailed, operation, token, xray, earnedBy, provenGeneration, verify, matches, command, expiry] {
            const bool live = token == m_onDemandArmToken; // иначе попытка списана дедлайном
            // Build 147: the Xray proof is a level that can drop while the tunnel stays Connected (the
            // handshake proof ends only with the session) - it must still stand when the load returns.
            const avpn_ios::OnDemandSessionFacts now = onDemandFacts();
            const bool stillEarned = !xray || avpn_ios::onDemandEarned(now);
            const bool freshEligible = !loadFailed
                    && (!verify || (matches() && m_onDemandChangePending
                                    && (!tunnel.onDemandRules.count || tunnel.onDemandEnabled)))
                    && avpn_ios::freshProfileOnDemandEligible(freshProfileOf(tunnel), earnedBy, provenGeneration);
            const avpn_ios::OnDemandArm decision = avpn_ios::decideOnDemandArm(
                    loadFailed || !live, operation == m_operationGeneration,
                    tunnel.connection.status == NEVPNStatusConnected, m_localStopRequested, onDemandIntentOff(),
                    m_onDemandDisarmsInFlight > 0, stillEarned && freshEligible, verify ? connectRule(tunnel) : tunnel.onDemandEnabled);
            if (verify && decision != avpn_ios::OnDemandArm::Skip
                && !Avpn_bindSurvival(command, sessionConfigurationGeneration())) {
                m_onDemandChangePending = false;
                noteOnDemandArmFailure();
                [tunnel release];
                return;
            }
            if (decision != avpn_ios::OnDemandArm::Arm) {
                if (decision == avpn_ios::OnDemandArm::AlreadyArmed) {
                    if (!verify) m_onDemandArmed = true;
                    m_armFailures = 0;
                    journalOnDemandArm("already", now, "");
                } else if (live && loadFailed) {
                    noteOnDemandArmFailure(); // the load itself failed: tried again by the status poll
                } else if (live) {
                    m_armFailures = 0; // a decision, not a failure: not retried
                    if (operation == m_operationGeneration && !stillEarned)
                        journalOnDemandArm("skipped", now, avpn_ios::onDemandSkipReason(now));
                    else if (operation == m_operationGeneration && !freshEligible)
                        journalOnDemandArm("skipped", now, "profile");
                }
                if (live) m_onDemandChangePending = false;
                [tunnel release];
                return;
            }
            NEOnDemandRuleConnect *rule = [[NEOnDemandRuleConnect alloc] init];
            rule.interfaceTypeMatch = NEOnDemandRuleInterfaceTypeAny;
            tunnel.onDemandRules = @[rule];
            [rule release];
            tunnel.onDemandEnabled = YES;
            if (verify) {
                *expiry = saveSurvivalRule(tunnel, [this, token, tunnel](bool read) {
                    if (token == m_onDemandArmToken) {
                        m_onDemandChangePending = false;
                        const bool armed = read && survivalArmed();
                        if (armed) {
                            m_armFailures = 0;
                            journalOnDemandArm("armed", onDemandFacts(), "");
                        } else noteOnDemandArmFailure();
                        endBackgroundArmHold(armed ? "armed" : "not_needed", "");
                    }
                    [tunnel release];
                });
                return;
            }
            m_onDemandArmed = true;
            [tunnel saveToPreferencesWithCompletionHandler:^(NSError *saveError) {
                const bool saveFailed = saveError != nil;
                QMetaObject::invokeMethod(this, [this, tunnel, saveFailed, token] {
                    const bool live = token == m_onDemandArmToken;
                    if (live) m_onDemandChangePending = false;
                    Avpn_recordLifecycle(saveFailed ? QStringLiteral("on_demand_arm_failed") : QStringLiteral("on_demand_armed"),
                        {{QStringLiteral("session_generation"), m_sessionMetadata.value(QStringLiteral("generation"))}});
                    [tunnel release];
                    // Build 147: the journal line of this arming, and the retry count (a save answered after
                    // the deadline was already counted by it; a save that went through ends the retries).
                    if (!saveFailed) {
                        m_armFailures = 0;
                        journalOnDemandArm("armed", onDemandFacts(), "");
                    } else if (live) {
                        noteOnDemandArmFailure();
                    }
                    // AVPN (iOS data watch, 141): the arming the background hold waited for has its result.
                    endBackgroundArmHold(saveFailed ? "not_needed" : "armed", saveFailed ? "save_failed" : "");
                    if (avpn_ios::armNeedsCleanup(saveFailed, onDemandIntentOff()))
                        stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop::IntentCleanup);
                }, Qt::QueuedConnection);
            }];
        }, Qt::QueuedConnection);
    }];
#endif
}

// AVPN (C1): менеджер ещё не найден (холодный старт GUI при живой Settings/Intent-сессии).
// Дедлайн/ошибка loadAll — не доказательство down и не повод для Error: повторяем с backoff;
// поздний ответ принимаем; после исчерпания — честное «статус неизвестен» (ничего не эмитим,
// m_localStopRequested снимается — иначе следующий внешний обрыв ошибочно считался бы нашим).
void IosController::discoverTunnelToStop(uint64_t operation, int attempt)
{
    const auto settled = std::make_shared<bool>(false);
    const auto noObservation = [this, operation, attempt, settled](const char *why) {
        if (*settled) return;
        *settled = true;
        if (m_operationGeneration != operation || !m_localStopRequested) return;
        const int delay = avpn_ios::retryDelayMs(attempt);
        qWarning() << "[ios lifecycle] stop discovery:" << why << "attempt" << attempt;
#if defined(Q_OS_IOS)
        Avpn_recordLifecycle(QStringLiteral("stop_discovery_retry"), {{QStringLiteral("why"), QString::fromLatin1(why)},
                                                                      {QStringLiteral("attempt"), attempt}});
#endif
        if (delay < 0) {
            m_localStopRequested = false;
#if defined(Q_OS_IOS)
            Avpn_recordLifecycle(QStringLiteral("stop_status_unknown"), {{QStringLiteral("attempts"), attempt + 1}});
#endif
            requestReconcileStatus(); // реальный статус придёт наблюдением, если оно вообще случится
            return;
        }
        QTimer::singleShot(delay, this, [this, operation, attempt] {
            if (m_operationGeneration != operation || !m_localStopRequested) return;
            if (m_currentTunnel) {
                disconnectVpn(); // профиль нашёлся иным путём (реконсил) — гасим его
                return;
            }
            discoverTunnelToStop(operation, attempt + 1);
        });
    };
    QTimer::singleShot(avpn_ios::nativeTimings().reconcileDeadlineMs, this, [noObservation] { noObservation("timeout"); });
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETunnelProviderManager *> *managers, NSError *error) {
        [managers retain]; [error retain];
        QMetaObject::invokeMethod(this, [this, managers, error, operation, noObservation, settled] {
            if (operation == m_operationGeneration && m_localStopRequested) {
                if (error) {
                    noObservation("error");
                } else {
                    *settled = true; // поздний ответ тоже годится: это реальное наблюдение
                    NETunnelProviderManager *manager = selectOurManager(managers);
                    if (manager) {
                        setCurrentTunnel(manager);
                        restoreSessionMetadata(manager);
                        disconnectVpn();
                    } else {
                        m_localStopRequested = false;
                        emitDisconnectReason(QStringLiteral("expected_app_stop"), false);
                        emitConnectionStateForced(Vpn::ConnectionState::Disconnected);
                    }
                }
            }
            [managers release]; [error release];
        }, Qt::QueuedConnection);
    }];
}

void IosController::noteAppStopForCurrentSession()
{
    // AVPN (ревью CL-C REV-4): в множество «погашено приложением» — только runtime-поколение ЖИВОЙ
    // сессии. Поколение конфигурации (статус-ответа ещё не было) у следующей сессии того же профиля
    // из Настроек то же — её пользовательский стоп стал бы expected_app_stop. Для этого случая
    // стоп опознаётся флагом m_localStopRequested (+ localStopSupersededByNewSession).
    if (m_sessionRuntimeEnded || !m_sessionMetadata.contains(QStringLiteral("configuration_generation"))) return;
    m_disconnectGate.noteAppStop(m_sessionMetadata.value(QStringLiteral("generation")).toString().toStdString());
}

// AVPN (REV-4): сессия закончилась (наблюдали Disconnected) — её runtime-метаданные больше не
// описывают текущий профиль. Откатываемся на метаданные конфигурации из prefs.
void IosController::noteSessionRuntimeEnded()
{
    m_sessionRuntimeEnded = true;
    if (m_currentTunnel && m_sessionMetadata.contains(QStringLiteral("configuration_generation")))
        restoreSessionMetadata(m_currentTunnel);
}

// AVPN (ревью REV-3): стоп приложения запоминает, ЧЬЮ сессию гасили. Флаг снимается не только
// наблюдением её Disconnected (GUI в фоне может его пропустить), но и доказательством новой
// сессии (avpn_ios::localStopSupersededByNewSession) — иначе пользовательский стоп следующей
// сессии из Настроек приходил как expected_app_stop (intentional=false).
void IosController::markLocalStopRequested()
{
    m_localStopRequested = true;
    m_localStopInfo.generation = m_sessionMetadata.value(QStringLiteral("generation")).toString().toStdString();
    m_localStopInfo.generationIsRuntime = m_sessionMetadata.contains(QStringLiteral("configuration_generation"));
    NEVPNStatus st = NEVPNStatusInvalid;
    if (m_currentTunnel) st = m_currentTunnel.connection.status;
    m_localStopInfo.stoppedLiveSession = (st == NEVPNStatusConnected || st == NEVPNStatusReasserting);
}

void IosController::clearLocalStopIfNewSession(bool observedConnecting)
{
    if (!m_localStopRequested) return;
    const std::string generation = m_sessionMetadata.value(QStringLiteral("generation")).toString().toStdString();
    const bool runtime = m_sessionMetadata.contains(QStringLiteral("configuration_generation"));
    if (!avpn_ios::localStopSupersededByNewSession(m_localStopInfo, observedConnecting, generation, runtime,
                                                   m_disconnectGate.isAppStopped(generation)))
        return;
    m_localStopRequested = false;
    m_localStopInfo = {};
#if defined(Q_OS_IOS)
    Avpn_recordLifecycle(QStringLiteral("local_stop_superseded"), {{QStringLiteral("session_generation"), QString::fromStdString(generation)},
                                                                   {QStringLiteral("connecting"), observedConnecting}});
#endif
}

// A Connect operation cannot transfer the extension's immutable command ticket.
bool IosController::replaceSurvival(NETunnelProviderManager *manager)
{
#if defined(Q_OS_IOS)
    if (m_proto != amnezia::Proto::Xray || m_upstreamStart) return false;
    NSDictionary *p = ((NETunnelProviderProtocol *)manager.protocolConfiguration).providerConfiguration;
    if (!p[@"xray"] || p[@"upstream_lease"]) return false;
    NSDictionary *md = p[@"tribeSessionMetadata"];
    if ([md isKindOfClass:[NSDictionary class]] && md[@"upstream"]) return false;
    return m_rawConfig.value("tribeSessionMetadata").toObject().value("survival_version").toInt() == 1
        || ([md isKindOfClass:[NSDictionary class]] && [md[@"survival_version"] isEqual:@1]);
#else
    return false;
#endif
}

void IosController::beginAwaitTeardown(uint64_t operation)
{
    m_connectAwaitingTeardown = operation;
#if defined(Q_OS_IOS)
    Avpn_recordLifecycle(QStringLiteral("connect_awaits_teardown"), {{QStringLiteral("operation_generation"), qulonglong(operation)}});
    // AVPN (device round air-B 24.11): the start has not left the device - the engine's leg is in its local phase
    // (startAwaitsTeardown in ios_controller.h). The wait is the owner's to bound; the native keeps only the ceiling.
    armConnectDeadline(operation, avpn_ios::nativeTimings().permissionPromptCapMs);
    qInfo().noquote() << QStringLiteral("[ios lifecycle] start parked: the previous session is still tearing down");
    emit startAwaitsTeardown(true);
#endif
    recheckTeardown(operation);
}

// Терминал мог наступить до того, как мы начали ждать, а уведомление — прийти другому экземпляру
// сессии (реконсил во время заявки коннекта не бежит): перепроверяем статус сразу и затем с шагом.
// Ожидание ограничено дедлайном коннекта (armConnectDeadline снимает заявку → operationCurrent=false).
void IosController::recheckTeardown(uint64_t operation)
{
    if (m_connectAwaitingTeardown != operation) return;
    switch (continueConnectAfterTeardown()) {
    case TeardownStep::Waiting:
        QTimer::singleShot(250, this, [this, operation] { recheckTeardown(operation); });
        break;
    case TeardownStep::LiveFound:
        vpnStatusDidChange(m_currentTunnel.connection); // реальный статус — после liveSessionFound
        break;
    default:
        break;
    }
}

IosController::TeardownStep IosController::continueConnectAfterTeardown()
{
    const uint64_t operation = m_connectAwaitingTeardown;
    if (!operation) return TeardownStep::NotAwaiting;
    if (!operationCurrent(operation) || !m_currentTunnel) {
        m_connectAwaitingTeardown = 0; // дедлайн/стоп/смена намерения — обычная обработка наблюдений
        return TeardownStep::NotAwaiting;
    }
    const avpn_ios::SessionPhase phase = sessionPhase(m_currentTunnel.connection.status);
    if (phase == avpn_ios::SessionPhase::TearingDown) return TeardownStep::Waiting; // фасад в Op::Starting
    if (phase != avpn_ios::SessionPhase::Down && replaceSurvival(m_currentTunnel)) {
        if (m_replacingSurvival != operation) {
            m_replacingSurvival = operation;
            restoreSessionMetadata(m_currentTunnel);
            markLocalStopRequested();
            noteAppStopForCurrentSession();
            stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop::AppStop);
        }
        return TeardownStep::Waiting;
    }
    m_connectAwaitingTeardown = 0;
    if (phase == avpn_ios::SessionPhase::Down) {
        // Старая сессия погашена. Её Disconnected поглощаем без disconnectReason: нажатие Connect
        // пользователя новее этого стопа, а intentional=true (стоп из Настроек) снял бы только что
        // выраженное намерение «вкл» и отменил наш старт.
        m_disconnectGate.claimReport();
        m_disconnectGate.clearLive();
        m_localStopRequested = false;
        m_localStopInfo = {};
        noteSessionRuntimeEnded();
#if defined(Q_OS_IOS)
        Avpn_recordLifecycle(QStringLiteral("connect_after_teardown"), {{QStringLiteral("operation_generation"), qulonglong(operation)}});
        // AVPN (device round air-B 24.11): the parked start goes out now - its own deadline from here, and the
        // engine's leg clock runs from here (startAwaitsTeardown(false) = "built").
        armConnectDeadline(operation, avpn_ios::nativeTimings().connectDeadlineMs);
        qInfo().noquote() << QStringLiteral("[ios lifecycle] parked start goes out: the previous session is down");
        emit startAwaitsTeardown(false);
#endif
        if (!configureSelectedTunnel()) {
            m_connectPending = false;
            ++m_connectDeadlineToken;
            emitConnectionStateIfChanged(Vpn::ConnectionState::Error);
        }
        return TeardownStep::StartContinued;
    }
    // За время ожидания профиль снова поднялся (Настройки/Shortcut) — это живая сессия (K3).
    m_connectPending = false;
    ++m_connectDeadlineToken;
    restoreSessionMetadata(m_currentTunnel);
#if defined(Q_OS_IOS)
    reconcileSurvival(m_currentTunnel);
    Avpn_recordLifecycle(QStringLiteral("live_session_found"), {{QStringLiteral("status"), int(m_currentTunnel.connection.status)},
        {QStringLiteral("session_generation"), m_sessionMetadata.value(QStringLiteral("generation"))}});
#endif
    emit liveSessionFound();
    return TeardownStep::LiveFound; // вызывающий пересылает реальный статус
}

void IosController::emitDisconnectReason(const QString &reason, bool intentional)
{
    if (!m_disconnectGate.claimReport()) return; // K2: не более одного раза на переход в Disconnected
    emit disconnectReason(reason, intentional);
#if defined(Q_OS_IOS)
    Avpn_recordLifecycle(QStringLiteral("disconnect_reason"), {{QStringLiteral("reason"), reason},
        {QStringLiteral("intentional"), intentional},
        {QStringLiteral("session_generation"), m_sessionMetadata.value(QStringLiteral("generation"))}});
#endif
}

// AVPN (фикс-волна 2026-09-22, C2/K2): причина перехода в Disconnected. Раньше intentional = последний
// intent "off"/"pause" независимо от того, кто гасил: стоп самого приложения (свитч/реконнект,
// 3 таймаута рукопожатия) и внешний обрыв туннеля, поднятого из Настроек после давнего OFF
// («липкий intent»), снимали намерение в фасаде → «VPN сам выключается». И каждый реконсил
// переэмитил причину. Решение — avpn_ios::decideDisconnect (юнит-тесты IosNativePolicyTests).
void IosController::reportDisconnected()
{
#if defined(Q_OS_IOS)
    const QString sessionGeneration = m_sessionMetadata.value(QStringLiteral("generation")).toString();
    if (!m_disconnectGate.reported()) {
        avpn_ios::DisconnectInputs in;
        in.localStopRequested = m_localStopRequested;
        in.sessionGeneration = sessionGeneration.toStdString();
        in.sessionConfigurationGeneration =
            m_sessionMetadata.value(QStringLiteral("configuration_generation")).toString().toStdString();
        in.appStoppedGeneration = m_disconnectGate.isAppStopped(in.sessionGeneration);
        const QVariantMap intent = Avpn_currentIntent();
        in.intentAction = intent.value(QStringLiteral("action")).toString().toStdString();
        in.intentGeneration = intent.value(QStringLiteral("generation")).toString().toStdString();
        in.haveLiveBaseline = m_disconnectGate.haveLive();
        in.intentGenerationAtLive = m_disconnectGate.intentAtLive();
        in.liveSinceMs = m_disconnectGate.liveSinceMs();
        const QVariantMap stop = Avpn_lastStop();
        in.neStop.present = !stop.isEmpty();
        in.neStop.generation = stop.value(QStringLiteral("generation")).toString().toStdString();
        in.neStop.configurationGeneration = stop.value(QStringLiteral("configuration_generation")).toString().toStdString();
        in.neStop.reason = stop.value(QStringLiteral("reason")).toInt();
        in.neStop.intentional = stop.value(QStringLiteral("intentional")).toBool();
        in.neStop.utcMs = stop.value(QStringLiteral("utc_ms")).toLongLong();
        in.nowMs = QDateTime::currentMSecsSinceEpoch();
        // AVPN D3 (audit 12.12): a stop by iOS itself (reason 17) that no On-Demand rule of ours brings back keeps the
        // intent in the facade (avpn_ios::systemStopKeepsIntent; features.ios_keep_intent_system_stop, default off).
        const bool versioned = survivalSession();
        if (versioned) {
            if (!avpn_ios::survivalStopMatches(in)) in.neStop.present = false;
            else in.neStop.generation = in.sessionGeneration;
        }
        m_waitingForSystem = avpn_ios::waitForOnDemand(in, survivalArmed() && !m_survivalRollback);
        const auto decision = m_waitingForSystem ? avpn_ios::DisconnectDecision{"on_demand_restore", false}
            : avpn_ios::decideDisconnectWithSystemStop(in,
                survivalSwitch(avpn::TuningStore::flag(QStringLiteral("ios_keep_intent_system_stop"), false)), ruleArmed());
        if (versioned && decision.intentional && survivalArmed())
            stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop::Retire);
        if (m_waitingForSystem) requestReconcileStatus();
        if (in.neStop.present) {
            // Разбор журнала 25.09: запись NE о последнем стопе — в лог, даже когда она не отнесена к
            // этой сессии (ночной стоп при холодном старте уходил в unknown_external без причины;
            // reason — NEProviderStopReason: 11 другой VPN, 16 обновление приложения).
            // AVPN (device round air-B 24.11): how long the extension's own stop took (stopTunnel -> its completion)
            // and whether a start was still unanswered when the stop came - with age_s this tells whether a slow
            // Disconnected was spent in our stop or by the system after it (-1: an extension without these fields).
            qInfo().noquote() << QStringLiteral("[ios lifecycle] NE last stop reason=%1 intentional=%2 age_s=%3 stop_ms=%4 start_pending=%5 -> %6")
                                         .arg(in.neStop.reason)
                                         .arg(in.neStop.intentional ? 1 : 0)
                                         .arg((in.nowMs - in.neStop.utcMs) / 1000)
                                         .arg(stop.value(QStringLiteral("stop_ms"), -1).toLongLong())
                                         .arg(stop.value(QStringLiteral("start_pending"), -1).toInt())
                                         .arg(QString::fromStdString(decision.reason));
        }
        emitDisconnectReason(QString::fromStdString(decision.reason), decision.intentional);
    }
#else
    emitDisconnectReason(m_localStopRequested ? QStringLiteral("expected_app_stop") : QStringLiteral("unknown_external"), false);
#endif
    m_localStopRequested = false;
    m_localStopInfo = {};
    m_disconnectGate.clearLive();
    noteSessionRuntimeEnded();
}


void IosController::checkStatus()
{
    if (QThread::currentThread() != thread()) {
        QMetaObject::invokeMethod(this, [this] { checkStatus(); }, Qt::QueuedConnection);
        return;
    }
    tickBackgroundArmHold(); // AVPN (iOS data watch, 141): the hold's bound is judged on this poll's tick

    // AVPN (ревью 2026-07-11): менеджер — только retained-копией (гонка с release на реконнекте),
    // ответ — только для СВОЕЙ сессии (gen): стейл-ответ старой сессии, долетевший после
    // реконнекта, перезаписывал m_rxBytes старым большим кумулятивом → следующая дельта
    // rxBytes - m_rxBytes уходила в quint64-underflow (~2^64) в bytesChanged.
    NETunnelProviderManager *tunnel = retainedCurrentTunnel();
    if (!tunnel) {
        return;
    }

    if (tunnel.connection.status != NEVPNStatusConnected) {
        [tunnel release];
        return;
    }
    retryOnDemandArmIfDue(); // build 147 (§27): a failed arming is tried again on this poll, both transports

    const uint64_t gen = m_statusGeneration.load();
    const auto ticket = m_statusRequests.begin(gen);
    if (!ticket) { [tunnel release]; return; }
    const uint64_t request = *ticket;
    // AVPN (build 142, review N4): when this request left - a fact of its reply is evidence only if the request
    // was sent after the app's last freeze (the facade compares; a reply queued across a suspension is old).
    // AVPN (C5): дедлайн освобождает только СЛОТ заявки (можно начать следующую); поздний ответ
    // этой заявки всё равно применится, если он новее последнего применённого (accept ниже).
    QTimer::singleShot(avpn_ios::nativeTimings().statusDeadlineMs, this, [this, gen, request] {
        if (!m_statusRequests.complete(gen, request)) return;
        qWarning() << "[ios lifecycle] status deadline" << gen << request;
#if defined(Q_OS_IOS)
        Avpn_recordLifecycle(QStringLiteral("status_timeout"), {{QStringLiteral("generation"), qulonglong(gen)}, {QStringLiteral("request_id"), qulonglong(request)}});
#endif
    });

    NSString *actionKey = [NSString stringWithUTF8String:MessageKey::action];
    NSString *actionValue = [NSString stringWithUTF8String:Action::getStatus];
    NSString *tunnelIdKey = [NSString stringWithUTF8String:MessageKey::tunnelId];
    NSString *tunnelIdValue = !m_tunnelId.isEmpty() ? m_tunnelId.toNSString() : @"";

    NSDictionary* message = @{actionKey: actionValue, tunnelIdKey: tunnelIdValue};
    // AVPN (awg-apple tribe.18, second review G1): what the reply measures is at most as old as this request; a reply
    // that is applied only after a suspension keeps this time (never the time it was applied).
    const qint64 requestSentMs = QDateTime::currentMSecsSinceEpoch();
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
    // tunnel: наш retain (retainedCurrentTunnel) отпускается в КОНЦЕ блока — синхронно после
    // sendProviderMessage (ответ-хендлер менеджер не трогает; release в колбэке был бы двойным
    // при callback(nil)-ветках). Сам блок дополнительно держит tunnel как object-capture.
    sendVpnExtensionMessage(tunnel, message, [this, gen, request, requestSentMs](NSDictionary* response){
        if (!response) {
            QMetaObject::invokeMethod(this, [this, gen, request]() {
                m_statusRequests.complete(gen, request);
            }, Qt::QueuedConnection);
            return;
        }

        QVariantMap metadata;
        if ([response[@"session_metadata"] isKindOfClass:[NSDictionary class]]) {
            NSData *data = [NSJSONSerialization dataWithJSONObject:response[@"session_metadata"] options:0 error:nil];
            metadata = QJsonDocument::fromJson(QByteArray((const char *)data.bytes, data.length)).object().toVariantMap();
        }
        const uint64_t txBytes = uint64FromResponse(response, @"tx_bytes");
        const uint64_t rxBytes = uint64FromResponse(response, @"rx_bytes");
        const long long last_handshake_time_sec = int64FromResponse(response, @"last_handshake_time_sec");
        // AVPN (awg-apple tribe.17): absent in an older extension's reply -> -1 (unknown)
        const long long dataStallSec = int64FromResponse(response, @"data_stall_s", -1);
        // AVPN (этап D3): runtime_state xray-пути (starting/running/stopping/stopped/failed) —
        // только для лога; у WG-ответа ключа нет (пусто).
        const QString runtimeState = stringFromResponse(response, @"runtime_state");
        // AVPN (iOS data watch, build 141, stage 2): the tunnel has no engine after a failed in-place
        // switch; the reply then carries the session metadata and nothing to judge.
        const bool engineDown = [response[@"engine_down"] respondsToSelector:@selector(boolValue)] && [response[@"engine_down"] boolValue];
        // AVPN (device round air-I, 25.11): the Xray reply carries the core's own fields inside its "core" object
        // (PacketTunnelProvider+Xray.swift handleXrayStatusMessage -> TunnelRuntimeStatus.payload(core:)); read at the
        // top level they always came out empty / 0. A WireGuard reply has no "core": empty / 0, as before.
        // core_log_tail is NOT taken from it here: the tail is up to 80 info-level core lines (16 KB, they name the
        // hosts the tunnel dials) and the reply comes every second - logging it is a decision of its own.
        NSDictionary *xrayCore = [response[@"core"] isKindOfClass:[NSDictionary class]] ? response[@"core"] : nil;
        // AVPN: причину отказа старта ядра снимаем ЗДЕСЬ — NSDictionary* response живёт только
        // в этом хендлере; во внутреннюю (GUI-поток) лямбду уезжает уже готовая строка.
        const QString startFailure = stringFromResponse(xrayCore, @"last_start_failure");
        // AVPN (девайс-разбор 2026-09-02): имя интерфейса и хвост лога ядра — единственное, по чему
        // «Подключено без трафика» отличается от здорового коннекта (индекс интерфейса не отличает
        // Wi-Fi от нашего же utun).
        const QString ifaceName = stringFromResponse(xrayCore, @"active_interface_name");
        const QString coreLogTail = stringFromResponse(response, @"core_log_tail");
        // AVPN (upstream nodes, contract section 5): absent for every non-upstream session.
        const avpn_ios::UpstreamStatusFields upstreamStatus = upstreamStatusFromObject(response[@"upstream"]);
        // AVPN (diag 2026-09-03): счётчики привязки сокетов ядра — извлекаем ЗДЕСЬ (response
        // живёт только в этом хендлере), в GUI-лямбду уходят готовые числа.
        const long long xrayProtectBound = (long long)[xrayCore[@"protect_bound"] longLongValue];
        const long long xrayProtectUnbound = (long long)[xrayCore[@"protect_unbound"] longLongValue];
        const long long xrayProtectRejected = (long long)[xrayCore[@"protect_rejected"] longLongValue];
        // AVPN seamless roaming (§23.6): счётчики адаптера (path_lost/restored, bumps, rebinds,
        // pauses) — в Qt-лог приложения при изменении, чтобы диагностика видела роуминг даже
        // при выключенном файловом логе NE (ne.log пишется только при isLoggingEnabled).
        QString roamSummary;
        // AVPN (review of 136): soft restarts / resumes of this session (-1 = the reply has no counters).
        long long roamSoftRestarts = -1;
        long long roamResumes = -1;
        if (NSDictionary *roam = [response[@"roam"] isKindOfClass:[NSDictionary class]] ? response[@"roam"] : nil) {
            if ([roam[@"soft_restarts"] respondsToSelector:@selector(longLongValue)])
                roamSoftRestarts = [roam[@"soft_restarts"] longLongValue];
            if ([roam[@"resumes"] respondsToSelector:@selector(longLongValue)])
                roamResumes = [roam[@"resumes"] longLongValue];
            QStringList parts;
            for (NSString *k in [[roam allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
                id v = roam[k];
                if (![k isKindOfClass:[NSString class]] || ![v respondsToSelector:@selector(longLongValue)])
                    continue; // чужой/битый ответ — не наш JSON; молча пропускаем
                parts << QString::fromNSString(k) + QLatin1Char('=') + QString::number([v longLongValue]);
            }
            roamSummary = parts.join(QLatin1Char(' '));
        }

        QMetaObject::invokeMethod(this, [this, gen, request, metadata, txBytes, rxBytes, last_handshake_time_sec, dataStallSec, requestSentMs, runtimeState, engineDown, // AVPN: capture list - status generation/request (C5/H7), session metadata, data stall (tribe.17), xray runtime (D3), roam counters
                                         startFailure, ifaceName, coreLogTail, roamSummary, roamSoftRestarts, roamResumes,
                                         xrayProtectBound, xrayProtectUnbound, xrayProtectRejected, upstreamStatus]() { // AVPN (upstream nodes): + upstreamStatus
            // AVPN: ответ чужого (старого) поколения сессии — выбросить целиком.
            // AVPN (C5/H7): владение заявкой (complete — exactly-once) и применение полезной нагрузки
            // (accept — request новее последнего применённого) разделены: ответ, опоздавший за
            // 3-секундный дедлайн (роуминг, workQueue адаптера), больше не теряет handshake/rx/tx.
            m_statusRequests.complete(gen, request);
            if (m_statusGeneration.load() != gen || !m_statusRequests.accept(gen, request))
                return;
            const bool versioned = survivalSession();
            const auto cfg = metadata.value("configuration_generation").toString();
            if (versioned && !cfg.isEmpty() && cfg != sessionConfigurationGeneration()) return;
            if (versioned && cfg.isEmpty() && survivalCapable()) {
                m_sessionRuntimeEnded = true;
                restoreSessionMetadata(m_currentTunnel);
            }
            const bool capable = survivalCapable();
            if ((!versioned || !cfg.isEmpty()) && metadata.value(QStringLiteral("schema_version")).toInt() == 1 &&
                !metadata.value(QStringLiteral("generation")).toString().isEmpty()) {
                const bool recovering = survivalRecovering();
                m_sessionRuntimeEnded = false; // AVPN (REV-4): runtime-поколение живой сессии
                if (m_sessionMetadata != metadata) {
                    m_sessionMetadata = metadata;
                    emit sessionMetadataChanged(metadata);
                }
                if (recovering != survivalRecovering()) emit survivalRecoveryChanged(!recovering);
                if (!capable && survivalCapable() && m_dataProven && !engineDown)
                    armOnDemandForConfirmedSession();
            }
            clearLocalStopIfNewSession(false); // AVPN (REV-3): runtime-поколение новой NE-сессии
            if (versioned && onDemandIntentOff()) {
                // A fresh runtime can supersede the stop marker of the previous one.
                if (!m_onDemandDisarmsInFlight && !m_localStopRequested)
                    stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop::IntentCleanup);
                return;
            }
            if (upstreamStatus.present) emitUpstreamStatus(upstreamStatus, false); // AVPN (upstream nodes)
            if (versioned && m_sessionMetadata.value("survival_capability").toInt() != AVPN_SURVIVAL_CAPABILITY
                && survivalArmed() && !m_onDemandDisarmsInFlight)
                stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop::Retire);
            if (engineDown && survivalRecovering())
                return;
            if (engineDown) { // AVPN (iOS data watch, build 141, stage 2)
                emit tunnelEngineDown();
                return; // no counters in this reply: nothing below may judge a handshake by it
            }
            if (!roamSummary.isEmpty() && roamSummary != m_lastRoamSummary) {
                m_lastRoamSummary = roamSummary;
                qInfo() << "[roam] NE counters:" << roamSummary;
            }
            // AVPN backend-first (T20): пороги — из m_rawConfig (засеяны VpnConnectionTunnelControl::up
            // ключами awg_handshake_timeout_ms/awg_handshake_max_timeouts), пусто/офлайн → constexpr-фолбэк.
            const int handshakeTimeoutMs =
                    intFromRawConfig(m_rawConfig, "awg_handshake_timeout_ms", kHandshakeTimeoutMs);
            const int handshakeMaxTimeouts =
                    intFromRawConfig(m_rawConfig, "awg_handshake_max_timeouts", kHandshakeMaxTimeouts);
            // AVPN backend-first (Task 5): rx-порог подтверждения рукопожатия — тоже из m_rawConfig
            // (awg_handshake_rx_threshold_bytes, засеян VpnConnectionTunnelControl::up).
            // intFromRawConfig не гарантирует положительность — порог <= 0 бессмыслен, откатываемся на фолбэк.
            const int handshakeRxThresholdRaw =
                    intFromRawConfig(m_rawConfig, "awg_handshake_rx_threshold_bytes", (int)kHandshakeRxThreshold);
            const uint64_t handshakeRxThreshold =
                    handshakeRxThresholdRaw > 0 ? (uint64_t)handshakeRxThresholdRaw : kHandshakeRxThreshold;
            if (isWireGuardBasedProto(m_proto) && m_handshakeAwaiting) {
                const bool hasHandshakeData = (last_handshake_time_sec >= 0);
                // AVPN: tx НЕ доказывает рукопожатие — init-ретраи можно бесконечно слать в чёрную дыру
                // без ответа (на сотовой rx=0, а tx рос → срабатывал старый txBytes-клауз → ЛОЖНЫЙ Connected,
                // «зелёный орб, трафика нет»). Реальный handshake подтверждают ТОЛЬКО: last_handshake_time_sec>0
                // (авторитетно, wireguard-go ставит время завершённого рукопожатия) или приход данных назад (rx).
                const bool hasFreshHandshake = hasHandshakeData &&
                        ((last_handshake_time_sec > 0) ||
                         (rxBytes >= handshakeRxThreshold));

                if (hasFreshHandshake) {
                    // AVPN (floor 19.11): the stage NE Connected -> handshake seen, for the journal (before invalidate)
                    const qint64 awaitedMs = m_handshakeTimer.isValid() ? m_handshakeTimer.elapsed() : -1;
                    m_handshakeConfirmed = true;
                    m_handshakeAwaiting = false;
                    m_handshakeTimer.invalidate();
                    emit handshakeConfirmed(awaitedMs);
                    m_handshakeTimeouts = 0;
                    qDebug() << "IosController::checkStatus : handshake confirmed";
                    emitConnectionStateIfChanged(Vpn::ConnectionState::Connected);
                    armOnDemandForConfirmedSession();
                } else if (m_handshakeTimer.isValid() &&
                           m_handshakeTimer.elapsed() > handshakeTimeoutMs) {
                    m_handshakeTimer.restart();
                    ++m_handshakeTimeouts;
                    // Path engine (design 2026-11-17): a start of the app is judged by the attempt owner's own
                    // deadline (AmneziaWG 4.5 s, long before this budget); no fact of this timeout is told.
                    // AVPN: нода не отвечает (rx=0). Не висим в Reconnecting вечно — после N таймаутов
                    // честно отдаём Error и гасим туннель (типично: IP:порт ноды режется оператором).
                    if (m_handshakeTimeouts >= handshakeMaxTimeouts && !m_connectPending) {
                        // AVPN (волна-3, 2026-09-28): сессию НЕ нашего старта (адоптированная после
                        // холодного старта, поднятая из Настроек/On-Demand, мягкий рестарт NE) не гасим:
                        // Error при m_op==None фасад считал внешним обрывом (intent_off why=external_loss),
                        // и VPN выключался через 36 с после открытия приложения. Как апстрим — только
                        // Reconnecting; мёртвую сессию лечит лестница NE/HealthLoop. Таймауты копим
                        // дальше, чтобы не спамить лог.
                        // AVPN (owner test 06.11): кроме сессии, которая не завершила НИ ОДНОГО
                        // рукопожатия при ответившем NE (last_handshake_time_sec == 0, rx ниже порога):
                        // это не ложный таймаут — туннель не работал никогда, а весь трафик телефона и
                        // API шёл в него. Только сессия, показанная Connected правилом холодного старта
                        // (адопт, не наш старт этого процесса — тот ведёт лестница фасада). Гасим как
                        // свой стоп приложения (expected_app_stop), без Error.
                        // Review of 136: not a session a soft restart/resume revived (it worked before)
                        // and not while the device has no network (On-Demand raised it offline).
                        avpn_ios::DeadAdoptedSession dead;
                        dead.shownConnectedBeforeHandshake = m_shownConnectedBeforeHandshake;
                        dead.connectPending = m_connectPending;
                        dead.statsAnswered = hasHandshakeData;
                        dead.lastHandshakeSec = (long long)last_handshake_time_sec;
                        dead.rxBytes = (unsigned long long)rxBytes;
                        dead.rxThreshold = (unsigned long long)handshakeRxThreshold;
                        dead.softRestarts = roamSoftRestarts;
                        dead.resumes = roamResumes;
                        dead.uplinkUp = m_uplinkProbe ? m_uplinkProbe() : false;
                        // AVPN 5.1.109 (device check IOS-UP35): every input of the decision and the first
                        // unmet condition, logged when it changes (the budget is re-checked each timeout).
                        const QString deadCheck = QString::fromStdString(avpn_ios::describeDeadAdoptedSession(dead));
                        if (deadCheck != m_lastAdoptedDeadCheck) {
                            m_lastAdoptedDeadCheck = deadCheck;
                            qWarning().noquote() << "IosController::checkStatus :" << deadCheck;
                        }
                        // Path engine (review of 18.11, leftovers): the native neither stops a session nor ends a
                        // start by its own handshake budget any more. Our start is a leg of the attempt owner (its
                        // start deadline judges it); an adopted session is a leg judged by its one data check - the
                        // owner stops either through its own stop protocol. The native only reports.
                        m_handshakeTimer.restart();
                        emitConnectionStateIfChanged(Vpn::ConnectionState::Reconnecting);
                    } else if (m_handshakeTimeouts >= handshakeMaxTimeouts) {
                        // the start is the attempt owner's to judge (no Error, no stop from here)
                        m_handshakeTimer.restart();
                        emitConnectionStateIfChanged(Vpn::ConnectionState::Reconnecting);
                    } else {
                        qDebug() << "IosController::checkStatus : handshake timed out, keeping tunnel alive"
                                 << m_handshakeTimeouts << "/" << handshakeMaxTimeouts;
                        emitConnectionStateIfChanged(Vpn::ConnectionState::Reconnecting);
                    }
                }
            }

            // AVPN: счётчик «поехал назад» (рестарт NE-сессии/гонка) — пересев без эмиссии дельты,
            // иначе беззнаковое вычитание даёт «дельту» ~2^64 (второй рубеж — guard в accumulateByteDelta).
            if (rxBytes >= m_rxBytes && txBytes >= m_txBytes)
                emit bytesChanged(rxBytes - m_rxBytes, txBytes - m_txBytes);
            // AVPN: отдаём возраст хендшейка наружу (unix sec; <=0 → 0 «неизвестно») — serviceEngine
            // HealthLoop использует его для DEAD-детекта на iOS (раньше latestHandshakeEpoch был 0).
            // AVPN (этап D3): для xray-путей рукопожатия нет по определению — сигнал не эмитим
            // (0 = «неизвестно» по контракту stats, шум не нужен); живость xray HealthLoop меряет
            // по rx/tx + пробам. runtime_state != running — в лог (failed = NE сам гасит туннель).
            if (isXrayBasedProto(m_proto)) {
                // AVPN (девайс-разбор 2026-09-02): причина отказа ядра доезжает НЕЗАВИСИМО от
                // runtime_state. Прежний гейт «только когда state != running» хоронил её ровно в
                // том случае, ради которого и заводился: ядро отрапортовало running, а дозвоны
                // отменялись — «вечное подключение» без единой строки в диагностике.
                if (!startFailure.isEmpty() && startFailure != m_lastXrayStartFailure) {
                    m_lastXrayStartFailure = startFailure;
                    qWarning() << "IosController::checkStatus : xray start failure" << startFailure
                               << "runtime_state" << runtimeState;
                    emit xrayStartFailed(startFailure);
                }
                if (!runtimeState.isEmpty() && runtimeState != QLatin1String("running")) {
                    qWarning() << "IosController::checkStatus : xray runtime_state" << runtimeState;
                }
                // Хвост лога ядра — в лог приложения (он же уезжает в диагностику).
                if (!coreLogTail.isEmpty() && coreLogTail != m_lastXrayCoreLogTail) {
                    m_lastXrayCoreLogTail = coreLogTail;
                    qWarning() << "IosController::checkStatus : xray core log (iface" << ifaceName
                               << "):" << coreLogTail;
                }
                // AVPN (diag 2026-09-03): здоровье data-plane xray в лог приложения — привязка
                // сокетов ядра (bound/unbound/rejected) и кумулятивный rx/tx туннеля. По этим
                // числам «Подключено без трафика» перестаёт быть безымянным: rejected>0 =
                // дозвоны отменяются fail-closed; rx==0 при tx>0 = уходит, но не возвращается.
                {
                    const QString diag = QStringLiteral("bound=%1 unbound=%2 rejected=%3 rx=%4 tx=%5 iface=%6")
                        .arg(xrayProtectBound).arg(xrayProtectUnbound).arg(xrayProtectRejected)
                        .arg((long long)rxBytes).arg((long long)txBytes).arg(ifaceName);
                    if (diag != m_lastXrayDataPlaneDiag) {
                        m_lastXrayDataPlaneDiag = diag;
                        qWarning() << "IosController::checkStatus : xray data-plane" << diag;
                    }
                }
            } else {
                emit handshakeChanged(last_handshake_time_sec > 0 ? (qint64) last_handshake_time_sec : 0);
                emit dataStallChanged(dataStallSec >= 0 ? (qint64) dataStallSec : -1, requestSentMs); // AVPN (tribe.18)
            }
            m_rxBytes = rxBytes;
            m_txBytes = txBytes;
        }, Qt::QueuedConnection);
        // AVPN (iOS data watch, build 141, contract C2): only when the facade asked for a snapshot
        // (requestStatusSnapshot; never with the flag off) the extension's `watch` object (absent in a 139
        // extension) goes to the facade with the session metadata of THIS reply. Queued after the lambda
        // above, so it runs only for the reply that lambda applied (lastAppliedIs) - never for a stale one.
        if (m_watchSnapshotWanted.load()) {
            QVariantMap watchSnapshot{{QStringLiteral("session"), metadata}};
            if ([response[@"watch"] isKindOfClass:[NSDictionary class]]
                && [NSJSONSerialization isValidJSONObject:response[@"watch"]]) {
                NSData *watchData = [NSJSONSerialization dataWithJSONObject:response[@"watch"] options:0 error:nil];
                if (watchData)
                    watchSnapshot.insert(QStringLiteral("watch"),
                                         QJsonDocument::fromJson(QByteArray((const char *)watchData.bytes, watchData.length))
                                             .object().toVariantMap());
            }
            QMetaObject::invokeMethod(this, [this, gen, request, watchSnapshot]() {
                if (m_statusGeneration.load() != gen || !m_statusRequests.lastAppliedIs(gen, request))
                    return;
                m_watchSnapshotWanted.store(false); // one request - one snapshot
                emit tunnelWatchSnapshot(watchSnapshot);
            }, Qt::QueuedConnection);
        }
    });
    [tunnel release]; // парный к retainedCurrentTunnel() в checkStatus
    });
}

// AVPN (upstream nodes, contract client-envelope-contract.md): the engine lane's entry points.
bool IosController::setUpstreamStart(const avpn_ios::UpstreamStartEnvelope &start)
{
    std::string why;
    if (!avpn_ios::upstreamStartEnvelopeValid(start, why)) {
        qWarning() << "IosController::setUpstreamStart : refused, field" << QString::fromStdString(why);
        clearUpstreamStart();
        return false;
    }
    avpn_ios::UpstreamStartEnvelope armed = start;
    // Kept as an absolute point of the sleep-proof clock until startXray writes the envelope.
    if (armed.hasLease) armed.lease.expiresInMs = upstreamClockMs() + start.lease.expiresInMs;
    std::lock_guard<std::mutex> lock(m_upstreamStartLock);
    m_upstreamStartArmed = armed;
    return true;
}

void IosController::clearUpstreamStart()
{
    std::lock_guard<std::mutex> lock(m_upstreamStartLock);
    m_upstreamStartArmed.reset();
}

void IosController::emitUpstreamStatus(const avpn_ios::UpstreamStatusFields &fields, bool always)
{
    const avpn_ios::UpstreamStatusFields next = avpn_ios::normalizeUpstreamStatus(fields);
    if (!always && !avpn_ios::upstreamStatusChanged(m_lastUpstreamStatus, next)) return;
    if (next.state != m_lastUpstreamStatus.state || next.code != m_lastUpstreamStatus.code)
        qInfo() << "IosController : upstream lease" << QString::fromStdString(next.state)
                << QString::fromStdString(next.code) << "seq" << next.seq;
    m_lastUpstreamStatus = next;
    emit upstreamLeaseEvent(upstreamStatusMap(next));
}

bool IosController::sendUpstreamLeaseSet(const avpn_ios::UpstreamLeaseEnvelope &lease)
{
    std::string why;
    if (!avpn_ios::upstreamLeaseEnvelopeValid(lease, why)) {
        qWarning() << "IosController::sendUpstreamLeaseSet : refused, field" << QString::fromStdString(why);
        return false;
    }
    const long long deadline = upstreamClockMs() + lease.expiresInMs;
    if (QThread::currentThread() != thread()) {
        QMetaObject::invokeMethod(this, [this, lease, deadline] {
            avpn_ios::UpstreamLeaseEnvelope rest = lease;
            rest.expiresInMs = std::max(0LL, deadline - upstreamClockMs());
            sendUpstreamLeaseSet(rest);
        }, Qt::QueuedConnection);
        return true;
    }
    NETunnelProviderManager *tunnel = retainedCurrentTunnel();
    if (!tunnel) return false;
    if (tunnel.connection.status != NEVPNStatusConnected && tunnel.connection.status != NEVPNStatusReasserting) {
        [tunnel release];
        return false;
    }
    NSString *actionKey = [NSString stringWithUTF8String:MessageKey::action];
    NSDictionary *message = @{actionKey: @"upstream_lease_set",
                              @"upstream_lease": upstreamLeaseDictionary(lease, deadline - upstreamClockMs())};
    const uint64_t gen = m_statusGeneration.load();
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        // tunnel: our retain is released at the end of the block (checkStatus pattern).
        sendVpnExtensionMessage(tunnel, message, [this, gen](NSDictionary *response) {
            const avpn_ios::UpstreamStatusFields fields = upstreamStatusFromObject(response[@"upstream"]);
            QMetaObject::invokeMethod(this, [this, gen, fields] {
                if (m_statusGeneration.load() != gen) return; // another session meanwhile
                if (!fields.present) {
                    qWarning() << "IosController::sendUpstreamLeaseSet : no reply from the extension";
                    return;
                }
                emitUpstreamStatus(fields, true);
            }, Qt::QueuedConnection);
        });
        [tunnel release];
    });
    return true;
}

// AVPN (BUG-4 auto-heal): ребайнд сокета живого NE-туннеля. Тот же канал, что checkStatus
// (retained-менеджер + provider message). Подтверждение heal'а — сам data-plane (HealthLoop),
// а факт выполнения (K4) — ответ NE: {"rebind":"performed"} | {"rebind":"denied","reason":...}.
// Раньше fire-and-forget: отказ NE по бюджету/«адаптер не запущен» GUI считал успешным
// ребайндом → failover откладывался на лишние DEAD-циклы.
bool IosController::rebindTunnel()
{
    if (QThread::currentThread() != thread()) {
        // Сигнал и дедлайн живут на Qt-потоке контроллера; вызывающий с чужого потока получает
        // «отправляется» (true), итог — rebindFinished.
        QMetaObject::invokeMethod(this, [this] { if (!rebindTunnel()) emit rebindFinished(false); }, Qt::QueuedConnection);
        return true;
    }
    NETunnelProviderManager *tunnel = retainedCurrentTunnel();
    if (!tunnel)
        return false;
    if (tunnel.connection.status != NEVPNStatusConnected) {
        [tunnel release];
        return false;
    }
    NSString *actionKey = [NSString stringWithUTF8String:MessageKey::action];
    NSString *actionValue = [NSString stringWithUTF8String:Action::rebind];
    NSString *tunnelIdKey = [NSString stringWithUTF8String:MessageKey::tunnelId];
    NSString *tunnelIdValue = !m_tunnelId.isEmpty() ? m_tunnelId.toNSString() : @"";
    NSDictionary *message = @{actionKey : actionValue, tunnelIdKey : tunnelIdValue};
    // exactly-once: ответ NE / nil-колбэк / дедлайн 3 с соревнуются за один флаг.
    const auto finished = std::make_shared<std::atomic_bool>(false);
    // AVPN (ревью REV-5): сигнал без идентификатора заявки — итог перекрытого вызова (поздний false
    // дедлайна/медленного ответа) не должен закрыть ожидание более нового rebind в ServiceEngine.
    const uint64_t seq = ++m_rebindSeq;
    QTimer::singleShot(avpn_ios::nativeTimings().rebindReplyDeadlineMs, this, [this, finished, seq] {
        if (finished->exchange(true)) return;
        qWarning() << "IosController::rebindTunnel : no extension reply in time";
        if (seq != m_rebindSeq) return; // перекрыт более новым rebindTunnel()
        emit rebindFinished(false);
    });
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        // tunnel: наш retain отпускается в конце блока (паттерн checkStatus) — ответ-хендлер
        // менеджер не трогает. Разбор ответа — здесь (NSDictionary живёт только в хендлере).
        sendVpnExtensionMessage(tunnel, message, [this, finished, seq](NSDictionary *response) {
            id rebind = response[@"rebind"];
            id legacyOk = response[@"ok"];
            id reason = response[@"reason"];
            const bool hasRebind = [rebind isKindOfClass:[NSString class]];
            const bool hasLegacyOk = [legacyOk respondsToSelector:@selector(boolValue)];
            const bool performed = avpn_ios::rebindPerformed(
                response != nil, hasRebind, hasRebind ? std::string([(NSString *)rebind UTF8String] ?: "") : std::string(),
                hasLegacyOk, hasLegacyOk && [legacyOk boolValue]);
            const QString detail = hasRebind ? QString::fromNSString((NSString *)rebind)
                                   + ([reason isKindOfClass:[NSString class]] ? QLatin1Char('/') + QString::fromNSString((NSString *)reason) : QString())
                                 : response ? QStringLiteral("legacy") : QStringLiteral("no-reply");
            QMetaObject::invokeMethod(this, [this, finished, performed, detail, seq] {
                if (finished->exchange(true)) return;
                qInfo() << "IosController::rebindTunnel : extension replied" << detail << "performed" << performed;
                if (seq != m_rebindSeq) return; // перекрыт более новым rebindTunnel()
                emit rebindFinished(performed);
            }, Qt::QueuedConnection);
        });
        [tunnel release];
    });
    return true;
}

void IosController::vpnStatusDidChange(void *pNotification)
{
    NETunnelProviderSession *session = (NETunnelProviderSession *)pNotification;
    if (QThread::currentThread() != thread()) {
        [session retain];
        QMetaObject::invokeMethod(this, [this, session] { vpnStatusDidChange(session); [session release]; }, Qt::QueuedConnection);
        return;
    }

    if (!session) {
        return;
    }
    // AVPN (ревью REV-2): Connect ждёт терминал гасящегося профиля — его Disconnecting/Disconnected
    // фасаду не пересылаем (он в своём Op::Starting), по Disconnected продолжаем старт.
    if (m_connectAwaitingTeardown) {
        const TeardownStep step = continueConnectAfterTeardown();
        if (step == TeardownStep::Waiting || step == TeardownStep::StartContinued) return;
    }
    if (!m_currentTunnel || (NETunnelProviderSession *)m_currentTunnel.connection != session) {
        requestReconcileStatus();
        return;
    }

    // The start reply can precede OFF while its native Connected arrives after disarm.
    if (survivalSession() && (session.status == NEVPNStatusConnected || session.status == NEVPNStatusConnecting
                              || session.status == NEVPNStatusReasserting) && onDemandIntentOff()) {
        clearLocalStopIfNewSession(session.status == NEVPNStatusConnecting);
        if (!m_onDemandDisarmsInFlight && !m_localStopRequested)
            stopTunnelHonoringOnDemand(avpn_ios::OnDemandStop::IntentCleanup);
        return;
    }
    if (session.status == NEVPNStatusDisconnected && survivalSession() && m_ruleIO != RuleIO::Ready) {
        if (m_ruleIO == RuleIO::Unknown) requestReconcileStatus();
        return; // loadAll after read-back delivers the current status and reason together
    }
    qDebug() << "IosController::vpnStatusDidChange" << iosStatusToState(session.status) << session;
        if (session.status == NEVPNStatusConnected || session.status == NEVPNStatusInvalid)
            m_waitingForSystem = false;

        if (session.status != NEVPNStatusDisconnected && session.status != NEVPNStatusInvalid) {
            // AVPN (K2): сессия наблюдается не в Disconnected — следующий Disconnected будет новым
            // переходом (одна причина на переход). Живая фаза фиксирует базовую линию intent:
            // намерение "off", записанное ДО неё, для обрыва этой сессии «липкое» и не считается.
            m_disconnectGate.noteNotDisconnected();
#if defined(Q_OS_IOS)
            if (session.status != NEVPNStatusDisconnecting)
                m_disconnectGate.noteLive(Avpn_currentIntentGeneration().toStdString(), QDateTime::currentMSecsSinceEpoch());
#endif
            if (session.status != NEVPNStatusDisconnecting)
                clearLocalStopIfNewSession(session.status == NEVPNStatusConnecting);
        }
        if (session.status == NEVPNStatusDisconnected) {
            const bool firstReport = !m_disconnectGate.reported();
            reportDisconnected();
            if (!firstReport) {
                // повторное наблюдение того же Disconnected (реконсил) — причина уже сообщена
            } else if (@available(iOS 16.0, *)) {
                [session fetchLastDisconnectErrorWithCompletionHandler:^(NSError * _Nullable error) {
                    if (error != nil) {
                        qDebug() << "Disconnect error" << error.domain << error.code << error.localizedDescription;

                        if ([error.domain isEqualToString:NEVPNConnectionErrorDomain]) {
                            switch (error.code) {
                                case NEVPNConnectionErrorOverslept:
                                    qDebug() << "Disconnect error info" << "The VPN connection was terminated because the system slept for an extended period of time.";
                                    break;
                                case NEVPNConnectionErrorNoNetworkAvailable:
                                    qDebug() << "Disconnect error info" << "The VPN connection could not be established because the system is not connected to a network.";
                                    break;
                                case NEVPNConnectionErrorUnrecoverableNetworkChange:
                                    qDebug() << "Disconnect error info" << "The VPN connection was terminated because the network conditions changed in such a way that the VPN connection could not be maintained.";
                                    break;
                                case NEVPNConnectionErrorConfigurationFailed:
                                    qDebug() << "Disconnect error info" << "The VPN connection could not be established because the configuration is invalid. ";
                                    break;
                                case NEVPNConnectionErrorServerAddressResolutionFailed:
                                    qDebug() << "Disconnect error info" << "The address of the VPN server could not be determined.";
                                    break;
                                case NEVPNConnectionErrorServerNotResponding:
                                    qDebug() << "Disconnect error info" << "Network communication with the VPN server has failed.";
                                    break;
                                case NEVPNConnectionErrorServerDead:
                                    qDebug() << "Disconnect error info" << "The VPN server is no longer functioning.";
                                    break;
                                case NEVPNConnectionErrorAuthenticationFailed:
                                    qDebug() << "Disconnect error info" << "The user credentials were rejected by the VPN server.";
                                    break;
                                case NEVPNConnectionErrorClientCertificateInvalid:
                                    qDebug() << "Disconnect error info" << "The client certificate is invalid.";
                                    break;
                                case NEVPNConnectionErrorClientCertificateNotYetValid:
                                    qDebug() << "Disconnect error info" << "The client certificate will not be valid until some future point in time.";
                                    break;
                                case NEVPNConnectionErrorClientCertificateExpired:
                                    qDebug() << "Disconnect error info" << "The validity period of the client certificate has passed.";
                                    break;
                                case NEVPNConnectionErrorPluginFailed:
                                    qDebug() << "Disconnect error info" << "The VPN plugin died unexpectedly.";
                                    break;
                                case NEVPNConnectionErrorConfigurationNotFound:
                                    qDebug() << "Disconnect error info" << "The VPN configuration could not be found.";
                                    break;
                                case NEVPNConnectionErrorPluginDisabled:
                                    qDebug() << "Disconnect error info" << "The VPN plugin could not be found or needed to be updated.";
                                    break;
                                case NEVPNConnectionErrorNegotiationFailed:
                                    qDebug() << "Disconnect error info" << "The VPN protocol negotiation failed.";
                                    break;
                                case NEVPNConnectionErrorServerDisconnected:
                                    qDebug() << "Disconnect error info" << "The VPN server terminated the connection.";
                                    break;
                                case NEVPNConnectionErrorServerCertificateInvalid:
                                    qDebug() << "Disconnect error info" << "The server certificate is invalid.";
                                    break;
                                case NEVPNConnectionErrorServerCertificateNotYetValid:
                                    qDebug() << "Disconnect error info" << "The server certificate will not be valid until some future point in time.";
                                    break;
                                case NEVPNConnectionErrorServerCertificateExpired:
                                    qDebug() << "Disconnect error info" << "The validity period of the server certificate has passed.";
                                    break;
                                default:
                                    qDebug() << "Disconnect error info" << "Unknown code.";
                                    break;
                            }
                        }

                        NSError *underlyingError = error.userInfo[@"NSUnderlyingError"];
                        if (underlyingError != nil) {
                            qDebug() << "Disconnect underlying error" << underlyingError.domain << underlyingError.code << underlyingError.localizedDescription;

                            if ([underlyingError.domain isEqualToString:@"NEAgentErrorDomain"]) {
                                switch (underlyingError.code) {
                                    case 1:
                                        qDebug() << "Disconnect underlying error" << "General. Use sysdiagnose.";
                                        break;
                                    case 2:
                                        qDebug() << "Disconnect underlying error" << "Plug-in unavailable. Use sysdiagnose.";
                                        break;
                                    default:
                                        qDebug() << "Disconnect underlying error" << "Unknown code. Use sysdiagnose.";
                                        break;
                                }
                            }
                        }
                    }
                }];
            } else {
                qDebug() << "Disconnect error is unavailable on iOS < 16.0";
            }
        }

        Vpn::ConnectionState nextState = iosStatusToState(session.status);
        if (session.status == NEVPNStatusConnected && isWireGuardBasedProto(m_proto)) {
            if (!m_handshakeConfirmed) {
                // AVPN (холодный старт, разбор журнала 25.09): давно живую сессию, пережившую выгрузку
                // приложения, показываем Connected сразу; рукопожатие проверяется ниже, как раньше.
                NSDate *connectedAt = session.connectedDate;
                const long long connectedForMs =
                        connectedAt ? (long long)(-[connectedAt timeIntervalSinceNow] * 1000.0) : -1;
                // AVPN (волна-4, IOS-L1): повторное наблюдение той же живой сессии (второе
                // уведомление до ответа на status, реконсил) откатывало Connected → Connecting, а тап
                // по «Connecting…» гасил VPN. «Ранее живым» считаем только наш/наблюдаемый подъём.
                const bool previouslyLive = m_lastEmittedState == Vpn::ConnectionState::Connecting ||
                        m_lastEmittedState == Vpn::ConnectionState::Reconnecting;
                nextState = avpn_ios::showEstablishedAsConnected(m_connectPending, previouslyLive, connectedForMs)
                        ? Vpn::ConnectionState::Connected
                        : Vpn::ConnectionState::Connecting;
                if (nextState == Vpn::ConnectionState::Connected)
                    m_shownConnectedBeforeHandshake = true; // AVPN (owner test 06.11): adopted session
                if (!m_handshakeAwaiting) {
                    m_handshakeAwaiting = true;
                    m_handshakeTimer.restart();
                    m_handshakeTimeouts = 0; // AVPN: handshake budget starts per awaited session
                }
            }
        } else if (session.status != NEVPNStatusConnected) {
            m_handshakeAwaiting = false;
            m_handshakeConfirmed = false;
            // build 147 (§27): the Xray proof ends where the handshake proof ends
            resetOnDemandProof(session.status == NEVPNStatusDisconnected || session.status == NEVPNStatusInvalid);
            m_shownConnectedBeforeHandshake = false; // AVPN (owner test 06.11): the adopted-session flag ends with the session
            m_lastAdoptedDeadCheck.clear(); // AVPN 5.1.109 (review R4): the next session journals its §25 inputs again
            m_handshakeTimer.invalidate();
            m_handshakeTimeouts = 0; // AVPN: handshake budget resets with the session
            m_statusRequests.invalidate(); // AVPN (C5/H7): replaces upstream m_statusRequestInFlight = false
        }
        emitConnectionStateIfChanged(nextState);
}

void IosController::vpnConfigurationDidChange(void *)
{
    // Configuration notifications include our save/load. One coalesced, generation-checked load.
    QMetaObject::invokeMethod(this, [this] { requestReconcileStatus(); }, Qt::QueuedConnection);
}

bool IosController::setupOpenVPN()
{
    QJsonObject ovpn = m_rawConfig[ProtocolUtils::key_proto_config_data(amnezia::Proto::OpenVpn)].toObject();
    QString ovpnConfig = ovpn[configKey::config].toString();

    QJsonObject openVPNConfig {};
    openVPNConfig.insert(configKey::config, ovpnConfig);

    if (ovpn.contains(configKey::mtu)) {
        openVPNConfig.insert(configKey::mtu, ovpn[configKey::mtu]);
    } else {
        openVPNConfig.insert(configKey::mtu, protocols::openvpn::defaultMtu);
    }

    openVPNConfig.insert(configKey::splitTunnelType, m_rawConfig[configKey::splitTunnelType]);

    QJsonArray splitTunnelSites = m_rawConfig[configKey::splitTunnelSites].toArray();

    for(int index = 0; index < splitTunnelSites.count(); index++) {
        splitTunnelSites[index] = splitTunnelSites[index].toString().remove(" ");
    }

    openVPNConfig.insert(configKey::splitTunnelSites, splitTunnelSites);

    QJsonDocument openVPNConfigDoc(openVPNConfig);
    QString openVPNConfigStr(openVPNConfigDoc.toJson(QJsonDocument::Compact));

    return startOpenVPN(openVPNConfigStr);
}

// AVPN разделение РФ в расширении (§28): список «мимо туннеля» — файлом в общий контейнер.
// Запись атомарная; защита файла снята, потому что iOS может поднять расширение до первой
// разблокировки телефона (On-Demand после перезагрузки), а список не секретный.
static bool writeDirectSplitList(const QJsonArray &sites)
{
    NSURL *dir = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:@"group.hk.wellwon.tribe"];
    if (!dir) {
        qWarning() << "avpn: direct split list not written — no app group container";
        return false;
    }
    QByteArray text;
    text.reserve(sites.count() * 20);
    for (const QJsonValue &site : sites) {
        text.append(site.toString().toUtf8());
        text.append('\n');
    }
    NSData *data = [NSData dataWithBytes:text.constData() length:text.size()];
    NSURL *url = [dir URLByAppendingPathComponent:[NSString stringWithUTF8String:avpn_ios::kDirectSplitFileName]];
    NSDataWritingOptions options = NSDataWritingAtomic;
#if defined(Q_OS_IOS)
    options |= NSDataWritingFileProtectionNone;
#endif
    NSError *error = nil;
    if (![data writeToURL:url options:options error:&error]) {
        qWarning() << "avpn: direct split list not written:" << QString::fromNSString(error.localizedDescription);
        return false;
    }
    return true;
}

// AVPN (review of PR #27, F1): the applied result of a start that asked for the userspace split - the extension writes
// what it applied (XrayDirectSplit.recordApplied); the app removes the previous start's file before the start, and writes
// "routes" itself when it fell back to system routes (the list not written). The engine's live «sites go direct» fact
// reads it (DirectSplitList.h directSplitAppliedFrom).
static void setDirectSplitApplied(const char *text)
{
    NSURL *dir = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:@"group.hk.wellwon.tribe"];
    if (!dir)
        return;
    NSURL *url = [dir URLByAppendingPathComponent:@"direct-split-applied.txt"];
    if (!text) {
        [[NSFileManager defaultManager] removeItemAtURL:url error:nil];
        return;
    }
    NSData *data = [NSData dataWithBytes:text length:strlen(text)];
    [data writeToURL:url options:NSDataWritingAtomic error:nil];
}

// AVPN (iOS data watch, build 141, contract C1): the policy plan for the extension - same container and
// mechanism as the direct split list above, but protected until the first unlock (the stage 2 plan carries
// node keys, the same secrets the VPN profile already holds). Body built by
// serviceEngine/TunnelWatchPlan.h; only the app writes the file.
static bool writeTunnelWatchPlan(const QByteArray &json)
{
    NSURL *dir = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:@"group.hk.wellwon.tribe"];
    if (!dir) {
        qWarning() << "avpn: watch plan not written — no app group container";
        return false;
    }
    NSData *data = [NSData dataWithBytes:json.constData() length:json.size()];
    NSURL *url = [dir URLByAppendingPathComponent:@"TribeWatchPlan.json"];
    NSDataWritingOptions options = NSDataWritingAtomic;
#if defined(Q_OS_IOS)
    options |= NSDataWritingFileProtectionCompleteUntilFirstUserAuthentication;
#endif
    // Third review, T4: the file has a second writer - the extension takes the spare nodes' keys out
    // when nothing may be done with them (TribeWatchPlan.swift::TribeWatchPlanFile). Both hold this lock
    // for their write, so the extension's "still the plan I judged?" and its write are one step for us.
    // The extension holds it for one small write; we wait for it, but never longer than a quarter of a
    // second and never give up the write: the kill switch must reach the file.
    const int lockFd = open([dir URLByAppendingPathComponent:@"TribeWatchPlan.lock"].fileSystemRepresentation,
                            O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    bool locked = false;
    for (int i = 0; lockFd >= 0 && !locked && i < 25; ++i) {
        locked = flock(lockFd, LOCK_EX | LOCK_NB) == 0;
        if (!locked)
            usleep(10 * 1000);
    }
    NSError *error = nil;
    const BOOL written = [data writeToURL:url options:options error:&error];
    // Stage 2: the plan may hold node keys. It never goes into a device backup (an atomic write makes
    // a new file every time, so the mark is set after every write).
    if (written)
        [url setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil];
    if (lockFd >= 0) {
        if (locked)
            flock(lockFd, LOCK_UN);
        close(lockFd);
    }
    if (!written) {
        qWarning() << "avpn: watch plan not written:" << QString::fromNSString(error.localizedDescription);
        return false;
    }
    return true;
}

bool IosController::writeTunnelWatchPlanFile(const QByteArray &json)
{
#if defined(Q_OS_IOS)
    return !json.isEmpty() && writeTunnelWatchPlan(json);
#else
    Q_UNUSED(json);
    return false;
#endif
}

// AVPN (iOS data watch, build 141): one consistent snapshot after a return to the foreground - a reply to a
// request sent before the freeze is not applied any more; the fresh request goes the usual status path.
void IosController::requestStatusSnapshot()
{
    if (QThread::currentThread() != thread()) {
        QMetaObject::invokeMethod(this, [this] { requestStatusSnapshot(); }, Qt::QueuedConnection);
        return;
    }
    m_watchSnapshotWanted.store(true);
    m_statusRequests.invalidate();
    checkStatus();
}

// AVPN (iOS data watch, build 141; design §5.5 step 1): see IosBackgroundArm.h.
void IosController::noteAppBackground(bool bgArmFlag, int maxHoldMs)
{
#if defined(Q_OS_IOS)
    if (!bgArmFlag)
        return; // build 139 behaviour: nothing held, nothing journaled
    NETunnelProviderManager *tunnel = m_currentTunnel;
    const NEVPNStatus st = tunnel ? tunnel.connection.status : NEVPNStatusInvalid;
    const bool sessionUp = st == NEVPNStatusConnecting || st == NEVPNStatusConnected || st == NEVPNStatusReasserting;
    const bool wireGuard = isWireGuardBasedProto(m_proto);
    // Build 147 (§27): an own Xray session that may be armed waits for its proof the same way. Capability
    // is read from the profile (the key was written at connect with the switch on, never for a provider).
    const avpn_ios::OnDemandSessionFacts facts = onDemandFacts();
    const bool armCapable = wireGuard || (facts.proto == avpn_ios::OnDemandProto::Xray && facts.keepTunnel && !facts.upstream);
    const bool proofAwaiting = wireGuard ? m_handshakeAwaiting : !avpn_ios::onDemandEarned(facts);
    emit onDemandBackgroundEvent(QString::fromStdString(avpn_ios::describeOnDemandState(
        ruleArmed(), sessionUp, wireGuard, m_onDemandChangePending, proofAwaiting)));
    if (m_bgArmHeld)
        return; // still holding from the previous transition
    avpn_ios::BgArmInputs in;
    in.flagOn = bgArmFlag;
    in.haveTunnel = tunnel != nil;
    in.sessionUp = sessionUp;
    in.armCapable = armCapable;
    in.armed = ruleArmed();
    in.changePending = m_onDemandChangePending;
    in.proofAwaiting = proofAwaiting;
    in.localStopRequested = m_localStopRequested;
    const avpn_ios::BgArmDecision d = avpn_ios::decideBackgroundArm(in);
    if (d.start != avpn_ios::BgArmStart::Hold) {
        emit onDemandBackgroundEvent(QStringLiteral("on_demand_bg_arm result=not_needed why=%1").arg(QLatin1String(d.why)));
        return;
    }
    const uint64_t token = ++m_bgArmToken;
    const bool held = AvpnBackgroundGuard_acquire(avpn_ios::BgReason::OnDemandArm, [this, token] {
        // iOS ended the background time (the task is already ended): the hold is over for this reason.
        if (token != m_bgArmToken || !m_bgArmHeld)
            return;
        m_bgArmHeld = false;
        ++m_bgArmToken;
        emit onDemandBackgroundEvent(QStringLiteral("on_demand_bg_arm result=timeout why=expired held_ms=%1")
                                         .arg(QDateTime::currentMSecsSinceEpoch() - m_bgArmSinceMs));
    });
    if (!held) {
        emit onDemandBackgroundEvent(QStringLiteral("on_demand_bg_arm result=timeout why=denied"));
        return;
    }
    m_bgArmHeld = true;
    m_bgArmSinceMs = QDateTime::currentMSecsSinceEpoch();
    m_bgArmMaxMs = maxHoldMs;
    emit onDemandBackgroundEvent(QStringLiteral("on_demand_bg_arm hold max_ms=%1").arg(maxHoldMs));
#else
    Q_UNUSED(bgArmFlag);
    Q_UNUSED(maxHoldMs);
#endif
}

// Whether the app is on the screen, asked from the system itself (main thread: the status poll runs there).
bool IosController::appIsActive() const
{
#if defined(Q_OS_IOS) && !MACOS_NE // UIKit comes with ios_controller_wrapper.h; the harness and the macOS extension have none
    return [UIApplication sharedApplication].applicationState == UIApplicationStateActive;
#else
    return m_appActiveProbe ? m_appActiveProbe() : false;
#endif
}

void IosController::tickBackgroundArmHold()
{
    if (!m_bgArmHeld)
        return;
    NETunnelProviderManager *tunnel = m_currentTunnel;
    const NEVPNStatus st = tunnel ? tunnel.connection.status : NEVPNStatusInvalid;
    avpn_ios::BgArmTickInputs in;
    in.nowMs = QDateTime::currentMSecsSinceEpoch();
    in.heldSinceMs = m_bgArmSinceMs;
    in.maxHoldMs = m_bgArmMaxMs;
    in.armed = ruleArmed() && !m_onDemandChangePending;
    in.sessionUp = st == NEVPNStatusConnecting || st == NEVPNStatusConnected || st == NEVPNStatusReasserting;
    in.localStopRequested = m_localStopRequested;
    in.proofAwaiting = isWireGuardBasedProto(m_proto) ? m_handshakeAwaiting
                                                       : !avpn_ios::onDemandEarned(onDemandFacts());
    in.changePending = m_onDemandChangePending;
    in.appActive = appIsActive();
    const avpn_ios::BgArmTick t = avpn_ios::decideBackgroundArmTick(in);
    if (t == avpn_ios::BgArmTick::Keep)
        return;
    const char *why = "";
    if (t == avpn_ios::BgArmTick::ReleaseNotNeeded)
        why = in.appActive ? "foreground" : !in.sessionUp ? "session_down" : in.localStopRequested ? "stopping" : "arm_decided";
    endBackgroundArmHold(avpn_ios::bgArmTickResult(t), why);
}

void IosController::endBackgroundArmHold(const char *result, const char *why)
{
    if (!m_bgArmHeld)
        return;
    m_bgArmHeld = false;
    ++m_bgArmToken;
#if defined(Q_OS_IOS)
    AvpnBackgroundGuard_release(avpn_ios::BgReason::OnDemandArm);
#endif
    const QString whyPart = (why && *why) ? QStringLiteral(" why=%1").arg(QLatin1String(why)) : QString();
    emit onDemandBackgroundEvent(QStringLiteral("on_demand_bg_arm result=%1%2 held_ms=%3")
                                     .arg(QLatin1String(result), whyPart)
                                     .arg(QDateTime::currentMSecsSinceEpoch() - m_bgArmSinceMs));
}

static void insertNonEmptyAwgParams(QJsonObject &wgConfig, const QJsonObject &config)
{
    const QStringList awgProtocolKeys = configKey::awgProtocolKeys();

    for (const QString &key : awgProtocolKeys) {
        const QJsonValue value = config.value(key);
        if (value.isString() && !value.toString().isEmpty()) {
            wgConfig.insert(key, value);
        }
    }
}

bool IosController::setupWireGuard()
{
    QJsonObject config = m_rawConfig[ProtocolUtils::key_proto_config_data(amnezia::Proto::WireGuard)].toObject();

    QJsonObject wgConfig {};
    wgConfig.insert(configKey::dns1, m_rawConfig[configKey::dns1]);
    wgConfig.insert(configKey::dns2, m_rawConfig[configKey::dns2]);

    if (config.contains(configKey::mtu)) {
        wgConfig.insert(configKey::mtu, config[configKey::mtu]);
    } else {
        wgConfig.insert(configKey::mtu, protocols::wireguard::defaultMtu);
    }

    wgConfig.insert(configKey::hostName, config[configKey::hostName]);
    wgConfig.insert(configKey::port, config[configKey::port]);
    wgConfig.insert(configKey::clientIp, config[configKey::clientIp]);
    wgConfig.insert(configKey::clientPrivKey, config[configKey::clientPrivKey]);
    wgConfig.insert(configKey::serverPubKey, config[configKey::serverPubKey]);
    wgConfig.insert(configKey::pskKey, config[configKey::pskKey]);
    wgConfig.insert(configKey::splitTunnelType, m_rawConfig[configKey::splitTunnelType]);

    QJsonArray splitTunnelSites = m_rawConfig[configKey::splitTunnelSites].toArray();

    for(int index = 0; index < splitTunnelSites.count(); index++) {
        splitTunnelSites[index] = splitTunnelSites[index].toString().remove(" ");
    }

    wgConfig.insert(configKey::splitTunnelSites, splitTunnelSites);

    if (m_rawConfig.contains(QStringLiteral("dnsFwdWarmup")))
        wgConfig.insert(QStringLiteral("dnsFwdWarmup"), m_rawConfig.value(QStringLiteral("dnsFwdWarmup")));

    if (config.contains(configKey::allowedIps) && config[configKey::allowedIps].isArray()) {
        wgConfig.insert(configKey::allowedIps, config[configKey::allowedIps]);
    } else {
        QJsonArray allowed_ips { "0.0.0.0/0", "::/0" };
        wgConfig.insert(configKey::allowedIps, allowed_ips);
    }

    if (config.contains(configKey::persistentKeepAlive)) {
        wgConfig.insert(configKey::persistentKeepAlive, config[configKey::persistentKeepAlive]);
    }

    insertNonEmptyAwgParams(wgConfig, config);

    QJsonDocument wgConfigDoc(wgConfig);
    QString wgConfigDocStr(wgConfigDoc.toJson(QJsonDocument::Compact));

    return startWireGuard(wgConfigDocStr);
}

bool IosController::setupXray()
{
    QJsonObject config = m_rawConfig[ProtocolUtils::key_proto_config_data(amnezia::Proto::Xray)].toObject();
    QString xrayConfigStr = config.value(configKey::config).toString();

    QJsonObject finalConfig;
    finalConfig.insert(configKey::dns1, m_rawConfig[configKey::dns1].toString());
    finalConfig.insert(configKey::dns2, m_rawConfig[configKey::dns2].toString());
    finalConfig.insert(configKey::splitTunnelType, m_rawConfig[configKey::splitTunnelType]);

    QJsonArray splitTunnelSites = m_rawConfig[configKey::splitTunnelSites].toArray();

    for (int index = 0; index < splitTunnelSites.count(); index++) {
        splitTunnelSites[index] = splitTunnelSites[index].toString().remove(" ");
    }

    // AVPN (floor 19.11, §28 on the Xray path): with features.ios_userspace_split the RU list goes to the extension
    // as the App Group file and becomes a routing rule of the core (XrayDirectSplit.swift) - no system routes, no
    // list in the VPN profile. ~10,800 excluded routes cost own Xray ~1.2 s of every start against a provider profile.
    // The file not written - the routes path, as upstream.
    const bool userspaceSplit = avpn_ios::useUserspaceSplit(
        m_rawConfig.value(QStringLiteral("directSplit")).toString() == QLatin1String("1"),
        m_rawConfig[configKey::splitTunnelType].toInt(), splitTunnelSites.count());
    const bool avpnAskedDirect = m_rawConfig.value(QStringLiteral("directSplit")).toString() == QLatin1String("1"); // AVPN (PR #27 F1)
    if (avpnAskedDirect)
        setDirectSplitApplied(nullptr); // AVPN: the extension reports this start's result
    if (userspaceSplit && writeDirectSplitList(splitTunnelSites)) {
        finalConfig.insert(configKey::splitTunnelType, 0);
        finalConfig.insert(configKey::splitTunnelSites, QJsonArray());
        finalConfig.insert(QStringLiteral("directSplitFile"), QString::fromLatin1(avpn_ios::kDirectSplitFileName));
    } else {
        finalConfig.insert(configKey::splitTunnelSites, splitTunnelSites);
        if (avpnAskedDirect)
            setDirectSplitApplied("routes\n"); // AVPN: the list goes as system routes (applied by iOS)
    }
    finalConfig.insert(configKey::config, xrayConfigStr);
    // AVPN backend-first (Task 6): tun2socks connect/read-write timeouts + network-change reconnect
    // debounce, server-tunable via TuningStore (numbers.xray_connect_timeout_ms/xray_rw_timeout_ms/
    // network_change_debounce_ms). Fallbacks byte-for-byte match the pre-Task-6 NE literals
    // (setupAndRunTun2socks: 5000/60000; scheduleNetworkChangeHandling: 1000) — absent/offline ⇒
    // identical behavior. Decoded as optional Int? on the Swift side (XrayConfig).
    // Clamped: an operator typo (0/negative) in the backend config must not reach the NE — 0
    // connect-timeout would go into the tun2socks YAML as-is, 0/negative debounce would cause a
    // reconnect storm on a flapping network.
    finalConfig.insert(configKey::xrayConnectTimeoutMs,
                       qBound(100, int(avpn::TuningStore::numberOr(QStringLiteral("xray_connect_timeout_ms"), 5000)), 300000));
    finalConfig.insert(configKey::xrayRwTimeoutMs,
                       qBound(1000, int(avpn::TuningStore::numberOr(QStringLiteral("xray_rw_timeout_ms"), 60000)), 600000));
    finalConfig.insert(configKey::networkChangeDebounceMs,
                       qBound(200, int(avpn::TuningStore::numberOr(QStringLiteral("network_change_debounce_ms"), 1000)), 30000));
    // AVPN seamless roaming: рестарт ядра только при смене аплинка; 1 = старое поведение.
    finalConfig.insert(configKey::xrayRestartOnPathLoss,
                       avpn::TuningStore::flag(QStringLiteral("xray_restart_on_path_loss"), false) ? 1 : 0);
    // AVPN IPv6-волна: xray-туннель забирает `::/0` (без v6-источника) — иначе на dual-stack сети
    // AAAA-трафик уходит мимо VPN с настоящим адресом. Kill-switch с дефолтом TRUE.
    finalConfig.insert(configKey::xrayIpv6Capture,
                       avpn::TuningStore::flag(QStringLiteral("xray_ipv6_capture"), true) ? 1 : 0);
    // AVPN (upstream nodes, contract section 3): Go memory limit + hev sizes, only the numbers the
    // server publishes (none = the key is left out, the extension behaves as before).
    if (const QJsonObject xrayTunables = avpn_ios::xrayTunablesForEnvelope(); !xrayTunables.isEmpty())
        finalConfig.insert(QStringLiteral("xray_tunables"), xrayTunables);

    QJsonDocument finalConfigDoc(finalConfig);
    QString finalConfigStr(finalConfigDoc.toJson(QJsonDocument::Compact));

    return startXray(finalConfigStr);
}

bool IosController::setupSSXray()
{
    QJsonObject config = m_rawConfig[ProtocolUtils::key_proto_config_data(amnezia::Proto::SSXray)].toObject();
    QString ssXrayConfigStr = config.value(configKey::config).toString();

    QJsonObject finalConfig;
    finalConfig.insert(configKey::dns1, m_rawConfig[configKey::dns1]);
    finalConfig.insert(configKey::dns2, m_rawConfig[configKey::dns2]);
    finalConfig.insert(configKey::config, ssXrayConfigStr);
    // AVPN backend-first (Task 6): same tun2socks/network-change knobs as setupXray() above — SSXray
    // shares the same NE "xray" provider-configuration blob and XrayConfig Decodable on the Swift side.
    // Clamped for the same reason as setupXray(): operator typo (0/negative) must not reach the NE.
    finalConfig.insert(configKey::xrayConnectTimeoutMs,
                       qBound(100, int(avpn::TuningStore::numberOr(QStringLiteral("xray_connect_timeout_ms"), 5000)), 300000));
    finalConfig.insert(configKey::xrayRwTimeoutMs,
                       qBound(1000, int(avpn::TuningStore::numberOr(QStringLiteral("xray_rw_timeout_ms"), 60000)), 600000));
    finalConfig.insert(configKey::networkChangeDebounceMs,
                       qBound(200, int(avpn::TuningStore::numberOr(QStringLiteral("network_change_debounce_ms"), 1000)), 30000));
    // AVPN seamless roaming: рестарт ядра только при смене аплинка; 1 = старое поведение.
    finalConfig.insert(configKey::xrayRestartOnPathLoss,
                       avpn::TuningStore::flag(QStringLiteral("xray_restart_on_path_loss"), false) ? 1 : 0);
    // AVPN IPv6-волна: xray-туннель забирает `::/0` (без v6-источника) — иначе на dual-stack сети
    // AAAA-трафик уходит мимо VPN с настоящим адресом. Kill-switch с дефолтом TRUE.
    finalConfig.insert(configKey::xrayIpv6Capture,
                       avpn::TuningStore::flag(QStringLiteral("xray_ipv6_capture"), true) ? 1 : 0);
    // AVPN (upstream nodes, contract section 3): Go memory limit + hev sizes, only the numbers the
    // server publishes (none = the key is left out, the extension behaves as before).
    if (const QJsonObject xrayTunables = avpn_ios::xrayTunablesForEnvelope(); !xrayTunables.isEmpty())
        finalConfig.insert(QStringLiteral("xray_tunables"), xrayTunables);

    QJsonDocument finalConfigDoc(finalConfig);
    QString finalConfigStr(finalConfigDoc.toJson(QJsonDocument::Compact));

    return startXray(finalConfigStr);
}

bool IosController::setupAwg()
{
    QJsonObject config = m_rawConfig[ProtocolUtils::key_proto_config_data(amnezia::Proto::Awg)].toObject();

    QJsonObject wgConfig {};
    wgConfig.insert(configKey::dns1, m_rawConfig[configKey::dns1]);
    wgConfig.insert(configKey::dns2, m_rawConfig[configKey::dns2]);

    if (config.contains(configKey::mtu)) {
        wgConfig.insert(configKey::mtu, config[configKey::mtu]);
    } else {
        wgConfig.insert(configKey::mtu, protocols::awg::defaultMtu);
    }

    wgConfig.insert(configKey::hostName, config[configKey::hostName]);
    wgConfig.insert(configKey::port, config[configKey::port]);
    wgConfig.insert(configKey::clientIp, config[configKey::clientIp]);
    wgConfig.insert(configKey::clientPrivKey, config[configKey::clientPrivKey]);
    wgConfig.insert(configKey::serverPubKey, config[configKey::serverPubKey]);
    wgConfig.insert(configKey::pskKey, config[configKey::pskKey]);
    wgConfig.insert(configKey::splitTunnelType, m_rawConfig[configKey::splitTunnelType]);

    QJsonArray splitTunnelSites = m_rawConfig[configKey::splitTunnelSites].toArray();

    for(int index = 0; index < splitTunnelSites.count(); index++) {
        splitTunnelSites[index] = splitTunnelSites[index].toString().remove(" ");
    }

    // AVPN разделение РФ в расширении (§28): список не кладём ни в профиль VPN, ни в маршруты.
    // Файл не записался — остаётся путь апстрима (маршруты), туннель от этого не зависит.
    const bool userspaceSplit = avpn_ios::useUserspaceSplit(
        m_rawConfig.value(QStringLiteral("directSplit")).toString() == QLatin1String("1"),
        m_rawConfig[configKey::splitTunnelType].toInt(), splitTunnelSites.count());
    const bool avpnAskedDirect = m_rawConfig.value(QStringLiteral("directSplit")).toString() == QLatin1String("1"); // AVPN (PR #27 F1)
    if (avpnAskedDirect)
        setDirectSplitApplied(nullptr); // AVPN: the extension reports this start's result
    if (userspaceSplit && writeDirectSplitList(splitTunnelSites)) {
        wgConfig.insert(configKey::splitTunnelType, 0);
        wgConfig.insert(configKey::splitTunnelSites, QJsonArray());
        wgConfig.insert(QStringLiteral("directSplitFile"), QString::fromLatin1(avpn_ios::kDirectSplitFileName));
    } else {
        wgConfig.insert(configKey::splitTunnelSites, splitTunnelSites);
        if (avpnAskedDirect)
            setDirectSplitApplied("routes\n"); // AVPN: the list goes as system routes (applied by iOS)
    }

    // AVPN split-DNS форвардер: корневые ключи cfg (VpnConnectionTunnelControl::up) → JSON для NE
    // (WGConfig.swift; значения — СТРОКИ). Отсутствуют = форвардер выключен.
    if (m_rawConfig.contains(QLatin1String("dnsFwdOn"))) {
        wgConfig.insert(QLatin1String("dnsFwdOn"), m_rawConfig[QLatin1String("dnsFwdOn")]);
        wgConfig.insert(QLatin1String("dnsFwdSuffixes"), m_rawConfig[QLatin1String("dnsFwdSuffixes")]);
        wgConfig.insert(QLatin1String("dnsFwdServer"), m_rawConfig[QLatin1String("dnsFwdServer")]);
    }

    // AVPN seamless roaming (awg-apple tribe.4): политика адаптера на потерю пути — корневые
    // ключи cfg (VpnConnectionTunnelControl::up) -> WGConfig.swift. Отсутствуют = дефолт seamless.
    for (const QLatin1String &key : { configKey::roamKeepBackend, configKey::roamPauseAfterS,
                                      configKey::roamStallProbeS, configKey::roamStallRebindS }) {
        if (m_rawConfig.contains(key)) {
            wgConfig.insert(key, m_rawConfig[key]);
        }
    }

    if (m_rawConfig.contains(QStringLiteral("dnsFwdWarmup")))
        wgConfig.insert(QStringLiteral("dnsFwdWarmup"), m_rawConfig.value(QStringLiteral("dnsFwdWarmup")));

    if (config.contains(configKey::allowedIps) && config[configKey::allowedIps].isArray()) {
        wgConfig.insert(configKey::allowedIps, config[configKey::allowedIps]);
    } else {
        QJsonArray allowed_ips { "0.0.0.0/0", "::/0" };
        wgConfig.insert(configKey::allowedIps, allowed_ips);
    }

    if (config.contains(configKey::persistentKeepAlive)) {
        wgConfig.insert(configKey::persistentKeepAlive, config[configKey::persistentKeepAlive]);
    }

    insertNonEmptyAwgParams(wgConfig, config);

    QJsonDocument wgConfigDoc(wgConfig);
    QString wgConfigDocStr(wgConfigDoc.toJson(QJsonDocument::Compact));

    return startWireGuard(wgConfigDocStr);
}

bool IosController::startOpenVPN(const QString &config)
{
    qDebug() << "IosController::startOpenVPN";

    NETunnelProviderProtocol *tunnelProtocol = [[NETunnelProviderProtocol alloc] init];
    tunnelProtocol.providerBundleIdentifier = [NSString stringWithUTF8String:VPN_NE_BUNDLEID];
    QByteArray configUtf8 = config.toUtf8();
    NSData *ovpnConfigData = [NSData dataWithBytes:configUtf8.constData() length:configUtf8.size()];
    tunnelProtocol.providerConfiguration = @{@"ovpn": ovpnConfigData};
    tunnelProtocol.serverAddress = m_serverAddress;
    if (@available(iOS 14.0, macOS 11.0, *)) {
        int splitTunnelType = 0;
        QJsonParseError parseError;
        QJsonDocument doc = QJsonDocument::fromJson(config.toUtf8(), &parseError);
        if (parseError.error == QJsonParseError::NoError && doc.isObject()) {
            QJsonObject obj = doc.object();
            splitTunnelType = obj.value(configKey::splitTunnelType).toInt(0);
        }
#if defined(MACOS_NE)
        // On macOS NE use route-based full tunnel. includeAllNetworks enables
        // policy-based drop-all mode and causes enforceRoutes to be ignored.
        tunnelProtocol.includeAllNetworks = NO;
        if (splitTunnelType == 0) {
            tunnelProtocol.enforceRoutes = YES;
            if (@available(iOS 14.2, macOS 11.0, *)) {
                tunnelProtocol.excludeLocalNetworks = YES;
            }
        }
#else
        tunnelProtocol.includeAllNetworks = (splitTunnelType == 0);
        if (@available(iOS 14.2, macOS 11.0, *)) {
            // Keep existing iOS behavior.
            if (splitTunnelType == 0) {
                tunnelProtocol.excludeLocalNetworks = NO;
            }
        }
#endif
    }

    NSMutableDictionary *provider = [NSMutableDictionary dictionaryWithDictionary:tunnelProtocol.providerConfiguration ?: @{}];
    provider[@"tribeSessionMetadata"] = providerMetadata();
    provider[@"tribeManagerId"] = ((NETunnelProviderProtocol *)m_currentTunnel.protocolConfiguration).providerConfiguration[@"tribeManagerId"] ?: [[NSUUID UUID] UUIDString];
    tunnelProtocol.providerConfiguration = provider;
    m_currentTunnel.protocolConfiguration = tunnelProtocol;
    [tunnelProtocol release]; // protocolConfiguration retains/copies; this file is MRC
    restoreSessionMetadata(m_currentTunnel);

    NETunnelProviderProtocol *appliedProtocol = (NETunnelProviderProtocol *)m_currentTunnel.protocolConfiguration;
    NSData *ovpnPayload = appliedProtocol.providerConfiguration[@"ovpn"];
    NSString *payloadPreview = @"";
    if (ovpnPayload != nil) {
        NSString *decodedPayload = [[NSString alloc] initWithData:ovpnPayload encoding:NSUTF8StringEncoding];
        if (decodedPayload != nil) {
            payloadPreview = [decodedPayload substringToIndex:MIN((NSUInteger)512, decodedPayload.length)];
        }
    }

    qDebug().noquote() << "IosController::startOpenVPN protocolConfiguration"
                       << "bundleId=" << QString::fromNSString(appliedProtocol.providerBundleIdentifier ?: @"")
                       << "serverAddress=" << QString::fromNSString(appliedProtocol.serverAddress ?: @"")
                       << "providerKeys=" << QString::fromNSString([[appliedProtocol.providerConfiguration.allKeys description] copy])
                       << "ovpnBytes=" << (ovpnPayload != nil ? ovpnPayload.length : 0);
    qDebug().noquote() << "IosController::startOpenVPN protocolConfiguration payloadPreview="
                       << QString::fromNSString(payloadPreview);

    startTunnel();
    return true; // AVPN(N3): не было return — UB; результат сейчас игнорируется, но поток обязан вернуть значение
}

bool IosController::startWireGuard(const QString &config)
{
    qDebug() << "IosController::startWireGuard";

    NETunnelProviderProtocol *tunnelProtocol = [[NETunnelProviderProtocol alloc] init];
    tunnelProtocol.providerBundleIdentifier = [NSString stringWithUTF8String:VPN_NE_BUNDLEID];
    QByteArray configUtf8 = config.toUtf8();
    NSData *wgConfigData = [NSData dataWithBytes:configUtf8.constData() length:configUtf8.size()];
    tunnelProtocol.providerConfiguration = @{@"wireguard": wgConfigData};
    tunnelProtocol.serverAddress = m_serverAddress;

    NSMutableDictionary *provider = [NSMutableDictionary dictionaryWithDictionary:tunnelProtocol.providerConfiguration ?: @{}];
    provider[@"tribeSessionMetadata"] = providerMetadata();
    provider[@"tribeManagerId"] = ((NETunnelProviderProtocol *)m_currentTunnel.protocolConfiguration).providerConfiguration[@"tribeManagerId"] ?: [[NSUUID UUID] UUIDString];
    tunnelProtocol.providerConfiguration = provider;
    m_currentTunnel.protocolConfiguration = tunnelProtocol;
    [tunnelProtocol release]; // protocolConfiguration retains/copies; this file is MRC
    restoreSessionMetadata(m_currentTunnel);

    startTunnel();
    return true; // AVPN(N3): не было return — UB; результат сейчас игнорируется, но поток обязан вернуть значение
}

bool IosController::startXray(const QString &config)
{
    qDebug() << "IosController::startXray";

    NETunnelProviderProtocol *tunnelProtocol = [[NETunnelProviderProtocol alloc] init];
    tunnelProtocol.providerBundleIdentifier = [NSString stringWithUTF8String:VPN_NE_BUNDLEID];
    QByteArray configUtf8 = config.toUtf8();
    NSData *xrayConfigData = [NSData dataWithBytes:configUtf8.constData() length:configUtf8.size()];
    tunnelProtocol.providerConfiguration = @{@"xray": xrayConfigData};
    tunnelProtocol.serverAddress = m_serverAddress;

    NSMutableDictionary *provider = [NSMutableDictionary dictionaryWithDictionary:tunnelProtocol.providerConfiguration ?: @{}];
    provider[@"tribeSessionMetadata"] = providerMetadata();
    provider[@"tribeManagerId"] = ((NETunnelProviderProtocol *)m_currentTunnel.protocolConfiguration).providerConfiguration[@"tribeManagerId"] ?: [[NSUUID UUID] UUIDString];
    // AVPN (upstream nodes, contract section 1): the granted lease; absent = provisional start.
    // setUpstreamStart stored the lease's expiry as a point of the sleep-proof clock: expires_in_ms
    // counts from now, the time spent since (save, permission prompt) is not given to the lease.
    if (m_upstreamStart && m_upstreamStart->hasLease)
        provider[@"upstream_lease"] = upstreamLeaseDictionary(m_upstreamStart->lease,
                                                              m_upstreamStart->lease.expiresInMs - upstreamClockMs());
    tunnelProtocol.providerConfiguration = provider;
    m_currentTunnel.protocolConfiguration = tunnelProtocol;
    [tunnelProtocol release]; // protocolConfiguration retains/copies; this file is MRC
    restoreSessionMetadata(m_currentTunnel);

    startTunnel();
    return true; // AVPN(N3): не было return — UB; результат сейчас игнорируется, но поток обязан вернуть значение
}

void IosController::startTunnel()
{
    const uint64_t operation = m_operationGeneration;
    NETunnelProviderManager *tunnel = m_currentTunnel;
    if (!tunnel || !operationCurrent(operation)) return;
    [tunnel setEnabled:YES];
#if defined(Q_OS_IOS)
    // On-Demand: новая сессия (возможно, другая нода) правило ещё не заслужила — взведём после
    // подтверждённого рукопожатия. Сохранение здесь и так идёт, отдельного вызова не добавляем.
    tunnel.onDemandEnabled = NO;
    if (survivalSession()) tunnel.onDemandRules = nil;
    m_onDemandArmed = false;
#endif
    [tunnel saveToPreferencesWithCompletionHandler:^(NSError *saveError) {
        [tunnel retain]; [saveError retain];
        QMetaObject::invokeMethod(this, [this, tunnel, saveError, operation] {
            if (operation == m_operationGeneration && m_connectPending && !operationCurrent(operation)) {
                // AVPN (ревью CL-C REV-3): пока был открыт диалог «Разрешить VPN», намерение сменилось
                // (Shortcut off/pause). Старт не выполняем, но и не ждём 120-секундный потолок с Error
                // в конце: заявку снимаем сразу, флаг диалога гасим, отдаём реальный статус (как в
                // ветке NotCurrent у старта).
                m_creatingProfile = false;
                setPermissionPromptPending(false);
                m_connectPending = false;
                ++m_connectDeadlineToken;
#if defined(Q_OS_IOS)
                Avpn_recordLifecycle(QStringLiteral("start_intent_superseded"), {{QStringLiteral("stage"), QStringLiteral("save")}});
#endif
                if (tunnel == m_currentTunnel) vpnStatusDidChange(tunnel.connection);
            } else if (operationCurrent(operation)) {
                // AVPN (C4): save нового профиля завершён (диалог «Разрешить VPN» закрыт) — обычный
                // дедлайн коннекта взводится ОТ этого момента, а не от нажатия Connect.
                const bool wasCreating = m_creatingProfile;
                m_creatingProfile = false;
                setPermissionPromptPending(false);
                if (saveError) {
                    m_connectPending = false;
                    ++m_connectDeadlineToken;
                    emitConnectionStateIfChanged(Vpn::ConnectionState::Error);
                } else {
                    if (wasCreating) armConnectDeadline(operation, avpn_ios::nativeTimings().connectDeadlineMs);
                    [tunnel loadFromPreferencesWithCompletionHandler:^(NSError *loadError) {
                        [tunnel retain]; [loadError retain];
                        QMetaObject::invokeMethod(this, [this, tunnel, loadError, operation] {
                            if (operationCurrent(operation)) {
                                m_connectPending = false;
                                ++m_connectDeadlineToken;
                                if (loadError) {
                                    emitConnectionStateIfChanged(Vpn::ConnectionState::Error);
                                } else if (tunnel.connection.status == NEVPNStatusDisconnected || tunnel.connection.status == NEVPNStatusInvalid) {
                                    NSError *startError = nil;
                                    BOOL started = NO;
#if defined(Q_OS_IOS)
                                    const AvpnIntentPerform performed = Avpn_performIfCurrent(m_operationIntentGeneration, [&] {
                                        started = [tunnel.connection startVPNTunnelWithOptions:@{@"tribeStartSource": @"app"} andReturnError:&startError];
                                    });
                                    if (performed == AvpnIntentPerform::NotCurrent) {
                                        // Намерение сменилось до старта (Shortcut/NE): это не ошибка коннекта.
                                        // Отдаём реальный наблюдаемый статус (туннель опущен — проверено выше).
                                        Avpn_recordLifecycle(QStringLiteral("start_intent_superseded"));
                                        vpnStatusDidChange(tunnel.connection);
                                    } else
#else
                                    started = [tunnel.connection startVPNTunnelWithOptions:nil andReturnError:&startError];
#endif
                                    if (!started || startError) {
                                        emitConnectionStateIfChanged(Vpn::ConnectionState::Error);
                                    } else {
                                        // Впереди новый переход; следующий Disconnected — новая причина (K2).
                                        m_disconnectGate.noteStartIssued();
                                        // AVPN (ревью REV-3): новая сессия — флаг стопа прошлой ей не принадлежит.
                                        m_localStopRequested = false;
                                        m_localStopInfo = {};
#if defined(Q_OS_IOS)
                                        if (performed == AvpnIntentPerform::Superseded) {
                                            // За время start записали новое намерение. Выключение/пауза
                                            // побеждают наш старт; повторный resume — нет.
                                            const QString action = Avpn_currentIntent().value(QStringLiteral("action")).toString();
                                            Avpn_recordLifecycle(QStringLiteral("start_intent_raced"), {{QStringLiteral("action"), action}});
                                            if (action == QLatin1String("off") || action == QLatin1String("pause"))
                                                [(NETunnelProviderSession *)tunnel.connection stopTunnel];
                                        }
#endif
                                        // AVPN (C9): НЕ перечитываем connection.status синхронно — сразу после
                                        // startVPNTunnelWithOptions он ещё Disconnected (обновляется асинхронно),
                                        // и движок получал ложный терминал для Op::Starting. Реальный статус
                                        // придёт NEVPNStatusDidChangeNotification (Connecting → Connected).
                                    }
                                } else if (sessionPhase(tunnel.connection.status) == avpn_ios::SessionPhase::TearingDown
                                           || replaceSurvival(tunnel)) {
                                    // AVPN (ревью REV-2): профиль гасится — не живой; ждём его Disconnected
                                    // и стартуем (заявка и дедлайн коннекта возвращаются).
                                    m_connectPending = true;
                                    armConnectDeadline(operation, avpn_ios::nativeTimings().connectDeadlineMs);
                                    beginAwaitTeardown(operation);
                                } else {
                                    // A Settings/Intent start won the race: observe it, do not start over it.
                                    // AVPN (K3): это тот же случай «Connect застал живой профиль».
                                    restoreSessionMetadata(tunnel);
                                    emit liveSessionFound();
                                    vpnStatusDidChange(tunnel.connection);
                                }
                            }
                            [tunnel release]; [loadError release];
                        }, Qt::QueuedConnection);
                    }];
                }
            }
            [tunnel release]; [saveError release];
        }, Qt::QueuedConnection);
    }];
}

bool IosController::isOurManager(NETunnelProviderManager* manager) {
    NETunnelProviderProtocol* tunnelProto = (NETunnelProviderProtocol*)manager.protocolConfiguration;

    if (![tunnelProto isKindOfClass:[NETunnelProviderProtocol class]]) {
        qDebug() << "Ignoring manager because the proto is invalid";
        return false;
    }

    if (!tunnelProto.providerBundleIdentifier) {
        qDebug() << "Ignoring manager because the bundle identifier is null";
        return false;
    }

    if (![tunnelProto.providerBundleIdentifier isEqualToString:[NSString stringWithUTF8String:VPN_NE_BUNDLEID]]) {
        qDebug() << "Ignoring manager because the bundle identifier doesn't match";
        return false;
    }

    qDebug() << "Found the manager with the correct bundle identifier:" << QString::fromNSString(tunnelProto.providerBundleIdentifier);

    return true;
}

void IosController::sendVpnExtensionMessage(NETunnelProviderManager *tunnel, NSDictionary* message,
                                            std::function<void(NSDictionary*)> callback)
{
    // AVPN (ревью 2026-07-11): менеджер приходит retained-копией от вызывающего (checkStatus) —
    // ivar m_currentTunnel с фоновой очереди НЕ читаем (гонка с release на главном треде).
    if (!tunnel) {
        qDebug() << "Cannot set an extension callback without a tunnel manager";
        if (callback) {
            callback(nil);
        }
        return;
    }

    const auto delivered = std::make_shared<std::atomic_bool>(false);
    const auto originalCallback = callback;
    callback = [delivered, originalCallback](NSDictionary *response) {
        if (!delivered->exchange(true) && originalCallback) originalCallback(response);
    };
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:message options:0 error:&error];

    if (!data || error) {
        qDebug() << "Failed to serialize message to VpnExtension as JSON. Error:"
                 << [error.localizedDescription UTF8String];
        if (callback) {
            callback(nil);
        }
        return;
    }

    void (^completionHandler)(NSData *) = ^(NSData *responseData) {
        if (!responseData) {
            if (callback) callback(nil);
            return;
        }

        NSError *deserializeError = nil;
        NSDictionary *response = [NSJSONSerialization JSONObjectWithData:responseData options:0 error:&deserializeError];

        if (response && [response isKindOfClass:[NSDictionary class]]) {
            if (callback) callback(response);
            return;
        } else if (deserializeError) {
            qDebug() << "Failed to deserialize the VpnExtension response";
        }

        if (callback) callback(nil);
    };

    NETunnelProviderSession *session = (NETunnelProviderSession *)tunnel.connection;

    NSError *sendError = nil;

    if ([session respondsToSelector:@selector(sendProviderMessage:returnError:responseHandler:)]) {
        [session sendProviderMessage:data returnError:&sendError responseHandler:completionHandler];
    } else {
        qDebug() << "Method sendProviderMessage:responseHandler:error: does not exist";
        if (callback) {
            callback(nil);
        }
        return;
    }

    if (sendError) {
        qDebug() << "Failed to send message to VpnExtension. Error:"
                 << [sendError.localizedDescription UTF8String];
        if (callback) {
            callback(nil);
        }
    }

}

bool IosController::shareText(const QStringList& filesToSend) {
    NSMutableArray *sharingItems = [NSMutableArray new];

    for (int i = 0; i < filesToSend.size(); i++) {
        NSURL *logFileUrl = [[NSURL alloc] initFileURLWithPath:filesToSend[i].toNSString()];
        [sharingItems addObject:logFileUrl];
    }
#if !MACOS_NE
    UIViewController *qtController = getViewController();
    if (!qtController) {
        return false;
    }

    UIActivityViewController *activityController = [[UIActivityViewController alloc] initWithActivityItems:sharingItems applicationActivities:nil];
#endif
    __block bool isAccepted = false;
#if !MACOS_NE
    [activityController setCompletionWithItemsHandler:^(NSString *activityType, BOOL completed, NSArray *returnedItems, NSError *activityError) {
        isAccepted = completed;
        emit finished();
    }];

    [qtController presentViewController:activityController animated:YES completion:nil];
    UIPopoverPresentationController *popController = activityController.popoverPresentationController;
    if (popController) {
        popController.sourceView = qtController.view;
        popController.sourceRect = CGRectMake(100, 100, 100, 100);
    }

#endif
    QEventLoop wait;
    QObject::connect(this, &IosController::finished, &wait, &QEventLoop::quit);
    wait.exec();

    return isAccepted;
}

QString IosController::openFile() {
#if !MACOS_NE
    UIDocumentPickerViewController *documentPicker = [[UIDocumentPickerViewController alloc] initWithDocumentTypes:@[@"public.item"] inMode:UIDocumentPickerModeOpen];

    DocumentPickerDelegate *documentPickerDelegate = [[DocumentPickerDelegate alloc] init];
    documentPicker.delegate = documentPickerDelegate;

    UIViewController *qtController = getViewController();
    if (!qtController) return QString(); // AVPN(N3): был голый return в QString-функции

    [qtController presentViewController:documentPicker animated:YES completion:nil];

#endif
    __block QString filePath;
#if !MACOS_NE
    documentPickerDelegate.documentPickerClosedCallback = ^(NSString *path) {
        if (path) {
            filePath = QString::fromUtf8(path.UTF8String);
        } else {
            filePath = QString();
        }
        emit finished();
    };
#endif
    QEventLoop wait;
    QObject::connect(this, &IosController::finished, &wait, &QEventLoop::quit);
    wait.exec();

    return filePath;
}

namespace
{
// Keep in sync with StoreKit2Helper.errorCodeCancelled / errorCodePending
constexpr int storeKitErrorCodeCancelled = 1;
constexpr int storeKitErrorCodePending = 2;

IosController::StorePurchaseFailure storePurchaseFailureFromError(NSError *error)
{
    if (!error || ![error.domain isEqualToString:@"StoreKit2Helper"]) {
        return IosController::StorePurchaseFailure::Other;
    }
    switch (error.code) {
    case storeKitErrorCodeCancelled: return IosController::StorePurchaseFailure::Cancelled;
    case storeKitErrorCodePending: return IosController::StorePurchaseFailure::Pending;
    default: return IosController::StorePurchaseFailure::Other;
    }
}

QVariantMap toTransactionMap(NSDictionary *dict)
{
    QVariantMap transaction;
    for (NSString *key in @[@"transactionId", @"originalTransactionId", @"productId", @"environment"]) {
        NSString *value = dict[key];
        if (value) {
            transaction.insert(QString::fromUtf8(key.UTF8String), QString::fromUtf8(value.UTF8String));
        }
    }
    return transaction;
}

QList<QVariantMap> toTransactionList(NSArray<NSDictionary *> *transactions)
{
    QList<QVariantMap> list;
    for (NSDictionary *dict in transactions ?: @[]) {
        list.push_back(toTransactionMap(dict));
    }
    return list;
}
}

void IosController::purchaseProduct(const QString &productId,
                                   std::function<void(bool success,
                                                      const QString &transactionId,
                                                      const QString &purchasedProductId,
                                                      const QString &originalTransactionId,
                                                      const QString &storeEnvironment,
                                                      const QString &errorString,
                                                      StorePurchaseFailure failureReason)> &&callback)
{
    qInfo().noquote() << "[IAP][IosController] purchaseProduct called" << productId;
    if (@available(iOS 15.0, macOS 12.0, *)) {
        __block auto cb = std::move(callback);
        [[StoreKit2Helper shared] purchaseProductWithProductIdentifier:productId.toNSString()
                                                            completion:^(BOOL s,
                                                                         NSString * _Nullable transactionId,
                                                                         NSString * _Nullable prodId,
                                                                         NSString * _Nullable originalTxId,
                                                                         NSString * _Nullable environment,
                                                                         NSError * _Nullable error) {
            const QString txId = QString::fromUtf8((transactionId ?: @"").UTF8String);
            const QString pId  = QString::fromUtf8((prodId        ?: @"").UTF8String);
            const QString origTxId = QString::fromUtf8((originalTxId ?: @"").UTF8String);
            const QString env  = QString::fromUtf8((environment  ?: @"").UTF8String);
            const QString err  = QString::fromUtf8((error.localizedDescription ?: @"").UTF8String);
            const StorePurchaseFailure failureReason = s ? StorePurchaseFailure::Other
                                                         : storePurchaseFailureFromError(error);

            qInfo().noquote() << "[IAP][IosController] purchase completion" << "success=" << s
                              << "transactionId=" << txId << "originalTransactionId=" << origTxId
                              << "productId=" << pId << "environment=" << env << "error=" << err;

            if (cb) {
                cb(s, txId, pId, origTxId, env, err, failureReason);
            }
        }];
    } else {
        if (callback) {
            callback(false, QString(), QString(), QString(), QString(), "StoreKit 2 requires iOS 15.0 or later",
                     StorePurchaseFailure::Other);
        }
    }
}

void IosController::finishStoreTransaction(const QString &transactionId)
{
    if (transactionId.isEmpty()) {
        return;
    }
    if (@available(iOS 15.0, macOS 12.0, *)) {
        qInfo().noquote() << "[IAP][IosController] Finishing transaction" << transactionId;
        [[StoreKit2Helper shared] finishTransactionWithTransactionId:transactionId.toNSString()
                                                          completion:^(BOOL finished) {
            if (!finished) {
                qWarning().noquote() << "[IAP][IosController] Transaction was not found in the unfinished queue";
            }
        }];
    }
}

void IosController::startStoreTransactionObserver()
{
    if (@available(iOS 15.0, macOS 12.0, *)) {
        qInfo().noquote() << "[IAP][IosController] Starting transaction updates listener";
        [[StoreKit2Helper shared] startTransactionUpdatesListenerWithHandler:^(NSDictionary *transaction) {
            // Handler runs on the main GCD queue which shares the Qt main thread's run loop
            emit storeTransactionUpdated(toTransactionMap(transaction));
        }];
    }
}

void IosController::restorePurchases(std::function<void(bool success,
                                                       const QList<QVariantMap> &transactions,
                                                       const QString &errorString)> &&callback)
{
    if (@available(iOS 15.0, macOS 12.0, *)) {
        __block auto cb = std::move(callback);
        [[StoreKit2Helper shared] fetchCurrentEntitlementsWithCompletion:^(BOOL s,
                                                                           NSArray<NSDictionary *> * _Nullable restoredTransactions,
                                                                           NSError * _Nullable error) {
            QString err;
            if (error) {
                err = QString::fromUtf8(error.localizedDescription.UTF8String);
            }
            if (s) {
                qInfo().noquote() << "[IAP][IosController] currentEntitlements returned"
                                  << (int)(restoredTransactions ? restoredTransactions.count : 0) << "active entitlements";
            } else {
                qWarning().noquote() << "[IAP][IosController] fetchCurrentEntitlements failed:" << err;
            }
            if (cb) {
                cb(s, toTransactionList(restoredTransactions), err);
            }
        }];
    } else {
        if (callback) {
            callback(false, QList<QVariantMap>(), "StoreKit 2 requires iOS 15.0 or later");
        }
    }
}

void IosController::fetchLocalEntitlements(std::function<void(bool success,
                                                               const QList<QVariantMap> &transactions,
                                                               const QString &errorString)> &&callback)
{
    if (@available(iOS 15.0, macOS 12.0, *)) {
        __block auto cb = std::move(callback);
        [[StoreKit2Helper shared] fetchLocalEntitlementsWithCompletion:^(BOOL s,
                                                                         NSArray<NSDictionary *> * _Nullable entitlements,
                                                                         NSError * _Nullable error) {
            QString err;
            if (error) {
                err = QString::fromUtf8(error.localizedDescription.UTF8String);
            }
            if (cb) {
                cb(s, toTransactionList(entitlements), err);
            }
        }];
    } else {
        if (callback) {
            callback(false, QList<QVariantMap>(), "StoreKit 2 requires iOS 15.0 or later");
        }
    }
}

void IosController::fetchProducts(const QStringList &productIds,
                                  std::function<void(const QList<QVariantMap> &products,
                                                     const QStringList &invalidIds,
                                                     const QString &errorString)> &&callback)
{
    if (@available(iOS 15.0, macOS 12.0, *)) {
        NSMutableSet<NSString *> *ids = [NSMutableSet setWithCapacity:productIds.size()];
        for (const auto &pid : productIds) {
            [ids addObject:pid.toNSString()];
        }
        __block auto cb = std::move(callback);

        [[StoreKit2Helper shared] fetchProductsWithIdentifiers:ids
                                                    completion:^(NSArray<NSDictionary *> * _Nonnull products,
                                                                 NSArray<NSString *> * _Nonnull invalidIdentifiers,
                                                                 NSError * _Nullable error) {
            QList<QVariantMap> outProducts;
            for (NSDictionary *productInfo in products) {
                QVariantMap productData;
                productData["productId"] = QString::fromUtf8([productInfo[@"productId"] UTF8String]);
                productData["title"] = QString::fromUtf8([productInfo[@"title"] UTF8String]);
                productData["description"] = QString::fromUtf8([productInfo[@"description"] UTF8String]);
                productData["price"] = QString::fromUtf8([productInfo[@"price"] UTF8String]);
                if (productInfo[@"displayPrice"]) {
                    productData["displayPrice"] = QString::fromUtf8([productInfo[@"displayPrice"] UTF8String]);
                }
                productData["currencyCode"] = QString::fromUtf8([productInfo[@"currencyCode"] UTF8String]);
                if (productInfo[@"priceAmount"]) {
                    productData["priceAmount"] = [productInfo[@"priceAmount"] doubleValue];
                }
                if (productInfo[@"subscriptionBillingMonths"]) {
                    productData["subscriptionBillingMonths"] = [productInfo[@"subscriptionBillingMonths"] doubleValue];
                }
                if (productInfo[@"displayPricePerMonth"]) {
                    productData["displayPricePerMonth"] = QString::fromUtf8([productInfo[@"displayPricePerMonth"] UTF8String]);
                }
                if (productInfo[@"introOfferDisplayPrice"]) {
                    productData["introOfferDisplayPrice"] = QString::fromUtf8([productInfo[@"introOfferDisplayPrice"] UTF8String]);
                }
                if (productInfo[@"introOfferPaymentMode"]) {
                    productData["introOfferPaymentMode"] = QString::fromUtf8([productInfo[@"introOfferPaymentMode"] UTF8String]);
                }
                if (productInfo[@"hasFreeTrial"]) {
                    productData["hasFreeTrial"] = [productInfo[@"hasFreeTrial"] boolValue];
                }
                if (productInfo[@"trialDays"]) {
                    productData["trialDays"] = [productInfo[@"trialDays"] intValue];
                }
                outProducts.push_back(productData);
            }

            QStringList invalid;
            for (NSString *inv in invalidIdentifiers) {
                invalid.push_back(QString::fromUtf8(inv.UTF8String));
            }

            QString err;
            if (error) {
                err = QString::fromUtf8(error.localizedDescription.UTF8String);
            }

            if (cb) {
                cb(outProducts, invalid, err);
            }
        }];
    } else {
        if (callback) {
            callback(QList<QVariantMap>(), QStringList(), "StoreKit 2 requires iOS 15.0 or later");
        }
    }
}

void IosController::requestInetAccess() {
    NSURL *url = [NSURL URLWithString:@"http://captive.apple.com/generate_204"];
    if (!url) {
        qDebug() << "IosController::requestInetAccess URL error";
        return;
    }

    NSURLSession *session = [NSURLSession sharedSession];
    NSURLSessionDataTask *task = [session dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error) {
            qDebug() << "IosController::requestInetAccess error:" << error.localizedDescription;
        } else {
            NSHTTPURLResponse *httpResponse = (NSHTTPURLResponse *)response;
            QString responseBody = QString::fromUtf8((const char*)data.bytes, data.length);
        }
    }];
    [task resume];
}

bool IosController::isTestFlight() {
    // AVPN (device test of 142): a sandbox receipt alone also marks a development or ad-hoc install; those carry
    // their provisioning profile in the bundle, a TestFlight (and App Store) install never does - the journal's rule
    // (TribeJournalIos_isTestFlight).
    NSURL *receiptURL = [[NSBundle mainBundle] appStoreReceiptURL];
    const bool sandbox = receiptURL && [[receiptURL lastPathComponent] isEqualToString:@"sandboxReceipt"];
    const bool provisioned = [[NSBundle mainBundle] pathForResource:@"embedded" ofType:@"mobileprovision"] != nil;
    return sandbox && !provisioned;
}


// AVPN (Scanner, plan scanner-client-plan.md §2.3, lane L4): the app side of the probe host channel
// ({"action":"scan_*"}, PacketTunnelProvider+Scan.swift). The same session as checkStatus (a retained manager,
// sendProviderMessage), but the bytes travel as they are: the tribe-scan-v1 JSON is decoded only by the Scanner's
// coordinator (ScanHostContract.h), never here, and never logged (it carries the scan token and the configs).
int IosController::ownStartLivePeer(QJsonObject *peer) const
{
    std::lock_guard<std::mutex> g(m_ownPeerLock);
    if (peer)
        *peer = m_ownPeer;
    return m_ownPeerKind;
}

bool IosController::scanHostRunning()
{
    NETunnelProviderManager *tunnel = retainedCurrentTunnel();
    if (!tunnel)
        return false;
    const NEVPNStatus status = tunnel.connection.status;
    [tunnel release];
    return status == NEVPNStatusConnected || status == NEVPNStatusReasserting;
}

void IosController::sendScanMessage(const QByteArray &message, int timeoutMs,
                                    std::function<void(ScanSendResult, const QByteArray &)> done)
{
    if (!done)
        return;
    if (QThread::currentThread() != thread()) {
        QMetaObject::invokeMethod(this, [this, message, timeoutMs, done] { sendScanMessage(message, timeoutMs, done); },
                                  Qt::QueuedConnection);
        return;
    }
    // Exactly once (reply, nil reply, send error and the deadline race for one flag), always queued onto this
    // thread - never from inside this call.
    const auto finished = std::make_shared<std::atomic_bool>(false);
    const auto finish = [this, finished, done](ScanSendResult result, const QByteArray &bytes) {
        QMetaObject::invokeMethod(this, [finished, done, result, bytes] {
            if (!finished->exchange(true))
                done(result, bytes);
        }, Qt::QueuedConnection);
    };
    NETunnelProviderManager *tunnel = retainedCurrentTunnel();
    if (!tunnel || (tunnel.connection.status != NEVPNStatusConnected
                    && tunnel.connection.status != NEVPNStatusReasserting)) {
        if (tunnel)
            [tunnel release];
        finish(ScanSendResult::NeedsVpn, QByteArray()); // the host lives in the extension: it is not running
        return;
    }
    QTimer::singleShot(qBound(200, timeoutMs, 10000), this, [finished, done] {
        if (!finished->exchange(true))
            done(ScanSendResult::Timeout, QByteArray());
    });
    NSData *data = message.toNSData();
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        // tunnel: our retain is released at the end of the block (checkStatus pattern); the block keeps data.
        NETunnelProviderSession *session = (NETunnelProviderSession *)tunnel.connection;
        NSError *sendError = nil;
        const BOOL sent = [session sendProviderMessage:data returnError:&sendError responseHandler:^(NSData *response) {
            finish(response ? ScanSendResult::Reply : ScanSendResult::NoReply,
                   response ? QByteArray::fromNSData(response) : QByteArray());
        }];
        if (!sent || sendError) {
            qWarning() << "IosController::sendScanMessage : send failed";
            finish(ScanSendResult::NoReply, QByteArray());
        }
        [tunnel release];
    });
}

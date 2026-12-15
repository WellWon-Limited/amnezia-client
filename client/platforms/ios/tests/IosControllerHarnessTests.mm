// AVPN (фикс-волна 2026-09-22, зона CL-C): поведенческий харнесс IosController на macOS.
//
// Настоящий ios_controller.mm (MRC, -DQ_OS_IOS -DMACOS_NE=1) + подменённый NetworkExtension:
// +[NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:], save/load и
// -connection свизлятся на управляемые тестом фейки; NETunnelProviderSession — подкласс с
// программируемыми статусом, stopTunnel/start и ответами provider message. Intent-хранилище
// (AvpnIntentController.h) — в памяти. Каждый тест — отдельный процесс (синглтон контроллера).
//
// Сборка/запуск: build_ios_controller_harness.sh (BASE=<rev> собирает против старого кода —
// доказательство, что тесты ловят дефект). HARNESS_OLD=1 — API старого кода (bool performIfCurrent,
// без IosNativePolicy.h).
#include "ios_controller.h"
#include "SurvivalWire.h"
#include <QJsonArray>
#include "AvpnIntentController.h"
#include "HarnessSwift.h" // шим StoreKit2Helper (генерируется build_ios_controller_harness.sh)
#import <NetworkExtension/NetworkExtension.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <QCoreApplication>
#include <QDateTime>
#include <QEventLoop>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QStringList>
#include <QTimer>
#include <atomic>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string>
#include <vector>
#ifndef HARNESS_OLD
#include "IosNativePolicy.h"
#ifndef HARNESS_OLD
#include "BackgroundHoldBook.h" // AVPN (iOS data watch, 141): the real bookkeeping behind the fake guard
#include <cstring>
#endif
#include "core/serviceEngine/TuningStore.h"
#endif

// ------------------------------------------------------------------------------------------------
// Время: новый код сжат через avpn_ios::nativeTimings(); для старого — его боевые константы.
#ifdef HARNESS_OLD
static int W(int, int oldMs) { return oldMs; }
#else
static int W(int newMs, int) { return newMs; }
#endif

static int g_failures = 0;
#define CHECK(cond, msg)                                                                  \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            ++g_failures;                                                                 \
            std::fprintf(stderr, "  CHECK FAILED %s:%d: %s  [%s]\n", __FILE__, __LINE__, \
                         msg, #cond);                                                     \
        }                                                                                 \
    } while (0)

static void spin(int ms)
{
    QEventLoop loop;
    QTimer::singleShot(ms, &loop, &QEventLoop::quit);
    loop.exec();
}

// ------------------------------------------------------------------------------------------------
// Intent-хранилище в памяти (вместо App Group).
static QVariantMap g_intent;
static QVariantMap g_lastStop;
static std::function<void()> g_duringPerform;
QVariantMap Avpn_currentIntent() { return g_intent; }
QString Avpn_currentIntentGeneration() { return g_intent.value(QStringLiteral("generation")).toString(); }
QVariantMap Avpn_lastStop() { return g_lastStop; }
bool Avpn_bindSurvival(const QString &command, const QString &cfg)
{
    if (command != Avpn_currentIntentGeneration() || g_intent.value("action") != "resume") return false;
    g_intent.insert("configuration_generation", cfg);
    return true;
}
void Avpn_recordLifecycle(const QString &, const QVariantMap &) {}
#ifndef HARNESS_OLD
// AVPN (iOS data watch, 141): the one iOS background task behind AvpnBackgroundGuard, in memory. The
// REAL bookkeeping by reason (BackgroundHoldBook.h) runs over this fake system, as in the app.
static int g_bgBegins = 0;
static int g_bgEnds = 0;
static bool g_bgRefuse = false;
static std::function<void()> g_bgExpire; // what iOS would call when the background time runs out
struct HarnessBgSystem {
    bool begin(std::function<void()> onSystemExpired)
    {
        if (g_bgRefuse) return false;
        ++g_bgBegins;
        g_bgExpire = std::move(onSystemExpired);
        return true;
    }
    void end()
    {
        ++g_bgEnds;
        g_bgExpire = nullptr;
    }
};
static avpn_ios::BackgroundHold<HarnessBgSystem> &harnessBgHold()
{
    static avpn_ios::BackgroundHold<HarnessBgSystem> hold;
    return hold;
}
bool AvpnBackgroundGuard_acquire(avpn_ios::BgReason reason, std::function<void()> onExpired)
{
    return harnessBgHold().acquire(reason, std::move(onExpired));
}
void AvpnBackgroundGuard_release(avpn_ios::BgReason reason) { harnessBgHold().release(reason); }
bool AvpnBackgroundGuard_begin(std::function<void()> onExpired)
{
    return AvpnBackgroundGuard_acquire(avpn_ios::BgReason::TunnelRestart, std::move(onExpired));
}
void AvpnBackgroundGuard_end() { AvpnBackgroundGuard_release(avpn_ios::BgReason::TunnelRestart); }
#endif
#ifdef HARNESS_OLD
bool Avpn_performIfCurrent(const QString &generation, const std::function<void()> &action)
{
    if (Avpn_currentIntentGeneration() != generation) return false;
    action();
    if (g_duringPerform) g_duringPerform();
    return true;
}
#else
AvpnIntentPerform Avpn_performIfCurrent(const QString &generation, const std::function<void()> &action)
{
    if (Avpn_currentIntentGeneration() != generation) return AvpnIntentPerform::NotCurrent;
    action();
    if (g_duringPerform) g_duringPerform();
    return Avpn_currentIntentGeneration() == generation ? AvpnIntentPerform::Performed
                                                        : AvpnIntentPerform::Superseded;
}
#endif
static void setIntent(const char *generation, const char *action)
{
    g_intent = {{QStringLiteral("generation"), QString::fromLatin1(generation)},
                {QStringLiteral("action"), QString::fromLatin1(action)},
                {QStringLiteral("source"), QStringLiteral("gui")},
                {QStringLiteral("applied"), true}};
}

// Линк-стабы зависимостей, которые харнессу не нужны.
namespace amnezia { namespace ProtocolUtils {
QString key_proto_config_data(Proto) { return QStringLiteral("awg_config_data"); }
} }
@implementation StoreKit2Helper
+ (instancetype)shared { return nil; }
- (void)purchaseProductWithProductIdentifier:(NSString *)p completion:(void (^)(BOOL, NSString *, NSString *, NSString *, NSString *, NSError *))c {}
- (void)finishTransactionWithTransactionId:(NSString *)t completion:(void (^)(BOOL))c {}
- (void)startTransactionUpdatesListenerWithHandler:(void (^)(NSDictionary *))h {}
- (void)fetchCurrentEntitlementsWithCompletion:(void (^)(BOOL, NSArray *, NSError *))c {}
- (void)fetchLocalEntitlementsWithCompletion:(void (^)(BOOL, NSArray *, NSError *))c {}
- (void)fetchProductsWithIdentifiers:(NSSet *)ids completion:(void (^)(NSArray *, NSArray *, NSError *))c {}
@end

// On-Demand: лента вызовов натива ("save:od=0|1", "stop") и программируемый исход сохранения.
enum class SaveMode { Deliver, Never, ErrorOnce };
static SaveMode g_saveMode = SaveMode::Deliver;
static std::vector<std::string> g_nativeLog;
static std::vector<bool> g_savedEnabled;  // isEnabled экземпляра в момент каждого сохранения
static int g_prefsEnabled = -1;           // -1 — load ничего не меняет; 0/1 — «в системе профиль (не)активен»
// Правило «в системе» (как его видят другие процессы и свежая загрузка): -1 — не моделируем;
// 0/1 — save записывает сюда значение в момент ЗАВЕРШЕНИЯ, load читает отсюда в экземпляр.
static int g_sysOnDemand = -1;
static NSArray *g_rules = nil;

// ------------------------------------------------------------------------------------------------
// Фейковая сессия NE.
static void notifyStatus(NETunnelProviderSession *session);

@interface HarnessSession : NETunnelProviderSession
@property (nonatomic, assign) NEVPNStatus hStatus;
@property (nonatomic, assign) int stopCalls;
@property (nonatomic, assign) int startCalls;
@property (nonatomic, assign) BOOL autoStop;
@property (nonatomic, assign) BOOL autoStart;
@property (nonatomic, retain) NSDictionary *statusReply;
@property (nonatomic, assign) int statusReplyDelayMs;
@property (nonatomic, retain) NSDictionary *rebindReply;
@property (nonatomic, assign) BOOL rebindNoReply;
@property (nonatomic, assign) BOOL stopWritesUserInitiated;
@property (nonatomic, copy) NSString *runtimeGeneration;
@property (nonatomic, copy) NSString *configurationGeneration;
@property (nonatomic, retain) NSDate *hConnectedDate; // nil — время подключения неизвестно
@property (nonatomic, retain) NSDictionary *upstreamLeaseSetReply; // AVPN (upstream nodes)
@property (nonatomic, retain) NSDictionary *lastUpstreamLeaseSet;  // the last upstream_lease_set message
@end

@implementation HarnessSession
- (NEVPNStatus)status { return self.hStatus; }
- (NSDate *)connectedDate { return self.hConnectedDate; }
- (void)fetchLastDisconnectErrorWithCompletionHandler:(void (^)(NSError *))handler { if (handler) handler(nil); }
- (void)stopTunnel
{
    self.stopCalls = self.stopCalls + 1;
    g_nativeLog.push_back("stop");
    if (self.stopWritesUserInitiated) {
        // NE записывает .userInitiated и на stopVPNTunnel самого приложения.
        g_lastStop = {{QStringLiteral("generation"), QString::fromNSString(self.runtimeGeneration ?: @"")},
                      {QStringLiteral("configuration_generation"), QString::fromNSString(self.configurationGeneration ?: @"")},
                      {QStringLiteral("reason"), 1}, {QStringLiteral("intentional"), true},
                      {QStringLiteral("utc_ms"), QDateTime::currentMSecsSinceEpoch()}};
    }
    if (!self.autoStop) return;
    HarnessSession *me = [self retain];
    QTimer::singleShot(10, qApp, [me] { me.hStatus = NEVPNStatusDisconnecting; notifyStatus(me); });
    QTimer::singleShot(40, qApp, [me] { me.hStatus = NEVPNStatusDisconnected; notifyStatus(me); [me release]; });
}
- (BOOL)startVPNTunnelWithOptions:(NSDictionary *)options andReturnError:(NSError **)error
{
    self.startCalls = self.startCalls + 1;
    if (self.autoStart) {
        HarnessSession *me = [self retain];
        QTimer::singleShot(50, qApp, [me] { me.hStatus = NEVPNStatusConnecting; notifyStatus(me); });
        QTimer::singleShot(90, qApp, [me] { me.hStatus = NEVPNStatusConnected; notifyStatus(me); [me release]; });
    }
    return YES; // статус остаётся Disconnected синхронно — как в реальном NE (C9)
}
- (BOOL)sendProviderMessage:(NSData *)messageData returnError:(NSError **)error responseHandler:(void (^)(NSData *))handler
{
    NSDictionary *message = [NSJSONSerialization JSONObjectWithData:messageData options:0 error:nil];
    NSString *action = message[@"action"];
    NSDictionary *reply = nil;
    int delayMs = 5;
    if ([action isEqual:@"status"]) {
        reply = self.statusReply;
        delayMs = self.statusReplyDelayMs;
    } else if ([action isEqual:@"rebind"]) {
        if (self.rebindNoReply) return YES; // NE не ответил вовсе
        reply = self.rebindReply;
    } else if ([action isEqual:@"upstream_lease_set"]) {
        self.lastUpstreamLeaseSet = message;
        reply = self.upstreamLeaseSetReply;
    }
    if (!handler) return YES;
    void (^h)(NSData *) = [handler copy];
    NSData *data = reply ? [[NSJSONSerialization dataWithJSONObject:reply options:0 error:nil] retain] : nil;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)delayMs * NSEC_PER_MSEC),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        h(data);
        [data release];
        [h release];
    });
    return YES;
}
@end

static HarnessSession *newSession(NEVPNStatus status)
{
    // init у NEVPNConnection помечен недоступным в SDK — зовём через рантайм.
    HarnessSession *session = ((HarnessSession * (*)(id, SEL))objc_msgSend)([HarnessSession alloc], @selector(init));
    session.hStatus = status;
    session.autoStop = YES;
    session.autoStart = YES;
    session.statusReplyDelayMs = 5;
    return session; // +1, тест не освобождает (процесс короткий)
}

static void notifyStatus(NETunnelProviderSession *session)
{
    IosController::Instance()->vpnStatusDidChange(session); // так делает IosControllerWrapper
}

// ------------------------------------------------------------------------------------------------
// Подмена NETunnelProviderManager.
static const void *kSessionKey = &kSessionKey;
enum class LoadMode { Deliver, Never, Error };
static LoadMode g_loadMode = LoadMode::Deliver;
static NSArray *g_managers = nil;
static int g_loadDelayMs = 5;
static int g_loadAllCalls = 0;
static int g_saveDelayMs = 5;
// Build 147 (plan ios-ondemand-xray): the fresh load of ONE profile (-[NETunnelProviderManager
// loadFromPreferencesWithCompletionHandler:]) - how many were asked, how many of the next ones the system
// never answers, how long an answer takes, and what happens to the profile while the load is in flight.
static int g_instanceLoads = 0;
static int g_instanceLoadDrop = 0;
static int g_instanceLoadDelayMs = 5;
static std::function<void(NETunnelProviderManager *)> g_onInstanceLoad;

static void attachSession(NETunnelProviderManager *manager, HarnessSession *session)
{
    objc_setAssociatedObject(manager, kSessionKey, session, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static NETunnelProviderManager *newManager(NSString *identity, NSString *cfgGeneration, HarnessSession *session)
{
    NETunnelProviderManager *manager = [[NETunnelProviderManager alloc] init];
    NETunnelProviderProtocol *proto = [[NETunnelProviderProtocol alloc] init];
    proto.providerBundleIdentifier = @"x.ne";
    proto.providerConfiguration = @{@"wireguard": [NSData data], @"tribeManagerId": identity,
                                    @"tribeSessionMetadata": @{@"schema_version": @1, @"generation": cfgGeneration, @"node_id": @"9"}};
    manager.protocolConfiguration = proto;
    [proto release];
    session.configurationGeneration = cfgGeneration;
    attachSession(manager, session);
    return manager;
}

static void installSwizzles()
{
    Class cls = [NETunnelProviderManager class];
    Class meta = object_getClass(cls);
    IMP loadAll = imp_implementationWithBlock(^(id, void (^completion)(NSArray *, NSError *)) {
        ++g_loadAllCalls;
        if (g_loadMode == LoadMode::Never) return;
        void (^c)(NSArray *, NSError *) = [completion copy];
        const LoadMode mode = g_loadMode;
        NSArray *managers = [g_managers retain];
        QTimer::singleShot(g_loadDelayMs, qApp, [c, mode, managers] {
            if (mode == LoadMode::Error) c(nil, [NSError errorWithDomain:@"harness" code:5 userInfo:nil]);
            else c(managers ?: @[], nil);
            [managers release];
            [c release];
        });
    });
    SEL loadAllSel = @selector(loadAllFromPreferencesWithCompletionHandler:);
    class_replaceMethod(meta, loadAllSel, loadAll, method_getTypeEncoding(class_getClassMethod(cls, loadAllSel)));

    IMP save = imp_implementationWithBlock(^(id manager, void (^completion)(NSError *)) {
        g_nativeLog.push_back([(NETunnelProviderManager *)manager isOnDemandEnabled] ? "save:od=1" : "save:od=0");
        g_savedEnabled.push_back([(NETunnelProviderManager *)manager isEnabled]);
        if (g_saveMode == SaveMode::Never) return;
        const bool fail = g_saveMode == SaveMode::ErrorOnce;
        if (fail) g_saveMode = SaveMode::Deliver;
        const bool onDemand = [(NETunnelProviderManager *)manager isOnDemandEnabled];
        void (^c)(NSError *) = [completion copy];
        NSArray *rules = [[(NETunnelProviderManager *)manager onDemandRules] copy];
        QTimer::singleShot(g_saveDelayMs, qApp, [c, fail, onDemand, rules] {
            if (!fail && g_rules) {
                [g_rules release];
                g_rules = [(rules ?: @[]) copy];
            }
            [rules release];
            if (!fail && g_sysOnDemand >= 0) g_sysOnDemand = onDemand ? 1 : 0;
            c(fail ? [NSError errorWithDomain:@"harness" code:5 userInfo:nil] : nil);
            [c release];
        });
    });
    SEL saveSel = @selector(saveToPreferencesWithCompletionHandler:);
    class_replaceMethod(cls, saveSel, save, method_getTypeEncoding(class_getInstanceMethod(cls, saveSel)));

    IMP load = imp_implementationWithBlock(^(id manager, void (^completion)(NSError *)) {
        ++g_instanceLoads;
        if (g_rules) [(NETunnelProviderManager *)manager setOnDemandRules:g_rules];
        if (g_onInstanceLoad) g_onInstanceLoad((NETunnelProviderManager *)manager);
        if (g_instanceLoadDrop > 0) { --g_instanceLoadDrop; return; } // the system daemon never answers
        if (g_prefsEnabled >= 0) [(NETunnelProviderManager *)manager setEnabled:(g_prefsEnabled == 1)];
        if (g_sysOnDemand >= 0) [(NETunnelProviderManager *)manager setOnDemandEnabled:(g_sysOnDemand == 1)];
        void (^c)(NSError *) = [completion copy];
        QTimer::singleShot(g_instanceLoadDelayMs, qApp, [c] { c(nil); [c release]; });
    });
    SEL loadSel = @selector(loadFromPreferencesWithCompletionHandler:);
    class_replaceMethod(cls, loadSel, load, method_getTypeEncoding(class_getInstanceMethod(cls, loadSel)));

    IMP connection = imp_implementationWithBlock(^NEVPNConnection *(id manager) {
        HarnessSession *session = objc_getAssociatedObject(manager, kSessionKey);
        if (!session) { // менеджер, созданный самим контроллером (новый профиль)
            session = newSession(NEVPNStatusDisconnected);
            attachSession(manager, session);
            [session release];
        }
        return session;
    });
    SEL connSel = @selector(connection);
    class_replaceMethod(cls, connSel, connection, method_getTypeEncoding(class_getInstanceMethod(cls, connSel)));
}

// ------------------------------------------------------------------------------------------------
// Наблюдения.
struct Observed {
    std::vector<std::string> log; // упорядоченная лента: state:N / reason:R:I / live / rebind:B / hs:N
    std::vector<Vpn::ConnectionState> states;
    std::vector<std::pair<QString, bool>> reasons;
    std::vector<bool> rebinds;
    std::vector<bool> prompts; // permissionPromptPending(bool)
    std::vector<bool> parks;   // startAwaitsTeardown(bool) - air-B 24.11
    int live = 0;
    qint64 lastHandshake = 0;
    bool has(Vpn::ConnectionState s) const { for (auto x : states) if (x == s) return true; return false; }
    int count(Vpn::ConnectionState s) const { int n = 0; for (auto x : states) if (x == s) ++n; return n; }
    void clear() { log.clear(); states.clear(); reasons.clear(); rebinds.clear(); prompts.clear(); parks.clear(); live = 0; }
};
static Observed obs;

static void wireObservers()
{
    IosController *c = IosController::Instance();
    QObject::connect(c, &IosController::connectionStateChanged, [](Vpn::ConnectionState s) {
        obs.states.push_back(s);
        obs.log.push_back("state:" + std::to_string(int(s)));
    });
    QObject::connect(c, &IosController::disconnectReason, [](const QString &r, bool i) {
        obs.reasons.emplace_back(r, i);
        obs.log.push_back("reason:" + r.toStdString() + ":" + (i ? "1" : "0"));
    });
    QObject::connect(c, &IosController::handshakeChanged, [](qint64 h) { obs.lastHandshake = h; });
}

// Подписка на новые сигналы через QMetaObject по имени — компилируется и против старого хедера.
class SignalTap : public QObject {
public:
    int qt_metacall(QMetaObject::Call call, int id, void **args) override
    {
        id = QObject::qt_metacall(call, id, args);
        if (id < 0 || call != QMetaObject::InvokeMetaMethod) return id;
        if (id == 0) { ++obs.live; obs.log.push_back("live"); }
        if (id == 1) {
            const bool performed = *reinterpret_cast<bool *>(args[1]);
            obs.rebinds.push_back(performed);
            obs.log.push_back(performed ? "rebind:1" : "rebind:0");
        }
        if (id == 2) {
            const bool pending = *reinterpret_cast<bool *>(args[1]);
            obs.prompts.push_back(pending);
            obs.log.push_back(pending ? "prompt:1" : "prompt:0");
        }
        if (id == 3) {
            const bool waiting = *reinterpret_cast<bool *>(args[1]);
            obs.parks.push_back(waiting); // its own channel: the ordered log of states/reasons stays as it was
        }
        return -1;
    }
    bool attach()
    {
        IosController *c = IosController::Instance();
        const int live = c->metaObject()->indexOfSignal("liveSessionFound()");
        const int rebind = c->metaObject()->indexOfSignal("rebindFinished(bool)");
        const int prompt = c->metaObject()->indexOfSignal("permissionPromptPending(bool)");
        const int park = c->metaObject()->indexOfSignal("startAwaitsTeardown(bool)");
        const int base = QObject::staticMetaObject.methodCount();
        if (live >= 0) QMetaObject::connect(c, live, this, base + 0, Qt::DirectConnection);
        if (rebind >= 0) QMetaObject::connect(c, rebind, this, base + 1, Qt::DirectConnection);
        if (prompt >= 0) QMetaObject::connect(c, prompt, this, base + 2, Qt::DirectConnection);
        if (park >= 0) QMetaObject::connect(c, park, this, base + 3, Qt::DirectConnection);
        return live >= 0 && rebind >= 0;
    }
};

static QJsonObject awgConfig(int handshakeTimeoutMs = 12000, int maxTimeouts = 3)
{
    QJsonObject inner{{QStringLiteral("hostName"), QStringLiteral("38.180.164.134")},
                      {QStringLiteral("port"), QStringLiteral("585")}};
    return QJsonObject{{QStringLiteral("hostName"), QStringLiteral("38.180.164.134")},
                       {QStringLiteral("awg_config_data"), inner},
                       {QStringLiteral("awg_handshake_timeout_ms"), handshakeTimeoutMs},
                       {QStringLiteral("awg_handshake_max_timeouts"), maxTimeouts},
                       {QStringLiteral("tribeSessionMetadata"), QJsonObject{{QStringLiteral("schema_version"), 1},
                                                                             {QStringLiteral("node_id"), QStringLiteral("9")}}}};
}

static NSDictionary *statusReply(NSString *runtimeGeneration, NSString *cfgGeneration, long long handshake, long long rx)
{
    return @{@"session_metadata": @{@"schema_version": @1, @"generation": runtimeGeneration,
                                    @"configuration_generation": cfgGeneration, @"node_id": @"9"},
             @"rx_bytes": [NSString stringWithFormat:@"%lld", rx], @"tx_bytes": @"1000",
             @"last_handshake_time_sec": @(handshake)};
}

// Живая сессия, найденная реконсилом (туннель поднят Настройками/прошлым запуском).
static HarnessSession *adoptLiveSession(NSString *identity = @"mgr-1", NSString *cfg = @"cfg-1")
{
    HarnessSession *s = newSession(NEVPNStatusConnected);
    s.runtimeGeneration = @"run-1";
    g_managers = [@[newManager(identity, cfg, s)] retain];
    g_loadMode = LoadMode::Deliver;
    IosController::Instance()->requestReconcileStatus();
    spin(60);
    return s;
}

// ------------------------------------------------------------------------------------------------
// Тесты.

// C1: дедлайн loadAll при неизвестном менеджере — не Error; повтор с backoff.
static void test_reconcile_deadline_no_error()
{
    g_loadMode = LoadMode::Never;
    IosController::Instance()->requestReconcileStatus();
    spin(W(1600, 3600));
    CHECK(!obs.has(Vpn::ConnectionState::Error), "дедлайн реконсила эмитил синтетический Error");
    CHECK(g_loadAllCalls >= 2, "после дедлайна нет повтора loadAll");
    const int calls = g_loadAllCalls;
    spin(W(2500, 100));
    CHECK(g_loadAllCalls <= 4, "повторы не ограничены");
    CHECK(g_loadAllCalls == calls || g_loadAllCalls <= 4, "повторы продолжаются бесконечно");
}

// C1: ошибка loadAll — не Error; повтор.
static void test_reconcile_error_no_error()
{
    g_loadMode = LoadMode::Error;
    IosController::Instance()->requestReconcileStatus();
    spin(W(500, 500));
    CHECK(!obs.has(Vpn::ConnectionState::Error), "ошибка loadAll эмитила синтетический Error");
    CHECK(g_loadAllCalls >= 2, "после ошибки loadAll нет повтора");
}

// C1: поздний ответ loadAll (после дедлайна) — реальное наблюдение, применяется.
static void test_reconcile_late_answer_applied()
{
    HarnessSession *s = newSession(NEVPNStatusConnected);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    g_loadDelayMs = W(300, 3300);
    IosController::Instance()->requestReconcileStatus();
    spin(W(700, 3800));
    CHECK(obs.has(Vpn::ConnectionState::Connecting) || obs.has(Vpn::ConnectionState::Connected),
          "поздний ответ loadAll выброшен — живой туннель не наблюдён");
    CHECK(!obs.has(Vpn::ConnectionState::Error), "Error при живом туннеле");
}

// C1: стоп без известного менеджера, loadAll молчит — без Error, флаг стопа не залипает.
static void test_stop_discovery_no_error_flag_cleared()
{
    g_loadMode = LoadMode::Never;
    IosController::Instance()->disconnectVpn();
    spin(W(2200, 3600));
    CHECK(!obs.has(Vpn::ConnectionState::Error), "поиск профиля для стопа эмитил синтетический Error");
    // Позже — туннель из Настроек, внешний обрыв: это НЕ наш стоп.
    HarnessSession *s = newSession(NEVPNStatusConnected);
    s.runtimeGeneration = @"run-7";
    g_managers = [@[newManager(@"mgr-1", @"cfg-7", s)] retain];
    g_loadMode = LoadMode::Deliver;
    setIntent("i-resume", "resume");
    IosController::Instance()->requestReconcileStatus();
    spin(W(1500, 3500));
    obs.clear();
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(20);
    CHECK(obs.reasons.size() == 1, "нет причины обрыва");
    if (!obs.reasons.empty())
        CHECK(obs.reasons[0].first != QStringLiteral("expected_app_stop"), "залипший m_localStopRequested: чужой обрыв помечен как наш стоп");
}

// C1: терминал веток disconnectVpn без менеджера — напрямую (не проглатывается дедупом).
static void test_stop_without_profile_emits_direct_terminal()
{
    g_managers = [@[] retain];
    IosController::Instance()->requestReconcileStatus();
    spin(50);
    CHECK(obs.has(Vpn::ConnectionState::Disconnected), "реконсил без профиля не дал Disconnected");
    obs.clear();
    IosController::Instance()->disconnectVpn();
    spin(80);
    CHECK(obs.has(Vpn::ConnectionState::Disconnected), "disconnectVpn без профиля: Disconnected проглочен дедупом");
}

// C2/K2: собственный стоп приложения — intentional=false, хотя intent "off" и NE userInitiated.
static void test_app_stop_not_intentional()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = adoptLiveSession();
    s.stopWritesUserInitiated = YES;
    obs.clear();
    setIntent("i-off", "off"); // фасад пишет Avpn_recordGuiIntent(false) перед стопом
    IosController::Instance()->disconnectVpn();
    spin(100);
    CHECK(s.stopCalls == 1, "stopTunnel не вызван");
    CHECK(obs.reasons.size() == 1, "причина стопа не одна");
    if (!obs.reasons.empty()) {
        CHECK(obs.reasons[0].first == QStringLiteral("expected_app_stop"), "стоп приложения помечен не expected_app_stop");
        CHECK(!obs.reasons[0].second, "стоп приложения помечен intentional");
    }
}

// C2: «липкий intent» — давний "off", туннель из Настроек, внешний обрыв → intentional=false.
static void test_sticky_off_intent_not_intentional()
{
    setIntent("i-off-old", "off");
    HarnessSession *s = adoptLiveSession();
    obs.clear();
    g_lastStop = {{QStringLiteral("generation"), QStringLiteral("run-1")}, {QStringLiteral("configuration_generation"), QStringLiteral("cfg-1")},
                  {QStringLiteral("reason"), 2}, {QStringLiteral("intentional"), false},
                  {QStringLiteral("utc_ms"), QDateTime::currentMSecsSinceEpoch()}};
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(20);
    CHECK(obs.reasons.size() == 1, "нет причины обрыва");
    if (!obs.reasons.empty()) CHECK(!obs.reasons[0].second, "внешний обрыв при давнем off помечен intentional (липкий intent)");
}

// C2: настоящее намерение (pause после живой фазы) — intentional=true (регрессия).
static void test_new_pause_intent_intentional()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = adoptLiveSession();
    obs.clear();
    setIntent("i-pause", "pause");
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(20);
    CHECK(obs.reasons.size() == 1 && obs.reasons[0].second, "пауза пользователя не intentional");
}

// K2: повторные наблюдения того же Disconnected — одна причина.
static void test_reason_once_per_transition()
{
    HarnessSession *s = newSession(NEVPNStatusDisconnected);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    for (int i = 0; i < 3; ++i) {
        IosController::Instance()->requestReconcileStatus();
        spin(40);
    }
    CHECK(obs.reasons.size() == 1, "disconnectReason переэмитится на каждом реконсиле");
    // Новый переход (Connected → Disconnected) — новая причина.
    s.hStatus = NEVPNStatusConnected;
    notifyStatus(s);
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    CHECK(obs.reasons.size() == 2, "новый переход в Disconnected без причины");
}

// C2: profile_missing на первом запуске — intentional=false.
static void test_profile_missing_not_intentional()
{
    g_managers = [@[] retain];
    IosController::Instance()->requestReconcileStatus();
    spin(40);
    CHECK(obs.reasons.size() == 1, "нет profile_missing");
    if (!obs.reasons.empty()) {
        CHECK(obs.reasons[0].first == QStringLiteral("profile_missing"), "не profile_missing");
        CHECK(!obs.reasons[0].second, "profile_missing intentional=true снимает намерение на первом запуске");
    }
}

// C2: стоп после N таймаутов рукопожатия — решение приложения, не пользователя.
static void test_handshake_timeout_stop_not_intentional()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnected);
    s.runtimeGeneration = @"run-5";
    s.stopWritesUserInitiated = YES;
    s.statusReply = statusReply(@"run-5", @"cfg-5", 0, 0);
    g_managers = [@[newManager(@"mgr-1", @"cfg-5", s)] retain];
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, [] { IosController::Instance()->checkStatus(); });
    poll.start(30);
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig(150, 2));
    spin(1200);
    CHECK(s.startCalls == 1, "туннель не стартовал");
    // Волна-3 (5.1.96): натив после фазы старта туннель по таймаутам рукопожатия не гасит — только
    // Reconnecting; решение (переключить ноду, погасить) принимает фасад. Ожидание этого теста
    // оставалось от поведения до волны-3.
    CHECK(s.stopCalls == 0, "натив сам погасил туннель по таймаутам рукопожатия");
    CHECK(obs.has(Vpn::ConnectionState::Reconnecting), "после таймаутов рукопожатия нет Reconnecting");
    CHECK(!obs.has(Vpn::ConnectionState::Error), "таймауты рукопожатия дали Error");
    CHECK(obs.reasons.empty(), "причина обрыва при живом туннеле");
}

// ------------------------------------------------------------------------------------------------
// On-Demand (2026-09-30).
static NETunnelProviderManager *managerWithOnDemand(HarnessSession *s, BOOL enabled)
{
    NETunnelProviderManager *m = newManager(@"mgr-1", @"cfg-1", s);
    m.onDemandRules = @[[[[NEOnDemandRuleConnect alloc] init] autorelease]];
    m.onDemandEnabled = enabled;
    g_managers = [@[m] retain];
    g_loadMode = LoadMode::Deliver;
    return m;
}

// Сохранение старта идёт БЕЗ правила (даже если оно осталось от прошлой сессии); правило
// взводится только после подтверждённого рукопожатия.
static void test_on_demand_armed_after_handshake()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnected);
    s.runtimeGeneration = @"run-1";
    s.statusReply = statusReply(@"run-1", @"cfg-1", 0, 0); // рукопожатия ещё нет
    NETunnelProviderManager *m = managerWithOnDemand(s, YES);
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, [] { IosController::Instance()->checkStatus(); });
    poll.start(30);
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig(5000, 3));
    spin(260);
    CHECK(s.startCalls == 1, "туннель не стартовал");
    CHECK(!g_nativeLog.empty() && g_nativeLog.front() == "save:od=0", "старт сохранил профиль со взведённым правилом");
    CHECK(!m.isOnDemandEnabled, "правило взведено до подтверждения рукопожатия");
    s.statusReply = statusReply(@"run-1", @"cfg-1", (long long)[[NSDate date] timeIntervalSince1970], 5000);
    spin(200);
    CHECK(m.isOnDemandEnabled, "после рукопожатия правило не взведено");
    CHECK(m.onDemandRules.count == 1 && [m.onDemandRules.firstObject isKindOfClass:[NEOnDemandRuleConnect class]],
          "нет правила «подключать всегда»");
    CHECK(!g_nativeLog.empty() && g_nativeLog.back() == "save:od=1", "взвод правила не сохранён");
    CHECK(s.stopCalls == 0, "взвод правила погасил туннель");
    const size_t saves = g_nativeLog.size();
    spin(200);
    CHECK(g_nativeLog.size() == saves, "правило сохраняется повторно на каждом опросе");
}

static HarnessSession *liveSessionWithOnDemand(NETunnelProviderManager **manager, NEVPNStatus status = NEVPNStatusConnected)
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(status);
    s.runtimeGeneration = @"run-1";
    s.stopWritesUserInitiated = YES;
    *manager = managerWithOnDemand(s, YES);
    IosController::Instance()->requestReconcileStatus();
    spin(60);
    obs.clear();
    g_nativeLog.clear();
    return s;
}

// Стоп приложения при взведённом правиле: сначала сохранить «правило снято», потом stopTunnel.
static void test_stop_disarms_on_demand_before_stop()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m);
    g_saveDelayMs = 80;
    setIntent("i-off", "off");
    IosController::Instance()->disconnectVpn();
    spin(40);
    CHECK(s.stopCalls == 0, "stopTunnel раньше, чем снято правило: iOS поднимет туннель заново");
    spin(160);
    CHECK(s.stopCalls == 1, "stopTunnel не вызван после снятия правила");
    CHECK(g_nativeLog.size() == 2 && g_nativeLog[0] == "save:od=0" && g_nativeLog[1] == "stop", "порядок: снять правило → stop");
    CHECK(!m.isOnDemandEnabled, "правило осталось взведённым после стопа");
    CHECK(obs.has(Vpn::ConnectionState::Disconnected), "нет Disconnected");
    CHECK(obs.reasons.size() == 1, "причина стопа не одна");
    if (!obs.reasons.empty()) {
        CHECK(obs.reasons[0].first == QStringLiteral("expected_app_stop"), "стоп приложения помечен не expected_app_stop");
        CHECK(!obs.reasons[0].second, "стоп приложения помечен intentional");
    }
}

// Правило не взведено — стоп синхронный, без сохранений (поведение до On-Demand).
static void test_stop_without_on_demand_is_immediate()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = adoptLiveSession();
    g_nativeLog.clear();
    IosController::Instance()->disconnectVpn();
    CHECK(s.stopCalls == 1, "без правила стоп перестал быть синхронным");
    spin(80);
    CHECK(g_nativeLog.size() == 1 && g_nativeLog[0] == "stop", "лишнее сохранение профиля при стопе без правила");
}

// «Выключить» при уже опущенном туннеле и взведённом правиле (iOS погасила сама): правило снять,
// гасить нечего.
static void test_stop_when_down_disarms_on_demand()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m, NEVPNStatusDisconnected);
    IosController::Instance()->disconnectVpn();
    CHECK(obs.has(Vpn::ConnectionState::Disconnected), "терминал стопа при опущенном туннеле не отдан сразу");
    spin(80);
    CHECK(g_nativeLog.size() == 1 && g_nativeLog[0] == "save:od=0", "правило не снято при опущенном туннеле");
    CHECK(!m.isOnDemandEnabled, "правило осталось взведённым");
    CHECK(s.stopCalls == 0, "stopTunnel по опущенному туннелю");
}

// То же, но iOS успела поднять туннель по правилу, пока сохранялось его снятие: гасим.
static void test_stop_when_down_stops_revived_session()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m, NEVPNStatusDisconnected);
    g_saveDelayMs = 80;
    IosController::Instance()->disconnectVpn();
    spin(20);
    s.hStatus = NEVPNStatusConnecting; // On-Demand
    notifyStatus(s);
    obs.clear();
    spin(200);
    CHECK(s.stopCalls == 1, "туннель, поднятый iOS во время снятия правила, не погашен");
    CHECK(obs.reasons.size() == 1, "нет причины стопа");
    if (!obs.reasons.empty()) {
        CHECK(obs.reasons[0].first == QStringLiteral("expected_app_stop"), "стоп поднятой iOS сессии не expected_app_stop");
        CHECK(!obs.reasons[0].second, "стоп приложения помечен intentional");
    }
}

// Системный демон не ответил на сохранение: стоп всё равно выполняется (по дедлайну).
static void test_stop_not_lost_when_disarm_save_silent()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m);
    g_saveMode = SaveMode::Never;
    IosController::Instance()->disconnectVpn();
    spin(100);
    CHECK(s.stopCalls == 0, "стоп не дождался дедлайна сохранения");
    spin(W(300, 3300));
    CHECK(s.stopCalls == 1, "молчание сохранения съело стоп");
}

// Сохранение отклонено (экземпляр устарел): перечитать, повторить, погасить — ровно один стоп.
static void test_stop_after_disarm_save_error_retries()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m);
    g_sysOnDemand = 1; // отклонённое сохранение правило в системе не снимает — перезагрузка вернёт YES
    g_saveMode = SaveMode::ErrorOnce;
    IosController::Instance()->disconnectVpn();
    spin(150);
    CHECK(s.stopCalls == 1, "после ошибки сохранения стоп не выполнен ровно один раз");
    CHECK(g_nativeLog.size() == 3 && g_nativeLog[0] == "save:od=0" && g_nativeLog[1] == "save:od=0" && g_nativeLog[2] == "stop",
          "нет повтора сохранения перед стопом");
    CHECK(!m.isOnDemandEnabled, "правило осталось взведённым");
}

// Туннель погас, потому что включили другой VPN: наш профиль в системе уже не активный, а у
// экземпляра в памяти isEnabled ещё YES. Снятие правила не должно сохранить его «активным» —
// иначе «выключить» в Tribe отключало бы чужой VPN.
static void test_stop_when_down_does_not_steal_active_vpn()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m, NEVPNStatusDisconnected);
    m.enabled = YES;       // устаревший экземпляр
    g_prefsEnabled = 0;    // система: активен другой VPN
    g_savedEnabled.clear();
    IosController::Instance()->disconnectVpn();
    spin(80);
    CHECK(g_savedEnabled.size() == 1, "правило не снято");
    if (!g_savedEnabled.empty())
        CHECK(!g_savedEnabled[0], "снятие правила сохранило наш профиль активным — чужой VPN будет отключён");
    CHECK(s.stopCalls == 0, "stopTunnel по опущенному туннелю");
}

// Правило взвёл другой процесс (команда «включить», переключатель в Настройках): экземпляр в
// памяти говорит «не взведено», система — «взведено». Стоп обязан идти через свежую загрузку.
static void test_stop_disarms_rule_armed_elsewhere()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m);
    m.onDemandEnabled = NO; // устаревший экземпляр
    g_sysOnDemand = 1;
    IosController::Instance()->disconnectVpn();
    CHECK(s.stopCalls == 0, "стоп без свежей загрузки профиля: правило другого процесса осталось взведённым");
    spin(100);
    CHECK(s.stopCalls == 1, "stopTunnel не вызван");
    CHECK(g_sysOnDemand == 0, "правило в системе осталось взведённым");
    CHECK(g_nativeLog.size() == 2 && g_nativeLog[0] == "save:od=0" && g_nativeLog[1] == "stop", "порядок: снять правило → stop");
}

// Правила в профиле есть, но в системе правило снято (после паузы/выключения): стоп — после
// свежей загрузки, без лишнего сохранения.
static void test_stop_with_disarmed_rules_skips_save()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m);
    m.onDemandEnabled = NO;
    g_sysOnDemand = 0;
    IosController::Instance()->disconnectVpn();
    spin(60);
    CHECK(s.stopCalls == 1, "stopTunnel не вызван");
    CHECK(g_nativeLog.size() == 1 && g_nativeLog[0] == "stop", "лишнее сохранение профиля при снятом правиле");
}

// «Выключить» и сразу «включить», пока снятие правила ещё сохраняется: Connect адоптирует живую
// сессию, стоп отменён — правило обязано вернуться (иначе сессия осталась бы без защиты).
static void test_quick_off_on_rearms_adopted_session()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m);
    g_sysOnDemand = 1;
    s.statusReply = statusReply(@"run-1", @"cfg-1", (long long)[[NSDate date] timeIntervalSince1970], 5000);
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, [] { IosController::Instance()->checkStatus(); });
    poll.start(30);
    spin(80); // runtime-поколение сессии известно, рукопожатие подтверждено, правило взведено
    g_saveDelayMs = 80;
    g_nativeLog.clear();
    SignalTap tap;
    tap.attach();
    IosController::Instance()->disconnectVpn();
    spin(20);
    setIntent("i-resume-2", "resume");
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(500);
    CHECK(s.stopCalls == 0, "стоп выполнен поверх более нового Connect");
    CHECK(obs.live == 1, "живая сессия не адоптирована");
    CHECK(g_sysOnDemand == 1, "адоптированная сессия осталась без правила On-Demand");
    // Внешний обрыв адоптированной сессии — не «наш стоп» (флаг отменённого стопа снят).
    obs.clear();
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(20);
    CHECK(obs.reasons.size() == 1, "нет причины обрыва");
    if (!obs.reasons.empty())
        CHECK(obs.reasons[0].first != QStringLiteral("expected_app_stop"), "обрыв адоптированной сессии помечен отменённым стопом приложения");
}

// Сохранение снятия дошло ПОСЛЕ дедлайна: стоп уже был выполнен с ещё взведённым правилом, iOS
// подняла туннель заново — опоздавшее снятие гасит и эту сессию как стоп приложения.
static void test_late_disarm_stops_revived_session()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m);
    g_sysOnDemand = 1;
    g_saveDelayMs = W(450, 3600);
    IosController::Instance()->disconnectVpn();
    spin(W(300, 3300));
    CHECK(s.stopCalls == 1, "по дедлайну сохранения стоп не выполнен");
    CHECK(g_sysOnDemand == 1, "модель: правило ещё взведено");
    s.hStatus = NEVPNStatusConnecting; // On-Demand поднял туннель заново
    notifyStatus(s);
    s.hStatus = NEVPNStatusConnected;
    notifyStatus(s);
    obs.clear();
    spin(350);
    CHECK(g_sysOnDemand == 0, "опоздавшее снятие правила не дошло");
    CHECK(s.stopCalls == 2, "сессия, поднятая iOS до снятия правила, не погашена");
    CHECK(obs.reasons.size() == 1, "нет причины стопа");
    if (!obs.reasons.empty()) {
        CHECK(obs.reasons[0].first == QStringLiteral("expected_app_stop"), "стоп поднятой iOS сессии не expected_app_stop");
        CHECK(!obs.reasons[0].second, "стоп приложения помечен intentional");
    }
}

static HarnessSession *startedSessionAwaitingHandshake(NETunnelProviderManager **manager, QTimer *poll)
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnected);
    s.runtimeGeneration = @"run-1";
    s.statusReply = statusReply(@"run-1", @"cfg-1", 0, 0);
    *manager = managerWithOnDemand(s, NO);
    g_sysOnDemand = 0;
    QObject::connect(poll, &QTimer::timeout, [] { IosController::Instance()->checkStatus(); });
    poll->start(30);
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig(5000, 3));
    spin(260);
    return s;
}

// Пауза/выключение из другого процесса раньше подтверждения рукопожатия: правило не взводим.
static void test_arm_skipped_when_intent_paused()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    HarnessSession *s = startedSessionAwaitingHandshake(&m, &poll);
    CHECK(s.startCalls == 1, "туннель не стартовал");
    setIntent("i-pause", "pause");
    s.statusReply = statusReply(@"run-1", @"cfg-1", (long long)[[NSDate date] timeIntervalSince1970], 5000);
    spin(200);
    CHECK(g_sysOnDemand == 0, "правило взведено при намерении «пауза»");
}

// Пауза пришла, пока сохранялся взвод (команда прочитала профиль до нашего сохранения и правило
// не сняла): после сохранения правило снимается, сессию своим стопом не помечаем.
static void test_arm_cleanup_when_pause_lands_during_save()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    HarnessSession *s = startedSessionAwaitingHandshake(&m, &poll);
    g_saveDelayMs = 100;
    s.statusReply = statusReply(@"run-1", @"cfg-1", (long long)[[NSDate date] timeIntervalSince1970], 5000);
    spin(70);  // рукопожатие подтверждено, сохранение взвода в полёте
    poll.stop();
    setIntent("i-pause", "pause");
    s.hStatus = NEVPNStatusDisconnected; // команда «пауза» погасила туннель сама
    notifyStatus(s);
    obs.clear();
    s.hStatus = NEVPNStatusConnecting;   // взвод сохранился → iOS подняла туннель по правилу
    QTimer::singleShot(120, qApp, [s] { notifyStatus(s); });
    spin(400);
    CHECK(g_sysOnDemand == 0, "правило осталось взведённым после паузы");
    CHECK(s.stopCalls == 1, "сессия, поднятая iOS после паузы, не погашена");
    CHECK(obs.reasons.size() == 1, "нет причины стопа");
    if (!obs.reasons.empty())
        CHECK(obs.reasons[0].first != QStringLiteral("expected_app_stop"), "уборка после паузы помечена стопом приложения");
}

// Connect пришёл, пока снималось правило для стопа: стоп отменён, живая сессия адоптируется.
#ifndef HARNESS_OLD
// ---- AVPN (iOS data watch, build 141): On-Demand arming after leaving the screen, the `watch` block of
// the status reply, the plan file. Decisions: IosBackgroundArm.h, BackgroundHoldBook.h (pure tests in
// IosDataWatchTests.cpp); here the real controller over the model of the system's rule store.
// The app is on the screen again: the controller learns it from the system on its own status poll.
static void harnessReturnToScreen()
{
    IosController::Instance()->setAppActiveProbe([] { return true; });
    IosController::Instance()->checkStatus();
    spin(30);
    IosController::Instance()->setAppActiveProbe([] { return false; });
}

struct BgArmEvents {
    std::vector<std::string> lines;
    QMetaObject::Connection connection;
    BgArmEvents()
    {
        // Build 147: the same signal now also carries the arming decisions (`on_demand_arm ...`, ArmEvents
        // below); this tap keeps to the lines of the background arming it was written for.
        connection = QObject::connect(IosController::Instance(), &IosController::onDemandBackgroundEvent,
                                      [this](const QString &line) {
                                          if (!line.startsWith(QLatin1String("on_demand_arm "))) lines.push_back(line.toStdString());
                                      });
    }
    ~BgArmEvents() { QObject::disconnect(connection); }
    bool lastStartsWith(const char *prefix) const
    {
        return !lines.empty() && lines.back().compare(0, std::strlen(prefix), prefix) == 0;
    }
};

// The user leaves the app right after Connect: the handshake is not confirmed yet. The app holds
// background time, the existing status poll confirms the handshake, the existing arming arms the rule.
static void test_bg_arm_holds_until_handshake()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    HarnessSession *s = startedSessionAwaitingHandshake(&m, &poll);
    BgArmEvents events;
    IosController::Instance()->noteAppBackground(true, 5000);
    CHECK(g_bgBegins == 1 && g_bgEnds == 0, "background time not taken for the arming");
    CHECK(events.lines.size() == 2
              && events.lines[0] == "on_demand_state armed=0 session=up proto=awg pending=0 handshake=awaiting"
              && events.lines[1] == "on_demand_bg_arm hold max_ms=5000",
          "the state of the rule and the hold are not journaled at the transition to background");
    spin(150);
    CHECK(g_bgEnds == 0 && !m.isOnDemandEnabled, "the hold ended or the rule was armed before the handshake");
    s.statusReply = statusReply(@"run-1", @"cfg-1", (long long)[[NSDate date] timeIntervalSince1970], 5000);
    spin(250);
    CHECK(m.isOnDemandEnabled, "the rule is not armed after the handshake came in the background");
    CHECK(g_bgBegins == 1 && g_bgEnds == 1, "background time not given back after the arming");
    CHECK(events.lastStartsWith("on_demand_bg_arm result=armed"), "result=armed not journaled");
    CHECK(s.stopCalls == 0, "the arming stopped the tunnel");
    // The next transition to background finds the rule armed: nothing to hold.
    IosController::Instance()->noteAppBackground(true, 5000);
    CHECK(g_bgBegins == 1 && events.lastStartsWith("on_demand_bg_arm result=not_needed why=armed"), "an armed session held background time again");
}

// No handshake within the bound: the hold is given back, the rule is NOT armed (only a proven session).
static void test_bg_arm_times_out()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    startedSessionAwaitingHandshake(&m, &poll);
    BgArmEvents events;
    IosController::Instance()->noteAppBackground(true, 150);
    CHECK(g_bgBegins == 1, "no hold");
    spin(100);
    CHECK(g_bgEnds == 0, "released before its bound");
    spin(300);
    CHECK(g_bgEnds == 1 && events.lastStartsWith("on_demand_bg_arm result=timeout"), "the hold outlived its bound");
    CHECK(!m.isOnDemandEnabled, "a session without a confirmed handshake was armed");
    const size_t lines = events.lines.size();
    spin(150);
    CHECK(g_bgEnds == 1 && events.lines.size() == lines, "released or journaled twice");
}

// Flag off (the default): exactly build 139 - nothing held, nothing journaled.
static void test_bg_arm_flag_off_is_silent()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    HarnessSession *s = startedSessionAwaitingHandshake(&m, &poll);
    BgArmEvents events;
    IosController::Instance()->noteAppBackground(false, 5000);
    spin(100);
    CHECK(g_bgBegins == 0 && g_bgEnds == 0 && events.lines.empty(), "with the flag off the background transition did something");
    // The arming itself is untouched by the flag: a handshake seen by the running app still arms.
    s.statusReply = statusReply(@"run-1", @"cfg-1", (long long)[[NSDate date] timeIntervalSince1970], 5000);
    spin(250);
    CHECK(m.isOnDemandEnabled && g_bgBegins == 0 && g_bgEnds == 0 && events.lines.empty(), "the existing arming changed or touched the guard");
    harnessReturnToScreen();
    CHECK(events.lines.empty() && g_bgEnds == 0, "the return to the screen did something without a hold");
}

static void test_bg_arm_not_needed_without_session()
{
    BgArmEvents events;
    IosController::Instance()->noteAppBackground(true, 5000);
    CHECK(g_bgBegins == 0, "background time taken with no tunnel");
    CHECK(events.lines.size() == 2 && events.lines[0] == "on_demand_state armed=0 session=down proto=- pending=0 handshake=done"
              && events.lines[1] == "on_demand_bg_arm result=not_needed why=no_session",
          "no session: state and not_needed are not journaled");
}

// Back on the screen before the handshake: the hold is given back, the running app arms as before.
static void test_bg_arm_foreground_releases()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    startedSessionAwaitingHandshake(&m, &poll);
    BgArmEvents events;
    IosController::Instance()->noteAppBackground(true, 5000);
    // Review mutant W16: nobody tells the controller about the return - it asks the system itself
    // on its own status poll, so the hold cannot outlive the return because a caller forgot.
    IosController::Instance()->checkStatus();
    spin(30);
    CHECK(g_bgBegins == 1 && g_bgEnds == 0, "the hold was given back while the app is still in the background");
    harnessReturnToScreen();
    CHECK(g_bgBegins == 1 && g_bgEnds == 1, "the hold is not given back on the screen");
    CHECK(events.lastStartsWith("on_demand_bg_arm result=not_needed why=foreground"), "foreground release not journaled");
    harnessReturnToScreen();
    CHECK(g_bgEnds == 1 && events.lines.size() == 3, "a second poll on the screen released again");
}

// iOS ends the background time itself: the owner is told, nothing is released twice.
static void test_bg_arm_system_expiry()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    startedSessionAwaitingHandshake(&m, &poll);
    BgArmEvents events;
    IosController::Instance()->noteAppBackground(true, 5000);
    CHECK(g_bgBegins == 1 && bool(g_bgExpire), "no hold");
    std::function<void()> expire = g_bgExpire;
    expire();
    CHECK(g_bgEnds == 1 && events.lastStartsWith("on_demand_bg_arm result=timeout why=expired"), "expiry by the system not handled");
    const size_t lines = events.lines.size();
    spin(120);
    harnessReturnToScreen();
    CHECK(g_bgEnds == 1 && events.lines.size() == lines, "after the expiry the hold was released or journaled again");
    CHECK(!m.isOnDemandEnabled, "the rule was armed without a handshake");
}

// iOS refuses background time: no hold, journaled, the app goes on as build 139.
static void test_bg_arm_refused_by_system()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    startedSessionAwaitingHandshake(&m, &poll);
    BgArmEvents events;
    g_bgRefuse = true;
    IosController::Instance()->noteAppBackground(true, 5000);
    CHECK(g_bgBegins == 0 && g_bgEnds == 0 && events.lastStartsWith("on_demand_bg_arm result=timeout why=denied"), "a refusal is not journaled");
    spin(120);
    harnessReturnToScreen();
    CHECK(g_bgEnds == 0 && events.lines.size() == 2, "a refused hold was released");
}

// The tunnel-restart guard holds the same task: the arming finishing must not take its background time.
static void test_bg_arm_keeps_restart_guard_time()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    HarnessSession *s = startedSessionAwaitingHandshake(&m, &poll);
    int restartExpired = 0;
    CHECK(AvpnBackgroundGuard_begin([&restartExpired] { ++restartExpired; }) && g_bgBegins == 1, "the restart guard got no background time");
    BgArmEvents events;
    IosController::Instance()->noteAppBackground(true, 5000);
    CHECK(g_bgBegins == 1, "a second system task was started for the arming");
    s.statusReply = statusReply(@"run-1", @"cfg-1", (long long)[[NSDate date] timeIntervalSince1970], 5000);
    spin(250);
    CHECK(m.isOnDemandEnabled && events.lastStartsWith("on_demand_bg_arm result=armed"), "not armed");
    CHECK(g_bgEnds == 0, "the arming finished and ended the task the restart guard still holds");
    AvpnBackgroundGuard_end();
    CHECK(g_bgEnds == 1 && restartExpired == 0, "the restart guard could not end its own hold");
}

// The `watch` block of the status reply reaches the facade with the session of the SAME reply; a build
// 139 extension (no block) gives a snapshot without it.
static void test_watch_block_forwarded()
{
    HarnessSession *s = adoptLiveSession();
    std::vector<QVariantMap> snapshots;
    QObject::connect(IosController::Instance(), &IosController::tunnelWatchSnapshot,
                     [&snapshots](const QVariantMap &snapshot) { snapshots.push_back(snapshot); });
    const long long now = (long long)[[NSDate date] timeIntervalSince1970];
    NSMutableDictionary *reply = [[statusReply(@"run-1", @"cfg-1", now, 5000) mutableCopy] autorelease];
    reply[@"watch"] = @{@"enabled": @YES, @"verdict": @"no_data", @"since_ms": @(1800000000000LL), @"cycles": @3,
                        @"probe": @"silent", @"would_switch": @YES, @"switch_seq": @0, @"switches": @[]};
    s.statusReply = reply;
    // An ordinary status poll (all there is with the flag off) never gives a snapshot.
    IosController::Instance()->checkStatus();
    spin(120);
    CHECK(snapshots.empty(), "a status poll nobody asked a snapshot from gave one");
    IosController::Instance()->requestStatusSnapshot();
    spin(120);
    CHECK(snapshots.size() == 1, "one request - one snapshot");
    IosController::Instance()->checkStatus();
    spin(120);
    CHECK(snapshots.size() == 1, "the poll after the answered request gave a second snapshot");
    if (!snapshots.empty()) {
        const QVariantMap watch = snapshots.back().value(QStringLiteral("watch")).toMap();
        const QVariantMap session = snapshots.back().value(QStringLiteral("session")).toMap();
        CHECK(watch.value(QStringLiteral("verdict")).toString() == QLatin1String("no_data")
                  && watch.value(QStringLiteral("enabled")).typeId() == QMetaType::Bool && watch.value(QStringLiteral("enabled")).toBool()
                  && watch.value(QStringLiteral("cycles")).toInt() == 3 && watch.value(QStringLiteral("since_ms")).toLongLong() == 1800000000000LL
                  && watch.value(QStringLiteral("would_switch")).toBool(),
              "the watch block did not arrive as sent");
        CHECK(session.value(QStringLiteral("node_id")).toString() == QLatin1String("9")
                  && session.value(QStringLiteral("generation")).toString() == QLatin1String("run-1"),
              "the snapshot does not carry the session of its own reply");
    }
    // A build 139 extension: no `watch` key at all.
    s.statusReply = statusReply(@"run-1", @"cfg-1", now, 6000);
    IosController::Instance()->requestStatusSnapshot();
    spin(120);
    CHECK(snapshots.size() == 2 && !snapshots.back().contains(QStringLiteral("watch"))
              && snapshots.back().value(QStringLiteral("session")).toMap().value(QStringLiteral("node_id")).toString() == QLatin1String("9"),
          "a reply without the block must give a snapshot without it");
    // A block that is not an object is dropped, the reply itself still applies.
    NSMutableDictionary *junk = [[statusReply(@"run-1", @"cfg-1", now, 7000) mutableCopy] autorelease];
    junk[@"watch"] = @"no_data";
    s.statusReply = junk;
    IosController::Instance()->requestStatusSnapshot();
    spin(120);
    CHECK(snapshots.size() == 3 && !snapshots.back().contains(QStringLiteral("watch")), "a garbled block was passed on");
}

// A snapshot request cancels the replies of requests sent before it: what the facade adopts was asked
// AFTER the return to the foreground.
static void test_status_snapshot_drops_older_reply()
{
    HarnessSession *s = adoptLiveSession();
    std::vector<QVariantMap> snapshots;
    QObject::connect(IosController::Instance(), &IosController::tunnelWatchSnapshot,
                     [&snapshots](const QVariantMap &snapshot) { snapshots.push_back(snapshot); });
    const long long now = (long long)[[NSDate date] timeIntervalSince1970];
    NSMutableDictionary *old = [[statusReply(@"run-1", @"cfg-1", now, 5000) mutableCopy] autorelease];
    old[@"watch"] = @{@"enabled": @YES, @"verdict": @"none"};
    s.statusReply = old;
    s.statusReplyDelayMs = 80; // the reply to the request below is still in flight when the snapshot is asked for
    IosController::Instance()->checkStatus();
    spin(20);
    NSMutableDictionary *fresh = [[statusReply(@"run-1", @"cfg-1", now, 9000) mutableCopy] autorelease];
    fresh[@"watch"] = @{@"enabled": @YES, @"verdict": @"no_data"};
    s.statusReply = fresh;
    IosController::Instance()->requestStatusSnapshot();
    spin(260);
    CHECK(snapshots.size() == 1, "the reply asked for before the snapshot request was adopted too");
    CHECK(!snapshots.empty() && snapshots.back().value(QStringLiteral("watch")).toMap().value(QStringLiteral("verdict")).toString()
                                     == QLatin1String("no_data"),
          "the snapshot is not the one asked for after the request");
}

// Stage 2, second review R5: the extension has no engine (an in-place switch failed and nothing could
// be started again). Its reply says so and carries no counters: the app is told, and nothing judges a
// handshake by a reply that has none.
static void test_engine_down_reply_is_told_and_judges_nothing()
{
    HarnessSession *s = adoptLiveSession();
    int told = 0;
    std::vector<QVariantMap> metadata;
    QObject::connect(IosController::Instance(), &IosController::tunnelEngineDown, [&told] { ++told; });
    QObject::connect(IosController::Instance(), &IosController::sessionMetadataChanged,
                     [&metadata](const QVariantMap &m) { metadata.push_back(m); });
    const long long now = (long long)[[NSDate date] timeIntervalSince1970];
    s.statusReply = statusReply(@"run-1", @"cfg-1", now, 5000);
    IosController::Instance()->checkStatus();
    spin(120);
    CHECK(told == 0, "a healthy reply said the engine is down");
    const size_t before = obs.states.size();
    s.statusReply = @{@"session_metadata": @{@"schema_version": @1, @"generation": @"run-1", @"configuration_generation": @"cfg-1",
                                             @"node_id": @"12", @"switch_seq": @2, @"switch_why": @"no_data"},
                      @"engine_down": @YES};
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, [] { IosController::Instance()->checkStatus(); });
    poll.start(30);
    spin(600);
    poll.stop();
    CHECK(told >= 1, "the reply without an engine was not told to the app");
    CHECK(!metadata.empty() && metadata.back().value(QStringLiteral("node_id")).toString() == QLatin1String("12")
              && metadata.back().value(QStringLiteral("switch_seq")).toInt() == 2,
          "the session of that reply (where the tunnel stands) did not reach the app");
    CHECK(obs.states.size() == before, "a reply without counters changed the connection state");
    CHECK(!obs.has(Vpn::ConnectionState::Reconnecting) && !obs.has(Vpn::ConnectionState::Error),
          "a reply without counters was judged as a handshake timeout");
    CHECK(obs.reasons.empty(), "a disconnect reason for a live session");
    // Not a flag of the reply's type: a string or a missing key is not "down".
    const int toldBefore = told;
    NSMutableDictionary *junk = [[statusReply(@"run-1", @"cfg-1", now, 9000) mutableCopy] autorelease];
    junk[@"engine_down"] = @[@1];
    s.statusReply = junk;
    IosController::Instance()->checkStatus();
    spin(120);
    CHECK(told == toldBefore, "a garbled engine_down was taken for the truth");
}

// The same reply while a handshake is still awaited (the twin of handshake_timeout_stop_not_intentional,
// whose reply with counters gives Reconnecting after two timeouts): no counters - no timeout is counted.
static void test_engine_down_reply_is_not_a_handshake_timeout()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnected);
    s.runtimeGeneration = @"run-5";
    s.statusReply = @{@"session_metadata": @{@"schema_version": @1, @"generation": @"run-5", @"configuration_generation": @"cfg-5",
                                             @"node_id": @"9"},
                      @"engine_down": @YES};
    g_managers = [@[newManager(@"mgr-1", @"cfg-5", s)] retain];
    int told = 0;
    QObject::connect(IosController::Instance(), &IosController::tunnelEngineDown, [&told] { ++told; });
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, [] { IosController::Instance()->checkStatus(); });
    poll.start(30);
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig(150, 2));
    spin(1200);
    CHECK(s.startCalls == 1, "the tunnel did not start");
    CHECK(told >= 1, "the reply without an engine was not told to the app");
    CHECK(!obs.has(Vpn::ConnectionState::Reconnecting), "a reply without counters was counted as a handshake timeout");
    CHECK(!obs.has(Vpn::ConnectionState::Error) && s.stopCalls == 0, "a reply without counters stopped the tunnel");
}

static NSURL *g_planContainer = nil;
@interface NSFileManager (HarnessWatchPlan)
- (NSURL *)harness_containerURLForSecurityApplicationGroupIdentifier:(NSString *)identifier;
@end
@implementation NSFileManager (HarnessWatchPlan)
- (NSURL *)harness_containerURLForSecurityApplicationGroupIdentifier:(NSString *)identifier
{
    return [identifier isEqualToString:@"group.hk.wellwon.tribe"] ? g_planContainer : nil;
}
@end

// The plan file: the exact bytes, in the App Group container, replaced atomically; no container or an
// empty body - nothing is written.
static void test_watch_plan_file_written()
{
    method_exchangeImplementations(
        class_getInstanceMethod([NSFileManager class], @selector(containerURLForSecurityApplicationGroupIdentifier:)),
        class_getInstanceMethod([NSFileManager class], @selector(harness_containerURLForSecurityApplicationGroupIdentifier:)));
    NSString *dir = [NSTemporaryDirectory() stringByAppendingPathComponent:[[NSUUID UUID] UUIDString]];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *file = [dir stringByAppendingPathComponent:@"TribeWatchPlan.json"];
    g_planContainer = nil;
    CHECK(!IosController::Instance()->writeTunnelWatchPlanFile(QByteArrayLiteral("{\"schema\":1}")), "written without a container");
    g_planContainer = [NSURL fileURLWithPath:dir];
    CHECK(!IosController::Instance()->writeTunnelWatchPlanFile(QByteArray()), "an empty plan was written");
    CHECK(![[NSFileManager defaultManager] fileExistsAtPath:file], "a file appeared for an empty plan");
    const QByteArray first = QByteArrayLiteral("{\"schema\":1,\"features\":{\"ios_tunnel_watch\":true}}");
    CHECK(IosController::Instance()->writeTunnelWatchPlanFile(first), "the plan is not written");
    NSData *onDisk = [NSData dataWithContentsOfFile:file];
    CHECK(onDisk && QByteArray((const char *)onDisk.bytes, (qsizetype)onDisk.length) == first, "the bytes on disk are not the plan");
    // Stage 2: the plan may hold node keys - it never goes into a device backup.
    NSNumber *excluded = nil;
    [[NSURL fileURLWithPath:file] getResourceValue:&excluded forKey:NSURLIsExcludedFromBackupKey error:nil];
    CHECK(excluded.boolValue, "the plan file is not excluded from backups");
    const QByteArray second = QByteArrayLiteral("{\"schema\":1,\"features\":{\"ios_tunnel_watch\":false}}");
    CHECK(IosController::Instance()->writeTunnelWatchPlanFile(second), "the plan is not rewritten");
    onDisk = [NSData dataWithContentsOfFile:file];
    CHECK(onDisk && QByteArray((const char *)onDisk.bytes, (qsizetype)onDisk.length) == second, "the kill switch did not reach the file");
    excluded = nil; // an atomic write makes a new file: the mark has to be set after every write
    [[NSURL fileURLWithPath:file] getResourceValue:&excluded forKey:NSURLIsExcludedFromBackupKey error:nil];
    CHECK(excluded.boolValue, "the rewritten plan file is not excluded from backups");
    NSArray *left = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:nil];
    CHECK(left.count == 2 && [left containsObject:@"TribeWatchPlan.lock"], "the directory holds the plan and its lock, and no temporary file");

    // Third review, T4: the file has a second writer (the extension takes the spare nodes' keys out).
    // Both hold TribeWatchPlan.lock for their write: while the other side holds it, our write waits.
    NSString *lockPath = [dir stringByAppendingPathComponent:@"TribeWatchPlan.lock"];
    const auto elapsedMsWhileLockedFor = [&](int holdMs, const QByteArray &body) {
        const int fd = open(lockPath.fileSystemRepresentation, O_CREAT | O_RDWR, 0600);
        CHECK(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0, "the test could not take the plan's lock");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)holdMs * NSEC_PER_MSEC), dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
            flock(fd, LOCK_UN);
            close(fd);
        });
        const NSTimeInterval before = [NSDate timeIntervalSinceReferenceDate];
        CHECK(IosController::Instance()->writeTunnelWatchPlanFile(body), "the plan is not written");
        return (int)(([NSDate timeIntervalSinceReferenceDate] - before) * 1000);
    };
    const QByteArray third = QByteArrayLiteral("{\"schema\":2,\"seq\":3}");
    const int waited = elapsedMsWhileLockedFor(120, third);
    CHECK(waited >= 100, "the write did not wait for the other writer to release the lock");
    CHECK(waited < 240, "the write waited longer than the other writer held the lock");
    onDisk = [NSData dataWithContentsOfFile:file];
    CHECK(onDisk && QByteArray((const char *)onDisk.bytes, (qsizetype)onDisk.length) == third, "the plan written after the wait is not on disk");
    // A lock that is not released: the wait is bounded and the plan is written all the same - the kill
    // switch must reach the file.
    const QByteArray fourth = QByteArrayLiteral("{\"schema\":2,\"seq\":4,\"features\":{\"ios_tunnel_watch\":false}}");
    const int bounded = elapsedMsWhileLockedFor(900, fourth);
    CHECK(bounded >= 200 && bounded < 700, "the wait for the lock is not bounded at about a quarter of a second");
    onDisk = [NSData dataWithContentsOfFile:file];
    CHECK(onDisk && QByteArray((const char *)onDisk.bytes, (qsizetype)onDisk.length) == fourth, "a held lock kept the kill switch out of the file");
    spin(800); // the test's lock is released
    // The lock is free again after our own write.
    const int fd = open(lockPath.fileSystemRepresentation, O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0, "our write left the lock taken");
    if (fd >= 0) {
        flock(fd, LOCK_UN);
        close(fd);
    }
    [[NSFileManager defaultManager] removeItemAtPath:dir error:nil];
    g_planContainer = nil;
}
#endif // HARNESS_OLD

static void test_connect_during_disarm_cancels_stop()
{
    NETunnelProviderManager *m = nil;
    HarnessSession *s = liveSessionWithOnDemand(&m);
    g_saveDelayMs = 80;
    SignalTap tap;
    tap.attach();
    IosController::Instance()->disconnectVpn();
    spin(20);
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(250);
    CHECK(s.stopCalls == 0, "стоп выполнен поверх более нового Connect");
    CHECK(obs.live == 1, "живая сессия не адоптирована");
    CHECK(!obs.has(Vpn::ConnectionState::Error), "Error при живой сессии");
}

// C3/K3: Connect поверх живого своего профиля — без Error, liveSessionFound ДО статуса.
static void test_connect_over_live_session()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusConnected);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    SignalTap tap;
    tap.attach();
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(80);
    CHECK(!obs.has(Vpn::ConnectionState::Error), "Connect поверх живого профиля эмитил Error");
    CHECK(obs.live == 1, "нет liveSessionFound");
    CHECK(!obs.log.empty() && obs.log.front() == "live", "liveSessionFound не раньше статуса");
    CHECK(obs.has(Vpn::ConnectionState::Connecting) || obs.has(Vpn::ConnectionState::Connected), "реальный статус не переслан");
    CHECK(s.startCalls == 0, "старт поверх живого туннеля");
}

// Ревью REV-2 (K3): Connect, пока свой профиль гасится (стоп из Настроек в пути) — это не живая
// сессия: без liveSessionFound/Error, терминал старой сессии и её причина фасаду не уходят,
// после реального Disconnected — обычный старт (нажатие Connect не теряется).
static void test_connect_over_disconnecting_session()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnecting);
    s.runtimeGeneration = @"run-0";
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    // NE записал стоп из Настроек (.userInitiated) — для старой сессии это intentional=true.
    g_lastStop = {{QStringLiteral("generation"), QStringLiteral("run-0")}, {QStringLiteral("configuration_generation"), QStringLiteral("cfg-1")},
                  {QStringLiteral("reason"), 1}, {QStringLiteral("intentional"), true},
                  {QStringLiteral("utc_ms"), QDateTime::currentMSecsSinceEpoch()}};
    SignalTap tap;
    tap.attach();
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(60);
    CHECK(obs.live == 0, "liveSessionFound для профиля в Disconnecting");
    CHECK(!obs.has(Vpn::ConnectionState::Error), "Connect поверх гасящегося профиля эмитил Error");
    CHECK(s.startCalls == 0, "старт поверх ещё не погашенного профиля");
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(200);
    CHECK(s.startCalls == 1, "после Disconnected старт не продолжен: нажатие Connect потеряно");
    CHECK(obs.reasons.empty(), "причина стопа старой сессии ушла фасаду посреди нашего старта");
    CHECK(!obs.has(Vpn::ConnectionState::Disconnected), "терминал старой сессии переслан посреди нашего старта");
    CHECK(!obs.has(Vpn::ConnectionState::Error), "Error после продолжения старта");
    CHECK(obs.has(Vpn::ConnectionState::Connecting) || obs.has(Vpn::ConnectionState::Connected), "реальный статус нового старта не пришёл");
#ifndef HARNESS_OLD
    // air-B 24.11: parked, then goes out - once each, in this order, the second before the start is configured
    CHECK(obs.parks == std::vector<bool>({ true, false }), "startAwaitsTeardown: parked, then goes out");
#endif
}

// AVPN (device round air-B 24.11): the old session tears down for longer than the connect deadline (the 25 s stop of
// a starting Xray leg). The parked start is not cut by that deadline (the attempt owner bounds the leg's local
// phase), it goes out with the real Disconnected, and from then it has its own whole connect deadline. A stop of the
// parked start (the owner gave the leg up) ends the park without a "goes out".
static void test_park_longer_than_connect_deadline()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnecting);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    SignalTap tap;
    tap.attach();
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(W(900, 900)); // three connect deadlines of the harness (300 ms)
    CHECK(obs.parks == std::vector<bool>({ true }), "a parked start is reported once");
    CHECK(!obs.has(Vpn::ConnectionState::Error), "Error while the old session still tears down");
    CHECK(s.startCalls == 0, "a start over a session still tearing down");
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(200);
    CHECK(obs.parks == std::vector<bool>({ true, false }), "the start that goes out is reported");
    CHECK(s.startCalls == 1 && !obs.has(Vpn::ConnectionState::Error), "the parked start goes out with the Disconnected");

    // the app stops a parked start: the park ends, nothing goes out, no "goes out" report
    obs.clear();
    HarnessSession *s2 = newSession(NEVPNStatusDisconnecting);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s2)] retain];
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(100);
    CHECK(obs.parks == std::vector<bool>({ true }), "second park reported");
    IosController::Instance()->disconnectVpn();
    spin(50);
    s2.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s2);
    spin(200);
    CHECK(obs.parks == std::vector<bool>({ true }), "a stopped park reports no 'goes out'");
    CHECK(s2.startCalls == 0, "a stopped park started anyway");
}

// Ревью REV-2: ожидание терминала ограничено (профиль завис в Disconnecting): честный Error старта,
// ожидание снято — поздний Disconnected старт уже не запускает. AVPN (air-B 24.11): пока старт запаркован,
// его ждёт владелец попытки (локальная фаза ноги); натив держит только длинный потолок
// (permissionPromptCapMs) — обычный дедлайн коннекта парковку не режет.
static void test_connect_over_disconnecting_deadline()
{
#ifndef HARNESS_OLD
    avpn_ios::nativeTimings().permissionPromptCapMs = 900;
#endif
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnecting);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
#ifndef HARNESS_OLD
    spin(500); // past connectDeadlineMs (300): the park is not cut by the start's own deadline
    CHECK(!obs.has(Vpn::ConnectionState::Error), "the connect deadline cut a parked start (the owner bounds it)");
    spin(600);
#else
    spin(10500);
#endif
    CHECK(obs.count(Vpn::ConnectionState::Error) == 1, "дедлайн ожидания терминала не дал Error старта");
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(200);
    CHECK(s.startCalls == 0, "старт после истёкшего дедлайна");
}

// Ревью REV-2: пока ждали терминал, профиль снова подняли (Настройки) — это живая сессия (K3).
static void test_connect_over_disconnecting_then_relive()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnecting);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    SignalTap tap;
    tap.attach();
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(60);
    s.hStatus = NEVPNStatusConnected;
    notifyStatus(s);
    spin(60);
    CHECK(obs.live == 1, "поднятый заново профиль не адоптирован (нет liveSessionFound)");
    CHECK(!obs.log.empty() && obs.log.front() == "live", "liveSessionFound не раньше статуса");
    CHECK(obs.has(Vpn::ConnectionState::Connecting) || obs.has(Vpn::ConnectionState::Connected), "реальный статус не переслан");
    CHECK(!obs.has(Vpn::ConnectionState::Error), "Error при адопте");
    CHECK(s.startCalls == 0, "старт поверх живого туннеля");
}

// Ревью REV-2, вторая точка (startTunnel): пока шёл save, профиль подняли и тут же гасят
// (Настройки/Shortcut) — после load он в Disconnecting. Ждём его терминал и стартуем.
static void test_start_race_disconnecting_waits()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnected);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    g_saveDelayMs = 40;
    SignalTap tap;
    tap.attach();
    QTimer::singleShot(20, qApp, [s] { s.hStatus = NEVPNStatusDisconnecting; });
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(120);
    CHECK(obs.live == 0, "liveSessionFound для профиля в Disconnecting (startTunnel)");
    CHECK(s.startCalls == 0, "старт поверх гасящегося профиля");
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(250);
    CHECK(s.startCalls == 1, "после Disconnected старт не продолжен");
    CHECK(!obs.has(Vpn::ConnectionState::Error), "Error при ожидании терминала");
    CHECK(!obs.has(Vpn::ConnectionState::Disconnected), "терминал старой сессии переслан посреди старта");
#ifndef HARNESS_OLD
    CHECK(obs.parks == std::vector<bool>({ true, false }), "startTunnel park site: parked, then goes out");
#endif
}

// Ревью REV-3 (K2): стоп приложения, Disconnected которого GUI пропустил (фон), не приписывается
// следующей сессии, поднятой Настройками: её стоп из Настроек — intentional=true.
static void test_local_stop_flag_not_inherited_by_new_session()
{
    setIntent("i-resume", "resume");
    const long long now = QDateTime::currentSecsSinceEpoch();
    HarnessSession *s = adoptLiveSession();
    s.statusReply = statusReply(@"run-1", @"cfg-1", now, 50000);
    IosController::Instance()->checkStatus();
    spin(60);
    s.autoStop = NO; // GUI в фоне: переходы этой сессии не наблюдаем
    IosController::Instance()->disconnectVpn();
    spin(20);
    CHECK(s.stopCalls == 1, "stopTunnel не вызван");
    // Настройки подняли новый NE-запуск того же профиля.
    HarnessSession *s2 = newSession(NEVPNStatusConnected);
    s2.runtimeGeneration = @"run-2";
    s2.statusReply = statusReply(@"run-2", @"cfg-1", now, 60000);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s2)] retain];
    IosController::Instance()->requestReconcileStatus();
    spin(60);
    IosController::Instance()->checkStatus();
    spin(60);
    obs.clear();
    // Пользователь выключил VPN в Настройках.
    g_lastStop = {{QStringLiteral("generation"), QStringLiteral("run-2")}, {QStringLiteral("configuration_generation"), QStringLiteral("cfg-1")},
                  {QStringLiteral("reason"), 1}, {QStringLiteral("intentional"), true},
                  {QStringLiteral("utc_ms"), QDateTime::currentMSecsSinceEpoch()}};
    s2.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s2);
    spin(20);
    CHECK(obs.reasons.size() == 1, "нет причины обрыва новой сессии");
    if (!obs.reasons.empty()) {
        CHECK(obs.reasons[0].first != QStringLiteral("expected_app_stop"), "стоп новой сессии из Настроек приписан приложению (флаг залип)");
        CHECK(obs.reasons[0].second, "стоп из Настроек не intentional");
    }
}

// Ревью REV-3, регрессия: стоп приложения ещё не дошёл (сессия пока Connected, реконсил и status
// той же сессии) — флаг держится, итоговый Disconnected = expected_app_stop.
static void test_local_stop_flag_kept_for_same_session()
{
    setIntent("i-resume", "resume");
    const long long now = QDateTime::currentSecsSinceEpoch();
    HarnessSession *s = adoptLiveSession();
    s.statusReply = statusReply(@"run-1", @"cfg-1", now, 50000);
    s.stopWritesUserInitiated = YES;
    IosController::Instance()->checkStatus();
    spin(60);
    s.autoStop = NO;
    IosController::Instance()->disconnectVpn();
    spin(20);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    IosController::Instance()->requestReconcileStatus();
    spin(60);
    IosController::Instance()->checkStatus();
    spin(60);
    obs.clear();
    s.hStatus = NEVPNStatusDisconnecting;
    notifyStatus(s);
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(20);
    CHECK(obs.reasons.size() == 1, "нет причины стопа");
    if (!obs.reasons.empty()) {
        CHECK(obs.reasons[0].first == QStringLiteral("expected_app_stop"), "собственный стоп потерял expected_app_stop");
        CHECK(!obs.reasons[0].second, "собственный стоп помечен intentional");
    }
}

// C4: системный диалог «Разрешить VPN» дольше дедлайна — коннект не рвётся.
static void test_permission_prompt_not_cut_by_deadline()
{
    setIntent("i-resume", "resume");
    g_managers = [@[] retain];
    g_saveDelayMs = W(900, 10500); // пользователь читает диалог дольше дедлайна коннекта
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(W(1400, 11200));
    CHECK(!obs.has(Vpn::ConnectionState::Error), "дедлайн коннекта накрыл диалог разрешения");
    CHECK(obs.has(Vpn::ConnectionState::Connecting) || obs.has(Vpn::ConnectionState::Connected), "после разрешения старт не продолжился");
}

// C5/H7: ответ status позже дедлайна заявки — handshake применяется; подмена менеджера тем же
// профилем в полёте не инвалидирует ответ.
static void test_late_status_response_applied()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = adoptLiveSession();
    CHECK(obs.has(Vpn::ConnectionState::Connecting), "живой туннель ждёт подтверждения рукопожатия");
    obs.clear();
    const long long now = QDateTime::currentSecsSinceEpoch();
    s.statusReply = statusReply(@"run-1", @"cfg-1", now, 50000);
    s.statusReplyDelayMs = W(400, 3400);
    IosController::Instance()->checkStatus();
    spin(50);
    // Реконсил (configChange/foreground) отдаёт новый экземпляр менеджера того же профиля.
    NETunnelProviderManager *again = newManager(@"mgr-1", @"cfg-1", s);
    g_managers = [@[again] retain];
    IosController::Instance()->requestReconcileStatus();
    spin(W(700, 3700));
    CHECK(obs.has(Vpn::ConnectionState::Connected), "поздний ответ status выброшен: рукопожатие не подтверждено");
    CHECK(obs.lastHandshake == now, "handshake из позднего ответа не дошёл до HealthLoop");
}

// C7/K4: результат rebind.
static void test_rebind_performed()
{
    HarnessSession *s = adoptLiveSession();
    SignalTap tap;
    tap.attach();
    s.rebindReply = @{@"rebind": @"performed"};
    CHECK(IosController::Instance()->rebindTunnel(), "rebind не отправлен живому туннелю");
    spin(W(600, 3500));
    CHECK(obs.rebinds.size() == 1 && obs.rebinds[0], "нет rebindFinished(true)");
}
static void test_rebind_denied()
{
    HarnessSession *s = adoptLiveSession();
    SignalTap tap;
    tap.attach();
    s.rebindReply = @{@"rebind": @"denied", @"reason": @"budget"};
    CHECK(IosController::Instance()->rebindTunnel(), "rebind не отправлен");
    spin(W(600, 3500));
    CHECK(obs.rebinds.size() == 1 && !obs.rebinds[0], "отказ NE по бюджету не дошёл как rebindFinished(false)");
}
static void test_rebind_no_reply()
{
    HarnessSession *s = adoptLiveSession();
    SignalTap tap;
    tap.attach();
    s.rebindNoReply = YES;
    CHECK(IosController::Instance()->rebindTunnel(), "rebind не отправлен");
    spin(W(700, 3500));
    CHECK(obs.rebinds.size() == 1 && !obs.rebinds[0], "нет ответа NE — нет rebindFinished(false) по дедлайну");
    spin(300);
    CHECK(obs.rebinds.size() == 1, "rebindFinished эмитится больше одного раза");
}

// C9: после startVPNTunnel статус не перечитывается синхронно (ложный Disconnected для Starting).
static void test_start_no_sync_disconnected()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnected);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(300);
    CHECK(s.startCalls == 1, "туннель не стартовал");
    CHECK(!obs.has(Vpn::ConnectionState::Disconnected), "ложный Disconnected сразу после startVPNTunnel");
    CHECK(obs.reasons.empty(), "ложная причина обрыва сразу после старта");
    CHECK(obs.has(Vpn::ConnectionState::Connecting), "реальный статус по уведомлению не пришёл");
}

// C6 (вызывающая сторона): за время start записали "off" — наш старт откатывается.
static void test_start_superseded_by_off_stops()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnected);
    s.autoStart = NO;
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    g_duringPerform = [] { setIntent("i-off-shortcut", "off"); };
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(150);
    CHECK(s.startCalls == 1, "туннель не стартовал");
    CHECK(s.stopCalls == 1, "старт, обогнанный выключением, не откатан");
}
static void test_start_superseded_by_resume_keeps()
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnected);
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    g_duringPerform = [] { setIntent("i-resume-2", "resume"); };
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(200);
    CHECK(s.startCalls == 1 && s.stopCalls == 0, "повторный resume не должен гасить старт");
}

// Ревью CL-C REV-1 (K2): runtime-поколение сессии известно — свежая запись NE о стопе ПРОШЛОГО
// запуска того же профиля (пауза Shortcut → resume ≤2 мин) не приписывается ей. Сессию затем убил
// jetsam без своей записи: это внешний обрыв (intentional=false), фасад должен лечить.
static void test_previous_run_ne_stop_not_attributed()
{
    setIntent("i-resume", "resume");
    const long long now = QDateTime::currentSecsSinceEpoch();
    HarnessSession *s = adoptLiveSession();
    s.runtimeGeneration = @"run-2";
    s.statusReply = statusReply(@"run-2", @"cfg-1", now, 50000);
    IosController::Instance()->checkStatus();
    spin(60);
    g_lastStop = {{QStringLiteral("generation"), QStringLiteral("run-1")}, {QStringLiteral("configuration_generation"), QStringLiteral("cfg-1")},
                  {QStringLiteral("reason"), 1}, {QStringLiteral("intentional"), true},
                  {QStringLiteral("utc_ms"), QDateTime::currentMSecsSinceEpoch() - 60000}};
    obs.clear();
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(20);
    CHECK(obs.reasons.size() == 1, "нет причины обрыва");
    if (!obs.reasons.empty()) {
        CHECK(!obs.reasons[0].second, "запись стопа прошлого запуска приписана новой сессии (intentional=true)");
        CHECK(obs.reasons[0].first == QStringLiteral("unknown_external"), "обрыв без записи этой сессии не unknown_external");
    }
}

// Ревью CL-C REV-4 (K2): приложение погасило сессию run-1 (runtime-поколение известно). Затем
// Настройки поднимают новый NE-запуск того же профиля, и пользователь гасит его из Настроек ДО
// первого status-ответа. Старое runtime-поколение не переносится на новую сессию → её стоп
// не expected_app_stop, а стоп пользователя (NE: userInitiated).
static void test_app_stop_generation_not_inherited()
{
    setIntent("i-resume", "resume");
    const long long now = QDateTime::currentSecsSinceEpoch();
    HarnessSession *s = adoptLiveSession();
    s.statusReply = statusReply(@"run-1", @"cfg-1", now, 50000);
    IosController::Instance()->checkStatus();
    spin(60);
    IosController::Instance()->disconnectVpn(); // autoStop: Disconnecting → Disconnected наблюдаем
    spin(100);
    CHECK(obs.reasons.size() == 1 && obs.reasons[0].first == QStringLiteral("expected_app_stop"), "стоп приложения не expected_app_stop");
    obs.clear();
    // Новая сессия из Настроек/Control Center: реконсил (foreground) + уведомления, status ещё не было.
    s.runtimeGeneration = @"run-2";
    s.statusReply = nil;
    IosController::Instance()->requestReconcileStatus();
    spin(60);
    s.hStatus = NEVPNStatusConnecting;
    notifyStatus(s);
    s.hStatus = NEVPNStatusConnected;
    notifyStatus(s);
    spin(20);
    g_lastStop = {{QStringLiteral("generation"), QStringLiteral("run-2")}, {QStringLiteral("configuration_generation"), QStringLiteral("cfg-1")},
                  {QStringLiteral("reason"), 1}, {QStringLiteral("intentional"), true},
                  {QStringLiteral("utc_ms"), QDateTime::currentMSecsSinceEpoch()}};
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(20);
    CHECK(obs.reasons.size() == 1, "нет причины обрыва новой сессии");
    if (!obs.reasons.empty()) {
        CHECK(obs.reasons[0].first != QStringLiteral("expected_app_stop"), "стоп новой сессии из Настроек приписан приложению (старое runtime-поколение)");
        CHECK(obs.reasons[0].second, "стоп пользователя из Настроек не intentional");
    }
}

// Ревью CL-C REV-3 (C4): пока открыт диалог «Разрешить VPN», намерение сменилось (Shortcut off).
// Заявка снимается по completion save: флаг диалога гаснет сразу, без Error на потолке ожидания.
static void test_permission_prompt_intent_changed()
{
#ifndef HARNESS_OLD
    avpn_ios::nativeTimings().permissionPromptCapMs = 1200;
#endif
    setIntent("i-resume", "resume");
    g_managers = [@[] retain];
    g_saveDelayMs = 300;
    SignalTap tap;
    tap.attach();
    QTimer::singleShot(100, qApp, [] { setIntent("i-off-shortcut", "off"); });
    IosController::Instance()->connectVpn(amnezia::Proto::Awg, awgConfig());
    spin(450);
    CHECK(!obs.prompts.empty() && !obs.prompts.back(), "permissionPromptPending не снят по completion save");
    spin(W(1200, 10500));
    CHECK(!obs.has(Vpn::ConnectionState::Error), "Error на потолке ожидания для коннекта, который уже не нужен");
    CHECK(obs.has(Vpn::ConnectionState::Disconnected), "реальный статус не отдан после отмены старта");
}

// Ревью CL-C REV-5 (K4): итог перекрытого rebind (дедлайн без ответа) не закрывает новый шаг.
static void test_rebind_superseded_result_dropped()
{
    HarnessSession *s = adoptLiveSession();
    SignalTap tap;
    tap.attach();
    s.rebindNoReply = YES;
    CHECK(IosController::Instance()->rebindTunnel(), "rebind не отправлен");
    spin(W(100, 1000));
    s.rebindNoReply = NO;
    s.rebindReply = @{@"rebind": @"performed"};
    CHECK(IosController::Instance()->rebindTunnel(), "второй rebind не отправлен");
    spin(W(700, 3500));
    CHECK(obs.rebinds.size() == 1, "итог перекрытого rebind эмитится");
    if (!obs.rebinds.empty()) CHECK(obs.rebinds.back(), "итог нового rebind не performed");
}

#ifndef HARNESS_OLD
// Review of 136: a session iOS has kept Connected for 10 min (the cold-start rule shows it Connected,
// it is adopted) whose NE answers "never handshook". Handshake budget 150 ms x 2 for the test.
static NSDictionary *stalledReply(id softRestarts, id resumes) // nil counter = absent from the reply
{
    NSMutableDictionary *r = [[statusReply(@"run-1", @"cfg-1", 0, 0) mutableCopy] autorelease];
    NSMutableDictionary *roam = [NSMutableDictionary dictionary];
    if (softRestarts) roam[@"soft_restarts"] = softRestarts;
    if (resumes) roam[@"resumes"] = resumes;
    r[@"roam"] = roam;
    return r;
}
static HarnessSession *adoptStalledSession(NSDictionary *reply, bool uplinkUp)
{
    IosController *c = IosController::Instance();
    c->setRawConfigForTest(awgConfig(150, 2));
    c->setUplinkProbe([uplinkUp] { return uplinkUp; });
    HarnessSession *s = newSession(NEVPNStatusConnected);
    s.runtimeGeneration = @"run-1";
    s.hConnectedDate = [NSDate dateWithTimeIntervalSinceNow:-600];
    s.statusReply = reply;
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    g_loadMode = LoadMode::Deliver;
    c->requestReconcileStatus();
    return s;
}
// 5.1.109 (IOS-UP35): the journal line with the decision inputs. main() mutes warnings through
// QT_LOGGING_RULES, which outranks setFilterRules - a category filter re-enables the default warnings.
// Scoped (review R6): starts with an empty capture, restores the previous handler and filter on exit -
// no state leaks into another test even if several run in one process.
static QStringList g_warnings;
struct WarningCapture {
    QtMessageHandler previousHandler = nullptr;
    QLoggingCategory::CategoryFilter previousFilter = nullptr;
    WarningCapture()
    {
        g_warnings.clear();
        previousFilter = QLoggingCategory::installFilter([](QLoggingCategory *category) {
            if (qstrcmp(category->categoryName(), "default") == 0) category->setEnabled(QtWarningMsg, true);
        });
        previousHandler = qInstallMessageHandler([](QtMsgType type, const QMessageLogContext &, const QString &msg) {
            if (type == QtWarningMsg) g_warnings << msg;
        });
    }
    ~WarningCapture()
    {
        qInstallMessageHandler(previousHandler);
        QLoggingCategory::installFilter(previousFilter);
        g_warnings.clear();
    }
    WarningCapture(const WarningCapture &) = delete;
    WarningCapture &operator=(const WarningCapture &) = delete;
};
static bool warned(const char *needle)
{
    for (const QString &w : g_warnings)
        if (w.contains(QLatin1String(needle))) return true;
    return false;
}
static int warnedCount(const char *needle)
{
    int n = 0;
    for (const QString &w : g_warnings)
        if (w.contains(QLatin1String(needle))) ++n;
    return n;
}
static void runStatusPolls(int ms)
{
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, [] { IosController::Instance()->checkStatus(); });
    poll.start(30);
    spin(ms);
}
static void test_adopted_dead_session_stopped()
{
    WarningCapture capture;
    HarnessSession *s = adoptStalledSession(stalledReply(@0, @0), /*uplinkUp=*/true);
    runStatusPolls(1500);
    CHECK(warned("adopted_dead_check stop=1 why=- shown=1 pending=0 answered=1 hs=0 rx=0 rx_threshold=4096 "
                 "soft_restarts=0 resumes=0 physical_up=1"), "decision inputs of the stop are not journaled");
    CHECK(obs.has(Vpn::ConnectionState::Connected), "cold-start rule did not show the adopted session");
    // Path engine (review of 18.11): the native only reports; the attempt owner's data check stops a dead
    // adopted session through its own stop protocol.
    CHECK(s.stopCalls == 0, "the native stopped a session by itself");
    CHECK(obs.has(Vpn::ConnectionState::Reconnecting), "dead adopted session is not reported as Reconnecting");
    CHECK(!obs.has(Vpn::ConnectionState::Error), "dead adopted session got Error");
}
static void expectAdoptedKept(HarnessSession *s, const char *what)
{
    runStatusPolls(1500);
    CHECK(s.stopCalls == 0, what);
    CHECK(!obs.has(Vpn::ConnectionState::Error), "kept adopted session got Error");
}
static void test_adopted_soft_restarted_session_kept()
{
    WarningCapture capture;
    expectAdoptedKept(adoptStalledSession(stalledReply(@1, @0), true), "soft-restarted session stopped");
    CHECK(obs.has(Vpn::ConnectionState::Reconnecting), "soft-restarted session is not Reconnecting");
    CHECK(warnedCount("adopted_dead_check stop=0 why=soft_restarted ") == 1,
          "kept decision not journaled exactly once (re-checked every timeout, logged on change)");
}
// Review R4: the "log on change" memory ends with the session - the next session of the same process
// with the same inputs is journaled again.
static void test_adopted_check_logged_per_session()
{
    WarningCapture capture;
    HarnessSession *s = adoptStalledSession(stalledReply(@1, @0), true);
    runStatusPolls(1500);
    CHECK(warnedCount("adopted_dead_check stop=0 why=soft_restarted ") == 1, "first session not journaled once");
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(50);
    s.hStatus = NEVPNStatusConnected; // the next session (On-Demand / Settings), same NE answers
    s.hConnectedDate = [NSDate dateWithTimeIntervalSinceNow:-600];
    notifyStatus(s);
    runStatusPolls(1500);
    CHECK(warnedCount("adopted_dead_check stop=0 why=soft_restarted ") == 2,
          "second session with the same inputs not journaled");
}
static void test_adopted_resumed_session_kept()
{
    expectAdoptedKept(adoptStalledSession(stalledReply(@0, @2), true), "resumed session stopped");
}
static void test_adopted_session_uplink_down_kept()
{
    WarningCapture capture;
    expectAdoptedKept(adoptStalledSession(stalledReply(@0, @0), /*uplinkUp=*/false), "session stopped while offline");
    CHECK(warned("adopted_dead_check stop=0 why=no_physical_uplink "), "offline decision not journaled");
}
static void test_adopted_session_empty_reply_kept()
{
    expectAdoptedKept(adoptStalledSession(nil, true), "session stopped without an NE answer");
}
static void test_adopted_session_no_counters_kept()
{
    expectAdoptedKept(adoptStalledSession(stalledReply(nil, nil), true), "session stopped without roam counters");
}

// Crash 5.1.110 (S4): AvpnEngineQml.cpp - a plain C++ unit - sets the uplink probe. The class must have
// the same layout there as in ios_controller.mm, and the probe it sets must be the one the §25 rule
// reads (before the fix: 16 bytes smaller, the setter wrote into other members, the rule always read
// "no network" and the "old" std::function it destroyed was garbage - SIGSEGV at 0xd on launch).
extern std::size_t avpnHarnessIosControllerSizeFromCxx();
extern void avpnHarnessSetUplinkProbeFromCxx(bool up);
static void test_uplink_probe_set_from_cxx_unit()
{
    CHECK(avpnHarnessIosControllerSizeFromCxx() == sizeof(IosController),
          "IosController has another layout in a C++ unit than in ios_controller.mm");
    WarningCapture capture;
    // Set here "up", then from C++ "down": the rule must read the value the C++ unit set. (With the old
    // layout what the rule read depended on stray bytes; the size check above is the deterministic guard.)
    HarnessSession *s = adoptStalledSession(stalledReply(@0, @0), /*uplinkUp=*/true);
    avpnHarnessSetUplinkProbeFromCxx(false); // the facade's call: plain C++, replaces the probe above
    runStatusPolls(1500);
    CHECK(warned("why=no_physical_uplink ") && warned(" physical_up=0"), "the rule does not read the probe a C++ unit set");
    CHECK(s.stopCalls == 0, "session stopped although the probe set from C++ says no network");
}

#endif

struct Test { const char *name; void (*fn)(); };
// Разбор журнала 25.09: холодный старт при сессии, которую iOS держит Connected давно (приложение
// выгрузили, туннель жил), — Connected сразу, без Connecting до ответа NE на status.
static void test_cold_start_established_session_connected()
{
    HarnessSession *s = newSession(NEVPNStatusConnected);
    s.runtimeGeneration = @"run-1";
    s.hConnectedDate = [NSDate dateWithTimeIntervalSinceNow:-600];
    s.statusReply = nil; // NE ещё не ответил
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    g_loadMode = LoadMode::Deliver;
    IosController::Instance()->requestReconcileStatus();
    spin(60);
    CHECK(obs.has(Vpn::ConnectionState::Connected), "давно живая сессия не показана Connected до ответа NE");
    CHECK(!obs.has(Vpn::ConnectionState::Connecting), "давно живая сессия прошла через Connecting");
}

// Только что поднятая сессия (Настройки/Shortcuts секунду назад) — по-прежнему ждёт рукопожатия.
static void test_fresh_session_waits_handshake()
{
    HarnessSession *s = newSession(NEVPNStatusConnected);
    s.runtimeGeneration = @"run-1";
    s.hConnectedDate = [NSDate date];
    s.statusReply = nil;
    g_managers = [@[newManager(@"mgr-1", @"cfg-1", s)] retain];
    g_loadMode = LoadMode::Deliver;
    IosController::Instance()->requestReconcileStatus();
    spin(60);
    CHECK(obs.has(Vpn::ConnectionState::Connecting), "свежая сессия не ждёт подтверждения рукопожатия");
    CHECK(!obs.has(Vpn::ConnectionState::Connected), "свежая сессия показана Connected без рукопожатия");
}


#ifndef HARNESS_OLD
// ------------------------------------------------------------------------------------------------
// AVPN upstream nodes (lane L3): the bridge half of client-envelope-contract.md.
static std::vector<QVariantMap> g_upstreamEvents;
static void tapUpstreamEvents()
{
    QObject::connect(IosController::Instance(), &IosController::upstreamLeaseEvent,
                     [](const QVariantMap &m) { g_upstreamEvents.push_back(m); });
}
static NSDictionary *upstreamObject(NSString *state, NSString *code, long long seq, long long revision,
                                    long long renewedMsAgo = 1000)
{
    return @{@"state": state, @"code": code, @"seq": @(seq), @"renewed_ms_ago": @(renewedMsAgo),
             @"expires_in_ms": @(800000), @"revision": @(revision), @"config_changed": @NO,
             @"applied_bytes": @(0), @"shadow_bytes": @(4096), @"meter_scope": @"tunnel"};
}
static NSDictionary *withUpstream(NSDictionary *reply, NSDictionary *upstream)
{
    NSMutableDictionary *r = [[reply mutableCopy] autorelease];
    r[@"upstream"] = upstream;
    return r;
}
static const char *kProfile = "3f9c2a7b1d4e8f60";
static avpn_ios::UpstreamLeaseEnvelope upstreamLease(const char *scope = "tunnel")
{
    avpn_ios::UpstreamLeaseEnvelope l;
    l.leaseId = "leaseAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    l.renewToken = "tlr1.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde";
    l.apiBase = "https://t.example.net";
    l.renewAfterS = 300;
    l.ttlS = 900;
    l.expiresInMs = 900000;
    l.seq = 1;
    l.epoch = 7;
    l.revision = 1763123456789LL;
    l.meterScope = scope;
    return l;
}
static avpn_ios::UpstreamStartEnvelope upstreamStart(bool withLease, const char *scope = "tunnel")
{
    avpn_ios::UpstreamStartEnvelope s;
    s.profileId = kProfile;
    s.nodeId = std::string("up:") + kProfile;
    s.configSha256 = std::string(64, 'a');
    s.hasLease = withLease;
    if (withLease) s.lease = upstreamLease(scope);
    return s;
}
static QJsonObject xrayConfigFor(const QString &nodeId)
{
    QJsonObject inner{{QStringLiteral("config"), QStringLiteral("{\"outbounds\":[]}")}};
    return QJsonObject{{QStringLiteral("hostName"), QStringLiteral("upstream.tribe")},
                       {QStringLiteral("awg_config_data"), inner},
                       {QStringLiteral("tribeSessionMetadata"), QJsonObject{{QStringLiteral("schema_version"), 1},
                                                                             {QStringLiteral("node_id"), nodeId}}}};
}
static NETunnelProviderManager *startXrayConnect(const QJsonObject &config, HarnessSession **sessionOut)
{
    setIntent("i-resume", "resume");
    HarnessSession *s = newSession(NEVPNStatusDisconnected);
    s.runtimeGeneration = @"run-1";
    s.statusReply = statusReply(@"run-1", @"cfg-1", 0, 0);
    NETunnelProviderManager *m = newManager(@"mgr-1", @"cfg-1", s);
    g_managers = [@[m] retain];
    g_loadMode = LoadMode::Deliver;
    IosController::Instance()->connectVpn(amnezia::Proto::Xray, config);
    spin(300);
    if (sessionOut) *sessionOut = s;
    return m;
}
static NSDictionary *providerConfig(NETunnelProviderManager *m)
{
    return ((NETunnelProviderProtocol *)m.protocolConfiguration).providerConfiguration;
}
static QJsonObject xrayBlob(NETunnelProviderManager *m)
{
    NSData *d = providerConfig(m)[@"xray"];
    return d ? QJsonDocument::fromJson(QByteArray((const char *)d.bytes, int(d.length))).object() : QJsonObject();
}

// Status reply -> upstreamLeaseEvent: only when something the engine acts on changed.
static void test_upstream_status_event_on_change()
{
    tapUpstreamEvents();
    const long long now = QDateTime::currentSecsSinceEpoch();
    HarnessSession *s = adoptLiveSession();
    NSDictionary *base = statusReply(@"run-1", @"cfg-1", now, 50000);
    s.statusReply = base; // AWG / own Xray reply: no `upstream`
    IosController::Instance()->checkStatus();
    spin(60);
    CHECK(g_upstreamEvents.empty(), "event without an upstream object");
    s.statusReply = withUpstream(base, upstreamObject(@"active", @"", 5, 100));
    IosController::Instance()->checkStatus();
    spin(60);
    CHECK(g_upstreamEvents.size() == 1, "first upstream status not emitted");
    if (!g_upstreamEvents.empty()) {
        const QVariantMap &e = g_upstreamEvents.back();
        CHECK(e.value("state").toString() == "active" && e.value("seq").toLongLong() == 5, "event fields");
        CHECK(e.value("shadow_bytes").toLongLong() == 4096 && e.value("meter_scope").toString() == "tunnel", "bytes/scope");
        CHECK(e.size() == 10, "contract section 5 has 10 keys");
    }
    s.statusReply = withUpstream(base, upstreamObject(@"active", @"", 5, 100, 9000)); // only ms moved
    IosController::Instance()->checkStatus();
    spin(60);
    CHECK(g_upstreamEvents.size() == 1, "status poll without a change emitted");
    s.statusReply = withUpstream(base, upstreamObject(@"active", @"", 6, 101));
    IosController::Instance()->checkStatus();
    spin(60);
    CHECK(g_upstreamEvents.size() == 2, "renewal / newer revision not emitted");
    s.statusReply = withUpstream(base, upstreamObject(@"terminal", @"lease_gone", 6, 101));
    IosController::Instance()->checkStatus();
    spin(60);
    CHECK(g_upstreamEvents.size() == 3, "terminal not emitted");
    if (g_upstreamEvents.size() == 3)
        CHECK(g_upstreamEvents.back().value("code").toString() == "lease_gone", "terminal code");
}

// setUpstreamStart -> the Xray envelope carries upstream_lease + upstream metadata.
static void test_upstream_start_envelope()
{
    IosController *c = IosController::Instance();
    CHECK(c->setUpstreamStart(upstreamStart(true, "proxy")), "valid start refused");
    HarnessSession *s = nullptr;
    NETunnelProviderManager *m = startXrayConnect(xrayConfigFor(QStringLiteral("up:3f9c2a7b1d4e8f60")), &s);
    CHECK(s.startCalls == 1, "tunnel not started");
    NSDictionary *pc = providerConfig(m);
    NSDictionary *lease = pc[@"upstream_lease"];
    CHECK([lease isKindOfClass:[NSDictionary class]], "no upstream_lease in the envelope");
    CHECK([lease[@"lease_id"] isEqual:@"leaseAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"], "lease_id");
    CHECK([lease[@"renew_token"] hasPrefix:@"tlr1."], "renew_token");
    CHECK([lease[@"api_base"] isEqual:@"https://t.example.net"], "api_base");
    const long long expiresIn = [lease[@"expires_in_ms"] longLongValue];
    CHECK(expiresIn <= 900000 && expiresIn > 800000, "expires_in_ms counts from the write");
    CHECK([lease[@"seq"] longLongValue] == 1 && [lease[@"epoch"] longLongValue] == 7, "seq/epoch");
    CHECK([lease[@"meter_scope"] isEqual:@"tunnel"], "proxy asked without meter_tags -> tunnel");
    CHECK([lease[@"meter_tags"] isKindOfClass:[NSArray class]] && [lease[@"meter_tags"] count] == 0, "empty meter_tags");
    NSDictionary *md = pc[@"tribeSessionMetadata"];
    CHECK([md[@"upstream"] intValue] == 1 && [md[@"profile_id"] isEqual:@"3f9c2a7b1d4e8f60"], "metadata upstream");
    CHECK([md[@"proto"] isEqual:@"xray"] && [md[@"node_id"] isEqual:@"up:3f9c2a7b1d4e8f60"], "metadata node");
    CHECK([md[@"config_sha256"] length] == 64 && md[@"generation"] != nil, "metadata sha/generation");
    CHECK(!xrayBlob(m).contains("xray_tunables"), "xray_tunables without server numbers");
}

// meter_tags pass through; with them the envelope keeps "proxy".
static void test_upstream_meter_tags_in_envelope()
{
    avpn_ios::UpstreamStartEnvelope start = upstreamStart(true, "proxy");
    start.lease.meterTags = {"proxy", "proxy-b"};
    CHECK(IosController::Instance()->setUpstreamStart(start), "start with meter_tags refused");
    NETunnelProviderManager *m = startXrayConnect(xrayConfigFor(QStringLiteral("up:3f9c2a7b1d4e8f60")), nullptr);
    NSDictionary *lease = providerConfig(m)[@"upstream_lease"];
    CHECK([lease[@"meter_scope"] isEqual:@"proxy"], "proxy with meter_tags");
    CHECK([lease[@"meter_tags"] isEqual:(@[@"proxy", @"proxy-b"])], "meter_tags in the envelope");
}

// A provisional start: metadata, no lease. An armed start for another node is dropped.
static void test_upstream_start_provisional_and_foreign()
{
    IosController *c = IosController::Instance();
    CHECK(c->setUpstreamStart(upstreamStart(false)), "provisional start refused");
    NETunnelProviderManager *m = startXrayConnect(xrayConfigFor(QStringLiteral("up:3f9c2a7b1d4e8f60")), nullptr);
    NSDictionary *pc = providerConfig(m);
    CHECK(pc[@"xray"] != nil, "provisional Xray start did not happen");
    CHECK(pc[@"upstream_lease"] == nil, "provisional start has a lease");
    CHECK([pc[@"tribeSessionMetadata"][@"upstream"] intValue] == 1, "provisional metadata");
    // Armed for another node: this connect (own Xray "9:xray") must not carry it.
    CHECK(c->setUpstreamStart(upstreamStart(true)), "start refused");
    HarnessSession *s2 = nullptr;
    NETunnelProviderManager *m2 = startXrayConnect(xrayConfigFor(QStringLiteral("9:xray")), &s2);
    NSDictionary *pc2 = providerConfig(m2);
    CHECK(s2.startCalls == 1 && pc2[@"xray"] != nil, "second (own Xray) start did not happen");
    CHECK(pc2[@"upstream_lease"] == nil, "lease leaked into another node's start");
    CHECK(pc2[@"tribeSessionMetadata"][@"upstream"] == nil, "upstream metadata leaked into own Xray");
    // Invalid struct refused.
    avpn_ios::UpstreamStartEnvelope bad = upstreamStart(true);
    bad.lease.renewToken.clear();
    CHECK(!c->setUpstreamStart(bad), "invalid start accepted");
}

// xray_tunables: only numbers the server publishes, clamped; own Xray too.
static void test_xray_tunables_in_envelope()
{
    avpn::TuningStore::set({{QStringLiteral("xray_memory_limit_mib"), 100.0},
                            {QStringLiteral("xray_hev_task_stack_size"), 24576.0}}, {});
    NETunnelProviderManager *m = startXrayConnect(xrayConfigFor(QStringLiteral("9:xray")), nullptr);
    CHECK(xrayBlob(m).contains("config"), "Xray start did not happen");
    const QJsonObject t = xrayBlob(m).value("xray_tunables").toObject();
    CHECK(t.value("memory_limit_mib").toInt() == 40, "memory limit clamped to 40");
    CHECK(t.value("hev_task_stack_size").toInt() == 24576, "task stack");
    CHECK(!t.contains("hev_tcp_buffer_size") && !t.contains("hev_max_session_count"), "absent numbers sent");
}

// upstream_lease_set: message to the live extension, reply -> upstreamLeaseEvent (always).
static void test_upstream_lease_set_message()
{
    tapUpstreamEvents();
    HarnessSession *s = adoptLiveSession();
    s.upstreamLeaseSetReply = @{@"upstream": upstreamObject(@"active", @"", 1, 100, -1)};
    CHECK(IosController::Instance()->sendUpstreamLeaseSet(upstreamLease()), "not sent");
    spin(80);
    NSDictionary *msg = s.lastUpstreamLeaseSet;
    CHECK([msg[@"action"] isEqual:@"upstream_lease_set"], "action");
    CHECK([msg[@"upstream_lease"][@"lease_id"] isEqual:@"leaseAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"], "lease in message");
    CHECK(g_upstreamEvents.size() == 1 && g_upstreamEvents.back().value("state").toString() == "active", "reply not emitted");
    avpn_ios::UpstreamLeaseEnvelope bad = upstreamLease();
    bad.apiBase = "http://x";
    CHECK(!IosController::Instance()->sendUpstreamLeaseSet(bad), "invalid lease sent");
}

// ---- Build 147 (plan ios-ondemand-xray, CONNECT-INVARIANTS §27): On-Demand for an own Xray session. The real
// ios_controller.mm over the model of the system's rule store; the facade's part (dataFlowing edges) is
// played by noteSessionDataProven. Pure rules: IosNativePolicyTests.cpp::testOnDemandEarned.
struct ArmEvents {
    std::vector<std::string> lines;
    QMetaObject::Connection connection;
    ArmEvents()
    {
        connection = QObject::connect(IosController::Instance(), &IosController::onDemandBackgroundEvent,
                                      [this](const QString &line) {
                                          if (line.startsWith(QLatin1String("on_demand_arm "))) lines.push_back(line.toStdString());
                                      });
    }
    ~ArmEvents() { QObject::disconnect(connection); }
    int count(const char *line) const { int n = 0; for (const auto &l : lines) if (l == line) ++n; return n; }
    bool has(const char *line) const { return count(line) > 0; }
};

// features.ios_on_demand_xray as the server says it now: the controller reads it from the store at every
// arming decision (review round 2 F3). The scenarios below start with the switch on (connectedOwnXray).
static void setXrayOnDemandSwitch(bool on)
{
    avpn::TuningStore::set({}, {{QStringLiteral("ios_on_demand_xray"), on}});
}

// The own-node Xray envelope as VpnConnectionTunnelControl builds it: `keep_tunnel` in the session metadata
// only while features.ios_on_demand_xray is on at the connect.
static QJsonObject ownXrayConfig(bool keepTunnel)
{
    QJsonObject cfg = xrayConfigFor(QStringLiteral("9"));
    QJsonObject md = cfg.value(QStringLiteral("tribeSessionMetadata")).toObject();
    md.insert(QStringLiteral("proto"), QStringLiteral("xray"));
    if (keepTunnel) md.insert(QStringLiteral("keep_tunnel"), 1);
    cfg.insert(QStringLiteral("tribeSessionMetadata"), md);
    return cfg;
}

// An Xray status reply as the real extension sends it: no session_metadata, counters and the core object.
static NSDictionary *xrayStatusReply(long long rx = 5000)
{
    return @{@"rx_bytes": [NSString stringWithFormat:@"%lld", rx], @"tx_bytes": @"1000", @"runtime_state": @"running",
             @"core": @{@"engine": @"xray", @"protect_bound": @3, @"protect_unbound": @0, @"protect_rejected": @0}};
}

static NSString *profileGeneration(NETunnelProviderManager *m)
{
    return providerConfig(m)[@"tribeSessionMetadata"][@"generation"];
}

// A started own Xray session, Connected, the system's rule store modelled (rule off after the start).
static NETunnelProviderManager *connectedOwnXray(HarnessSession **session, bool keepTunnel = true)
{
    setXrayOnDemandSwitch(true);
    HarnessSession *s = nullptr;
    NETunnelProviderManager *m = startXrayConnect(ownXrayConfig(keepTunnel), &s);
    s.statusReply = xrayStatusReply();
    s.stopWritesUserInitiated = YES;
    g_sysOnDemand = m.isOnDemandEnabled ? 1 : 0;
    CHECK(s.startCalls == 1 && s.hStatus == NEVPNStatusConnected, "the Xray session did not come up");
    CHECK(providerConfig(m)[@"xray"] != nil, "the profile has no xray blob");
    CHECK(!g_nativeLog.empty() && g_nativeLog.front() == "save:od=0", "the start saved the profile with the rule armed");
    if (session) *session = s;
    return m;
}

static void startStatusPoll(QTimer *poll)
{
    QObject::connect(poll, &QTimer::timeout, [] { IosController::Instance()->checkStatus(); });
    poll->start(30);
}

static NETunnelProviderManager *survivalSession(HarnessSession **s, bool capable = true)
{
    avpn::TuningStore::set({}, {{"ios_session_survival", true}, {"xray_ipv6_capture", false}});
    auto cfg = ownXrayConfig(true);
    auto md = cfg.value("tribeSessionMetadata").toObject();
    md.insert("survival_version", 1);
    cfg.insert("tribeSessionMetadata", md);
    cfg.insert("splitTunnelType", 2);
    cfg.insert("splitTunnelSites", QJsonArray{"192.0.2.0/24"});
    auto *m = startXrayConnect(cfg, s);
    CHECK(xrayBlob(m).value("splitTunnelType").toInt() == 2 && providerConfig(m)[@"tribeSessionMetadata"][@"survival_version"],
          "retain the system split and the survival contract together");
    g_sysOnDemand = 0;
    CHECK(!m.onDemandRules.count && !m.onDemandEnabled, "new profile needs proof");
    g_rules = [@[] copy];
    NSMutableDictionary *reply = [[xrayStatusReply() mutableCopy] autorelease];
    if (capable) {
        NSMutableDictionary *md = [NSMutableDictionary dictionaryWithDictionary:providerConfig(m)[@"tribeSessionMetadata"]];
        md[@"configuration_generation"] = profileGeneration(m);
        md[@"generation"] = @"run-1";
        md[@"survival_capability"] = @(AVPN_SURVIVAL_CAPABILITY);
        reply[@"session_metadata"] = md;
    }
    (*s).statusReply = reply;
    IosController::Instance()->checkStatus();
    spin(50);
    return m;
}

static void test_survival_confirm()
{
    HarnessSession *s = nullptr;
    auto *m = survivalSession(&s);
    auto *ctl = IosController::Instance();
    g_saveMode = SaveMode::ErrorOnce;
    ctl->noteSessionDataProven(true);
    spin(100);
    CHECK(!ctl->survivalArmed(), "failed save is not proof");
    ctl->noteSessionDataProven(false);
    s.hStatus = NEVPNStatusConnecting;
    notifyStatus(s);
    s.hStatus = NEVPNStatusConnected;
    notifyStatus(s);
    m.onDemandRules = nil;
    const int loads = g_instanceLoads;
    g_onInstanceLoad = [loads](NETunnelProviderManager *p) {
        if (g_instanceLoads == loads + 2) p.onDemandRules = nil;
    };
    ctl->noteSessionDataProven(true);
    spin(120);
    CHECK(g_instanceLoads == loads + 2 && !ctl->survivalArmed(), "read back the actual Connect rule");
}

static void test_survival_restore()
{
    HarnessSession *s = nullptr;
    auto *m = survivalSession(&s);
    auto *ctl = IosController::Instance();
    ctl->noteSessionDataProven(true);
    spin(120);
    CHECK(ctl->survivalArmed(), "single switch arms after proof");
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(60);
    CHECK(ctl->waitingForSystem() && s.startCalls == 1, "system owns restoration");
    s.hStatus = NEVPNStatusConnecting;
    notifyStatus(s);
    s.hStatus = NEVPNStatusConnected;
    notifyStatus(s);
    CHECK(!ctl->waitingForSystem() && s.startCalls == 1, "OS restored without a second app start");
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(60);
    setIntent("later", "off");
    ctl->disconnectVpn();
    spin(100);
    CHECK(!m.onDemandRules.count && !g_sysOnDemand && !ctl->waitingForSystem(), "OFF while down");
    const int stops = s.stopCalls;
    s.hStatus = NEVPNStatusConnected;
    notifyStatus(s);
    spin(100);
    CHECK(s.stopCalls == stops + 1 && s.hStatus == NEVPNStatusDisconnected, "late system success after OFF");
}

static void test_survival_rollback()
{
    HarnessSession *s = nullptr;
    auto *m = survivalSession(&s);
    auto *ctl = IosController::Instance();
    ctl->noteSessionDataProven(true);
    spin(120);
    avpn::TuningStore::reset();
    ctl->requestReconcileStatus();
    spin(80);
    CHECK(ctl->survivalArmed(), "cache absence is not rollback");
    ctl->survivalConfigChanged(false);
    spin(120);
    CHECK(!m.onDemandRules.count && !g_sysOnDemand && !s.stopCalls, "rollback only removes rules");
    ctl->requestReconcileStatus();
    spin(80);
    CHECK(ctl->survivalSession() && !ctl->survivalArmed(), "live profile keeps ownership");
}

static void test_survival_pause()
{
    HarnessSession *s = nullptr;
    auto *m = survivalSession(&s);
    auto *ctl = IosController::Instance();
    g_saveDelayMs = 100;
    ctl->noteSessionDataProven(true);
    spin(40);
    CHECK(!ctl->survivalArmed(), "save still pending");
    setIntent("later", "pause");
    ctl->disconnectVpn();
    spin(500);
    CHECK(!ctl->survivalArmed() && !m.onDemandRules.count && !g_sysOnDemand && s.stopCalls, "late arm cleaned");
}

static void test_survival_hold()
{
    HarnessSession *s = nullptr;
    auto *m = survivalSession(&s);
    auto *ctl = IosController::Instance();
    NSMutableDictionary *md = [providerConfig(m)[@"tribeSessionMetadata"] mutableCopy];
    md[@"configuration_generation"] = profileGeneration(m);
    md[@"generation"] = @"runtime";
    md[@"survival_capability"] = @(AVPN_SURVIVAL_CAPABILITY);
    md[@"survival_phase"] = @"recovering";
    s.statusReply = @{@"session_metadata": md, @"engine_down": @YES};
    ctl->checkStatus();
    spin(100);
    CHECK(ctl->survivalRecovering() && !ctl->claimTerminalHold(), "retries belong to the extension");
    md[@"survival_phase"] = @"hold";
    s.statusReply = @{@"session_metadata": md, @"engine_down": @YES};
    ctl->checkStatus();
    spin(100);
    CHECK(!ctl->survivalRecovering(), "terminal hold releases facade tick");
    CHECK(ctl->claimTerminalHold() && !ctl->claimTerminalHold(), "one restart per held runtime");
    [md release];
}

static void test_survival_legacy()
{
    HarnessSession *s = nullptr;
    auto *m = survivalSession(&s, false);
    auto *ctl = IosController::Instance();
    ctl->noteSessionDataProven(true);
    spin(90);
    CHECK(!g_sysOnDemand && !ctl->survivalArmed(), "153 cannot authorize a rule");
    NSMutableDictionary *md = [NSMutableDictionary dictionaryWithDictionary:providerConfig(m)[@"tribeSessionMetadata"]];
    md[@"configuration_generation"] = profileGeneration(m);
    md[@"generation"] = @"run-1";
    md[@"survival_capability"] = @1;
    s.statusReply = @{@"session_metadata": md};
    ctl->checkStatus();
    spin(60);
    CHECK(ctl->survivalCapable() && !g_sysOnDemand, "in-place capability alone cannot arm");
    int downs = 0;
    auto link = QObject::connect(ctl, &IosController::tunnelEngineDown, [&]{ ++downs; });
    s.statusReply = @{@"engine_down": @YES, @"session_metadata": providerConfig(m)[@"tribeSessionMetadata"]};
    ctl->checkStatus();
    spin(60);
    QObject::disconnect(link);
    CHECK(downs == 1 && !ctl->survivalCapable(), "legacy engine_down reaches the facade");
}

static void test_survival_order()
{
    HarnessSession *s = nullptr;
    auto *m = survivalSession(&s);
    auto *ctl = IosController::Instance();
    avpn::TuningStore::set({}, {{"ios_session_survival", true}, {"ios_keep_intent_system_stop", true}});
    g_instanceLoadDelayMs = 60;
    ctl->noteSessionDataProven(true);
    spin(90);
    CHECK(g_sysOnDemand && !ctl->survivalArmed(), "awaiting read-back");
    g_lastStop = {{"generation", "run-1"}, {"configuration_generation", QString::fromNSString(profileGeneration(m))},
                  {"utc_ms", QDateTime::currentMSecsSinceEpoch()}, {"intentional", false}, {"reason", 17}};
    QString reason;
    auto link = QObject::connect(ctl, &IosController::disconnectReason, [&](QString r, bool){ reason = r; });
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    CHECK(reason.isEmpty(), "reason must wait for read-back");
    spin(180);
    QObject::disconnect(link);
    CHECK(reason == "on_demand_restore" && ctl->waitingForSystem(), "rule wins over reason 17");
    s.hStatus = NEVPNStatusConnected;
    notifyStatus(s);
    g_lastStop["reason"] = 1;
    g_lastStop["intentional"] = true;
    g_lastStop["generation"] = QStringLiteral("run-2");
    g_lastStop["utc_ms"] = QDateTime::currentMSecsSinceEpoch();
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(220);
    CHECK(!ctl->waitingForSystem() && !g_sysOnDemand, "Settings ends a restored session");
}

static void test_survival_cancel_rollback()
{
    HarnessSession *s = nullptr;
    survivalSession(&s);
    auto *ctl = IosController::Instance();
    ctl->noteSessionDataProven(true);
    spin(80);
    g_saveDelayMs = 80;
    ctl->survivalConfigChanged(false);
    spin(40);
    ctl->survivalConfigChanged(true);
    spin(300);
    CHECK(g_sysOnDemand && g_rules.count == 1 && ctl->survivalArmed() && !s.stopCalls, "cancelled rollback rearmed");
}

static void test_survival_missing_arm(bool readBack)
{
    HarnessSession *s = nullptr;
    survivalSession(&s);
    auto *ctl = IosController::Instance();
    if (!readBack) g_saveMode = SaveMode::Never;
    ctl->noteSessionDataProven(true);
    if (readBack) g_instanceLoadDrop = 1;
    spin(45);
    CHECK(g_sysOnDemand == int(readBack) && !ctl->survivalArmed(), "arm awaiting daemon");
    g_saveMode = SaveMode::Deliver;
    setIntent("cancel", readBack ? "pause" : "off");
    ctl->disconnectVpn();
    spin(260);
    CHECK(!g_rules.count && !g_sysOnDemand && s.stopCalls == 1, "deadline includes pending arm");
}

static void test_survival_lost_disarm()
{
    HarnessSession *s = nullptr;
    survivalSession(&s);
    auto *ctl = IosController::Instance();
    ctl->noteSessionDataProven(true);
    spin(80);
    CHECK(ctl->survivalArmed(), "earned");
    obs.clear();
    setIntent("cancel", "off");
    ctl->disconnectVpn();
    g_instanceLoadDrop = 1;
    spin(60);
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(260);
    CHECK(!g_rules.count && !g_sysOnDemand && obs.has(Vpn::Disconnected), "retry delivers deferred terminal");
}

static void coldSurvival(bool rollback)
{
    auto *s = newSession(NEVPNStatusConnected);
    auto *m = newManager(@"mgr", @"saved", s);
    auto *p = (NETunnelProviderProtocol *)m.protocolConfiguration;
    p.providerConfiguration = @{@"tribeManagerId": @"mgr", @"xray": [NSData data],
        @"tribeSessionMetadata": @{@"schema_version": @1, @"generation": @"saved",
            @"keep_tunnel": @1, @"survival_version": @1, @"proto": @"xray", @"node_id": @"9"}};
    m.protocolConfiguration = p;
    m.enabled = YES;
    m.onDemandEnabled = YES;
    g_sysOnDemand = 1;
    g_rules = [@[[[[NEOnDemandRuleConnect alloc] init] autorelease]] copy];
    m.onDemandRules = g_rules;
    g_managers = [@[m] retain];
    setIntent("old", "resume");
    g_intent.insert("configuration_generation", "saved");
    auto *ctl = IosController::Instance();
    ctl->survivalConfigChanged(!rollback);
    ctl->initialize();
    spin(100);
    CHECK(ctl->survivalSession() && ctl->survivalArmed() == !rollback, "cold preference ownership");
    if (!rollback) {
        s.hStatus = NEVPNStatusDisconnected;
        notifyStatus(s);
        spin(60);
        CHECK(ctl->waitingForSystem(), "OS owns the restart after a cold launch");
        s.hStatus = NEVPNStatusConnecting;
        notifyStatus(s);
        s.hStatus = NEVPNStatusConnected;
        notifyStatus(s);
        s.statusReply = xrayStatusReply();
        ctl->checkStatus();
        spin(120);
        CHECK(!ctl->waitingForSystem() && !ctl->survivalCapable(), "153 extension never owns recovery");
    }
    CHECK(!g_rules.count && !g_sysOnDemand && !s.stopCalls && !s.startCalls, "retire only the rule");
}

static void test_survival_off()
{
    HarnessSession *s = nullptr;
    survivalSession(&s);
    auto *ctl = IosController::Instance();
    ctl->noteSessionDataProven(true);
    spin(80);
    setIntent("user", "off");
    g_saveMode = SaveMode::ErrorOnce;
    const int loads = g_instanceLoads;
    ctl->disconnectVpn();
    spin(160);
    CHECK(g_instanceLoads >= loads + 4 && !g_rules.count && !g_sysOnDemand && s.stopCalls == 1, "retry and verify before OFF");
}

static void test_survival_replace_stop()
{
    HarnessSession *s = nullptr;
    auto *m = survivalSession(&s);
    auto *ctl = IosController::Instance();
    ctl->noteSessionDataProven(true);
    spin(80);
    g_saveDelayMs = 80;
    setIntent("cancel", "off");
    ctl->disconnectVpn();
    spin(30);
    setIntent("new", "resume");
    auto cfg = ownXrayConfig(true);
    auto md = cfg.value("tribeSessionMetadata").toObject();
    md.insert("survival_version", 1);
    cfg.insert("tribeSessionMetadata", md);
    g_saveDelayMs = 5;
    ctl->connectVpn(amnezia::Proto::Xray, cfg);
    spin(400);
    NSDictionary *saved = providerConfig(m)[@"tribeSessionMetadata"];
    CHECK(s.stopCalls == 1 && s.startCalls == 2 && [saved[@"survival_intent"] isEqual:@"new"]
          && ctl->survivalSession() && !g_sysOnDemand, "restart under the new command before earning a rule");
    NSMutableDictionary *runtime = [NSMutableDictionary dictionaryWithDictionary:saved];
    runtime[@"configuration_generation"] = profileGeneration(m);
    runtime[@"generation"] = @"run-2";
    runtime[@"survival_capability"] = @(AVPN_SURVIVAL_CAPABILITY);
    s.statusReply = @{@"session_metadata": runtime};
    ctl->checkStatus();
    spin(60);
    ctl->noteSessionDataProven(true);
    spin(150);
    CHECK(g_sysOnDemand && g_rules.count == 1 && ctl->survivalArmed()
          && g_intent.value("configuration_generation").toString() == QString::fromNSString(profileGeneration(m)),
          "new command owns the replacement profile");
}

static void test_survival_settings_disabled()
{
    HarnessSession *s = nullptr;
    auto *m = survivalSession(&s);
    auto *ctl = IosController::Instance();
    ctl->noteSessionDataProven(true);
    spin(100);
    m.onDemandEnabled = NO;
    g_sysOnDemand = 0;
    ctl->requestReconcileStatus();
    spin(100);
    CHECK(!ctl->survivalArmed(), "Settings disabled On-Demand");
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    CHECK(!ctl->waitingForSystem(), "disabled rule cannot own restoration");
}

static void test_on_demand_xray_armed_after_data_proof()
{
    HarnessSession *s = nullptr;
    NETunnelProviderManager *m = connectedOwnXray(&s);
    CHECK([providerConfig(m)[@"tribeSessionMetadata"][@"keep_tunnel"] intValue] == 1, "keep_tunnel did not reach the saved profile");
    ArmEvents events;
    QTimer poll;
    startStatusPoll(&poll);
    spin(150);
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "an Xray session was armed before its data proof");
    IosController::Instance()->noteSessionDataProven(true);
    spin(120);
    CHECK(m.isOnDemandEnabled && g_sysOnDemand == 1, "the proven own Xray session is not armed");
    CHECK(m.onDemandRules.count == 1 && [m.onDemandRules.firstObject isKindOfClass:[NEOnDemandRuleConnect class]], "no connect rule");
    CHECK(g_nativeLog.back() == "save:od=1" && s.stopCalls == 0, "the arming was not saved or it stopped the tunnel");
    CHECK(events.count("on_demand_arm result=armed proto=xray proof=data") == 1, "the arming is not journaled once");
    // A level, not an event: the facade drops and raises it again - the armed rule is neither loaded nor saved again.
    const size_t saves = g_nativeLog.size();
    const int loads = g_instanceLoads;
    IosController::Instance()->noteSessionDataProven(false);
    IosController::Instance()->noteSessionDataProven(true);
    spin(200);
    CHECK(g_nativeLog.size() == saves && g_instanceLoads == loads, "an armed rule was loaded or saved again on the next edge");
    CHECK(m.isOnDemandEnabled, "losing the proof later removed the rule (it must stay, as for AmneziaWG)");
}

static void test_on_demand_xray_not_armed_before_proof()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr);
    ArmEvents events;
    QTimer poll;
    startStatusPoll(&poll);
    IosController::Instance()->noteSessionDataProven(false); // the facade: connected, no data through the exit yet
    spin(400);
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "armed without the data proof");
    CHECK(g_nativeLog.size() == 1, "something was saved without a proof");
    CHECK(events.lines.empty(), "an arming decision was journaled although nothing asked for one");
}

static void test_on_demand_xray_not_armed_without_keep_tunnel()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr, /*keepTunnel=*/false);
    CHECK(providerConfig(m)[@"tribeSessionMetadata"][@"keep_tunnel"] == nil, "keep_tunnel in a profile connected without the switch");
    ArmEvents events;
    const int loads = g_instanceLoads;
    IosController::Instance()->noteSessionDataProven(true); // the switch came on after this connect
    spin(200);
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "a profile whose extension would cancel the tunnel was armed");
    CHECK(g_instanceLoads == loads && g_nativeLog.size() == 1, "the profile was loaded or saved for an arming that cannot happen");
    CHECK(events.count("on_demand_arm result=skipped proto=xray proof=data why=no_keep_tunnel") == 1, "why=no_keep_tunnel not journaled once");
}

// The switch off = build 146: nothing is loaded, nothing saved, the rule stays off - also for a profile that
// still carries the key from a connect made while the switch was on.
static void test_on_demand_xray_not_armed_flag_off()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr);
    ArmEvents events;
    QTimer poll;
    startStatusPoll(&poll);
    const int loads = g_instanceLoads;
    setXrayOnDemandSwitch(false);
    IosController::Instance()->noteSessionDataProven(true);
    spin(400);
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "armed with the switch off");
    CHECK(g_instanceLoads == loads && g_nativeLog.size() == 1, "the profile was touched with the switch off");
    CHECK(events.count("on_demand_arm result=skipped proto=xray proof=data why=flag_off") == 1 && events.lines.size() == 1,
          "why=flag_off not journaled exactly once");
}

// The proof comes before the app has seen any status reply of the session: both facts it needs
// (keep_tunnel, the generation) are in the profile - nothing is waited for.
static void test_xray_proof_before_first_status_reply_arms()
{
    HarnessSession *s = nullptr;
    NETunnelProviderManager *m = connectedOwnXray(&s);
    s.statusReply = nil; // the extension has not answered anything yet
    IosController::Instance()->noteSessionDataProven(true);
    spin(120);
    CHECK(m.isOnDemandEnabled && g_sysOnDemand == 1, "the proof that came before the first status reply did not arm");
}

static void test_xray_proof_lost_before_load_does_not_arm()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr);
    ArmEvents events;
    g_instanceLoadDelayMs = 100;
    IosController::Instance()->noteSessionDataProven(true);
    spin(30);
    IosController::Instance()->noteSessionDataProven(false); // the live probe went dead while the load was in flight
    spin(300);
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "armed although the proof was gone when the fresh load returned");
    CHECK(g_nativeLog.size() == 1, "the rule was saved without a standing proof");
    CHECK(events.has("on_demand_arm result=skipped proto=xray proof=data why=not_proven"), "the lost proof is not journaled");
    // The next proof arms as usual (the skipped attempt is not a failure and left nothing pending).
    g_instanceLoadDelayMs = 5;
    IosController::Instance()->noteSessionDataProven(true);
    spin(120);
    CHECK(m.isOnDemandEnabled && g_sysOnDemand == 1, "the next proof did not arm");
}

// The system daemon does not answer the first load (it is being killed - the very moment the rule is for). The
// facade's level stays true, so no new edge comes: the existing status poll tries again. In between the first
// runtime reply of the same session arrives (metadata with the extension's runtime generation): the proof still
// stands for the profile's configuration generation.
static void test_xray_arm_timeout_retried_while_online_stays_true()
{
    HarnessSession *s = nullptr;
    NETunnelProviderManager *m = connectedOwnXray(&s);
    ArmEvents events;
    QTimer poll;
    startStatusPoll(&poll);
    g_instanceLoadDrop = 1;
    const int loads = g_instanceLoads;
    IosController::Instance()->noteSessionDataProven(true);
    spin(100);
    CHECK(g_instanceLoads == loads + 1 && !m.isOnDemandEnabled, "the first attempt did not go out or armed without an answer");
    NSMutableDictionary *runtime = [[xrayStatusReply() mutableCopy] autorelease];
    runtime[@"session_metadata"] = @{@"schema_version": @1, @"generation": @"run-77", @"configuration_generation": profileGeneration(m),
                                     @"node_id": @"9", @"keep_tunnel": @1};
    s.statusReply = runtime;
    spin(250);
    CHECK(IosController::Instance()->sessionMetadata().value(QStringLiteral("generation")).toString() == QLatin1String("run-77"),
          "the runtime reply was not applied (the test does not test what it says)");
    spin(500); // deadline 200 ms, then the gap 150 ms, then the poll
    CHECK(g_instanceLoads == loads + 2, "the failed arming was not tried again exactly once");
    CHECK(m.isOnDemandEnabled && g_sysOnDemand == 1, "the retry did not arm");
    CHECK(events.count("on_demand_arm result=failed proto=xray proof=data") == 1
              && events.count("on_demand_arm result=armed proto=xray proof=data") == 1, "failed, then armed, are not journaled once each");
    const size_t saves = g_nativeLog.size();
    spin(400);
    CHECK(g_nativeLog.size() == saves && g_instanceLoads == loads + 2, "an armed rule is retried again");
}

static void test_xray_arm_retry_stops_after_three()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr);
    ArmEvents events;
    QTimer poll;
    startStatusPoll(&poll);
    g_instanceLoadDrop = 100;
    const int loads = g_instanceLoads;
    IosController::Instance()->noteSessionDataProven(true);
    spin(2200); // three attempts: each a 200 ms deadline, 150 ms apart at least
    CHECK(g_instanceLoads == loads + 3, "not exactly three attempts per session");
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "armed without an answer of the system");
    CHECK(events.count("on_demand_arm result=failed proto=xray proof=data why=retry_spent") == 1, "retry_spent not journaled once");
    spin(600);
    CHECK(g_instanceLoads == loads + 3, "a fourth attempt went out");
}

// The same retry for AmneziaWG (its single attempt used to be lost for the session).
static void test_awg_arm_timeout_retried()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    HarnessSession *s = startedSessionAwaitingHandshake(&m, &poll);
    ArmEvents events;
    g_instanceLoadDrop = 1;
    const int loads = g_instanceLoads;
    s.statusReply = statusReply(@"run-1", @"cfg-1", (long long)[[NSDate date] timeIntervalSince1970], 5000);
    spin(150);
    CHECK(g_instanceLoads == loads + 1 && g_sysOnDemand == 0, "the first attempt did not go out or armed without an answer");
    spin(600);
    CHECK(g_instanceLoads == loads + 2 && g_sysOnDemand == 1 && m.isOnDemandEnabled, "the AmneziaWG arming was not tried again");
    CHECK(events.count("on_demand_arm result=failed proto=awg proof=handshake") == 1
              && events.count("on_demand_arm result=armed proto=awg proof=handshake") == 1, "failed, then armed, are not journaled once each");
    CHECK(s.stopCalls == 0, "the retry stopped the tunnel");
}

// Nothing of the app replaced the profile (the operation is the same), but the profile the fresh load returned is
// another own Xray profile (another configuration generation): the rule is not saved onto it.
static void test_xray_profile_replaced_by_xray_b_during_load_not_armed()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr);
    ArmEvents events;
    g_onInstanceLoad = [](NETunnelProviderManager *manager) {
        NETunnelProviderProtocol *proto = (NETunnelProviderProtocol *)manager.protocolConfiguration;
        NSMutableDictionary *pc = [[proto.providerConfiguration mutableCopy] autorelease];
        NSMutableDictionary *md = [[pc[@"tribeSessionMetadata"] mutableCopy] autorelease];
        md[@"generation"] = @"xray-b-generation";
        pc[@"tribeSessionMetadata"] = md;
        proto.providerConfiguration = pc;
        manager.protocolConfiguration = proto;
    };
    IosController::Instance()->noteSessionDataProven(true);
    spin(200);
    g_onInstanceLoad = nullptr;
    CHECK([profileGeneration(m) isEqual:@"xray-b-generation"], "the model did not replace the profile");
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0 && g_nativeLog.size() == 1, "the rule was saved onto a profile that did not earn it");
    CHECK(events.count("on_demand_arm result=skipped proto=xray proof=data why=profile") == 1, "why=profile not journaled once");
}

// Review round 2 (F5). Nothing of the app replaced the profile, but the fresh load returned a WireGuard profile
// where the Xray session's proof was earned: the rule is not saved onto a profile that showed no handshake.
static void test_xray_profile_replaced_by_wireguard_during_load_not_armed()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr);
    ArmEvents events;
    g_onInstanceLoad = [](NETunnelProviderManager *manager) {
        NETunnelProviderProtocol *proto = (NETunnelProviderProtocol *)manager.protocolConfiguration;
        NSMutableDictionary *pc = [[proto.providerConfiguration mutableCopy] autorelease];
        [pc removeObjectForKey:@"xray"];
        pc[@"wireguard"] = [NSData data];
        NSMutableDictionary *md = [[pc[@"tribeSessionMetadata"] mutableCopy] autorelease];
        md[@"generation"] = @"wireguard-b-generation";
        [md removeObjectForKey:@"keep_tunnel"];
        pc[@"tribeSessionMetadata"] = md;
        proto.providerConfiguration = pc;
        manager.protocolConfiguration = proto;
    };
    IosController::Instance()->noteSessionDataProven(true);
    spin(200);
    g_onInstanceLoad = nullptr;
    CHECK(providerConfig(m)[@"xray"] == nil && providerConfig(m)[@"wireguard"] != nil, "the model did not replace the profile");
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0 && g_nativeLog.size() == 1,
          "an Xray session's data proof armed a WireGuard profile that showed no handshake");
    CHECK(events.count("on_demand_arm result=skipped proto=xray proof=data why=profile") == 1, "why=profile not journaled once");
}

// Review round 2 (F3). The switch is turned off on the server while the facade's level stays true (no edge
// comes) and the arming's fresh load is in flight: the rule is not saved. The same for a retry of a failed
// arming. Turned on again, the poll's retry arms - the switch is read at every decision.
static void test_xray_switch_off_during_arming_does_not_arm()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr);
    ArmEvents events;
    QTimer poll;
    startStatusPoll(&poll);
    g_instanceLoadDelayMs = 100;
    const int loads = g_instanceLoads;
    IosController::Instance()->noteSessionDataProven(true);
    spin(30);
    CHECK(g_instanceLoads == loads + 1, "the arming's load did not go out");
    setXrayOnDemandSwitch(false); // rolled back; dataFlowing stays true, so the facade says nothing
    spin(300);
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0 && g_nativeLog.size() == 1,
          "the rule was saved although the switch was off when the fresh load returned");
    CHECK(events.count("on_demand_arm result=skipped proto=xray proof=data why=flag_off") == 1, "why=flag_off not journaled once");
    spin(400);
    CHECK(g_instanceLoads == loads + 1, "a skipped arming was tried again with the switch off");
    // A failed arming whose retry comes due after the roll-back: not tried while the switch is off.
    g_instanceLoadDelayMs = 5;
    setXrayOnDemandSwitch(true);
    g_instanceLoadDrop = 1;
    IosController::Instance()->noteSessionDataProven(false);
    IosController::Instance()->noteSessionDataProven(true);
    spin(60);
    CHECK(g_instanceLoads == loads + 2, "the next proof's attempt did not go out");
    setXrayOnDemandSwitch(false);
    spin(700); // the deadline (200 ms), the gap (150 ms), many polls
    CHECK(g_instanceLoads == loads + 2 && !m.isOnDemandEnabled && g_sysOnDemand == 0, "a failed arming was retried with the switch off");
    setXrayOnDemandSwitch(true);
    spin(300);
    CHECK(g_instanceLoads == loads + 3 && m.isOnDemandEnabled && g_sysOnDemand == 1, "the switch back on: the poll's retry did not arm");
}

// Review round 2 (F8). The system answers no load. After the three attempts of the session, new edges of the
// facade's level (the live probe flaps) start no fourth one; and before the gap passed an edge starts none.
static void test_xray_new_proof_edge_does_not_pass_the_retry_limit()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr);
    ArmEvents events;
    QTimer poll;
    startStatusPoll(&poll);
    g_instanceLoadDrop = 100;
    const int loads = g_instanceLoads;
    IosController::Instance()->noteSessionDataProven(true);
    spin(230); // the first attempt's deadline (200 ms) passed: one failure, the gap (150 ms) has just begun
    CHECK(g_instanceLoads == loads + 1, "precondition: one attempt, written off by its deadline");
    IosController::Instance()->noteSessionDataProven(false);
    IosController::Instance()->noteSessionDataProven(true);
    spin(40);
    CHECK(g_instanceLoads == loads + 1, "a new edge tried again before the gap passed");
    spin(2200);
    CHECK(g_instanceLoads == loads + 3, "not exactly three attempts per session");
    CHECK(events.count("on_demand_arm result=failed proto=xray proof=data why=retry_spent") == 1, "retry_spent not journaled once");
    for (int i = 0; i < 4; ++i) {
        IosController::Instance()->noteSessionDataProven(false);
        IosController::Instance()->noteSessionDataProven(true);
        spin(260);
    }
    CHECK(g_instanceLoads == loads + 3, "a new rising edge of the data proof went past the retry limit");
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "armed without an answer of the system");
}

static void test_on_demand_never_armed_for_provider_session()
{
    setXrayOnDemandSwitch(true);
    CHECK(IosController::Instance()->setUpstreamStart(upstreamStart(true)), "valid start refused");
    HarnessSession *s = nullptr;
    // Even if the engine wrote the key by mistake, a provider session is not armed.
    QJsonObject cfg = xrayConfigFor(QStringLiteral("up:3f9c2a7b1d4e8f60"));
    QJsonObject md = cfg.value(QStringLiteral("tribeSessionMetadata")).toObject();
    md.insert(QStringLiteral("keep_tunnel"), 1);
    cfg.insert(QStringLiteral("tribeSessionMetadata"), md);
    NETunnelProviderManager *m = startXrayConnect(cfg, &s);
    s.statusReply = xrayStatusReply();
    g_sysOnDemand = 0;
    CHECK([providerConfig(m)[@"tribeSessionMetadata"][@"upstream"] intValue] == 1 && s.hStatus == NEVPNStatusConnected,
          "the provider session did not come up");
    ArmEvents events;
    QTimer poll;
    startStatusPoll(&poll);
    const int loads = g_instanceLoads;
    IosController::Instance()->noteSessionDataProven(true);
    spin(400);
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "a provider session was armed");
    CHECK(g_instanceLoads == loads && g_nativeLog.size() == 1, "the provider profile was loaded or saved for an arming");
    CHECK(events.count("on_demand_arm result=skipped proto=xray proof=data why=upstream") == 1, "why=upstream not journaled once");
}

// Own Xray armed, then the user switches to a provider node: the app's stop removes the rule, the provider
// start saves the profile with the rule off, and the provider session's proof does not arm it.
static void test_provider_start_after_armed_xray_saves_rule_off()
{
    HarnessSession *s = nullptr;
    NETunnelProviderManager *m = connectedOwnXray(&s);
    IosController::Instance()->noteSessionDataProven(true);
    spin(120);
    CHECK(g_sysOnDemand == 1, "precondition: the own Xray session is armed");
    IosController::Instance()->disconnectVpn();
    spin(200);
    CHECK(s.stopCalls == 1 && g_sysOnDemand == 0 && s.hStatus == NEVPNStatusDisconnected, "the switch's stop did not remove the rule first");
    g_nativeLog.clear();
    CHECK(IosController::Instance()->setUpstreamStart(upstreamStart(true)), "valid start refused");
    setIntent("i-resume-2", "resume");
    IosController::Instance()->connectVpn(amnezia::Proto::Xray, xrayConfigFor(QStringLiteral("up:3f9c2a7b1d4e8f60")));
    spin(300);
    CHECK(s.startCalls == 2 && s.hStatus == NEVPNStatusConnected, "the provider session did not start");
    CHECK(!g_nativeLog.empty() && g_nativeLog.front() == "save:od=0", "the provider start saved the profile with the rule armed");
    IosController::Instance()->noteSessionDataProven(true);
    spin(200);
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "the provider session inherited the rule");
    for (const auto &l : g_nativeLog) CHECK(l != "save:od=1", "the rule was saved for the provider session");
}

// The proof belongs to the session it was noted for: a new connect starts without one.
static void test_xray_stale_proof_does_not_arm_new_session()
{
    HarnessSession *s = nullptr;
    NETunnelProviderManager *m = connectedOwnXray(&s);
    IosController::Instance()->noteSessionDataProven(true);
    spin(120);
    CHECK(g_sysOnDemand == 1, "precondition: session A is armed");
    NSString *generationA = [[profileGeneration(m) copy] autorelease];
    IosController::Instance()->disconnectVpn();
    spin(200);
    CHECK(g_sysOnDemand == 0 && s.hStatus == NEVPNStatusDisconnected, "session A was not stopped with its rule removed");
    // Session B: the facade's level was never dropped and never raised again (no edge) - nothing may arm B.
    setIntent("i-resume-2", "resume");
    ArmEvents events;
    QTimer poll;
    startStatusPoll(&poll);
    g_nativeLog.clear();
    IosController::Instance()->connectVpn(amnezia::Proto::Xray, ownXrayConfig(true));
    spin(600);
    CHECK(s.startCalls == 2 && s.hStatus == NEVPNStatusConnected, "session B did not start");
    CHECK(![profileGeneration(m) isEqual:generationA], "session B has session A's configuration generation");
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "session B was armed by session A's proof");
    CHECK(g_nativeLog.size() == 1 && g_nativeLog[0] == "save:od=0", "session B's profile was saved for an arming");
    CHECK(events.lines.empty(), "an arming was decided for session B without its proof");
    // Its own proof arms it.
    IosController::Instance()->noteSessionDataProven(true);
    spin(120);
    CHECK(m.isOnDemandEnabled && g_sysOnDemand == 1, "session B's own proof did not arm it");
}

static void test_xray_stop_disarms_before_stop()
{
    HarnessSession *s = nullptr;
    NETunnelProviderManager *m = connectedOwnXray(&s);
    IosController::Instance()->noteSessionDataProven(true);
    spin(120);
    CHECK(g_sysOnDemand == 1, "precondition: armed");
    obs.clear();
    g_nativeLog.clear();
    g_saveDelayMs = 80;
    setIntent("i-off", "off");
    IosController::Instance()->disconnectVpn();
    spin(40);
    CHECK(s.stopCalls == 0, "stopTunnel before the rule was removed: iOS would raise the Xray tunnel again");
    spin(200);
    CHECK(s.stopCalls == 1 && g_sysOnDemand == 0 && !m.isOnDemandEnabled, "the rule was not removed or the tunnel not stopped");
    CHECK(g_nativeLog.size() == 2 && g_nativeLog[0] == "save:od=0" && g_nativeLog[1] == "stop", "order: remove the rule, then stop");
    CHECK(obs.reasons.size() == 1 && obs.reasons[0].first == QStringLiteral("expected_app_stop") && !obs.reasons[0].second,
          "the app's stop of an armed Xray session is not expected_app_stop");
}

static void test_xray_arm_skipped_when_intent_paused()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr);
    setIntent("i-pause", "pause");
    IosController::Instance()->noteSessionDataProven(true);
    spin(200);
    CHECK(!m.isOnDemandEnabled && g_sysOnDemand == 0, "the rule was armed while the intent is pause");
    CHECK(g_nativeLog.size() == 1, "the rule was saved while the intent is pause");
}

static void test_xray_arm_cleanup_when_pause_lands_during_save()
{
    HarnessSession *s = nullptr;
    connectedOwnXray(&s);
    g_saveDelayMs = 100;
    IosController::Instance()->noteSessionDataProven(true);
    spin(40); // the fresh load returned, the arming's save is in flight
    setIntent("i-pause", "pause");
    s.hStatus = NEVPNStatusDisconnected; // the command "pause" stopped the tunnel itself
    notifyStatus(s);
    obs.clear();
    s.hStatus = NEVPNStatusConnecting;   // the arming got saved -> iOS raised the tunnel by the rule
    QTimer::singleShot(120, qApp, [s] { notifyStatus(s); });
    spin(450);
    CHECK(g_sysOnDemand == 0, "the rule stayed armed after the pause");
    CHECK(s.stopCalls == 1, "the session iOS raised after the pause was not stopped");
    CHECK(obs.reasons.size() == 1 && obs.reasons[0].first != QStringLiteral("expected_app_stop"),
          "the cleanup after a pause is marked as the app's stop");
}

// Off and at once on while the rule's removal is being saved: the Connect adopts the live session, the stop is
// cancelled; the facade's next proof of the adopted session brings the rule back.
static void test_xray_quick_off_on_rearms_adopted_session()
{
    HarnessSession *s = nullptr;
    NETunnelProviderManager *m = connectedOwnXray(&s);
    IosController::Instance()->noteSessionDataProven(true);
    spin(120);
    CHECK(g_sysOnDemand == 1, "precondition: armed");
    g_saveDelayMs = 80;
    SignalTap tap;
    tap.attach();
    obs.clear();
    IosController::Instance()->disconnectVpn();
    IosController::Instance()->noteSessionDataProven(false); // the facade: not Connected any more
    spin(20);
    setIntent("i-resume-2", "resume");
    IosController::Instance()->connectVpn(amnezia::Proto::Xray, ownXrayConfig(true));
    spin(400);
    CHECK(s.stopCalls == 0 && obs.live == 1, "the stop ran over the newer Connect or the live session was not adopted");
    CHECK(g_sysOnDemand == 0, "the model: the rule's removal was saved");
    g_saveDelayMs = 5;
    IosController::Instance()->noteSessionDataProven(true); // the adopted session carried data again
    spin(150);
    CHECK(g_sysOnDemand == 1 && m.isOnDemandEnabled, "the adopted Xray session was left without the rule");
    obs.clear();
    s.hStatus = NEVPNStatusDisconnected;
    notifyStatus(s);
    spin(20);
    CHECK(obs.reasons.size() == 1 && obs.reasons[0].first != QStringLiteral("expected_app_stop"),
          "an external stop of the adopted session is marked with the cancelled app stop");
}

// The user leaves the app right after Connect on own Xray (features.ios_on_demand_bg_arm on): the app holds
// background time until the facade's proof comes, then the existing arming arms.
static void test_xray_bg_arm_holds_until_data_proof()
{
    NETunnelProviderManager *m = connectedOwnXray(nullptr);
    QTimer poll;
    startStatusPoll(&poll);
    BgArmEvents events;
    IosController::Instance()->noteAppBackground(true, 5000);
    CHECK(g_bgBegins == 1 && g_bgEnds == 0, "background time not taken for an eligible Xray session awaiting its proof");
    CHECK(events.lines.size() == 2
              && events.lines[0] == "on_demand_state armed=0 session=up proto=xray pending=0 proof=awaiting"
              && events.lines[1] == "on_demand_bg_arm hold max_ms=5000", "the Xray state line and the hold are not journaled");
    spin(200);
    CHECK(g_bgEnds == 0 && !m.isOnDemandEnabled, "the hold ended or the rule was armed before the proof");
    IosController::Instance()->noteSessionDataProven(true);
    spin(200);
    CHECK(m.isOnDemandEnabled && g_bgBegins == 1 && g_bgEnds == 1, "not armed in the background or the time was not given back");
    CHECK(events.lastStartsWith("on_demand_bg_arm result=armed"), "result=armed not journaled");
}

// A provider session and an own Xray session without the key hold nothing.
static void test_xray_bg_arm_not_capable_holds_nothing()
{
    connectedOwnXray(nullptr, /*keepTunnel=*/false);
    BgArmEvents events;
    IosController::Instance()->noteAppBackground(true, 5000);
    CHECK(g_bgBegins == 0 && events.lines.size() == 2 && events.lines[1] == "on_demand_bg_arm result=not_needed why=not_capable",
          "an Xray session that cannot be armed held background time");
}

// The Xray extension's `engine_down` reply (in-place recovery failed twice, or hold) reaches the facade's signal
// like the AmneziaWG one; its metadata is the profile's with the runtime generation - the proof stays bound.
static void test_xray_engine_down_reply_reaches_facade_signal()
{
    HarnessSession *s = nullptr;
    NETunnelProviderManager *m = connectedOwnXray(&s);
    IosController::Instance()->noteSessionDataProven(true);
    spin(120);
    CHECK(g_sysOnDemand == 1, "precondition: armed");
    int told = 0;
    QObject::connect(IosController::Instance(), &IosController::tunnelEngineDown, [&told] { ++told; });
    const size_t before = obs.states.size();
    s.statusReply = @{@"session_metadata": @{@"schema_version": @1, @"generation": @"run-9", @"configuration_generation": profileGeneration(m),
                                             @"node_id": @"9", @"proto": @"xray", @"keep_tunnel": @1},
                      @"engine_down": @YES};
    QTimer poll;
    startStatusPoll(&poll);
    spin(300);
    CHECK(told >= 1, "the Xray reply without an engine was not told to the facade");
    CHECK(obs.states.size() == before && obs.reasons.empty() && s.stopCalls == 0, "the reply changed the state or stopped the tunnel");
    CHECK(m.isOnDemandEnabled && g_sysOnDemand == 1, "the rule was touched by an engine_down reply");
}

// One journal line per session and result, AmneziaWG as Xray.
static void test_on_demand_arm_journal_line()
{
    NETunnelProviderManager *m = nil;
    QTimer poll;
    HarnessSession *s = startedSessionAwaitingHandshake(&m, &poll);
    ArmEvents events;
    spin(100);
    CHECK(events.lines.empty(), "a line before any arming was decided");
    s.statusReply = statusReply(@"run-1", @"cfg-1", (long long)[[NSDate date] timeIntervalSince1970], 5000);
    spin(400);
    CHECK(m.isOnDemandEnabled, "precondition: armed");
    CHECK(events.lines.size() == 1 && events.lines[0] == "on_demand_arm result=armed proto=awg proof=handshake",
          "the AmneziaWG arming is not journaled as one exact line");
}
#endif

static const Test kTests[] = {
#ifndef HARNESS_OLD
    {"upstream_status_event_on_change", test_upstream_status_event_on_change},
    {"upstream_start_envelope", test_upstream_start_envelope},
    {"upstream_meter_tags_in_envelope", test_upstream_meter_tags_in_envelope},
    {"upstream_start_provisional_and_foreign", test_upstream_start_provisional_and_foreign},
    {"xray_tunables_in_envelope", test_xray_tunables_in_envelope},
    {"upstream_lease_set_message", test_upstream_lease_set_message},
#endif
    {"reconcile_deadline_no_error", test_reconcile_deadline_no_error},
    {"reconcile_error_no_error", test_reconcile_error_no_error},
    {"reconcile_late_answer_applied", test_reconcile_late_answer_applied},
    {"stop_discovery_no_error_flag_cleared", test_stop_discovery_no_error_flag_cleared},
    {"stop_without_profile_emits_direct_terminal", test_stop_without_profile_emits_direct_terminal},
    {"app_stop_not_intentional", test_app_stop_not_intentional},
    {"sticky_off_intent_not_intentional", test_sticky_off_intent_not_intentional},
    {"new_pause_intent_intentional", test_new_pause_intent_intentional},
    {"reason_once_per_transition", test_reason_once_per_transition},
    {"profile_missing_not_intentional", test_profile_missing_not_intentional},
    {"handshake_timeout_stop_not_intentional", test_handshake_timeout_stop_not_intentional},
    {"connect_over_live_session", test_connect_over_live_session},
    {"connect_over_disconnecting_session", test_connect_over_disconnecting_session},
    {"connect_over_disconnecting_deadline", test_connect_over_disconnecting_deadline},
    {"park_longer_than_connect_deadline", test_park_longer_than_connect_deadline},
    {"connect_over_disconnecting_then_relive", test_connect_over_disconnecting_then_relive},
    {"start_race_disconnecting_waits", test_start_race_disconnecting_waits},
    {"local_stop_flag_not_inherited_by_new_session", test_local_stop_flag_not_inherited_by_new_session},
    {"local_stop_flag_kept_for_same_session", test_local_stop_flag_kept_for_same_session},
    {"permission_prompt_not_cut_by_deadline", test_permission_prompt_not_cut_by_deadline},
    {"late_status_response_applied", test_late_status_response_applied},
    {"rebind_performed", test_rebind_performed},
    {"rebind_denied", test_rebind_denied},
    {"rebind_no_reply", test_rebind_no_reply},
    {"start_no_sync_disconnected", test_start_no_sync_disconnected},
    {"start_superseded_by_off_stops", test_start_superseded_by_off_stops},
    {"start_superseded_by_resume_keeps", test_start_superseded_by_resume_keeps},
    {"previous_run_ne_stop_not_attributed", test_previous_run_ne_stop_not_attributed},
    {"app_stop_generation_not_inherited", test_app_stop_generation_not_inherited},
    {"permission_prompt_intent_changed", test_permission_prompt_intent_changed},
    {"rebind_superseded_result_dropped", test_rebind_superseded_result_dropped},
    {"cold_start_established_session_connected", test_cold_start_established_session_connected},
    {"fresh_session_waits_handshake", test_fresh_session_waits_handshake},
#ifndef HARNESS_OLD
    {"adopted_dead_session_stopped", test_adopted_dead_session_stopped},
    {"adopted_soft_restarted_session_kept", test_adopted_soft_restarted_session_kept},
    {"adopted_resumed_session_kept", test_adopted_resumed_session_kept},
    {"adopted_check_logged_per_session", test_adopted_check_logged_per_session},
    {"adopted_session_uplink_down_kept", test_adopted_session_uplink_down_kept},
    {"adopted_session_empty_reply_kept", test_adopted_session_empty_reply_kept},
    {"adopted_session_no_counters_kept", test_adopted_session_no_counters_kept},
    {"uplink_probe_set_from_cxx_unit", test_uplink_probe_set_from_cxx_unit},
#endif
    {"on_demand_armed_after_handshake", test_on_demand_armed_after_handshake},
#ifndef HARNESS_OLD
    // AVPN (iOS data watch, build 141)
    {"bg_arm_holds_until_handshake", test_bg_arm_holds_until_handshake},
    {"bg_arm_times_out", test_bg_arm_times_out},
    {"bg_arm_flag_off_is_silent", test_bg_arm_flag_off_is_silent},
    {"bg_arm_not_needed_without_session", test_bg_arm_not_needed_without_session},
    {"bg_arm_foreground_releases", test_bg_arm_foreground_releases},
    {"bg_arm_system_expiry", test_bg_arm_system_expiry},
    {"bg_arm_refused_by_system", test_bg_arm_refused_by_system},
    {"bg_arm_keeps_restart_guard_time", test_bg_arm_keeps_restart_guard_time},
    {"watch_block_forwarded", test_watch_block_forwarded},
    {"status_snapshot_drops_older_reply", test_status_snapshot_drops_older_reply},
    {"engine_down_reply_is_told_and_judges_nothing", test_engine_down_reply_is_told_and_judges_nothing},
    {"engine_down_reply_is_not_a_handshake_timeout", test_engine_down_reply_is_not_a_handshake_timeout},
    {"watch_plan_file_written", test_watch_plan_file_written},
#endif
    {"stop_disarms_on_demand_before_stop", test_stop_disarms_on_demand_before_stop},
    {"stop_without_on_demand_is_immediate", test_stop_without_on_demand_is_immediate},
    {"stop_when_down_disarms_on_demand", test_stop_when_down_disarms_on_demand},
    {"stop_when_down_stops_revived_session", test_stop_when_down_stops_revived_session},
    {"stop_not_lost_when_disarm_save_silent", test_stop_not_lost_when_disarm_save_silent},
    {"stop_after_disarm_save_error_retries", test_stop_after_disarm_save_error_retries},
    {"connect_during_disarm_cancels_stop", test_connect_during_disarm_cancels_stop},
    {"stop_when_down_does_not_steal_active_vpn", test_stop_when_down_does_not_steal_active_vpn},
    {"stop_disarms_rule_armed_elsewhere", test_stop_disarms_rule_armed_elsewhere},
    {"stop_with_disarmed_rules_skips_save", test_stop_with_disarmed_rules_skips_save},
    {"quick_off_on_rearms_adopted_session", test_quick_off_on_rearms_adopted_session},
    {"late_disarm_stops_revived_session", test_late_disarm_stops_revived_session},
    {"arm_skipped_when_intent_paused", test_arm_skipped_when_intent_paused},
    {"arm_cleanup_when_pause_lands_during_save", test_arm_cleanup_when_pause_lands_during_save},
#ifndef HARNESS_OLD
    // Build 147 (plan ios-ondemand-xray): On-Demand for an own Xray session
    {"survival_legacy", test_survival_legacy},
    {"survival_order", test_survival_order},
    {"survival_cancel_rollback", test_survival_cancel_rollback},
    {"survival_missing_save", [] { test_survival_missing_arm(false); }},
    {"survival_missing_read", [] { test_survival_missing_arm(true); }},
    {"survival_lost_disarm", test_survival_lost_disarm},
    {"survival_cold_rollback", [] { coldSurvival(true); }},
    {"survival_cold_legacy", [] { coldSurvival(false); }},
    {"survival_off", test_survival_off},
    {"survival_replace_stop", test_survival_replace_stop},
    {"survival_confirm", test_survival_confirm},
    {"survival_restore", test_survival_restore},
    {"survival_rollback", test_survival_rollback},
    {"survival_pause", test_survival_pause},
    {"survival_hold", test_survival_hold},
    {"survival_settings_disabled", test_survival_settings_disabled},
    {"on_demand_xray_armed_after_data_proof", test_on_demand_xray_armed_after_data_proof},
    {"on_demand_xray_not_armed_before_proof", test_on_demand_xray_not_armed_before_proof},
    {"on_demand_xray_not_armed_without_keep_tunnel", test_on_demand_xray_not_armed_without_keep_tunnel},
    {"on_demand_xray_not_armed_flag_off", test_on_demand_xray_not_armed_flag_off},
    {"xray_proof_before_first_status_reply_arms", test_xray_proof_before_first_status_reply_arms},
    {"xray_proof_lost_before_load_does_not_arm", test_xray_proof_lost_before_load_does_not_arm},
    {"xray_arm_timeout_retried_while_online_stays_true", test_xray_arm_timeout_retried_while_online_stays_true},
    {"xray_arm_retry_stops_after_three", test_xray_arm_retry_stops_after_three},
    {"awg_arm_timeout_retried", test_awg_arm_timeout_retried},
    {"xray_profile_replaced_by_xray_b_during_load_not_armed", test_xray_profile_replaced_by_xray_b_during_load_not_armed},
    {"xray_profile_replaced_by_wireguard_during_load_not_armed", test_xray_profile_replaced_by_wireguard_during_load_not_armed},
    {"xray_switch_off_during_arming_does_not_arm", test_xray_switch_off_during_arming_does_not_arm},
    {"xray_new_proof_edge_does_not_pass_the_retry_limit", test_xray_new_proof_edge_does_not_pass_the_retry_limit},
    {"on_demand_never_armed_for_provider_session", test_on_demand_never_armed_for_provider_session},
    {"provider_start_after_armed_xray_saves_rule_off", test_provider_start_after_armed_xray_saves_rule_off},
    {"xray_stale_proof_does_not_arm_new_session", test_xray_stale_proof_does_not_arm_new_session},
    {"xray_stop_disarms_before_stop", test_xray_stop_disarms_before_stop},
    {"xray_arm_skipped_when_intent_paused", test_xray_arm_skipped_when_intent_paused},
    {"xray_arm_cleanup_when_pause_lands_during_save", test_xray_arm_cleanup_when_pause_lands_during_save},
    {"xray_quick_off_on_rearms_adopted_session", test_xray_quick_off_on_rearms_adopted_session},
    {"xray_bg_arm_holds_until_data_proof", test_xray_bg_arm_holds_until_data_proof},
    {"xray_bg_arm_not_capable_holds_nothing", test_xray_bg_arm_not_capable_holds_nothing},
    {"xray_engine_down_reply_reaches_facade_signal", test_xray_engine_down_reply_reaches_facade_signal},
    {"on_demand_arm_journal_line", test_on_demand_arm_journal_line},
#endif
};

int main(int argc, char **argv)
{
    if (argc == 2 && std::string(argv[1]) == "--list") {
        for (const Test &t : kTests) std::printf("%s\n", t.name);
        return 0;
    }
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <test>|--list\n", argv[0]);
        return 2;
    }
    qputenv("QT_LOGGING_RULES", "*.debug=false;*.info=false;*.warning=false");
    QCoreApplication app(argc, argv);
#ifndef HARNESS_OLD
    avpn_ios::NativeTimings &t = avpn_ios::nativeTimings();
    t.reconcileDeadlineMs = 200;
    t.retryBaseMs = 100;
    t.connectDeadlineMs = 300;
    t.permissionPromptCapMs = 5000;
    t.rebindReplyDeadlineMs = 300;
    t.statusDeadlineMs = 200;
    t.armRetryGapMs = 150;
#endif
    installSwizzles();
    @autoreleasepool {
        IosController::Instance();
        wireObservers();
        for (const Test &test : kTests) {
            if (std::string(argv[1]) != test.name) continue;
            test.fn();
            std::printf("%s %s\n", g_failures ? "FAIL" : "PASS", test.name);
            return g_failures ? 1 : 0;
        }
    }
    std::fprintf(stderr, "unknown test %s\n", argv[1]);
    return 2;
}

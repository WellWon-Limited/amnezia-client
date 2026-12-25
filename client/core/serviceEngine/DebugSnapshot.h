// AVPN serviceEngine — снимок состояния для диагностической панели (5 тапов по логотипу). [СКАФФОЛД]
#pragma once

#include <functional> // build 142: NoHandshakeOps

#include "dto/Subscription.h"
#include "ConfigCachePolicy.h" // kConfigRefreshThrottleMs - the one throttle of the config refresh
#include "TransportModeGate.h"  // ModeTunnel - what the transport-mode gate is told about the tunnel
#include "WhoamiVerdict.h" // timerFiredLate - the one "late timer = frozen process" rule (§29 п.5)
#include "IScanHost.h" // kScanHostOnThisBuild
#include <QHash>
#include <QPair>
#include <QSettings> // round mac-E3: the one-shot restart-connect record
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include <QList>
#include <QVariantMap>

namespace avpn {

// ── AVPN (фикс-волна 2026-09-22, CL-A) — чистые решения фасада (AvpnEngineQml), покрыты
// tests/facade_policy_check.cpp. Фасад держит состояние, здесь только «что делать».

// A1/A4: адопт наблюдённого живого туннеля (iOS/MACOS_NE; на остальных платформах фасад
// адоптирует по базе — только при operationIdle).
//  Reject              — пауза / наша операция в полёте / МЫ просили стоп этой же сессии и
//                        Disconnected ещё не видели (stop в пути).
//  AdoptExistingIntent — намерение уже «вкл» (или неизвестно — холодный старт).
//  AdoptNewIntent      — намерение «выкл», но туннель поднят НОВОЙ сессией: стоп уже подтверждён
//                        Disconnected-ом (awaitingStopConfirm снят) либо runtime-поколение
//                        отличается от гашенного. Это ОС/Настройки/Shortcuts — не авто-коннект
//                        приложения (§13 цел): фасад ставит намерение «вкл» и пишет "resume".
enum class TunnelAdoption { Reject, AdoptExistingIntent, AdoptNewIntent };

// A4 (ревью CL-A r2): sessionMetadata()["generation"] бывает двух видов. Runtime-поколение NE
// (после первого status-ответа; в метаданных есть ключ configuration_generation) и поколение
// КОНФИГУРАЦИИ профиля (restoreSessionMetadata из prefs; ключа configuration_generation нет).
// Сравнивать можно только однородное: иначе первый runtime-ответ ТОЙ ЖЕ сессии выглядел «новой
// сессией», и адопт отменял выключение пользователя («VPN сам подключается»).
struct SessionGeneration {
    QString runtime;       // runtime-поколение NE; пусто — известно только поколение конфигурации
    QString configuration; // поколение конфигурации профиля (prefs)
    bool known() const { return !runtime.isEmpty() || !configuration.isEmpty(); }
};
inline SessionGeneration sessionGenerationFrom(const QVariantMap &metadata)
{
    const QString generation = metadata.value(QStringLiteral("generation")).toString();
    if (metadata.contains(QStringLiteral("configuration_generation")))
        return { generation, metadata.value(QStringLiteral("configuration_generation")).toString() };
    return { QString(), generation };
}
// Доказанно ДРУГАЯ сессия: оба runtime-поколения известны и различаются, либо различаются
// поколения конфигурации (профиль пересохранён — это не гашенная нами сессия). Новый запуск NE
// того же профиля при известном только поколении конфигурации неотличим от гашенной сессии —
// его признак наблюдённый Disconnected (awaitingStopConfirm снят).
inline bool isDifferentSession(const SessionGeneration &stopped, const SessionGeneration &observed)
{
    if (!stopped.runtime.isEmpty() && !observed.runtime.isEmpty())
        return stopped.runtime != observed.runtime;
    return !stopped.configuration.isEmpty() && !observed.configuration.isEmpty()
        && stopped.configuration != observed.configuration;
}
inline TunnelAdoption decideTunnelAdoption(bool connected, bool intentKnown, bool wantConnected,
                                           bool paused, bool awaitingStopConfirm, bool operationIdle,
                                           const SessionGeneration &stopped,
                                           const SessionGeneration &observed)
{
    if (!connected || paused || !operationIdle)
        return TunnelAdoption::Reject;
    if (awaitingStopConfirm && !isDifferentSession(stopped, observed))
        return TunnelAdoption::Reject;
    if (!intentKnown || wantConnected)
        return TunnelAdoption::AdoptExistingIntent;
    return TunnelAdoption::AdoptNewIntent;
}
// Строковая форма: обе строки — runtime-поколения NE (совместимость с прежними проверками).
inline TunnelAdoption decideTunnelAdoption(bool connected, bool intentKnown, bool wantConnected,
                                           bool paused, bool awaitingStopConfirm, bool operationIdle,
                                           const QString &stopGeneration = {},
                                           const QString &observedGeneration = {})
{
    return decideTunnelAdoption(connected, intentKnown, wantConnected, paused, awaitingStopConfirm,
                                operationIdle, SessionGeneration{ stopGeneration, QString() },
                                SessionGeneration{ observedGeneration, QString() });
}

// Non-iOS (Android, desktop): a live tunnel observed while the engine holds none (review R2, 21.11). The person tapped
// Stop as the handshake completed; the Connected already in flight arrived after our stop and the adoption set the
// intent back on - the person's Stop was overruled. The person's last will owns the outcome: with a stop of ours still
// unconfirmed and the request off, the tunnel is stopped (reconcile: connected + intent off -> the stop again), never
// adopted. A stop that was not the person's (no network, failover, a restart for another choice: the request is on)
// and a session started outside the app while no stop of ours is pending are adopted as before. iOS decides the same
// question with the session generation (decideTunnelAdoption: a stop of the SAME session blocks, a new session from
// Settings is adopted after OFF); Android's service has no generation to compare, so a pending stop of ours with the
// request off is taken as that same session.
enum class ObservedTunnelAdoption { Adopt, StopIt };
inline ObservedTunnelAdoption adoptObservedTunnel(bool ourStopPending, bool wantConnected)
{
    return ourStopPending && !wantConnected ? ObservedTunnelAdoption::StopIt : ObservedTunnelAdoption::Adopt;
}

// Native observations never override a pause, our own in-flight operation or a stop of the same
// session that has not been confirmed yet. An OFF intent does NOT block a new session (A4).
inline bool canAdoptObservedTunnel(bool connected, bool intentKnown, bool wantConnected,
                                  bool paused, bool awaitingDown, bool operationIdle)
{
    return decideTunnelAdoption(connected, intentKnown, wantConnected, paused, awaitingDown,
                                operationIdle) != TunnelAdoption::Reject;
}

// A1: латч «подтверждения» разделён на два смысла.
//  awaitingStopConfirm   — МЫ попросили стоп: не адоптить эту сессию, не стартовать и не гнать
//                          health до Disconnected.
//  needStatusBeforeStart — был Error (iOS/MACOS_NE: Error не доказывает teardown): перед НОВЫМ
//                          стартом нужен наблюдённый терминал. Адопт и health он НЕ блокирует.
// errorProvesTeardown=true на Android/macOS-демоне/Windows (база 3c8cc74e: Error — терминал).
enum class ObservedTunnel { Unknown, Connected, Disconnected, Error, Transitional };
struct TeardownLatch {
    bool awaitingStopConfirm = false;
    bool needStatusBeforeStart = false;
};
inline void observeTunnelState(TeardownLatch &latch, ObservedTunnel s, bool errorProvesTeardown)
{
    switch (s) {
    case ObservedTunnel::Disconnected:
        latch = TeardownLatch{};
        break;
    case ObservedTunnel::Error:
        if (errorProvesTeardown)
            latch = TeardownLatch{};
        else
            latch.needStatusBeforeStart = true;
        break;
    case ObservedTunnel::Connected:
        // Живой туннель без нашего стопа = наблюдённый терминал: Error был ложным.
        // Не-iOS (ревью CL-A r2): Connected после нашего стопа — терминал, как в базе 3c8cc74e:
        // латч снят, reconcile при want=false и connected сам повторит guardedStop (без вечного Wait).
        if (errorProvesTeardown)
            latch = TeardownLatch{};
        else if (!latch.awaitingStopConfirm)
            latch.needStatusBeforeStart = false;
        break;
    default:
        break;
    }
}
// The same, with the state observed before this one. An Error that follows a terminal state (Disconnected, or an
// Error) with nothing in between is a start that failed BEFORE the platform tunnel was asked for anything -
// VpnConnection::connectToVpn always reports Connecting first: a provider node whose seat or profile was refused
// (§31 п. 1), the bridge refusing an armed start. No session was started since the last terminal, so it changes
// nothing the latch knows: after a Disconnected the teardown stays proven and a start may go at once. Before
// (owner's iPhone 16.11, build 140) such an Error set needStatusBeforeStart on iOS; the status reply was the
// unchanged Disconnected, which IosController never re-emits, so every orb tap (which renews the status budget)
// waited again - four taps did nothing until the app was relaunched.
inline void observeTunnelState(TeardownLatch &latch, ObservedTunnel previous, ObservedTunnel s, bool errorProvesTeardown)
{
    if (s == ObservedTunnel::Error && !errorProvesTeardown
        && (previous == ObservedTunnel::Disconnected || previous == ObservedTunnel::Error))
        return;
    observeTunnelState(latch, s, errorProvesTeardown);
}

// Seat first (owner's iPhone 16.11, D4): a pick of a provider node while a working tunnel of another node is up
// does not tear it down first. The seat is acquired through the live tunnel and the profile checked
// (VpnConnectionTunnelControl::prepareUpstream); only with both in hand does the usual pin restart run
// (stop -> Disconnected -> start, which brings the held seat up). restartOfLiveTunnel = pinReconnectIntent's
// needsRestart; providerSessionLive = the lease owner holds a session (a provider tunnel is live: one owner holds
// one seat - that switch keeps the old order).
inline bool upstreamSeatFirst(bool restartOfLiveTunnel, bool targetIsUpstream, bool providerSessionLive)
{
    return restartOfLiveTunnel && targetIsUpstream && !providerSessionLive;
}
struct UpstreamSeatFirst {
    bool pending = false;
    QString nodeId;
    QString prevPin;       // the pin before the pick ("" = automatic choice): back on a refusal
    bool persistPin = false;
    quint64 intentSerial = 0;
    quint64 prepareId = 0; // VpnConnectionTunnelControl::prepareUpstream: only its own answer counts (review F5)
};
enum class SeatFirstStep {
    Ignore, // not the pending pick (a cancelled one: its seat was already given back)
    Drop,   // the user did something else since: give the seat back, touch nothing
    Switch, // seat and profile in hand: the pin restart runs now
    Stay,   // refused: the live tunnel stays, the node is excluded for the attempt, the old pin comes back
};
// replyPrepareId = the prepare the answer belongs to: an answer of an earlier prepare - even of the same node, queued
// before a second tap started a new one - is never taken for the pending one (review F5 of 17.11).
inline SeatFirstStep decideSeatFirstReply(const UpstreamSeatFirst &p, const QString &replyNode, quint64 replyPrepareId,
                                          quint64 intentSerialNow, bool ok)
{
    if (!p.pending || p.nodeId != replyNode || p.prepareId == 0 || p.prepareId != replyPrepareId)
        return SeatFirstStep::Ignore;
    if (p.intentSerial != intentSerialNow)
        return SeatFirstStep::Drop;
    return ok ? SeatFirstStep::Switch : SeatFirstStep::Stay;
}

// Гейт onTick: глушит health только наш стоп в пути или пауза (Error — нет).
inline bool healthTickAllowed(const TeardownLatch &latch, bool connected, bool paused)
{
    return connected && !latch.awaitingStopConfirm && !paused;
}
// Гейт reconcile. AwaitStatus — запросить статус (с backoff, ограниченно) и ждать; Wait — ждать
// без запроса (бюджет запросов исчерпан, стоп ведёт сторож стопа); Proceed — обычная логика.
// Для needStatusBeforeStart исчерпанный бюджет = Proceed: натив сам проверяет владение профилем
// перед connect (K3), а вечного «серого» состояния быть не должно.
enum class ReconcileGate { Proceed, AwaitStatus, Wait };
inline ReconcileGate reconcileGate(const TeardownLatch &latch, ObservedTunnel s, bool wantConnected,
                                   bool statusBudgetLeft)
{
    if (latch.awaitingStopConfirm && s != ObservedTunnel::Disconnected)
        return statusBudgetLeft ? ReconcileGate::AwaitStatus : ReconcileGate::Wait;
    if (latch.needStatusBeforeStart && wantConnected && s != ObservedTunnel::Disconnected
        && s != ObservedTunnel::Connected)
        return statusBudgetLeft ? ReconcileGate::AwaitStatus : ReconcileGate::Proceed;
    return ReconcileGate::Proceed;
}
// Можно ли действовать (стартовать) из этого состояния. Error — только когда он не требует
// подтверждения (не-iOS, либо бюджет запросов статуса исчерпан и латч снят).
// Android: what a status snapshot of the VPN service (AvpnEngineQml, AndroidController::status) does to the facade's view.
//  Adopt          - the service runs a tunnel the engine does not hold: adopt it (the existing rule, §13a);
//  Disconnected   - the engine holds a session the service no longer runs: the honest Disconnected (existing);
//  ConfirmOwnStop - android3 runs a, f (21.11): the facade still sees our own teardown in progress (Disconnecting: the
//                   owner gave its stop up, no DISCONNECTED ever came) and no attempt runs - the service says it runs
//                   nothing: that is the end of OUR stop, not a loss (the attempt's result already decided the request).
//                   Before, the view stayed transitional forever: reconcile waited for a terminal, and both the uplink's
//                   return and a tap did nothing;
//  Nothing        - the views agree, or the snapshot is in between (its terminal state comes as an event);
//  TakeOver       - F2 entry c (androidRebuildStatusDecision): the service holds an unfinished tunnel (CONNECTING or
//                   RECONNECTING) no attempt of ours owns - stop it with our own stop, then the ordinary connect.
enum class AndroidStatusAction { Nothing, Adopt, Disconnected, ConfirmOwnStop, StopIt, TakeOver };
inline AndroidStatusAction androidStatusAction(bool serviceConnected, bool serviceDisconnected, bool engineConnected,
                                               ObservedTunnel facadeView, bool attemptRunning)
{
    if (serviceConnected && !engineConnected)
        return AndroidStatusAction::Adopt;
    if (serviceDisconnected && engineConnected)
        return AndroidStatusAction::Disconnected;
    if (serviceDisconnected && facadeView == ObservedTunnel::Transitional && !attemptRunning)
        return AndroidStatusAction::ConfirmOwnStop;
    return AndroidStatusAction::Nothing;
}

// The STATUS entry's decision (review R3, 21.11): androidStatusAction, and an Adopt obeys the person's last will by the
// SAME rule as the native-state entry (adoptObservedTunnel) - asked before anything touches the intent. Connect, Stop during
// the first bind, the app to the background: on return STATUS said "connected" and the STATUS entry set the intent on
// first; the person's cancel was lost and the VPN was on. StopIt: the tunnel is stopped, the intent stays off.
inline AndroidStatusAction androidStatusDecision(bool serviceConnected, bool serviceDisconnected, bool engineConnected,
                                                 ObservedTunnel facadeView, bool attemptRunning, bool ourStopPending,
                                                 bool wantConnected)
{
    const AndroidStatusAction a =
        androidStatusAction(serviceConnected, serviceDisconnected, engineConnected, facadeView, attemptRunning);
    if (a == AndroidStatusAction::Adopt && adoptObservedTunnel(ourStopPending, wantConnected) == ObservedTunnelAdoption::StopIt)
        return AndroidStatusAction::StopIt;
    return a;
}

// Emulator round 4, case d (Android): a status snapshot of the session the engine holds feeds the one native-state entry
// (applyNativeState) exactly as the live edge does - only when it says something the view does not (a known state that
// differs): the screen, the health gate and the rebuild's bound then agree whichever entry saw it first.
inline bool snapshotFeedsView(bool stateKnown, bool sameAsView)
{
    return stateKnown && !sameAsView;
}
// A sight of an unfinished state (Reconnecting, or Connecting of a held session) is a NEW rebuild - its bound starts afresh -
// when the view was not already unfinished: the live edge from Connected, or a snapshot that found the view Connected.
// The same rebuild seen by both entries (a snapshot and then its edge after the re-bind, or the reverse) is one rebuild.
inline bool rebuildSightIsNew(bool viewWasUnfinished)
{
    return !viewWasUnfinished;
}

// Emulator rounds of 26.11 (F2, entry c - Android): a snapshot says the service holds an UNFINISHED tunnel - RECONNECTING
// (its rebuild after a network change) or CONNECTING (a start whose UI process is gone: the person swiped the app away
// during the first connect, round 3) - that no attempt of ours owns: the engine holds nothing and no attempt runs. The
// screen showed "off" while the system VPN carried nothing, with no Stop to press. The rule does not ask for the service's
// session metadata: it is set when a start is launched (before its first handshake) and is never cleared, so it would
// only say the config carried our metadata - a start from the tile, Always-on or a redelivered intent holds the same dead
// interface, and the take-over needs none of it (the ordinary connect issues its own config). The engine
// cannot know how old that tunnel is, so it takes the session over instead of waiting on it, by the Adopt rule's
// person's-will test (adoptObservedTunnel): the will that adopts a CONNECTED service takes this one over - our stop, then
// the ordinary connect (TakeOver); the will that stops a CONNECTED service the person did not want stops this one
// (StopIt). Everything else: Nothing (a session the engine holds has its rebuild bound, ServiceEngine::noteLiveRebuild;
// a running attempt owns the tunnel). androidStatusAction (CONNECTED) is untouched.
inline AndroidStatusAction androidRebuildStatusDecision(bool serviceUnfinished, bool engineConnected, bool attemptRunning,
                                                        bool ourStopPending, bool wantConnected)
{
    if (!serviceUnfinished || engineConnected || attemptRunning)
        return AndroidStatusAction::Nothing;
    return adoptObservedTunnel(ourStopPending, wantConnected) == ObservedTunnelAdoption::StopIt ? AndroidStatusAction::StopIt
                                                                                               : AndroidStatusAction::TakeOver;
}

inline bool reconcileActionable(ObservedTunnel s, const TeardownLatch &latch)
{
    return s == ObservedTunnel::Disconnected || s == ObservedTunnel::Unknown
        || (s == ObservedTunnel::Error && !latch.needStatusBeforeStart);
}
// Backoff запросов статуса (1/2/4 с, 3 попытки) и повторов стопа после дедлайна (2/4 с, 2 повтора).
inline int statusRequestDelayMs(int attemptsDone)
{
    return attemptsDone == 0 ? 1000 : attemptsDone == 1 ? 2000 : attemptsDone == 2 ? 4000 : -1;
}
inline int stopRetryDelayMs(int retriesDone)
{
    return retriesDone == 0 ? 2000 : retriesDone == 1 ? 4000 : -1;
}
// A1a (ревью CL-A r2): наш стоп не подтверждён, и его никто не ведёт — терминал Connected (или Error
// на iOS) снял m_op и сторож стопа раньше Disconnected, таймер повтора не взведён. Раньше reconcile
// после ~7 с запросов статуса навсегда уходил в Wait (туннель поднят, кнопка мёртвая — жалоба 2).
//  None      — стоп подтверждён, либо его ведёт наша операция / сторож / взведённый повтор;
//  RetryStop — повторить стоп через stopRetryDelayMs(retriesDone);
//  Resolve   — повторы исчерпаны: честное состояние (resolveUnconfirmedStop).
enum class UnconfirmedStopStep { None, RetryStop, Resolve };
inline UnconfirmedStopStep decideUnconfirmedStop(const TeardownLatch &latch, ObservedTunnel s,
                                                 bool stopDriverIdle, bool retryArmed, int retriesDone)
{
    if (!latch.awaitingStopConfirm || s == ObservedTunnel::Disconnected || !stopDriverIdle || retryArmed)
        return UnconfirmedStopStep::None;
    return stopRetryDelayMs(retriesDone) >= 0 ? UnconfirmedStopStep::RetryStop
                                              : UnconfirmedStopStep::Resolve;
}

// A8: истёк дедлайн внутреннего свитча — повтор старта (обычный guardedStart), пока не исчерпан
// анти-зацикливающий счётчик; намерение снимается только при исчерпании (с честной ошибкой).
// A9: Disconnected/Error — внешний обрыв (снять намерение, §13) только если ни мы (m_op), ни движок
// (свой свитч/failover ДО этого колбэка или прерванный свитч) не вели операцию.
inline bool engineOwnTransitionState(const QString &engineStateBeforeCallback)
{
    return engineStateBeforeCallback == QLatin1String("switching")
        || engineStateBeforeCallback == QLatin1String("connecting")
        || engineStateBeforeCallback == QLatin1String("selecting");
}
// Критик полноты (U8, жалоба 3): смена сети в фасаде — ТОЛЬКО noteNetworkChange движка. Раньше
// фасад перед ней безусловно звал resetHealthSampling(): это обходило кап серии 2×grace и
// «остывание» HealthLoop (REV-5), и при флаппинге чаще раза в ~12 с мёртвый туннель не доходил до
// DEAD никогда. Выборку HealthLoop сбрасывает сам, когда открывает/продлевает окно.
template <typename Engine>
inline void facadeNoteNetworkChange(Engine &engine, qint64 nowEpoch = -1)
{
    engine.noteNetworkChange(nowEpoch);
}

// Критик полноты (U1, жалоба 1 «сами перекидываются ноды»): Доктор пробует альтернативы и
// пересаживает ТОЛЬКО при проблеме самой ноды. Раньше триггер был doctor::hasProblem — любой
// Warn/Bad, включая «сайты РФ», «сеть медленная и без VPN», 3G и IPv6-заметку: пользователь с
// рабочей EE после Доктора оказывался на US.
//  data-plane: стадия connect = Bad (не поднялась / данные не идут) или services = Bad не из-за
//              «белых списков» оператора (другая нода их не обойдёт);
//  «далеко»:   стадия servers = Warn, и последний известный RTT лучшей альтернативы лучше текущего
//              не менее чем на 30 % (иначе пересадка ничего не даст).
// Stages — список doctor::StageResult (поля id/status/data), status: Ok=0, Warn=1, Bad=2.
inline bool doctorAltRttBetterEnough(int curRttMs, int altRttMs)
{
    return curRttMs > 0 && altRttMs >= 0 && qint64(altRttMs) * 10 <= qint64(curRttMs) * 7;
}
template <typename Stages>
inline bool doctorDataPlaneProblem(const Stages &stages)
{
    for (const auto &s : stages) {
        if (s.status != 2)
            continue;
        if (s.id == QLatin1String("connect"))
            return true;
        if (s.id == QLatin1String("services")
            && !s.data.value(QStringLiteral("whitelist_active")).toBool())
            return true;
    }
    return false;
}
template <typename Stages>
inline bool doctorServerFar(const Stages &stages)
{
    for (const auto &s : stages)
        if (s.id == QLatin1String("servers") && s.status == 1)
            return true;
    return false;
}
template <typename Stages>
inline bool doctorNodeProblem(const Stages &stages, int curRttMs, int bestAltRttMs)
{
    if (doctorDataPlaneProblem(stages))
        return true;
    return doctorServerFar(stages) && doctorAltRttBetterEnough(curRttMs, bestAltRttMs);
}

// A15: intentional disconnectReason не отменяет СВОЙ свитч движка, если это наш же стоп.
inline bool intentionalStopCancelsSwitch(const QString &reason, bool engineSwitching)
{
    return !(engineSwitching && reason == QLatin1String("expected_app_stop"));
}

// A2: тело подписки. Пустые nodes при уже имеющемся пуле обновляют только traffic/expiry/status
// (loadSubscription по K5 сохраняет пул) — без probe/restorePin; нет пула или нет ревизии — полная
// загрузка; иначе reseed по ревизии.
enum class SubscriptionBodyRoute { KeepPoolUpdateMeta, LoadFull, Reseed };
inline SubscriptionBodyRoute routeSubscriptionBody(bool bodyHasNodes, bool haveSubscription,
                                                   qint64 bodyPoolRevision)
{
    if (!bodyHasNodes)
        return haveSubscription ? SubscriptionBodyRoute::KeepPoolUpdateMeta
                                : SubscriptionBodyRoute::LoadFull;
    if (!haveSubscription || bodyPoolRevision <= 0)
        return SubscriptionBodyRoute::LoadFull;
    return SubscriptionBodyRoute::Reseed;
}
// LKG: тело с пустыми nodes не перезаписывает дисковый LKG, в котором ноды есть.
inline bool shouldPersistLkgBody(bool bodyHasNodes, bool lkgHasNodes)
{
    return bodyHasNodes || !lkgHasNodes;
}

// A6: постоянным (QSettings avpn/pinnedNode) делается только явный выбор сервера пользователем
// в списке. «Заменить сервер», Доктор, свип бенча — pin только в памяти (как в базе 3c8cc74e).
enum class PinOrigin { UserChoice, Rotate, Doctor, Sweep };
inline bool pinOriginPersists(PinOrigin origin) { return origin == PinOrigin::UserChoice; }

// A7: сверка pin после loadSubscription/reseed. saved — персистентный явный выбор, before/after —
// pin движка до и после применения тела.
//  Nothing         — всё согласовано, либо в памяти неявный pin (не персистим).
//  PersistMigrated — явный pin движок перенёс на соседа той же локации: сохранить НОВЫЙ id.
//  ApplySaved      — pin в памяти пуст: попробовать сохранённый (неудача сохранённое не стирает).
enum class PinRestoreAction { Nothing, PersistMigrated, ApplySaved };
inline PinRestoreAction decidePinRestore(const QString &saved, const QString &pinBefore,
                                         const QString &pinAfter)
{
    if (saved.isEmpty())
        return PinRestoreAction::Nothing;
    if (pinAfter.isEmpty())
        return PinRestoreAction::ApplySaved;
    if (pinAfter == saved)
        return PinRestoreAction::Nothing;
    return pinBefore == saved ? PinRestoreAction::PersistMigrated : PinRestoreAction::Nothing;
}

// One format for a pin cleared because the mode cannot serve it (a tap or an admission).
inline QString pinClearedByModeJournal(const QString &mode, const QString &nodeId)
{
    return QStringLiteral("pin_cleared why=transport_mode mode=%1 node=%2").arg(mode, nodeId);
}

// 5.1.109 (review R3): the facade's decision on a transport mode change (AvpnEngineQml::setTransportMode,
// after the new mode is applied). mode - the effective mode name ("auto" | "awg" | "xray");
// pinnedNodeId - the engine's pin; pinLacksTransport - ServiceEngine::pinLacksTransport(effective mode);
// tunnelUp / currentProto - the tunnel now (proto of the identified node, empty = unknown).
//  clearPin      - a pin the mode cannot serve: clearPin() + persistPin(), journal line below. Auto never
//                  clears (every connectable location serves Auto).
//  restartTunnel - a tunnel up on a transport the mode excludes is restarted through reconcile +
//                  m_needsRestart (stop -> Disconnected -> start, §2/§4), never a direct up(); the start
//                  then picks without the cleared pin. Unknown proto (adopted, not identified) - no restart.
struct PinModeDecision {
    bool clearPin = false;
    bool restartTunnel = false;
    QString journal; // empty = nothing to journal
};
inline PinModeDecision decidePinOnTransportMode(const QString &mode, const QString &pinnedNodeId,
                                                bool pinLacksTransport, bool tunnelUp,
                                                const QString &currentProto)
{
    PinModeDecision d;
    const bool autoMode = mode == QLatin1String("auto");
    if (!autoMode && !pinnedNodeId.isEmpty() && pinLacksTransport) {
        d.clearPin = true;
        d.journal = pinClearedByModeJournal(mode, pinnedNodeId);
    }
    const bool curXray = currentProto == QLatin1String("xray");
    const bool mismatch = (mode == QLatin1String("awg") && curXray)
                          || (mode == QLatin1String("xray") && !currentProto.isEmpty() && !curXray);
    d.restartTunnel = tunnelUp && mismatch;
    return d;
}

// 5.1.109 (S4.1): how the tunnel looks to the transport-mode gate (TransportModeGate.h: when the
// stored choice may come into force). The gate admits only when the tunnel is OBSERVED down:
//  Unknown - no status seen in this run yet. Not "down": a session of an earlier process may be alive
//            (review of 3dbe0361f: Unknown was treated as idle, so a config that arrived before the
//            first status put the choice in force - and cleared the pin - under a live session);
//  Disconnected - down, unless our own stop is still unconfirmed (then, whatever the state reads, moving);
//  Error - down only when a start may act from it (reconcileActionable), otherwise still moving.
inline ModeTunnel modeTunnelOf(ObservedTunnel tunnel, const TeardownLatch &latch)
{
    switch (tunnel) {
    case ObservedTunnel::Connected:
        return ModeTunnel::Up;
    case ObservedTunnel::Unknown:
        return latch.awaitingStopConfirm ? ModeTunnel::Moving : ModeTunnel::NotObserved;
    case ObservedTunnel::Disconnected:
    case ObservedTunnel::Error:
        return (latch.awaitingStopConfirm || !reconcileActionable(tunnel, latch)) ? ModeTunnel::Moving
                                                                                  : ModeTunnel::Down;
    case ObservedTunnel::Transitional:
        break;
    }
    return ModeTunnel::Moving;
}

// 5.1.109 (R7, device 35 build 138, 10-11.11.2026): a deadline timer that fires late means the process
// was frozen (iOS suspended the app in the background, a laptop slept): the time of the freeze is no
// evidence about the tunnel (§29 п.5 "заморозка — не довод"; same rule as timerFiredLate). Such a tick
// does not judge the deadline: the facade shifts the running switch-phase clock by frozenMs
// (ServiceEngine::shiftSwitchClock) and asks for a fresh status; the normal path then decides (a
// confirmed Connected ends the switch, a dead session meets the unchanged deadline after thaw).
// sinceLastTickMs < 0 (wall clock went backwards) - judge normally: ServiceEngine::expireSwitch clamps a
// phase start that is now in the future (R7c). The engine shifts at most once per phase (R7a): with
// timers the OS only slows (App Nap, EcoQoS) every tick is late, later ones are judged normally.
// Was: 11.6 h overdue 1 s tick -> expireSwitch -> guardedStop of a session the extension had healed.
struct DeadlineTick {
    bool evaluate = true;
    qint64 frozenMs = 0;
};
inline DeadlineTick decideDeadlineTick(qint64 sinceLastTickMs, qint64 periodMs)
{
    if (sinceLastTickMs < 0)
        return {true, 0};
    if (!timerFiredLate(sinceLastTickMs, periodMs))
        return {true, 0};
    return {false, sinceLastTickMs - periodMs};
}
// A10: бюджет подготовки старта. С пулом — мягкий бюджет завершает подготовку; без пула
// (свежая установка: enroll+fetch) намерение НЕ снимается до общего потолка (~20 с).
// Волна «как апстрим» (2026-09-28): мягкий бюджет 6 с → 2 с. С пулом подготовка ждёт только
// ICMP-раунд (таймаут 1,5 с), а не ответ refresh: после гашения туннеля тот висел до 15 с, и
// каждый Connect на Mac владельца упирался в 6 с (журнал 26–28.09, 11 из 11).
constexpr qint64 kStartPrepSoftBudgetMs = 2000;
constexpr qint64 kStartPrepCeilingMs = 20000;
enum class SelectionBudget { KeepWaiting, Finish, GiveUp };
inline SelectionBudget decideSelectionBudget(bool haveSubscription, qint64 elapsedMs,
                                             qint64 softBudgetMs = kStartPrepSoftBudgetMs,
                                             qint64 ceilingMs = kStartPrepCeilingMs)
{
    if (haveSubscription)
        return elapsedMs >= softBudgetMs ? SelectionBudget::Finish : SelectionBudget::KeepWaiting;
    return elapsedMs >= ceilingMs ? SelectionBudget::GiveUp : SelectionBudget::KeepWaiting;
}
// Волна «как апстрим» (2026-09-28, CONNECT-INVARIANTS §1 «кнопка Connect в сеть не ходит»): что делать на
// входе в подготовку старта. Пул уже есть (LKG/последний refresh) - подключаемся сразу: the attempt owner orders
// the candidates by the ledger of this network and the server prior, no ICMP round is waited for (path engine,
// design 2026-11-17 §7). Без пула - bootstrap.
enum class StartPrep { ConnectNow, AwaitPool };
inline StartPrep decideStartPreparation(bool haveSubscription)
{
    return haveSubscription ? StartPrep::ConnectNow : StartPrep::AwaitPool;
}
// Волна «как апстрим» (2026-09-28): фоновые сетевые опросы — пока окно приложения активно. У апстрима
// периодических сетевых таймеров нет вовсе; у нас HEAD /v1/ping шёл каждые 4 с и /v1/subscription
// каждые 20 с при окне в фоне (Mac владельца: 13,3 тыс. пингов за 2,3 сут). Палочки RTT видны
// только на экране; бейдж трафика в фоне освежаем не чаще ~5 мин (лимиты/срок режет сервер).
constexpr int kBackgroundTrafficSyncTicks = 75; // × health-tick 4 с ≈ 5 мин
// Волна-2 (ревью 5.1.95): в фоне проба не выключается, а разрежается до каждого 15-го тика
// (~60 с). Удачная проба через туннель — единственный сброс счётчика провалов data-plane
// (ServiceEngine::feedProbeResult); без неё 4 failover за долгую сессию давали «сдаёмся» и
// снятие намерения, а мёртвый xray в фоне не обнаруживался.
constexpr int kBackgroundProbeEveryTicks = 15;
inline bool liveProbeDue(bool flagOn, bool connected, bool uiActive, int bgTick)
{
    if (!flagOn || !connected)
        return false;
    return uiActive || (bgTick > 0 && bgTick % kBackgroundProbeEveryTicks == 0);
}
inline int trafficSyncTicks(int configuredTicks, bool uiActive)
{
    return uiActive ? configuredTicks : qMax(configuredTicks, kBackgroundTrafficSyncTicks);
}
// ---- Волна-3 (2026-09-28): намерение пользователя переживает отсутствие сети и падение компонента ----
// Апстрим Amnezia не снимает «хочу VPN» никогда; мы снимали его по счётчику 3×15 с и по любому
// Disconnected при m_op==None. Разбор Mac 26–28.09: 9/9 «сам выключился» и 3×15 с в сеть без
// default route. Правила: (1) попытка старта без физического аплинка не считается — ждём сеть;
// (2) исчерпание попыток при живой сети = пауза с ростом 30/60/120 с, не OFF (пользователь
// всегда может выключить сам); (3) обрыв классифицируется, намерение снимает ТОЛЬКО внешний
// (§13: пользователь/другой VPN/ОС), а «нет сети» и «упал компонент» его держат.
// The white-list detector's trigger "the connect did not come up" (its spec §3.1; it lived in the start watchdog
// before the path engine): a leg of the attempt owner whose tunnel never came up, or an attempt that ended with
// nothing proven. The detector itself gates the round (cellular, tunnel fully down, its own debounce); no timer here.
// R1 (device round 4): whether a failed data check is the PATH's outcome - the one gate before a check failure
// reaches the ledger (AvpnEngineQml::finishVerify). Not the path's ("the check did not happen", nothing recorded):
// the device had no network; the check was stretched by a suspension (wall time far past its budget - a request
// that hung 13.8 s after the app sat in the background); the tunnel itself carried data while the check ran (its
// receive counter grew) but our endpoints did not answer - a control-plane problem, not a dead path; the network
// changed while the check ran (review of the live-loss report, R25: a re-check of a live session begun on Wi-Fi that
// ended on the mobile network a moment later was written as the mobile network's "no data") - a check judges the
// network it ran on, and a check that spans two describes neither.
// NotRouted (Windows 5.1.113 (143), PC 30.11.2026): no request of the check was sent while the system routed this
// app's traffic into our adapter (UplinkMonitor::vpnDefault, WinAppPath.h) - the requests were refused on this
// machine before they reached the tunnel, so they say nothing about the node. The caller passes appPathEntered =
// true where that fact has no source (every platform but Windows): the rule is unchanged there.
enum class CheckBlame { Path, NoNetwork, Suspended, ControlPlane, NetworkChanged, NotRouted };
inline const char *checkBlameName(CheckBlame b)
{
    switch (b) {
    case CheckBlame::Path: return "path";
    case CheckBlame::NoNetwork: return "no_network";
    case CheckBlame::Suspended: return "suspended";
    case CheckBlame::ControlPlane: return "control_plane";
    case CheckBlame::NetworkChanged: return "network_changed";
    case CheckBlame::NotRouted: return "not_routed";
    }
    return "";
}
inline constexpr qint64 kCheckStretchGraceMs = 3000;
inline constexpr qint64 kCheckTunnelRxProofBytes = 4096;
inline CheckBlame checkFailureBlame(bool uplinkUp, qint64 wallElapsedMs, qint64 budgetMs, bool statsValid,
                                    qint64 rxDeltaBytes, bool sameNetwork, bool appPathEntered = true)
{
    if (!uplinkUp)
        return CheckBlame::NoNetwork;
    if (!sameNetwork)
        return CheckBlame::NetworkChanged;
    if (wallElapsedMs > budgetMs + kCheckStretchGraceMs)
        return CheckBlame::Suspended;
    if (!appPathEntered)
        return CheckBlame::NotRouted;
    if (statsValid && rxDeltaBytes >= kCheckTunnelRxProofBytes)
        return CheckBlame::ControlPlane;
    return CheckBlame::Path;
}

// B1: a stop that finds nothing native to stop - the platform reported the tunnel down and the attempt owner holds no
// leg (the race prelude, an attempt that ended before its first start). An unobserved tunnel (Unknown: right after a
// launch, a session of an earlier process may be up) is never taken as down.
inline bool stopFindsNothingNative(ObservedTunnel observed, bool ownerHoldsNativeLeg)
{
    return !ownerHoldsNativeLeg && observed == ObservedTunnel::Disconnected;
}

// R1 (review of 141): whether the facade's stop() must run guardedStop(). Native work to stop (`stoppable`) - always,
// unless a stop is already in flight. No native work: a start the facade opened (opInFlight) that never reached a leg
// - the race prelude - has no native event coming, so the facade settles it itself at the stop; otherwise the
// operation stayed Starting and every later tap read as Stop.
inline bool stopNeedsGuardedStop(bool stoppable, bool stopInFlight, bool opInFlight, ObservedTunnel observed,
                                 bool ownerHoldsNativeLeg)
{
    if (stopInFlight)
        return false;
    return stoppable || (opInFlight && stopFindsNothingNative(observed, ownerHoldsNativeLeg));
}

// One native stop at a time (device round air-D 25.11, iPhone Air, N4 pair 2, journal 00:11:10-00:11:16). Scanner row A
// was tapped and its provider leg waited for its seat; row B was tapped 0.7 s later (the newest pick wins). A's seat
// request failed and the attempt owner stopped A's leg itself (its StopPath down()); the facade's restart for B then sent
// a SECOND native stop on top of it. Nothing native ran, so each stop got its own Disconnected (iOS answers a stop of a
// session that is already down at once; the desktop and Android answer a stop with no protocol at once too). The
// facade's one mark of its stop (Op::Stopping, the latch) was taken by the answer to the OWNER's stop; the answer to the
// facade's own stop then came with no stop of ours pending and read as the external loss of §13: "intent_off
// why=external_loss", B never started, the VPN stayed off. Upstream Amnezia has one actor and one stop per teardown. So
// a stop the facade asks for while the owner's own native stop of a leg is in flight JOINS that stop: the facade marks
// it its own (Op::Stopping, the latch, its watchdog, the owner's StoppedByUser) and sends nothing more; that stop's one
// answer confirms both. Every Disconnected that answers a stop of ours then finds that stop pending, in any phase of an
// attempt, "nothing was started yet" included; only a Disconnected with no stop of ours pending is external.
//  ConfirmedAtOnce - nothing native to stop (B1, stopFindsNothingNative): confirmed at once, no native stop;
//  JoinOwnerStop   - the owner's own native stop of a leg is in flight (ServiceEngine::ownerStopInFlight);
//  IssueStop       - the facade sends the native stop (m_tunnel.down()).
enum class FacadeStop { ConfirmedAtOnce, JoinOwnerStop, IssueStop };
inline FacadeStop facadeStopAction(ObservedTunnel observed, bool ownerHoldsNativeLeg, bool ownerStopInFlight)
{
    if (stopFindsNothingNative(observed, ownerHoldsNativeLeg))
        return FacadeStop::ConfirmedAtOnce;
    return ownerStopInFlight ? FacadeStop::JoinOwnerStop : FacadeStop::IssueStop;
}

// Device round 19.11 (airplane mode for 20 s while connected): the live check failed, the failover walked 12 servers
// in 0.7 s with no network under it, the attempt ended "nothing proven", the intent was dropped and the VPN stayed
// off after the network came back. What a failed attempt does to the person's intent:
//  - Wait: there is no physical network at that moment - the failure says nothing about the servers; the intent
//    stays and the start comes with the uplink (the facade's wait-for-uplink, wave 3);
//  - KeepAndRetry (owner decision D1 of 12.12.2026, FailoverRetry.h; server switch features.failover_retry_<platform>,
//    default off): the network is up, the attempt was the failover of a session lost by itself (or a retry of it)
//    and the episode has retries left (retryLeft) - the intent stays, the next attempt comes after 30 / 60 / 120 s
//    and on a network change, each one a full attempt of the owner with the race first;
//  - DropAndResume: the same failure with the switch off or the retries used up - honest failure now, and one new
//    attempt on the next network (design 2026-11-17: "wait for a network change, no blind retry");
//  - Drop: everything else (a tap that found nothing, an exact server, no candidate, a refused permission).
enum class FailedAttemptIntent { Drop, Wait, DropAndResume, KeepAndRetry };
inline FailedAttemptIntent failedAttemptIntent(bool serversWereJudged, bool uplinkUp, bool afterLiveLoss,
                                               bool retryLeft = false)
{
    if (!serversWereJudged)
        return FailedAttemptIntent::Drop;
    if (!uplinkUp)
        return FailedAttemptIntent::Wait;
    if (!afterLiveLoss)
        return FailedAttemptIntent::Drop;
    return retryLeft ? FailedAttemptIntent::KeepAndRetry : FailedAttemptIntent::DropAndResume;
}

// The start was refused (guardedStart: connect() returned false). Who decides what happens to the request: when the
// start ended in a terminal result of its own attempt and syncAttempt judged that result (failedAttemptIntent - keep
// and wait for the uplink, or drop with the result's own text), the result does; the refusal adds nothing - no second
// intent-off, no second error text. Only a refusal that no judged result explains (no tunnel adapter, no subscription
// and no nodes - the owner was never fed - or a result superseded by a newer intent) is the start's own: the intent is
// dropped and its error shown. Review F1 (21.11): Connect with no physical network ended NoNetwork at once, the result
// kept the request («Нет сети — подключимся, когда она появится») and the start dropped it on the next line.
// endedAttempt: the attempt number of the result the start ended with (0 = none); judgedAttempt: the attempt number of
// the last result syncAttempt judged for the current intent.
enum class StartRefusal { JudgedByResult, DropIntent };
inline StartRefusal startRefusal(quint64 endedAttempt, quint64 judgedAttempt)
{
    return endedAttempt != 0 && endedAttempt == judgedAttempt ? StartRefusal::JudgedByResult : StartRefusal::DropIntent;
}

// Decision 9 of 18.11 + owner road 26.11 (S1, journal J2): the server the person tapped wins over the transport mode
// chosen earlier, judged before the attempt starts (AvpnEngineQml::pinServer is its one owner). A location without
// the mode's transport (setPinnedNode no_transport) - and a Scanner row, which is one exact path, that the attempt
// would rank in Auto and does not rank now (ServiceEngine::exactPathRanked: the pool's own admission + the mode rule;
// judged per row, not per location: Germany 1 has an AmneziaWG listener, so its Xray row passed the pin in AmneziaWG
// mode and the attempt then refused it, exact_unavailable). Review C4: a row Auto would not dial either (its node no
// longer runs here or has no health) changes no mode - its tap ends as not started with the engine's own text; for an
// exact row in both branches (second read: a provider row's pin refused for transport too). A tap from the server list
// (exactRow false) keeps decision 9 as it is: a location without the mode's transport switches.
inline bool serverTapSwitchesModeToAuto(bool pinned, const QString &pinError, bool exactRow, bool exactRankedNow,
                                        bool exactRankedInAuto)
{
    const bool noTransport = !pinned && pinError.startsWith(QLatin1String("no_transport"));
    if (!exactRow)
        return noTransport;
    return (noTransport || (pinned && !exactRankedNow)) && exactRankedInAuto;
}

// S1 rule 2 (owner road 26.11): how the owner's failed result ends a Scanner row's request. An attempt that never
// started (it ended inside ServiceEngine::connect - AvpnEngineQml guardedStart's attempt_not_started, whatever err) is no
// evidence about the server: the row goes back to its scan state (no «Не удалось», no outcome to the server, nothing in
// a ledger); the person gets the engine's own text. Any other failed result marks the row (exactRowFailed).
enum class ScanRowEnd { NoVerdict, Failed };
inline ScanRowEnd scanRowEndOf(quint64 resultAttempt, quint64 notStartedAttempt)
{
    return resultAttempt != 0 && resultAttempt == notStartedAttempt ? ScanRowEnd::NoVerdict : ScanRowEnd::Failed;
}

// T1 (owner road 26.11, journal J1): the app opened on an AmneziaWG tunnel whose path had been dead for minutes - the
// extension's ladder kept restarting the same peer, the foreground handler only refreshed the status, the live probe
// needs 4 failures about 12 s apart: the person waited 32 s and pressed Stop. A real return from the background
// (foregroundIsReturn) arms one judgement: the FIRST status asked after it. Its stall verdict (data_stall_s, tribe.22:
// reported only while the ladder sees a stall right now - demand out, nothing in for 4 s - counted from the last
// lasting data; 0 on an idle or a healthy tunnel), read as the live probe's corroboration reads it (fresh, never longer
// than this network was observed: ServiceEngine::freshDataStallSec) and outside the health loop's network-change grace,
// starts the existing data check at or past awg_probe_dead_stall_s; that check's verdict does the rest (a lost live
// session: failover in Auto; an exact choice ends with its honest failure; a preferred server falls back to its other
// transports, then to any path with the fallback notice). Any other answer disarms it too (review C5): one judgement per
// return, nothing while anything else runs, no data watch flag.
enum class ThawStallJudgement { Wait, Disarm, Check };
struct ThawStallCheckInput {
    qint64 armedForThawMs = 0; // the real return from the background it is armed for (<= 0: not armed)
    qint64 stallAtMs = 0;      // when the status request that carried the verdict was sent
    qint64 stallSec = -1;      // the verdict as freshDataStallSec reads it (-1 unknown / stale)
    bool networkGrace = false; // the health loop's grace after a network change
    bool awgConnected = false; // the engine Connected on an own AmneziaWG session, the platform tunnel Connected
    bool intentOn = false;     // the person's intent is on
    bool idle = false;         // no own start / stop / teardown latch / attempt / data check / pause in progress
    int thresholdSec = 0;      // awg_probe_dead_stall_s (0 = off)
};
inline ThawStallJudgement judgeThawStall(const ThawStallCheckInput &in)
{
    if (in.armedForThawMs <= 0 || in.stallAtMs < in.armedForThawMs)
        return ThawStallJudgement::Wait; // not armed, or a status asked before the return
    if (in.thresholdSec > 0 && in.awgConnected && in.intentOn && in.idle && !in.networkGrace
        && in.stallSec >= in.thresholdSec)
        return ThawStallJudgement::Check;
    return ThawStallJudgement::Disarm; // the first status after the return said no: judged
}

// AND-76 (Android, 02.12.2026): the AmneziaWG service judges its own counters every second (TribeDataStall.kt, the iOS
// extension's data_stall_s) and sends the verdict with every statistics update. As soon as that verdict - read as the
// live probe's corroboration reads it (fresh: ServiceEngine::freshDataStallSec) - reaches awg_probe_dead_stall_s, the
// existing data check of the live session starts (the entry the iOS data watch uses when its extension reports no data:
// ServiceEngine::reenterVerifying -> startDataPathVerification); its failure is a lost live session (failover in Auto,
// an exact choice ends with its honest failure). Once per stall episode: an episode ends only when the verdict says 0
// (data flows, or nobody sends); -1 (unknown, stale) changes nothing. Not while a network change is healed, not without
// a physical uplink, not while anything else runs. Was (emulator, release 144): a blocked node noticed only on the next
// network change, ~5 min later; the live probe alone needs 4 failures ~10-15 s apart plus the handshake's 135 s.
// The same judgement covers a return from the background: the service keeps judging while the app is away.
enum class StallWatchJudgement { EpisodeOver, Wait, Check };
struct StallWatchInput {
    qint64 stallSec = -1;        // the verdict as freshDataStallSec reads it (-1 unknown / stale, 0 not stalled now)
    bool episodeJudged = false;  // this stall episode already started its check
    bool networkGrace = false;   // the health loop's grace after a network change, or no physical uplink
    bool awgConnected = false;   // the engine Connected on an own AmneziaWG session, the platform tunnel Connected
    bool intentOn = false;       // the person's intent is on
    bool idle = false;           // no own start / stop / teardown latch / attempt / data check / pause in progress
    int thresholdSec = 0;        // awg_probe_dead_stall_s (0 = off)
};
inline StallWatchJudgement judgeStallWatch(const StallWatchInput &in)
{
    if (in.stallSec == 0)
        return StallWatchJudgement::EpisodeOver; // data flows or nobody sends: the next stall is a new episode
    if (in.stallSec < 0 || in.episodeJudged || in.thresholdSec <= 0)
        return StallWatchJudgement::Wait;
    if (in.awgConnected && in.intentOn && in.idle && !in.networkGrace && in.stallSec >= in.thresholdSec)
        return StallWatchJudgement::Check;
    return StallWatchJudgement::Wait;
}

inline bool whitelistTriggerFromAttempt(int legStartFailures, bool attemptEndedNothingProven)
{
    return legStartFailures > 0 || attemptEndedNothingProven;
}

enum class LossClass { Own, External, NoNetwork, Component };
inline LossClass classifyLoss(bool weAreOperating, const QString &engineStateBeforeCallback,
                              bool engineInterruptedSwitch, bool componentLost, bool uplinkUp)
{
    if (weAreOperating || engineOwnTransitionState(engineStateBeforeCallback) || engineInterruptedSwitch)
        return LossClass::Own;
    if (componentLost)
        return LossClass::Component;
    if (!uplinkUp)
        return LossClass::NoNetwork;
    return LossClass::External;
}
inline bool lossDropsIntent(LossClass c) { return c == LossClass::External; }
// §16-сторож десктопа: 20 с в Reconnecting → спросить демона (status). Ответил (эхо статистики)
// → жив, остаёмся в Reconnecting (перевзвод ≤ 3 раз ≈ ещё 60 с); молчит 3 с → мёртв.
enum class ReconnectWatchdog { Rearm, ForceDisconnectedAlive, ForceDisconnectedDead };
inline ReconnectWatchdog decideReconnectWatchdog(bool daemonAnswered, int rearmsDone, int maxRearms = 3)
{
    if (!daemonAnswered)
        return ReconnectWatchdog::ForceDisconnectedDead;
    return rearmsDone < maxRearms ? ReconnectWatchdog::Rearm : ReconnectWatchdog::ForceDisconnectedAlive;
}
// Смена сети во время подготовки: refresh нужен, только если пула ещё нет (свежая установка).
// Раньше смена сети (в том числе от гашения собственного туннеля при смене ноды) заново взводила
// ожидание refresh — и подготовка упиралась в бюджет.
inline bool prepRefreshOnNetworkChange(bool haveSubscription)
{
    return !haveSubscription;
}
// A11: результат замера не затирает прошлый RTT ноды «нет ответа» (заменяем по приходу нового).
// ── Волна-4 «как апстрим» (2026-09-29, аудит iOS против апстрима + журнал 24–28.09) ────────

// P1-4 (revised 2026-11-04, connect audit): the orb tap does what the orb shows, as in upstream
// Amnezia (ConnectionUiController::toggleConnection: Connected or in progress -> closeConnection,
// otherwise connect). The former 2.5 s grace after adoption (kAdoptTapGraceMs) is removed: with a
// dead data path the orb showed "Connected", the user tapped it to turn the VPN off and the tap was
// dropped ("tap does not disconnect, it connects again").
//  - our own stop in flight (ownStopInFlight, orb "Disconnecting…") -> StopAgain: the idempotent
//    stop path is re-issued, as upstream re-calls closeConnection() on Disconnecting, so a stuck
//    stop has a way out; it never restarts. The former "tap while stopping = start" rule restarted
//    the tunnel 0.2-1.0 s after a user stop (device journals 2026-10-21..11-04: 91 of 218 user
//    stops followed by a reconnect within 60 s, the start being pinned_location_ready right after
//    Disconnected with no adoption in between);
//  - off and idle -> Start. "Busy with intent off" that is NOT our stop (a tunnel brought up from
//    iOS/macOS Settings or by the system while our intent is off, redeem/transfer flows) is not
//    "Disconnecting…": the orb reads "Connect" and the tap starts;
//  - cancelling our own start (preparation, op in flight) -> Stop;
//  - a shown "Connected" (engine connected, not busy) -> Stop;
//  - "Checking…" (busy && liveSessionPending: the orb has not shown "Connected" yet, the tap repeats
//    "turn on") -> Ignore;
//  - any other busy state ("Connecting…") -> Stop.
// ownStopInFlight: we asked for a stop and it is not confirmed yet (op Stopping or the latch awaits
// the Disconnected), with intent off. Drives both decideOrbTap and the "Disconnecting…" label.
inline bool ownStopInFlight(bool wantConnected, bool opStopping, bool awaitingStopConfirm)
{
    return !wantConnected && (opStopping || awaitingStopConfirm);
}
// G3 + H3 + I1/I2/I7 (rounds 3-5): which attempt serves which intent. The intent is ONE value - wanted on/off, the choice
// as the attempt owner reads it (kind, country, paths) and the transport mode in force - held by the facade, set in
// one function (AvpnEngineQml::syncIntent). The epoch moves there and only there, exactly when the value changes
// (compared with the value the facade itself held last, never with state some other door already replaced). Every
// attempt is stamped with the epoch in force when it began (the facade's connect, the engine's own failover, an adopted
// session); a result belongs to the current intent unless its attempt serves an older epoch - then a newer intent
// exists and its start is pending, and the old result ends nothing of it.
// J1 (round 6): the person's choice by its STABLE identity - kind plus the exact node, the server's location key or the
// country - never by the list of path ids the engine expands a preferred server into (a pool refresh renames a
// transport or reorders the paths without the person choosing anything).
enum class IntentChoiceKind { Auto, Exact, Server, Country };
inline QString intentChoiceIdentity(IntentChoiceKind k, const QString &exactNode, const QString &locationKey,
                                    const QString &country)
{
    switch (k) {
    case IntentChoiceKind::Auto: return QStringLiteral("auto");
    case IntentChoiceKind::Exact: return QStringLiteral("exact|") + exactNode;
    case IntentChoiceKind::Server: return QStringLiteral("server|") + locationKey;
    case IntentChoiceKind::Country: return QStringLiteral("country|") + country.trimmed().toUpper();
    }
    return QString();
}

struct IntentValue {
    bool wanted = false;
    QString choice; // intentChoiceIdentity(): what the person chose, not how the engine expands it
    QString mode;   // the transport mode the person SELECTED (the saved setting), not the one in force (J2)
    bool operator==(const IntentValue &o) const { return wanted == o.wanted && choice == o.choice && mode == o.mode; }
};
struct IntentEpoch {
    quint64 epoch = 1;
    IntentValue held;
    bool seeded = false;
    // True when the value changed (the epoch moved). The first value only seeds (launch): nothing runs before it.
    bool set(const IntentValue &v)
    {
        if (!seeded) {
            held = v;
            seeded = true;
            return false;
        }
        if (v == held)
            return false;
        held = v;
        ++epoch;
        return true;
    }
    quint64 stampForNewAttempt() const { return epoch; }
    bool resultBelongs(quint64 resultEpoch) const { return resultEpoch >= epoch; }
    // K1 (round 7): an unchanged value does not mean the running attempt serves it - the attempt began under the mode IN
    // FORCE (the engine adjusts it for an adopted session, a pool, a server tap) while the value holds the SELECTED mode.
    // A result serves the intent when its epoch is current AND the attempt began under the mode in force now, i.e. it is
    // what a start now would do. (-1 = no stamp: the epoch alone decides.)
    bool attemptServesIntent(quint64 resultEpoch, int startedUnderMode, int modeInForceNow) const
    {
        return resultBelongs(resultEpoch) && (startedUnderMode < 0 || startedUnderMode == modeInForceNow);
    }
};

// F2 (round 2): a Scanner row's one request - the exact row and what to restore after it are ONE object with one
// lifetime. It is non-empty from the row's tap until the request ends (connected, failed, stopped by the person,
// superseded by any other action on the intent); nothing else holds "the row is exact" or "a restore is armed".
struct ExactRowRequest {
    QString row;        // the exact node; empty = no request
    QString restorePin; // the choice before the tap ("" = Auto)
    QString restoreCountry; // the country kept with that choice (a vanished server stays a preferred country)
    bool reconnect = false; // a live session before the tap comes back if the row fails
    bool active() const { return !row.isEmpty(); }
    bool exactFor(const QString &pin) const { return active() && pin == row; }
    void clear() { *this = ExactRowRequest(); }
    // A row tapped while another request still runs keeps that one's "before": the choice to come back to is the
    // person's, not the earlier row.
    // G4 (round 3): what the restore leaves as THE choice, in the engine and in settings alike. The previous pin
    // applies -> pinned again. It cannot apply (the server left the pool, the mode excludes it) -> the engine's pin
    // is cleared and the saved choice stays the previous pin with its country (review E8 of 18.11: a vanished server
    // stays a preferred country). Never the refused row, which the engine would otherwise keep.
    struct RestorePlan {
        bool clearEnginePin = false;
        QString savedPin;
        QString savedCountry;
    };
    RestorePlan restorePlan(bool previousPinApplied) const
    {
        RestorePlan p;
        p.savedPin = restorePin;
        p.savedCountry = restorePin.isEmpty() ? QString() : restoreCountry;
        p.clearEnginePin = restorePin.isEmpty() || !previousPinApplied;
        return p;
    }
    static ExactRowRequest begin(const ExactRowRequest &held, const QString &row, const QString &savedPin,
                                 const QString &savedCountry, bool liveSessionBefore)
    {
        ExactRowRequest r;
        r.row = row;
        r.restorePin = held.active() ? held.restorePin : savedPin;
        r.restoreCountry = held.active() ? held.restoreCountry : savedCountry;
        r.reconnect = held.active() ? held.reconnect : liveSessionBefore;
        return r;
    }
};

enum class OrbTap { Start, Stop, StopAgain, Ignore };
// waitingUplink (F1 of round 2): the intent is on and the start waits for the physical network. That is a visible
// pending state (the orb shows connecting, the caption says there is no network), so a tap cancels it like any
// pending connect - never a new start without a network.
inline OrbTap decideOrbTap(bool engineConnected, bool busy, bool wantConnected, bool ownStopping,
                           bool ownOpInFlight, bool preparingStart, bool liveSessionPending, bool waitingUplink = false)
{
    if (ownStopping)
        return OrbTap::StopAgain;
    if (waitingUplink && wantConnected && !engineConnected)
        return OrbTap::Stop;
    if (preparingStart || ownOpInFlight)
        return OrbTap::Stop;
    // Not connected and either idle or busy with intent off (a foreign transition): orb "Connect".
    if (!engineConnected && (!busy || !wantConnected))
        return OrbTap::Start;
    if (engineConnected && !busy)
        return OrbTap::Stop;
    if (busy && liveSessionPending)
        return OrbTap::Ignore;
    return OrbTap::Stop;
}
inline const char *orbTapName(OrbTap d)
{
    switch (d) {
    case OrbTap::Start: return "start";
    case OrbTap::Stop: return "stop";
    case OrbTap::StopAgain: return "stop_again";
    case OrbTap::Ignore: return "ignored";
    }
    return "?";
}

// P1-5: сторож старта на iOS/NE. 15-секундный сторож фасада гасил живую NE-сессию посреди
// медленного рукопожатия на сотовой (12 watchdog_start за 9 у-сут). Пока натив сообщает, что
// сессия есть (Connecting/Reconnecting), сторож перевзводится, но не дольше бюджета рукопожатия
// натива (3×12 с): для СВОЕГО старта натив Error не отдаёт (m_connectPending снят до
// startVPNTunnel, после 36 с — только Reconnecting), поэтому потолок держит фасад: 3×15 с.
// P2-2: отказ API идёт в edge-walk/детектор белых списков, только если он честный: не наш abort
// при гашении туннеля (OperationCanceled без таймаута), не запрос, начатый до заморозки iOS
// (t0 < момент выхода на экран), не отказ в окне 5 с после своего перехода туннеля (keep-alive
// через погашенный utun). Регресс 126: abort всех запросов на Disconnected давал 2–3 «отказа»
// разом → смена API-эджа почти на каждой смене ноды.
enum class ApiOutcome { Success, Failure, Ignore };
constexpr qint64 kApiTransitionWindowMs = 5000;
inline ApiOutcome classifyApiOutcome(int httpCode, bool canceled, bool timedOut, qint64 startedMs,
                                     qint64 lastResumeMs, qint64 lastTunnelTransitionMs, qint64 nowMs)
{
    if (httpCode > 0 && httpCode < 500)
        return ApiOutcome::Success;        // любой прикладной ответ доказывает, что вход жив
    if (canceled && !timedOut)
        return ApiOutcome::Ignore;         // оборвали сами (смена ноды/стоп) — не отказ входа
    if (startedMs > 0 && lastResumeMs > 0 && startedMs < lastResumeMs)
        return ApiOutcome::Ignore;         // запрос пережил заморозку — таймаут не про сеть
    if (lastTunnelTransitionMs > 0 && nowMs - lastTunnelTransitionMs < kApiTransitionWindowMs)
        return ApiOutcome::Ignore;         // рядом со своим переходом туннеля
    return ApiOutcome::Failure;
}

// Who decides that the API path changed (android5 H1/H3; review R1 of 5c354b603): ONE owner - the engine's native-state
// handler (AvpnEngineQml::applyNativeState). Upstream ConnectionUiController's own clear on every Connected runs only in
// the AVPN_ENGINE=OFF build. A new API generation (NetAwait.h TribeNetworkAccessManager: requests from now on on a manager
// with no connection; the requests in flight aborted on the next turn and re-issued by their owners) on:
//  - a real transition to Connected or Disconnected (keep-alive connections of the old path are dead);
//  - every Connected - adoption (Unknown -> Connected) and repeats included - which is where upstream cleared;
// not on the first status a process observes when it is not Connected (no tunnel of ours carried those requests; 133/134
// stranded /v1/config here), not on a repeat of Disconnected, not on a transitional state. A double call is harmless: a
// generation is never reused.
inline bool newApiGeneration(ObservedTunnel previous, ObservedTunnel now)
{
    const bool realTransition = previous != ObservedTunnel::Unknown && previous != now
                                && (now == ObservedTunnel::Connected || now == ObservedTunnel::Disconnected);
    return realTransition || now == ObservedTunnel::Connected;
}

// A request we aborted ourselves (OperationCanceled without our timeout mark) is re-issued once by
// its owner over the new path; a timeout or a server answer is not.
inline bool reissueAfterOwnAbort(bool canceled, bool timedOut)
{
    return canceled && !timedOut;
}

// ONLINE badge (5.1.108): "data flows" no longer depends on the server flag node_scan. Before, the
// badge needed the whoami verdict "works", and whoami runs only with node_scan on (off since
// 06.11.2026) - so no build ever showed ONLINE. Now the live in-tunnel probe (QualityProbe:
// /v1/ping, then generate_204, every tick while connected) proves it as well; whoami only
// accelerates (works) or forbids (no_data / bypass). A confirmed dead live probe (liveDead) always
// forbids. liveProof = what the live probe knows about data in this Connected session:
//  None   - nothing measured yet (a new session): the connect's check "works" may show ONLINE first;
//  Proven - a live probe passed;
//  Voided - review R50 2: the device's physical network went or came back since (AvpnEngineQml::noteUplinkFact, the
//           transport staying Connected). Every earlier claim - a live pass, the connect's "works", a dead verdict -
//           was about the network before, so ONLINE waits for a live probe that passes again. The page shows what it
//           shows after a new connect before its first probe (the caption without amber, no ONLINE). The connect's
//           verdict itself (pathCheck) and the path memory are not touched.
enum class LiveProof { None, Proven, Voided };
inline LiveProof liveProofAfterProbe(LiveProof was, bool reachable)
{
    return reachable ? LiveProof::Proven : was; // a failure speaks through the dead streak, not here
}
inline LiveProof liveProofAfterUplinkMove(LiveProof)
{
    return LiveProof::Voided;
}
inline bool dataFlowingNow(bool tunnelConnected, bool liveDead, const QString &pathCheck, LiveProof liveProof)
{
    if (!tunnelConnected || liveDead)
        return false;
    if (pathCheck == QLatin1String("no_data") || pathCheck == QLatin1String("bypass"))
        return false;
    if (liveProof == LiveProof::Voided)
        return false;
    return pathCheck == QLatin1String("works") || liveProof == LiveProof::Proven;
}

// Decision 2026-11-05: an edge can pass small answers and still never deliver /v1/subscription (the
// owner's cellular path to vpn.wellwon.hk: 0 of 23 in 3 days while /v1/account passed; nginx answered
// each with 200, ~6.7 KB). The edge walk cannot see that - every small success resets its streak - so
// /v1/subscription has its own streak per edge (EdgeWalk.h::SubscriptionEdgeStreak):
//  Delivered - the reply ended without a transport error (any HTTP status): resets the streak;
//  Failure   - transport error (our timeout, connection cut mid-body), not our abort, not across an
//              iOS freeze, not in our own tunnel-transition window: counts;
//  Ignore    - our own abort, a freeze, our transition window.
// networkError = QNetworkReply::NetworkError: 1..99 network layer, 100..199 proxy, 300..399 protocol
// (transport failures); 200..299 content and 400..499 server errors are HTTP answers (delivered).
enum class SubscriptionEdgeOutcome { Delivered, Failure, Ignore };
inline SubscriptionEdgeOutcome classifySubscriptionEdgeOutcome(int networkError, bool timedOut, qint64 startedMs,
                                                              qint64 lastResumeMs, qint64 lastTunnelTransitionMs,
                                                              qint64 nowMs)
{
    const bool httpAnswer = networkError == 0 || (networkError >= 200 && networkError < 300)
                            || (networkError >= 400 && networkError < 500);
    if (httpAnswer)
        return SubscriptionEdgeOutcome::Delivered;
    if (networkError == 5 /* OperationCanceledError */ && !timedOut)
        return SubscriptionEdgeOutcome::Ignore;
    if (startedMs > 0 && lastResumeMs > 0 && startedMs < lastResumeMs)
        return SubscriptionEdgeOutcome::Ignore;
    if (lastTunnelTransitionMs > 0 && nowMs - lastTunnelTransitionMs < kApiTransitionWindowMs)
        return SubscriptionEdgeOutcome::Ignore;
    return SubscriptionEdgeOutcome::Failure;
}

// P2-3: эффекты «Подключено» (сброс чипов, пробы сервисов 2×128 КБ) — только для НОВОЙ сессии
// (другая нода или прошло ≥ 30 мин) и только на экране; повторный Connected той же сессии
// (Reconnecting→Connected при смене сети, подхват) их не запускает. Не на экране — откладываем до
// выхода на экран.
enum class ConnectEffects { RunNow, Defer, Skip };
constexpr qint64 kConnectEffectsRepeatMs = 30 * 60 * 1000;
inline ConnectEffects decideConnectEffects(bool sameNodeAsLastProbe, qint64 sinceLastProbeMs, bool uiOnScreen)
{
    const bool newSession = !sameNodeAsLastProbe || sinceLastProbeMs < 0 || sinceLastProbeMs >= kConnectEffectsRepeatMs;
    if (!newSession)
        return ConnectEffects::Skip;
    return uiOnScreen ? ConnectEffects::RunNow : ConnectEffects::Defer;
}

// P1-6: липкий m_needsRestart. Флаг взводят действия пользователя и исполняют немедленно; флаг,
// доживший до reconcile старше kRestartRequestTtlMs (уход в фон посреди перехода, ранний выход
// reconcile), исполнялся при первом Connected после разморозки — рестарт живого туннеля через
// 1–7 с после открытия. Просроченный запрос сбрасываем.
constexpr qint64 kRestartRequestTtlMs = 120000;
inline bool restartRequestStale(qint64 requestedMs, qint64 nowMs)
{
    return requestedMs > 0 && nowMs - requestedMs > kRestartRequestTtlMs;
}

// P2-6: собственные up/down utun приходят как reachability/transportMedium changed и инвалидировали
// замер RTT (257 инвалидаций за 4,5 сут у одного устройства) → следующий Connect ждал ICMP-раунд.
// «Своё» событие — в окне своей операции (guardedStart/guardedStop, свой свитч) или 5 с после
// неё; наблюдённые переходы туннеля от чужих причин (роуминг NE) окно НЕ открывают. Подавляется
// только сброс кэша RTT — grace-окно HealthLoop и отмена пробы остаются (иначе ложный DEAD).
inline bool networkChangeIsOwnTunnel(bool ownOpInFlight, qint64 lastOwnOpMs, qint64 nowMs)
{
    return ownOpInFlight || (lastOwnOpMs > 0 && nowMs - lastOwnOpMs < kApiTransitionWindowMs);
}

// AVPN Scanner (coordinator 18.11 (c), device round air9 19.11 10:08, device round 11 iPhone Air 20.11 13:05): what a
// network notice is to the Scanner, from two keys of the network as the Scanner reads it:
//  - `identity` (kind | the physical network - TribeScanner.h::scanNetIdentity | gateway hash): what its cached
//    results are keyed by. It moved, or the path engine's network generation moved: another network (Changed). The
//    identity can complete after the generation moved (the gateway known) with no new generation (air9);
//  - `report` (the reporting key): it moved alone - the same network with its key refined (the access ASN learned:
//    a provider seat grant names it). Handed over (Refined) so what is reported carries it; the list stays.
// No time enters: our own tunnel coming up or going down moves neither key nor the generation (all physical: the
// app's path monitors prohibit virtual interfaces), so it is None at any delay - no window has to forgive it.
// `...Told` = the keys of the last notice the Scanner got ("" = none yet).
enum class ScanNetNotice { None, Changed, Refined };
inline ScanNetNotice scanNetworkNotice(quint64 genBefore, quint64 genAfter, const QString &identityTold,
                                       const QString &identityNow, const QString &reportTold, const QString &reportNow)
{
    if (genAfter != genBefore || identityNow != identityTold)
        return ScanNetNotice::Changed;
    return reportNow != reportTold ? ScanNetNotice::Refined : ScanNetNotice::None;
}

// The one owner of "the Scanner hears the network" (AvpnEngineQml::scanNotifyNetwork). Invariant: the Scanner never
// reads its network identity from a path engine that has not been told the platform network as it is now. So every
// entry goes through notice(), and notice() tells the path engine FIRST (observe), whatever the Scanner's state:
//  - the engine's start-up (a host whose platform publishes its first state before we subscribe - Windows'
//    QNetworkInformation - or never emits one: the tracker would hold its "unknown" placeholder until the first
//    connect; a list scanned under it would be "another network" once the connect observed - the defect of device
//    round 11 back by another door);
//  - every platform notice (QNetworkInformation, the path monitors), also while the Scanner is switched off: the
//    path engine stays current, and the Scanner is told afresh when it is switched on (the keys told are forgotten
//    while it is off, so its first notice is a change);
//  - the Scanner switching on.
// The facts are read only here, right after the observation; `read` returns scannerOn=false when there is no Scanner.
struct ScanNetRead {
    bool scannerOn = false;
    QString identity; // kind | physical network | gateway hash (scanNetIdentity)
    QString report;   // the reporting key
};
class ScanNetworkNotifier
{
public:
    std::function<quint64()> generation;          // the path engine's network generation
    std::function<void()> observe;                // tell the path engine the platform network now
    std::function<ScanNetRead()> read;            // the Scanner's facts (after observe)
    std::function<void()> notify;                 // the Scanner's networkChanged()
    std::function<void(const QString &)> journal; // reliability journal

    void notice()
    {
        const quint64 before = generation();
        observe();
        const ScanNetRead r = read();
        if (!r.scannerOn) {
            m_identityTold.clear(); // switched on later: its first notice is a change, from the facts as they are then
            m_reportTold.clear();
            return;
        }
        const quint64 after = generation();
        switch (scanNetworkNotice(before, after, m_identityTold, r.identity, m_reportTold, r.report)) {
        case ScanNetNotice::None:
            journal(QStringLiteral("scan_network_unchanged net_gen=%1").arg(before));
            return;
        case ScanNetNotice::Refined:
            journal(QStringLiteral("scan_network_key_refined net_gen=%1").arg(before)); // the list stays
            break;
        case ScanNetNotice::Changed:
            if (after == before)
                journal(QStringLiteral("scan_network_key_changed net_gen=%1").arg(before)); // the same generation, a new identity
            break;
        }
        m_identityTold = r.identity;
        m_reportTold = r.report;
        notify();
    }
    // The Scanner switched on: the same notice, with nothing told before it.
    void noticeAfresh()
    {
        m_identityTold.clear();
        m_reportTold.clear();
        notice();
    }

private:
    QString m_identityTold; // the Scanner's last notice ("" = none since it was switched on)
    QString m_reportTold;
};

// P2-4: один координатор выхода на экран. Реагируем на возврат после реальной заморозки/скрытия
// (Suspended/Hidden) или после долгого Inactive (десктоп: фокус в браузере после оплаты), не на
// Inactive→Active-мигание (Пункт управления, системный алерт); подписка — с троттлом, конфиг —
// раз в 15 мин (ENG-03: iOS обновлял конфиг только перезапуском процесса).
constexpr qint64 kFgMinInactiveMs = 10000;
constexpr qint64 kFgSubscriptionThrottleMs = 30000;
constexpr qint64 kFgConfigThrottleMs = kConfigRefreshThrottleMs; // 15 min, ConfigCachePolicy.h (one constant)
inline bool foregroundIsReturn(bool hiddenSeen, qint64 inactiveForMs)
{
    return hiddenSeen || inactiveForMs >= kFgMinInactiveMs;
}
struct ForegroundPlan { bool refreshSubscription = false; bool refreshConfig = false; };
inline ForegroundPlan planForeground(qint64 sinceLastSubRefreshMs, qint64 sinceLastConfigFetchMs)
{
    ForegroundPlan p;
    p.refreshSubscription = sinceLastSubRefreshMs < 0 || sinceLastSubRefreshMs >= kFgSubscriptionThrottleMs;
    p.refreshConfig = sinceLastConfigFetchMs < 0 || sinceLastConfigFetchMs >= kFgConfigThrottleMs;
    return p;
}

// Волна-4: потеря компонента (сокет демона/§16-сторож) годится как объяснение только для
// ближайшего Disconnected; флаг, зависший на часы, не должен переклассифицировать поздний
// внешний обрыв (§13: чужой VPN погасил — не переподключаемся).
constexpr qint64 kComponentLossTtlMs = 30000;
inline bool componentLossFresh(bool flagged, qint64 lostMs, qint64 nowMs)
{
    return flagged && lostMs > 0 && nowMs - lostMs < kComponentLossTtlMs;
}
// Round mac-D3: one loss of a component can end the session in two terminal states - an Xray session whose service is
// gone reports Disconnected and then Error 603, 8 ms apart (device: the first was classified Component, the second
// External, which dropped the intent). The mark explains the whole drop: every terminal state is judged by it within
// its bound, and the tunnel moving again (a start: Preparing / Connecting / Connected) ends the drop and consumes it.
// terminalState: Disconnected or Error. An AmneziaWG daemon loss (one Disconnected) is judged as before.
inline bool componentLossExplains(bool &flagged, qint64 lostMs, qint64 nowMs, bool terminalState, bool tunnelStarts)
{
    if (tunnelStarts) {
        flagged = false;
        return false;
    }
    return terminalState && componentLossFresh(flagged, lostMs, nowMs);
}

inline void mergeRttSample(QHash<QString, int> &cache, const QString &nodeId, int rttMs)
{
    if (rttMs >= 0 || !cache.contains(nodeId))
        cache.insert(nodeId, rttMs);
}

// A16: кольцо reliability-лога — подряд идущие одинаковые события схлопываются в одну строку
// со счётчиком повторов (status_timeout/path_change не вымывают кольцо).
struct ReliabilityRing {
    QStringList lines;
    QString lastEvent;
    QString lastBase;   // строка первого вхождения серии (штамп + событие)
    int repeat = 0;
};
inline void appendReliabilityEvent(ReliabilityRing &ring, const QString &stamp, const QString &event,
                                   int cap = 128)
{
    if (!ring.lines.isEmpty() && ring.repeat > 0 && event == ring.lastEvent) {
        ++ring.repeat;
        ring.lines.last() = ring.lastBase + QStringLiteral(" [x%1 last=%2]").arg(ring.repeat).arg(stamp);
        return;
    }
    ring.lastEvent = event;
    ring.lastBase = stamp + event;
    ring.repeat = 1;
    ring.lines.append(ring.lastBase);
    while (ring.lines.size() > cap)
        ring.lines.removeFirst();
}


// ── AVPN Scanner (CONNECT-INVARIANTS §32; plan ~/avpn-build/plans/provider-pool/scanner-client-plan.md
// v2.2 §2.12, §3, §4.4) — the engine's half of the ONLY three ways the Scanner reaches the tunnel, the
// client switches, the live status the coordinator reads. Pure; tests/facade_policy_check.cpp
// (scanner*), tests/facade_engine_check.cpp (row connect against the real ServiceEngine).
//
// Before the picker's tap and the Scanner's row tap share it: what pinAndReconnectImpl does with the intent.
// selectOnly — features.picker_instant_reconnect off and no explicit connect: the old switchToNode (target only).
inline bool pinReconnectSelectOnly(bool forceConnect, bool instantReconnectOn)
{
    return !forceConnect && !instantReconnectOn;
}
// Up (or coming up): intent on, restart through reconcile (stop -> Disconnected -> start, §4 update 2026-07-10).
// Down: only an explicit connect (forceConnect: the Doctor's restore, the Scanner's row) turns the intent on;
// the picker's tap stores the target (cold connect by the orb). Review F4: the Scanner's row must connect.
struct PinReconnectIntent {
    bool wantConnected = false;
    bool needsRestart = false;
};
inline PinReconnectIntent pinReconnectIntent(bool tunnelUp, bool forceConnect)
{
    if (tunnelUp || forceConnect)
        return {true, tunnelUp};
    return {false, false};
}

// The build supplies the probe host. Server flags only tune its behaviour.
inline constexpr char kScannerReturnHomeKey[] = "scanner_return_home";
inline constexpr char kScannerConnectOnOpenKey[] = "scanner_connect_on_open";
inline constexpr char kScannerAwgMiniKey[] = "scanner_awg_mini";
struct ScannerSwitches {
    bool scanner = false;
    bool returnHome = false;     // after «Подключено» from a row: home (false = stay in the Scanner, owner 15.11)
    bool connectOnOpen = false;  // REQ S3 (b): iPhone/Android open with the VPN off connects (compiled default on)
    bool awgMini = false;        // own AmneziaWG mini-probe
    bool operator==(const ScannerSwitches &o) const
    {
        return scanner == o.scanner && returnHome == o.returnHome
            && connectOnOpen == o.connectOnOpen && awgMini == o.awgMini;
    }
    bool operator!=(const ScannerSwitches &o) const { return !(*this == o); }
};
// flag(key, compiledDefault) -> bool: TuningStore::flag in the app, a map in the tests. hostOnBuild: the app passes
// kScanHostOnThisBuild (IScanHost.h). A hostless build ignores all three options.
template <typename Flag>
inline ScannerSwitches scannerSwitchesFrom(Flag flag, bool hostOnBuild)
{
    ScannerSwitches s;
    s.scanner = hostOnBuild;
    if (!s.scanner)
        return s;
    s.returnHome = flag(QLatin1String(kScannerReturnHomeKey), false);
    s.connectOnOpen = flag(QLatin1String(kScannerConnectOnOpenKey), true);
    s.awgMini = flag(QLatin1String(kScannerAwgMiniKey), false);
    return s;
}

// Path (a) ConnectRow: the ordinary user connect, forced (review F4) — when the tunnel is down, first the
// user-start bookkeeping of start(); then pinAndReconnectImpl(force, StartOrigin::User). Up: the ordinary
// move through reconcile (pinReconnectIntent -> needsRestart).
struct ScannerRowConnect {
    bool userStartBookkeeping = false;
    bool forceConnect = true;
    bool userOrigin = true;
};
inline ScannerRowConnect scannerRowConnect(bool tunnelUpOrComingUp)
{
    ScannerRowConnect r;
    r.userStartBookkeeping = !tunnelUpOrComingUp;
    return r;
}
enum class ScanRowGate { Connect, IgnoreSwitchOff, IgnoreNoNode };
inline ScanRowGate decideScanRowConnect(bool scannerOn, const QString &nodeId)
{
    if (!scannerOn)
        return ScanRowGate::IgnoreSwitchOff;
    if (nodeId.trimmed().isEmpty())
        return ScanRowGate::IgnoreNoNode;
    return ScanRowGate::Connect;
}

// Path (b) UserConnectForScan: the ordinary start() (StartOrigin::User), only from VPN off. A start the
// user already made (intent on, a tunnel up or coming up) is not doubled and is not the Scanner's to cancel.
// hostNeedsVpn = the platform's probe host lives in the tunnel process (iPhone, Android); a host that probes
// with the VPN off (macOS, Windows) never connects for a scan.
enum class ScanOpenConnect { Start, IgnoreSwitchOff, IgnoreNoVpnNeeded, IgnoreAlreadyOn };
inline const char *scanOpenConnectName(ScanOpenConnect d)
{
    switch (d) {
    case ScanOpenConnect::Start: return "start";
    case ScanOpenConnect::IgnoreSwitchOff: return "switch_off";
    case ScanOpenConnect::IgnoreNoVpnNeeded: return "no_vpn_needed";
    case ScanOpenConnect::IgnoreAlreadyOn: return "already_on";
    }
    return "unknown";
}
inline ScanOpenConnect decideScanOpenConnect(bool scannerOn, bool hostNeedsVpn, bool wantConnected, bool tunnelUpOrComingUp)
{
    if (!scannerOn)
        return ScanOpenConnect::IgnoreSwitchOff;
    if (!hostNeedsVpn)
        return ScanOpenConnect::IgnoreNoVpnNeeded;
    if (wantConnected || tunnelUpOrComingUp)
        return ScanOpenConnect::IgnoreAlreadyOn;
    return ScanOpenConnect::Start;
}

// The connect the Scanner itself started (path b), as the engine keeps it — in memory only, keyed by
// the attempt: its id, the process that made it and the intent serial right after its start(). Any other
// action on the intent (orb, stop, picker, row tap, Doctor) moves the serial: the attempt is no longer
// the Scanner's.
struct ScanOwnConnect {
    quint64 id = 0;               // 0 = none
    quint64 processEpoch = 0;     // random per process
    quint64 intentSerial = 0;
    bool reachedConnected = false; // «Подключено» (scanShownConnected) seen once: latched, never undone
    bool active() const { return id != 0; }
};
// «Подключено» for the Scanner's own connect is what the person sees on the orb: the engine reached
// Connected on a Connected tunnel (the first input of dataFlowingNow), with or without the data proof.
// Build 140 (owner's iPhone, 16.11 22:53): the latch was dataFlowing only; AmneziaWG came up on node 17
// while the API was unreachable (no /v1/ping, no whoami), so the ONLINE proof never came, and a later
// cancel stopped a tunnel that had shown «Подключено» for 18 s.
inline bool scanShownConnected(bool paused, bool engineConnected, bool tunnelConnected, bool dataFlowingNow)
{
    return (!paused && engineConnected && tunnelConnected) || dataFlowingNow;
}
inline void noteScanOwnConnectProgress(ScanOwnConnect &a, bool shownConnectedNow)
{
    if (a.active() && shownConnectedNow)
        a.reachedConnected = true;
}
// Path (c) CancelPendingConnect: the ordinary stop() ONLY for that connect and only before «Подключено».
// After an app relaunch the record belongs to another process (or does not exist): nothing to cancel.
// eventLoopRunning = the app's event loop still runs (QThread::loopLevel() > 0 on the GUI thread). It does
// not while the app is being terminated: ~AmneziaApplication joins the VPN thread, THEN deletes the QML
// engine, whose Scanner page calls close() from Component.onDestruction. A stop() there reaches only the
// facade (state and intent flip to off) - its disconnectFromVpn is queued to the joined thread and never
// runs - so app and tunnel diverged (S2, 16.11 22:53:58), and quitting the app is not the person's cancel
// anyway: the GUI's exit never acts on the tunnel (§19, BUG-6; upstream iOS does not stop on exit either).
enum class ScanCancel { Stop, IgnoreNoAttempt, IgnoreAppQuit, IgnoreOtherProcess, IgnoreAfterConnected,
                        IgnoreSuperseded, IgnoreNotPending };
inline const char *scanCancelName(ScanCancel d)
{
    switch (d) {
    case ScanCancel::Stop: return "stop";
    case ScanCancel::IgnoreNoAttempt: return "no_attempt";
    case ScanCancel::IgnoreAppQuit: return "app_quit";
    case ScanCancel::IgnoreOtherProcess: return "other_process";
    case ScanCancel::IgnoreAfterConnected: return "after_connected";
    case ScanCancel::IgnoreSuperseded: return "superseded";
    case ScanCancel::IgnoreNotPending: return "not_pending";
    }
    return "unknown";
}
inline ScanCancel decideScanCancel(const ScanOwnConnect &a, quint64 processEpoch, quint64 intentSerial,
                                   bool wantConnected, bool shownConnectedNow, bool eventLoopRunning)
{
    if (!a.active())
        return ScanCancel::IgnoreNoAttempt;
    if (!eventLoopRunning)
        return ScanCancel::IgnoreAppQuit;
    if (a.processEpoch != processEpoch)
        return ScanCancel::IgnoreOtherProcess;
    if (a.reachedConnected || shownConnectedNow)
        return ScanCancel::IgnoreAfterConnected;
    if (a.intentSerial != intentSerial)
        return ScanCancel::IgnoreSuperseded;
    if (!wantConnected)
        return ScanCancel::IgnoreNotPending;
    return ScanCancel::Stop;
}

// A row tap's connect chain as the coordinator needs it: the node the ladder left (connectFailed), the end
// of the chain without data (attemptEnded), «Подключено» (dataFlowing on a node). Observed from engine
// state on every change; no timer.
struct ScanRowAttempt {
    bool active = false;
    QString tapped;
    QString lastNode;
    quint64 intentSerial = 0;
    QStringList reported;
    bool seenTapped = false; // R4: the engine raised the tapped row - nodes before it are the old session's
    // D1 (release 141, device round air20 R3): the intent epoch the tap set (IntentEpoch). The engine's terminal state
    // speaks for this chain only once an attempt begun under this epoch or a later one exists: a row tapped right
    // after another row failed was marked «Не удалось» from that row's Error before its own attempt even began.
    quint64 intentEpoch = 0;
};
struct ScanRowStep {
    QStringList failed;
    bool connected = false;
    QString connectedNode;
    bool ended = false;
    bool superseded = false; // another action took the tunnel: the request is over without a failure (told once)
    QString supersededNode;
    // the engine turned the intent off by itself (no action of the person: the same intent serial) before the row's own
    // attempt began - the request is over without a verdict for the row (device round air-D, E2)
    bool dropped = false;
    QString droppedNode;
};
inline void scanRowAttemptBegin(ScanRowAttempt &a, const QString &nodeId, quint64 intentSerial, quint64 intentEpoch)
{
    a = ScanRowAttempt();
    a.active = true;
    a.tapped = nodeId;
    a.lastNode = nodeId;
    a.intentSerial = intentSerial;
    a.intentEpoch = intentEpoch;
}
// engineNode = the node the engine raises or carries now ("" = none); intentOff = the intent is off (the chain cannot go
// on); attemptOver = the engine sits in its terminal Error with no attempt running; attemptEpoch = the intent epoch the
// engine's newest attempt began under (ServiceEngine::lastAttemptIntentEpoch, 0 = none yet).
// A row's verdict comes only from ITS OWN attempt - one begun under the row's epoch or later. The Error an older attempt
// left (the row failed just before, a connect still running at the tap) ends no newer row and reports no outcome for
// it. An intent off with no action of the person (the same serial: the engine's own drop - device round air-D, E2,
// "intent_off why=external_loss" while the older row's attempt was torn down for this tap) before the row's own attempt
// began is no verdict either: the request is dropped (st.dropped), the row reads as before. A person's action always
// moves the serial (superseded).
inline ScanRowStep scanRowAttemptObserve(ScanRowAttempt &a, quint64 intentSerial, const QString &engineNode,
                                         bool dataFlowing, bool intentOff, bool attemptOver, quint64 attemptEpoch)
{
    ScanRowStep st;
    if (!a.active)
        return st;
    const bool ownAttempt = attemptEpoch >= a.intentEpoch;
    const bool gaveUp = ownAttempt && (intentOff || attemptOver);
    if (intentSerial != a.intentSerial) { // another action took the tunnel: not this chain any more
        a.active = false;
        st.superseded = true;
        st.supersededNode = a.tapped;
        return st;
    }
    if (intentOff && !ownAttempt) {
        a.active = false;
        st.dropped = true;
        st.droppedNode = a.tapped;
        return st;
    }
    auto fail = [&a, &st](const QString &n) {
        if (!n.isEmpty() && !a.reported.contains(n)) {
            a.reported << n;
            st.failed << n;
        }
    };
    // R4 (device round 4): until the engine raises the tapped row, the node it carries is the session before the tap -
    // never a row of this chain («Эстония 3» was marked failed though never tried).
    if (!a.seenTapped) {
        if (engineNode == a.tapped) {
            a.seenTapped = true;
        } else {
            if (gaveUp) {
                fail(a.tapped);
                a.active = false;
                st.ended = true;
            }
            return st;
        }
    }
    if (dataFlowing && !engineNode.isEmpty()) {
        if (engineNode != a.lastNode)
            fail(a.lastNode);
        a.active = false;
        st.connected = true;
        st.connectedNode = engineNode;
        return st;
    }
    if (!engineNode.isEmpty() && engineNode != a.lastNode) {
        fail(a.lastNode);
        a.lastNode = engineNode;
    }
    if (gaveUp) {
        fail(a.lastNode);
        a.active = false;
        st.ended = true;
    }
    return st;
}

// The live status the coordinator reads (ScanCurrent): which node the live tunnel is on and which node an
// attempt in progress raises (never probed with its key, §32 п. 3). state = DebugSnapshot::state;
// nativeUp = the platform reports the old runtime still up (Connected / Reconnecting / Disconnecting);
// next = ServiceEngine::nextCandidate() (what the next connect() raises).
struct ScanLiveView {
    bool live = false;
    bool connecting = false;
    bool failed = false;
    QString nodeId;
    QString attemptNodeId;
};
// attemptFailed: the attempt owner finished without a path ("nothing works" is a final result only - between the
// legs of a walk the engine is never in error).
inline ScanLiveView scanLiveView(const QString &state, bool nativeUp, const QString &current, const QString &pendingSwitch,
                                 const QString &pinned, const QString &next, bool wantConnected, bool restartPending,
                                 bool dataFlowing, bool attemptFailed)
{
    ScanLiveView v;
    const bool up = state == QLatin1String("connected") || state == QLatin1String("verifying");
    const bool switching = state == QLatin1String("switching");
    v.live = up || (switching && nativeUp && !pendingSwitch.isEmpty());
    v.nodeId = v.live ? current : QString();
    v.failed = attemptFailed;
    // S2 (device round 5): the same state as the home screen - "connected" is connected whether or not the data mark
    // came (an adopted session after a relaunch showed «Подключаемся…» here while home said Connected).
    Q_UNUSED(dataFlowing)
    v.connecting = wantConnected && state != QLatin1String("connected") && !v.failed;
    if (!wantConnected)
        return v;
    QString target;
    if (switching)
        target = pendingSwitch.isEmpty() ? current : pendingSwitch;
    else if (state == QLatin1String("connecting") || state == QLatin1String("selecting"))
        target = current.isEmpty() ? next : current;
    else if (restartPending)
        target = pinned.isEmpty() ? next : pinned;
    else if (!up)
        target = next;
    v.attemptNodeId = target == v.nodeId ? QString() : target;
    return v;
}

// ── AVPN Scanner, second pass (lane L6b) ───────────────────────────────────────────────────────────────────

// An endpoint "a.b.c.d:port" or "[v6]:port" whose host is an IP literal (an awg_mini session dials it without DNS).
inline bool endpointIsIpLiteral(const QString &endpoint)
{
    const QString e = endpoint.trimmed();
    static const QRegularExpression v4(QStringLiteral("^([0-9]{1,3})\\.([0-9]{1,3})\\.([0-9]{1,3})\\.([0-9]{1,3}):([0-9]{1,5})$"));
    static const QRegularExpression v6(QStringLiteral("^\\[([0-9A-Fa-f:.]{2,45})\\]:([0-9]{1,5})$"));
    QRegularExpressionMatch m = v4.match(e);
    if (m.hasMatch()) {
        for (int i = 1; i <= 4; ++i)
            if (m.captured(i).toInt() > 255)
                return false;
        const int port = m.captured(5).toInt();
        return port >= 1 && port <= 65535;
    }
    m = v6.match(e);
    if (m.hasMatch()) {
        const int port = m.captured(2).toInt();
        return m.captured(1).contains(QLatin1Char(':')) && port >= 1 && port <= 65535;
    }
    return false;
}

// awg_mini (awg-probe-plan.md §3; TribeScanner.h ScanAwgNodeInput): the device's OWN AmneziaWG input for one own
// node, exactly as the live tunnel gets it - AwgConfigBuilder (address = the subscription's, mtu = the node's or the
// platform default, the node's peer key / PSK / endpoint) and the daemon's UAPI order of the obfuscation lines
// (platforms/macos/daemon/wireguardutilsmacos.cpp: jc jmin jmax s1 s2 [s3] [s4] h1..h4, i1..i5, the AWG 3.0 keys,
// header_protection_key as hex, random_trailers / disable_cookies as 1|0). false = no config for that node (not an
// own AWG node, no private key, no tunnel address). An endpoint that is not an IP literal is left empty (the
// coordinator then refuses awg_no_endpoint). SECRET in, SECRET out: never logged, never stored here.
template <typename Out>
inline bool awgProbeInputFrom(const Subscription &sub, const SubscriptionNode &node, const QString &privateKey,
                              int defaultMtu, Out &out)
{
    if (node.upstream.has_value() || node.xray.has_value() || node.proto.compare(QLatin1String("awg"), Qt::CaseInsensitive) != 0)
        return false;
    if (privateKey.trimmed().isEmpty() || node.serverPubkey.trimmed().isEmpty())
        return false;
    QString address;
    for (const QString &a : sub.address) // the probe needs one address: the IPv4 one first, else the first
        if (!a.contains(QLatin1Char(':'))) {
            address = a.trimmed();
            break;
        }
    if (address.isEmpty() && !sub.address.isEmpty())
        address = sub.address.first().trimmed();
    if (address.isEmpty())
        return false;
    out.privateKey = privateKey.trimmed();
    out.address = address;
    out.mtu = node.mtu > 0 ? node.mtu : defaultMtu;
    out.peerPublicKey = node.serverPubkey.trimmed();
    out.presharedKey = node.presharedKey.trimmed();
    out.endpoint = endpointIsIpLiteral(node.endpoint) ? node.endpoint.trimmed() : QString();
    const AwgParams &a = node.awg;
    QList<QPair<QString, QString>> ob;
    auto num = [&ob](const char *k, int v) { ob.append({QLatin1String(k), QString::number(v)}); };
    auto str = [&ob](const char *k, const QString &v) {
        if (!v.trimmed().isEmpty())
            ob.append({QLatin1String(k), v.trimmed()});
    };
    num("jc", a.Jc);
    num("jmin", a.Jmin);
    num("jmax", a.Jmax);
    num("s1", a.S1);
    num("s2", a.S2);
    if (a.S3)
        num("s3", *a.S3);
    if (a.S4)
        num("s4", *a.S4);
    num("h1", a.H1);
    num("h2", a.H2);
    num("h3", a.H3);
    num("h4", a.H4);
    str("i1", a.I1);
    str("i2", a.I2);
    str("i3", a.I3);
    str("i4", a.I4);
    str("i5", a.I5);
    if (!a.headerProtectionKey.trimmed().isEmpty())
        ob.append({QStringLiteral("header_protection_key"),
                   QString::fromLatin1(QByteArray::fromBase64(a.headerProtectionKey.trimmed().toLatin1()).toHex())});
    str("content_padding_addition", a.contentPaddingAddition);
    str("rekey_after_time", a.rekeyAfterTime);
    str("rekey_timeout", a.rekeyTimeout);
    str("reject_after_time", a.rejectAfterTime);
    str("keepalive_timeout", a.keepaliveTimeout);
    str("max_handshake_attempts", a.maxHandshakeAttempts);
    if (a.randomTrailers.has_value())
        ob.append({QStringLiteral("random_trailers"), *a.randomTrailers ? QStringLiteral("1") : QStringLiteral("0")});
    if (a.disableCookies.has_value())
        ob.append({QStringLiteral("disable_cookies"), *a.disableCookies ? QStringLiteral("1") : QStringLiteral("0")});
    out.obfuscation = ob;
    out.boundIf = -1;
    return true;
}

// knownHostIps: the IP literals the engine resolved for EXACTLY this host (case-insensitive; a "host:port" or a
// URL host as given), in resolution order, without duplicates. {} = none known.
inline QStringList knownIpsForHost(const QHash<QString, QStringList> &byHost, const QString &host)
{
    QString h = host.trimmed().toLower();
    if (h.startsWith(QLatin1Char('[')) && h.contains(QLatin1Char(']')))
        h = h.mid(1, h.indexOf(QLatin1Char(']')) - 1);
    else if (h.count(QLatin1Char(':')) == 1)
        h = h.section(QLatin1Char(':'), 0, 0);
    if (h.endsWith(QLatin1Char('.')))
        h.chop(1);
    return byHost.value(h);
}

// The PHYSICAL uplink under the tunnel (item 7): the device's own VPN holds the default route on utun, so the
// platform's "transport medium" reads unknown (macOS) while the Wi-Fi / Ethernet interface still carries the
// tunnel. type: 1 Wi-Fi, 2 Ethernet, 3 cellular, 0 anything else; only an interface that is up, not virtual by
// name and has a routable IPv4 address counts. Wi-Fi and Ethernet both present -> "ethernet" (the order macOS
// gives the wired service by default); nothing -> "".
struct PhysicalIface {
    QString name;
    int type = 0;
    bool up = false;
    QStringList ipv4;
};
inline bool physicalIfaceNameVirtual(const QString &name)
{
    static const QStringList virt{QStringLiteral("utun"), QStringLiteral("ipsec"), QStringLiteral("ppp"), QStringLiteral("gif"),
                                  QStringLiteral("stf"), QStringLiteral("bridge"), QStringLiteral("awdl"), QStringLiteral("llw"),
                                  QStringLiteral("anpi"), QStringLiteral("ap"), QStringLiteral("lo"), QStringLiteral("vmenet"),
                                  QStringLiteral("tun"), QStringLiteral("tap"), QStringLiteral("wg"), QStringLiteral("feth")};
    for (const QString &v : virt)
        if (name.startsWith(v))
            return true;
    return false;
}
inline QString physicalUplinkKind(const QList<PhysicalIface> &ifaces)
{
    bool wifi = false, wired = false, cell = false;
    for (const PhysicalIface &i : ifaces) {
        if (!i.up || physicalIfaceNameVirtual(i.name))
            continue;
        bool routable = false;
        for (const QString &a : i.ipv4)
            routable = routable || (!a.startsWith(QLatin1String("169.254.")) && !a.startsWith(QLatin1String("127.")) && !a.isEmpty());
        if (!routable)
            continue;
        wifi = wifi || i.type == 1;
        wired = wired || i.type == 2;
        cell = cell || i.type == 3;
    }
    if (wired)
        return QStringLiteral("ethernet");
    if (wifi)
        return QStringLiteral("wifi");
    if (cell)
        return QStringLiteral("cellular");
    return QString();
}
// The network kind the Scanner uses, one order on every platform: the path monitor's physical kind first
// (macOS UplinkMonitor::pathKind - the route table's physical default route under the VPN; iOS
// IosScanHost::appPathKind), then the interface list (desktop only; iOS passes ""), then the platform's medium
// (doctorNetType) - which under the device's own VPN is the tunnel's and so last. The monitor and the interface
// list can differ (an Ethernet link with an address but no default route): the monitor wins and `disagree` asks
// the caller to journal it once. The reporting key is built from `kind` (upstreamNetworkKey).
struct ScanKindPick {
    QString kind;
    QString source; // "path" | "interfaces" | "platform" | "" (nothing known)
    bool disagree = false;
};
inline ScanKindPick scanNetworkKindPick(const QString &pathKind, const QString &interfacesKind, const QString &platformMedium)
{
    ScanKindPick p;
    if (!pathKind.isEmpty()) {
        p.kind = pathKind;
        p.source = QStringLiteral("path");
        p.disagree = !interfacesKind.isEmpty() && interfacesKind != pathKind;
        return p;
    }
    if (!interfacesKind.isEmpty()) {
        p.kind = interfacesKind;
        p.source = QStringLiteral("interfaces");
        return p;
    }
    if (!platformMedium.isEmpty()) {
        p.kind = platformMedium;
        p.source = QStringLiteral("platform");
    }
    return p;
}
inline QString scanNetworkKindName(const QString &pathKind, const QString &interfacesKind, const QString &platformMedium)
{
    return scanNetworkKindPick(pathKind, interfacesKind, platformMedium).kind;
}

// The platform medium as the last input of scanNetworkKindPick (AvpnEngineQml::networkKind - the one answer to
// "what network is the device on" for the journal, the reports and the Doctor). qtMedium is QNetworkInformation's
// transport medium ("wifi" | "cellular" | "ethernet" | "" for Unknown). iOS reports Unknown on cellular and under
// any VPN; a known radio generation (CoreTelephony) then means "cellular" only while our own tunnel is down -
// under it a phone on Wi-Fi with a SIM has a generation too, so the answer is "" (unknown), never a guess.
inline QString platformNetworkKind(const QString &qtMedium, const QString &cellGen, bool ownTunnelUp)
{
    if (!qtMedium.isEmpty())
        return qtMedium;
    if (ownTunnelUp || cellGen.isEmpty())
        return QString();
    return QStringLiteral("cellular");
}

// The radio generation worth reporting for a network kind: CoreTelephony names the SIM's radio whatever carries
// the data, so it belongs to a report only when the kind is cellular ("lte" on Wi-Fi read as "cellular LTE").
inline QString cellularGenerationForKind(const QString &kind, const QString &cellGen)
{
    return kind == QLatin1String("cellular") ? cellGen : QString();
}

// Item 4 (TribeScanner::reportCheckRefused): why a full check could not start or submit, as the machine's shade
// keys know it - "queue_full" (report_queue_full: the queue's 20 reports / 32 MiB wait for the network), "busy"
// (report_check_busy: another diagnostic runs), "unavailable" (report_check_unavailable: no queue, the switch off,
// the queue refused the report for another reason - support_diag off, too large twice, unsupported log type).
// The server's kill switch, immediate: a 404 of the scan endpoints (TribeScanner::serverSwitchedOff) asks for a
// fresh /v1/config at once through the existing refresh (ConfigService::refreshIfStale, the foreground path; no
// new timer), at most once per kScannerOffRefreshMs. A refresh never hides the Scanner.
// The throttle is the ask's own (lastAskMs): the refresh itself runs whatever the config's age (maxAge 0). With
// maxAge = kScannerOffRefreshMs a recent config would suppress the refresh.
inline constexpr qint64 kScannerOffRefreshMs = 60000;
template <typename Config>
inline bool facadeScannerOffRefresh(Config &config, qint64 &lastAskMs, qint64 nowMs)
{
    if (lastAskMs > 0 && nowMs - lastAskMs < kScannerOffRefreshMs)
        return false;
    lastAskMs = nowMs;
    config.refreshIfStale(0);
    return true;
}

// Queue lane F3/F4: "not_saved" (report_check_not_saved: not written to disk, not confirmed) and "rejected"
// (report_check_rejected: the server refused it; kept and retried after an app update) pass through.
inline QString scanCheckRefusalReason(const QString &why)
{
    if (why == QLatin1String("queue_full") || why == QLatin1String("full"))
        return QStringLiteral("queue_full");
    if (why == QLatin1String("busy") || why == QLatin1String("not_saved") || why == QLatin1String("rejected"))
        return why;
    return QStringLiteral("unavailable");
}

// Item 6: the existing service step of guardedStart (macOS desktop) as a decision, shared with the Scanner's
// explicit «Запустить службу». installed / running / outdated = macServiceInstalled / macServiceRunning /
// macServiceOutdated (MacServiceInstaller.h); upgradeDeclined = the user said no to the update in this session
// (Connect only: the Scanner's explicit tap asks again).
//  act          - anything to do at all (not running, or an install / update is due)
//  needInstall  - run the bundled installer (confirm dialog, administrator password, tarball, bootstrap)
//  outdatedOnly - installed and running, only older than this app (a refusal keeps the old service working)
struct MacServicePlan {
    bool act = false;
    bool needInstall = false;
    bool outdatedOnly = false;
    bool required = false; // round mac-E2: the running service cannot work with this app - no connect without the update
    bool repair = false;   // release 148: an install did not finish (the marker says "pending") - the installer runs again
    bool waitStart = false; // release 149: "pending" while the service is still within its start window - wait for it
};
// Round mac-E2: the service is a part of the app. A service that is merely older but compatible keeps the wave-3 rule
// (offered once per session, a decline connects through it). An INCOMPATIBLE one - the IPC replica's own fact,
// QRemoteObjectReplica::SignatureMismatch (IpcClient::interfaceIncompatible), never a version string - cannot carry a
// connect at all: its replacement is required, a decline is never remembered (the next Connect asks again).
// Release 148 (device 205, 09.12): repairDue = the installed marker is the installer's "pending" (MacServiceInstaller.h
// macServiceRepairDue): an install stopped the old service and never proved the new one (interrupted, bootstrap refused,
// the service did not start or did not answer). That service is never "older but working": its install runs again, a
// decline is never remembered and never connects through it.
// Release 149 (5.1.118 on a slow Mac): starting = the service launchd runs is still within its start window
// (MacServiceInstaller.h macServicePendingNow; MacServiceDiag.h macServiceStartPhase). "pending" then is a start in
// progress, not a broken install: no repair dialog, no installer - the service worker waits (macServiceWaitStep) while
// the service heals its own marker at its first ready (MacServiceDiag.h healMacServiceMarker). "pending" is not
// "outdated" either (it never equals the bundled marker). An incompatible running service is still required.
// 25.12.2026, the bound of the waiting: waits = the waits for launchd (startSvcWorker without the installer) this service
// step has had - one Connect or one action of the Scanner, from its first look to its end. A service that is starting is
// waited for before anyone is asked or an accepted repair runs, also when its age cannot be read (it reads "starting"),
// but kMacServiceStartWaits times at most: the ordinary wait and one more, for a service that began to start after the
// wait's last look or while the question was open. After that the repair is due however young its process looks - a
// service that crashes and starts for ever always reaches the question. A service that does not run after a wait and is
// not starting is due for repair at once.
inline constexpr int kMacServiceStartWaits = 2;
inline MacServicePlan macServicePlan(bool installed, bool running, bool outdated, bool upgradeDeclined, bool incompatible = false,
                                     bool repairDue = false, bool starting = false, int waits = 0)
{
    repairDue = repairDue || (waits > 0 && !running);
    starting = starting && waits < kMacServiceStartWaits;
    MacServicePlan p;
    p.required = installed && running && incompatible;
    p.waitStart = installed && repairDue && starting && !p.required;
    p.repair = installed && repairDue && !p.waitStart;
    p.outdatedOnly = installed && running && outdated && !p.required && !p.repair && !p.waitStart;
    p.needInstall = !installed || p.required || p.repair
        || (outdated && !p.waitStart && !(p.outdatedOnly && upgradeDeclined));
    p.act = !running || p.needInstall || p.waitStart;
    return p;
}
// Release 149: the repair (its dialog, then the installer with the Mac's password) is offered at most once per
// person's tap (Connect, a Scanner row, the Scanner's service button): an automatic reconnect, a reconcile or a second
// step of the same tap never asks again - «Починить службу» twice in a row for the same install only after a new tap.
// tapGen grows with every such tap (AvpnEngineQml noteUserStart / scannerEnsureService).
struct MacServiceRepairLatch {
    quint64 offeredAt = ~quint64(0); // the tap that saw the offer; none yet
    bool allowed(quint64 tapGen) const { return offeredAt != tapGen; }
    void note(quint64 tapGen) { offeredAt = tapGen; }
};
// Release 148: what follows the service step's worker (startSvcWorker). The wait path (installed, current, not
// running: launchd is given ~5 s) used to go on to the connect whatever it found; the connect then waited again on the
// next reconcile, every 5 s, for ever (device 205: the orb spun, the Scanner's button stayed in its busy state) - the
// app has no unprivileged way to load a job launchd does not hold. Now: the service runs -> Proceed; the wait found
// nothing -> OfferRepair (the bundled installer, one confirmation, one administrator password - the update's path);
// the installer itself ran and the service still does not run -> Fail (one honest line; the next tap asks again,
// never a loop of installs).
// Review F3: runningNow is the fresh check made at decision time (the caller, on the main thread). For the wait it is
// the only input: the worker's ok is its last poll, and a service that came up between that poll and the queued
// callback runs - offering its reinstallation would be wrong. The installer's own verdict still counts: an installer
// that failed left the "pending" marker, so going on would only ask for the install again.
enum class MacServiceAfterStep { Proceed, OfferRepair, Fail };
inline MacServiceAfterStep macServiceAfterWorker(bool ranInstaller, bool ok, bool runningNow)
{
    if (!ranInstaller)
        return runningNow ? MacServiceAfterStep::Proceed : MacServiceAfterStep::OfferRepair;
    return ok && runningNow ? MacServiceAfterStep::Proceed : MacServiceAfterStep::Fail;
}
// Review F2: a Connect tapped while the Scanner's service step ran waited for that step (guardedStart returns while
// the step is in flight). After it: the service runs -> the Connect resumes; the repair declined (OfferRepair at a
// terminal point) or the installer failed -> that Connect ends with the honest line. Resuming it would wait for
// launchd again and offer the same repair (or the install of the "pending" marker) without a tap; nothing asks again
// until the person taps. No intent -> nothing is pending.
enum class MacServicePendingConnect { None, Resume, Cancel };
inline MacServicePendingConnect macServicePendingConnectAfter(bool wantConnected, MacServiceAfterStep after)
{
    if (!wantConnected)
        return MacServicePendingConnect::None;
    return after == MacServiceAfterStep::Proceed ? MacServicePendingConnect::Resume : MacServicePendingConnect::Cancel;
}
// Round mac-E3: an install that cured an INCOMPATIBLE service ends with the app restarting itself - a new process is the
// only state in which every replica on every thread is provably new (device E2: a replica that met the old service never
// recovers in place, not even acquired again on its node). A compatible older service replaced: no restart (its replica
// reconnects by itself, as after a service kill). A failed or declined install: nothing to restart for.
inline bool restartAfterServiceInstall(bool installOk, bool wasIncompatible) { return installOk && wasIncompatible; }
// The person's request crosses that restart as ONE one-shot record: written just before the restart, TAKEN (read and
// removed in one step) at the next launch, honoured only while fresh (kRestartConnectFreshMs of wall time) and once the
// service answers compatible. Missing, stale, future-dated, already taken or still incompatible -> dropped silently: the
// app stays off and only the next Connect asks again - a second restart can only follow a second accepted install.
constexpr qint64 kRestartConnectFreshMs = 60000;
struct RestartConnectRecord {
    qint64 writtenMs = 0; // wall clock
    QString kind;         // "connect" (Connect with the current choice) | "row" (a Scanner row's exact request)
    QString row;
    bool valid() const
    {
        return writtenMs > 0 && (kind == QLatin1String("connect") || (kind == QLatin1String("row") && !row.isEmpty()));
    }
};
inline void writeRestartConnect(QSettings &st, const RestartConnectRecord &r)
{
    st.setValue(QStringLiteral("AvpnRestartConnect/writtenMs"), r.writtenMs);
    st.setValue(QStringLiteral("AvpnRestartConnect/kind"), r.kind);
    st.setValue(QStringLiteral("AvpnRestartConnect/row"), r.row);
    st.sync();
}
inline RestartConnectRecord takeRestartConnect(QSettings &st)
{
    RestartConnectRecord r;
    r.writtenMs = st.value(QStringLiteral("AvpnRestartConnect/writtenMs"), 0).toLongLong();
    r.kind = st.value(QStringLiteral("AvpnRestartConnect/kind")).toString();
    r.row = st.value(QStringLiteral("AvpnRestartConnect/row")).toString();
    st.remove(QStringLiteral("AvpnRestartConnect")); // taken: a second launch finds nothing
    st.sync();
    return r;
}
enum class RestartConnectStep { Honour, Drop };
inline RestartConnectStep restartConnectStep(const RestartConnectRecord &r, qint64 nowWallMs, bool serviceCompatible)
{
    if (!r.valid() || nowWallMs < r.writtenMs || nowWallMs - r.writtenMs > kRestartConnectFreshMs || !serviceCompatible)
        return RestartConnectStep::Drop;
    return RestartConnectStep::Honour;
}
// A service dialog pumps events, so its answer meets other facts than its question did (25.12.2026). The one rule for all
// four dialogs (Connect and the Scanner, the first question and the repair after a failed wait; AvpnEngineQml
// judgeServiceAnswer reads the facts after the answer). An answer acts only if, read after it:
//   1. something may start or be installed at all (mayStart: AvpnEngineQml serviceAnswerStands, and on Connect the intent);
//   2. the service still calls for exactly the action that was asked (asked = the plan of the question, now = the plan
//      after the answer). A service that is starting calls for waiting (waitStart), not for an install, until the waits
//      of this step are used up (macServicePlan);
//   3. for the update of an older working service, the start is still the person's and is not parked for the network
//      (personStart; the Scanner's tap is always a person's).
// Otherwise reconcile() decides again from the top (Reconcile). A "no" to any of the questions while the service is, or
// has become, older but working is a declined update: not asked again in this session, and the connect goes on through it.
// A "no" ends the connect (StayOff) only while the service still cannot carry one.
enum class MacServiceStep { Reconcile, Install, StayOff };
struct MacServiceVerdict {
    MacServiceStep step = MacServiceStep::Reconcile;
    bool updateDeclined = false;
    MacServicePlan now;
};
inline MacServiceVerdict macServiceStepAfterAnswer(const MacServicePlan &asked, bool accepted, const MacServicePlan &now,
                                                   bool mayStart, bool personStart)
{
    MacServiceVerdict v;
    v.now = now;
    v.updateDeclined = !accepted && (asked.outdatedOnly || (now.outdatedOnly && personStart));
    if (!mayStart || !now.needInstall)
        return v;
    const bool update = asked.outdatedOnly || now.outdatedOnly;
    if (!accepted)
        v.step = update ? MacServiceStep::Reconcile : MacServiceStep::StayOff;
    else if (now.required == asked.required && now.repair == asked.repair && (!update || personStart))
        v.step = MacServiceStep::Install;
    return v;
}
// Rule 1, the tunnel's half: nothing runs and the tunnel is down or was never seen, as reconcile() requires of a start.
inline bool macServiceTunnelDown(bool operationOrAttempt, ObservedTunnel t)
{
    return !operationOrAttempt
        && (t == ObservedTunnel::Unknown || t == ObservedTunnel::Disconnected || t == ObservedTunnel::Error);
}
// The Scanner's tap must never cost the user the tunnel (§32): the installer replaces and restarts the root
// service (tribe-svc-install.sh bootstraps it again), which ends a live tunnel - so an install / update runs from the
// Scanner only while the VPN is off and not coming up; Connect does its own update with the tunnel down anyway.
// Starting a stopped service is always allowed (no tunnel can run without it).
inline bool macServiceTapAllowed(const MacServicePlan &p, bool vpnOnOrComing)
{
    return !(p.needInstall && vpnOnOrComing);
}
// What the Scanner's button would do now (QML text): "install" (no service), "update" (installed, other than
// this app's: older or newer - the app installs its own bundled one), "repair" (release 148: an install that did not
// finish, or installed and current but not running - launchd is given up to ~5 s, then the bundled installer runs with
// one administrator password: «Починить службу»; it was "start", a wait that could never load a job launchd does not
// hold), "none" (running and current).
// Release 149: "pending" while the service is still starting reads "start" (its tap waits, no password sentence).
inline const char *macServiceActionName(bool installed, bool running, bool outdated, bool repairDue = false, bool starting = false)
{
    if (!installed)
        return "install";
    if (repairDue)
        return starting ? "start" : "repair";
    if (outdated)
        return "update";
    if (!running)
        return "repair";
    return "none";
}

struct AppliedIntentState {
    bool paused;
    bool resumeAfterPause;
    bool wantConnected;
};
inline AppliedIntentState appliedIntentState(bool pause, bool wasActive)
{
    // Resume is an explicit Enable; the state before the command may have been OFF.
    return {pause, pause && wasActive, !pause};
}

struct NodeDebugRow {
    QString nodeId;
    QString region;
    QString name;            // AVPN: имя сервера (опц.)
    QString countryCode;     // AVPN: ISO-3166 alpha-2 → флаг-эмодзи в UI; пусто = нет флага
    QString endpoint;        // AVPN: "host:port" — для показа реального сервера в UI (карточка/Серверы)
    double  scoreMs = 0.0;
    bool    healthy = true;
    // AVPN (live-node picker): обогащённый пул для шторки выбора сервера. Источник правды — backend
    // (weight оператора + health-агрегат из /v1/subscription), TCP-RTT не показываем (AWG = UDP-only).
    double  weight = 1.0;    // AVPN: вес оператора (ёмкость/нагрузка) — сортировка/фолбэк-выбор
    double  healthAgg = 1.0; // AVPN: агрегат backend-health 0..1 (пусто = 1.0 = живой) → 0..4 бара в UI
    bool    alive = true;    // AVPN: жив ли узел по backend-данным (healthAgg > 0)
    bool    current = false; // AVPN: == текущая выбранная нода (для акцента/галки в UI)
    QString reason;          // почему так ранжирована / последний вердикт пробы
    // AVPN (diag-report, Task 4 bff-3): протокол ноды из подписки ("awg") — для диагностики.
    QString proto;
    // AVPN AWG 3.0: мажор версии протокола обфускации ("1"/"2"/"3") — метка «Amnezia vN» в пикере.
    QString protoVersion;
    // AVPN (Доктор): manual_only/RU — только ручной pin; авто-потребители снапшота (очередь
    // запасных нод) обязаны такие скипать, иначе Доктор пересадит пользователя на RU-ноду.
    bool    manualOnly = false;
    // AVPN awg31-xray-v1 (§2.3, пикер «локации × транспорты»): host_id ноды (0 = не пришёл),
    // ключ локации (NodeRotation.h::locationKeyOf — по нему группируются строки пикера),
    // транспорты, доступные в локации среди живых нод (порядок = transport_rank), серверный
    // ранг транспорта ноды, поддерживается ли её proto ЭТИМ клиентом (xray под kill-switch и
    // платформенным гейтом — иначе строка серая «недоступно в этой версии»), и активный
    // транспорт локации (proto текущей ноды, если текущая — из этой локации; иначе пусто).
    int         hostId = 0;
    QString     location;
    QStringList transports;
    int         transportRank = 0;
    bool        transportSupported = true;
    QString     activeProto;
    // Upstream nodes (plan provider-pool v2, point 16): a provider profile row (no endpoint, no ICMP target,
    // neutral RTT) and its policy tier (own nodes 0). Model roles `upstream` / `upstreamTier` for the UI.
    bool        upstream = false;
    int         upstreamTier = 0;
    bool        packSourced = false; // synthesized from the standby pack (no stub in the subscription)
    // Display name parts (UpstreamNode.h::upstreamDisplayName); `name` carries the label only when custom.
    int         upstreamOrdinal = 0;
    bool        upstreamLabelCustom = false;
    // How the profile is shown (dto/Subscription.h::upstreamRowKind, contract 1.10.0): Country / Whitelist rows of
    // the manual list, Auto - the provider's balancer, kept in the pool for Auto and the Connect card, never a row.
    UpstreamKind upstreamKind = UpstreamKind::Unspecified;
    QString entry; // AVPN: listener entry from the subscription.
};

// AVPN (A5, жалоба владельца 2026-09-23 «Connected, VPN работает, а карточка пишет «Умный выбор
// сервера»»): хост endpoint'а без порта — "host:port" → host, "[v6]:port" → v6.
inline QString endpointHost(const QString &endpoint)
{
    if (endpoint.startsWith(QLatin1Char('['))) {
        const int close = endpoint.indexOf(QLatin1Char(']'));
        return close > 0 ? endpoint.mid(1, close - 1) : endpoint;
    }
    const int colon = endpoint.lastIndexOf(QLatin1Char(':'));
    return colon > 0 ? endpoint.left(colon) : endpoint;
}

// Строка пула для карточки адоптированной сессии с НЕИЗВЕСТНОЙ identity (движок её не опознал:
// нода удалена/пересоздана или сменился порт/протокол): нода с id подсказки, иначе первая нода
// того же хоста (тот же сервер — та же страна). -1 — такого сервера в пуле нет, карточка
// показывает адрес сессии. Только показ: identity движка (health/failover) это НЕ меняет.
// hintProto (round mac-C, review N4; the macOS daemon's adoption passes it): the session's transport is KNOWN, and the
// card names only a row of that very identity - the same id and transport, or the same full endpoint and transport.
// A host-only guess named another listener over a live tunnel (an AmneziaWG session on A:51820 whose row left the pool
// while an Xray row on A:443 stayed showed «Xray»); without a row of its identity the card shows the session itself
// («Текущий сервер» with the session's transport). Empty = the old rule (id, then host) - other platforms.
inline int hintedPoolRow(const QList<NodeDebugRow> &pool, const QString &hintNodeId,
                         const QString &hintEndpoint, const QString &hintProto = QString())
{
    const auto protoOfRow = [](const NodeDebugRow &r) { return r.proto.isEmpty() ? QStringLiteral("awg") : r.proto; };
    if (!hintProto.isEmpty()) {
        int hit = -1;
        int hits = 0;
        for (int i = 0; i < pool.size(); ++i) {
            if (protoOfRow(pool.at(i)) != hintProto)
                continue;
            if (!hintNodeId.isEmpty() && pool.at(i).nodeId == hintNodeId)
                return i;
            if (!hintEndpoint.isEmpty() && pool.at(i).endpoint == hintEndpoint) {
                hit = i;
                ++hits;
            }
        }
        return hits == 1 ? hit : -1; // two rows of one endpoint and transport: no guess either
    }
    if (!hintNodeId.isEmpty())
        for (int i = 0; i < pool.size(); ++i)
            if (pool.at(i).nodeId == hintNodeId)
                return i;
    const QString host = endpointHost(hintEndpoint);
    if (!host.isEmpty())
        for (int i = 0; i < pool.size(); ++i)
            if (endpointHost(pool.at(i).endpoint) == host)
                return i;
    return -1;
}

// Which server the home card names (AvpnEngineQml::currentNode). android2 "P7 card after UI kill" (21.11): the UI
// process restarted while connected with a pinned choice, the adopted session's identity was unknown and the card
// named the PINNED server (Эстония 3) while the traffic went through another (Германия 1). The pin is the person's
// choice, never the identity of a running session:
//  - Live: the live session's node (connected / verifying), or the node the walking attempt tries now;
//  - Unknown: a live session whose node is not known - the session's own hint (hintedPoolRow / its address,
//    «Текущий сервер»), never the pin;
//  - Pin: no live session - the person's choice at once (a tap in the picker shows it while connecting);
//  - None: nothing to name («Умный выбор сервера»).
enum class CardNodeSource { None, Live, Unknown, Pin };
inline CardNodeSource cardNodeSource(bool liveSession, bool walking, bool switching, bool liveIdKnown, bool pinned)
{
    if ((liveSession || walking) && liveIdKnown)
        return CardNodeSource::Live;
    if (liveSession)
        return CardNodeSource::Unknown;
    if (pinned)
        return CardNodeSource::Pin;
    if (switching && liveIdKnown)
        return CardNodeSource::Live;
    return CardNodeSource::None;
}

struct DebugSnapshot {
    QString state;                       // фаза машины состояний
    QString currentNodeId;
    qint64  latestHandshakeAgeSec = -1;
    qint64  rxBytes = 0, txBytes = 0;
    QString subStatus;                   // active/degraded
    bool    lkgStale = false;
    qint64  trafficUsed = 0, trafficLimit = 0;
    QString expiresAt;                   // AVPN: ISO-8601 из Subscription; "" = бессрочно (для daysLeft)
    // AVPN (diag-report, Task 4 bff-3): новые поля с дефолтами — существующих потребителей не ломают.
    QString graceUntil;                  // AVPN: expires_at + 24ч из Subscription; "" = нет
    int     bypassListVersion = 0;       // AVPN: версия применённых серверных bypass-списков (0 = вкомпиленные);
                                         // сеет фасад из BypassListService::lkgVersion() (движок его не знает)
    // AVPN awg31-xray-v1: proto текущей ноды ("awg"/"xray", пусто = не подключены), ручной режим
    // транспорта ("auto"/"awg"/"xray"), verifying = xray-туннель поднят, ждём первую удачную пробу
    // через него (фаза «Проверяем трафик…», «Подключено» ещё НЕ показываем — инвариант волны §4.3),
    // ревизия пула подписки (pool_revision, 0 = не пришла) и есть ли отложенный reseed.
    QString activeProto;
    QString transportMode = QStringLiteral("auto");
    bool    verifying = false;
    qint64  poolRevision = 0;
    bool    reseedPending = false;
    QList<NodeDebugRow> pool;
    QStringList switchLog;               // «switch A→B: причина»
    // Секреты (токен/приватный ключ) сюда НЕ кладём — маскировка на уровне UI (план §7).
};

// AVPN awg31-xray-v1 (независимое ревью волны, MINOR-7): единый предикат «туннель поднят или
// поднимается» по имени фазы из DebugSnapshot::state. Раньше этот список копировался в четыре
// места фасада (reprobe / switchToNode / setTransportMode / pauseForShopping), и в четвёртом
// забыли verifying — пауза для покупок считала xray-сессию «не поднятой» (m_wasConnected=false)
// и после паузы туннель не возвращался. Один список — одна правда.
inline bool isTunnelUpStateName(const QString &state)
{
    return state == QLatin1String("connected") || state == QLatin1String("connecting")
        || state == QLatin1String("switching") || state == QLatin1String("selecting")
        || state == QLatin1String("verifying");
}

} // namespace avpn

// AVPN serviceEngine — тонкий QObject-фасад движка для QML (context property "AvpnEngine").
// Владеет ServiceEngine + VpnConnectionTunnelControl; гоняет health-tick (QTimer) и слушает
// VpnConnection::connectionStateChanged (реактивный failover). Конвертит DebugSnapshot → QVariantMap
// для PageDiagnostics.qml. Overlay: апстрим не трогаем, только публичные API форка. [IN-FORK build]
#pragma once

#include "ConfigService.h" // AVPN remote-config (T5/T6): ConfigService + RemoteConfig (featureEnabled/configUrl/updateState)
#include "ServiceEngine.h"
// The facade offers the race's probe-host hooks (attachPathProber / pathProbeResult): coreController.cpp wires
// ScanPathProber only when this is defined.
#define AVPN_PATH_PROBER_FACADE 1
#include "ServiceProbe.h"    // AVPN backend-first (Task 4): ServiceProbeConfig — m_svcCfgsAll (kill-switch чипов)
#include "SignalQuality.h"   // AVPN: RTT→0..5 баров (EWMA+гистерезис)
#include "SystemAwake.h"     // AVPN (24.11.2026, cause F): the fact "the system is fully awake" and its gate
#include "DaemonAdoptHint.h" // AVPN (round mac-C): what the GUI knows about the macOS daemon's adopted tunnel
#include "SelfUpdate.h"      // AVPN (2026-09-02): установка обновления внутри приложения (macOS)
#include "LaunchGuard.h"     // AVPN (self-update v2): безопасный запуск после обновления + откат
#include "TunnelWatchResume.h" // AVPN (iOS data watch, 141): the hand-over at a return of the app (tested)
#include <memory>
#include <functional>
#include <vector>
#include "RestartGuard.h"    // AVPN (разбор 2026-09-23): фоновое время iOS на перезапуск туннеля
#include "TribeJournal.h"    // AVPN (журнал тестирования, 2026-09-23): запись + досылка на /v1/diag/journal
#include "TuningStore.h"     // AVPN backend-first (T10): probeServicesIntervalMs inline-геттер
#include "VpnConnectionTunnelControl.h"
#include "UpstreamEngine.h"  // AVPN upstream nodes: verdict / network key / status rules (pure)
#include "WhoamiVerdict.h"   // plan v3 step 5: honest "Connected" (GET /v1/whoami verdict)
#include "TierAccess.h"      // AVPN two tiers (contract 1.23.0): tier, access block, locked nodes (pure)

#include "core/protocols/vpnProtocol.h" // AVPN: Vpn::ConnectionState
#include "core/utils/errorCodes.h"      // AVPN: amnezia::ErrorCode

#include <QElapsedTimer> // AVPN (панель администратора): connect_ms в свипе нод
#include <QHash>
#include <QHostAddress> // AVPN RU-direct carve-out: IP API вне байпаса
#include <QJsonArray>    // AVPN (панель администратора): результаты свипа
#include <QMap>          // AVPN remote-config (T6): sites-карта в rebuildApiCarveOut(sites)
#include <QObject>
#include <QSet>
#include <QString>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>

#include <functional> // AVPN (Доктор D-6): sink большого DF-echo блок-профиля эндпоинта
#include <memory>     // AVPN Scanner: the engine adapter and the gated probe host

#include "DoctorReport.h" // AVPN (Доктор v1): чистые вердикты стадий диагностики (юнит-покрыты)

class VpnConnection;
class SecureAppSettingsRepository;
class QNetworkAccessManager;

namespace avpn {

// AVPN: the Windows silent self-update exists in the Windows 10/11 build only. The Windows 7 line keeps the
// download link: its installer is another file and its PowerShell cannot run the update runner.
#if defined(Q_OS_WIN) && !defined(AVPN_WIN7)
#define AVPN_WIN_SELF_UPDATE 1
#else
#define AVPN_WIN_SELF_UPDATE 0
#endif
#if AVPN_WIN_SELF_UPDATE
namespace WinUpdate { // AVPN (Windows silent self-update): WinUpdatePolicy.h
struct PendingRecord;
struct Status;
} // namespace WinUpdate
#endif
class QualityProbe; // AVPN: app-layer RTT-проба через туннель (QualityProbe.h)
struct BypassLists; // AVPN Android userspace split: the seed's snapshot (BypassListTypes.h)
class ServiceProbe; // AVPN: проба доступности сервисов (Telegram/YouTube) через туннель (ServiceProbe.h)
class IRttProbe;    // AVPN (выбор по скорости): прямой RTT до нод off-tunnel (IRttProbe.h / RttProbeIcmp)
class BenchRunner;  // AVPN (панель администратора): in-app бенч соединения (BenchRunner.h)
class BypassListService; // AVPN server-driven АнтиВПН (Task 10): серверные bypass-списки (BypassListService.h)
class WhitelistDetector; // AVPN (белые списки): детект РКН-режима «работает только whitelist» (WhitelistDetector.h)
class RuSplitSentinel;   // AVPN (Доктор D-3 п.26): фоновый дозор RU-сайтов при вкл. сплите (RuSplitSentinel.h)
// AVPN Scanner (CONNECT-INVARIANTS §32): the coordinator (TribeScanner.h), the support report queue
// (TribeSupportChat.h), the engine interface the coordinator calls (IScanEngine, implemented in the .cpp)
// and the switch-gated platform probe host (IScanHost.h).
class TribeScanner;
class TribeSupportChat;
class IScanEngine;
class IScanHost;
struct ScanHostCaps;
class ScanEngineAdapter;
class GatedScanHost;

class AvpnEngineQml : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString state READ state NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    // Волна-4 (P1-4): подхват уже живой сессии — UI показывает «Проверяем…», тап не гасит.
    Q_PROPERTY(bool adopting READ adopting NOTIFY changed)
    // AVPN: направление активного перехода — движок занят ОПУСКАНИЕМ туннеля (намерение = офлайн).
    // Источник правды для «не показывать Connecting… при выключении»: живёт в движке (не в странице),
    // поэтому переживает пересоздание страницы и покрывает ВСЕ пути teardown (орб/шторка/отмена коннекта).
    Q_PROPERTY(bool stopping READ stopping NOTIFY changed)
    Q_PROPERTY(bool ownStopping READ ownStopping NOTIFY changed)
    // F1 (round 2): the intent is on and the start waits for the physical network: the orb looks pending, the caption
    // says so, a tap cancels it.
    Q_PROPERTY(bool waitingUplink READ waitingUplink NOTIFY changed)
    // AVPN (macOS, beachball-фикс 2026-07-21): идёт установка root-демона Tribe-service (фоновый
    // поток, GUI живой) — QML показывает «Устанавливаем службу VPN…» вместо «Подбираем сервер…».
    // На остальных платформах всегда false.
    Q_PROPERTY(bool svcInstalling READ svcInstalling NOTIFY changed)
    // AVPN awg31-xray-v1 (спека 2026-09-01 §2.3): ручной режим транспорта "auto"|"awg"|"xray"
    // (локальная настройка QSettings avpn/transportMode; setTransportMode), фаза verifying
    // (xray поднят, ждём первую удачную пробу через туннель — UI «Проверяем трафик…», орб ещё не
    // «подключено») и транспорт текущей ноды ("awg"/"xray"; пусто = не подключены) для бейджа.
    Q_PROPERTY(QString transportMode READ transportMode NOTIFY changed)
    Q_PROPERTY(bool verifying READ verifying NOTIFY changed)
    Q_PROPERTY(QString activeProto READ activeProto NOTIFY changed)
    // Plan v3 step 5 (features.node_scan): the data-path check of the current attempt -
    // "" (no check: flag off, adopted session, stopped) | "checking" | "works" (data flows through
    // our exit - the only state that gets the green "data flows" mark) | "no_data" | "bypass"
    // (the attempt moves to the next path) | "limited" (the check could not run; the connection
    // stays as it is, without the mark). See WhoamiVerdict.h.
    Q_PROPERTY(QString pathCheck READ pathCheck NOTIFY changed)
    // 5.1.108: the ONLINE badge (Connect card and the current country in the server list) - data
    // flows through the tunnel: tunnel Connected, live probe not confirmed dead, the whoami verdict
    // (if any) not no_data/bypass, and either whoami said "works" or the live in-tunnel probe
    // succeeded in this session; after a move of the physical network only a live probe that passed since (review
    // R50 2). Independent of features.node_scan (DebugSnapshot.h::dataFlowingNow).
    Q_PROPERTY(bool dataFlowing READ dataFlowing NOTIFY dataFlowingChanged)
    // AVPN: статус подписки для бейджа Connect (читается из загруженной Subscription через движок).
    Q_PROPERTY(int daysLeft READ daysLeft NOTIFY changed)
    // AVPN (group-aware, 2026-07-21): ISO-дата конца подписки из /v1/subscription (device-часы,
    // бэк учитывает группу). Для UI-дат — ТОЛЬКО она; account.expires_at (аккаунт-часы) для
    // дат не использовать: рассинхрон «361 дн. · до <прошлогодняя дата>» у членов групп.
    // Пусто = бессрочно/ещё не загружено (daysLeft тогда -1).
    Q_PROPERTY(QString subExpiresAt READ subExpiresAt NOTIFY changed)
    Q_PROPERTY(qlonglong trafficUsed READ trafficUsed NOTIFY changed)
    Q_PROPERTY(qlonglong trafficLimit READ trafficLimit NOTIFY changed)
    Q_PROPERTY(bool subActive READ subActive NOTIFY changed)
    // AVPN (перенос «как SIM»): бэк ответил 410 transferred на /v1/subscription|/v1/account —
    // подписка УЕХАЛА на другое устройство. Терминально до ре-энролла/нового ключа; self-heal
    // НЕ ре-энроллит (Enrollment::decideAuthRecovery). UI показывает «Подписка перенесена».
    Q_PROPERTY(bool transferredAway READ transferredAway NOTIFY changed)
    // AVPN (баг 2026-07-10 «вечная загрузка без подписки»): бэк авторитетно ответил 200 со
    // status=degraded и nodes:[] — подписки у устройства НЕТ (не «ещё грузится»). UI по этому
    // флагу показывает золотую CTA вместо бесконечного «Локации загружаются…». Выводится из
    // снапшота (degraded + пустой пул), без липкого стейта (ревью: sticky-флаг давал ложную CTA
    // платящему юзеру при транзиентно пустом пуле со status=active — все ноды в дренаже).
    Q_PROPERTY(bool subMissing READ subMissing NOTIFY changed)
    // AVPN (жалоба 2026-09-29 «пишет безлимит, а серверов нет»): тело подписки ещё НИ РАЗУ не
    // разобрано (ни живое, ни LKG) — лимит 0 и дни -1 тут значат «не знаем», а не «безлимит».
    // subOffline — не загружено И провалов подряд >= kBootstrapOfflineAfterFailures (BootstrapRetry.h).
    Q_PROPERTY(bool subLoaded READ subLoaded NOTIFY changed)
    Q_PROPERTY(bool subOffline READ subOffline NOTIFY changed)
    // AVPN (белые списки, спека 2026-07-12): РКН-режим «работает только whitelist» на сотовой —
    // детект дифф-пробами (control мертвы ВСЕ + >=2 whitelist живы, вкл. маркетплейс). UI кажет
    // центрированный попап «подключитесь к Wi-Fi» вместо вечного Connecting (subMissing этот
    // случай не покрывает — тело от бэка не приходит). Механизм общий, активация — iOS/Android.
    Q_PROPERTY(bool whitelistMode READ whitelistMode NOTIFY whitelistModeChanged)
    // «Понятно» нажато для ТЕКУЩЕГО эпизода (сессионное): false = попап виден. Сбрасывается
    // при новом эпизоде И при тапе коннекта в активном режиме (PageConnectTribe) -> попап снова.
    Q_PROPERTY(bool whitelistAcked READ whitelistAcked NOTIFY whitelistAckedChanged)
    // AVPN (sub-grace): движок САМ погасил туннель — «подписка истекла и грейс (+N ч,
    // numbers.subscription_grace_hours) прошёл» (enforceSubscriptionGrace из onTick). UI отличает
    // это от ручного выключения (подпись «Доступ приостановлен…» вместо «Отключено»).
    // Сбрасывается при следующем явном start().
    Q_PROPERTY(bool subEnforcedStop READ subEnforcedStop NOTIFY changed)
    // AVPN: JWT подписки — для авторизованного редиректа в кабинет (кнопка «Обновить ключ»).
    Q_PROPERTY(QString authToken READ authToken NOTIFY changed)
    // AVPN: реальные серверы (вместо хардкода). currentNode = {region,endpoint,ip,connected,hasNode};
    // nodePool = список нод [{nodeId,region,endpoint,...}] из живой подписки.
    Q_PROPERTY(QVariantMap currentNode READ currentNode NOTIFY changed)
    // Path engine (design 2026-11-17): "checked N of M" of the attempt in progress (0/0 = no walk) - the caption
    // under the orb.
    Q_PROPERTY(int attemptChecked READ attemptChecked NOTIFY changed)
    // Scanner variant B: the background RU-sites check for the home banner - "ok" | "bad" | "unknown".
    Q_PROPERTY(QString ruSitesState READ ruSitesState NOTIFY changed)
    // The radio generation of a cellular network ("5g" | "lte" | "3g" | "2g"; "" otherwise), from networkKind()'s inputs.
    Q_PROPERTY(QString netRadio READ netRadio NOTIFY changed)
    Q_PROPERTY(int attemptTotal READ attemptTotal NOTIFY changed)
    Q_PROPERTY(QVariantList nodePool READ nodePool NOTIFY changed)
    // AVPN (live-node picker): Pro-гейт-заглушка. Сейчас всегда true (trial выбирает уже сейчас);
    // позже выбор сервера гейтится этим одним флагом. CONSTANT — значение не меняется в рантайме.
    Q_PROPERTY(bool proSelectionEnabled READ proSelectionEnabled CONSTANT)
    // AVPN (store-flow, 2026-07-09): сборка для сторов (-DTRIBE_STORE_BUILD=ON, cmake/avpn.cmake).
    // true → в UI НЕТ прямых платёжных переходов: «Управлять подпиской» скрыта, золотая CTA ведёт
    // на карточку «Активировать ключ» + чат поддержки (полиси Google Play Payments / Apple §3.1.1).
    // CONSTANT by design: compile-time, НЕ рантайм-флаг (переключение после ревью = cloaking).
    Q_PROPERTY(bool storeBuild READ storeBuild CONSTANT)
    // AVPN: имя/ОС ТЕКУЩЕГО устройства, добытые НАТИВНО (DeviceModel.h: IOKit на macOS, sysctl+таблица
    // на iOS). Перекрывают невнятный backend-label (часто = платформа «macos»). CONSTANT — не меняется.
    Q_PROPERTY(QString thisDeviceName READ thisDeviceName CONSTANT)
    Q_PROPERTY(QString thisDeviceOs READ thisDeviceOs CONSTANT)
    // AVPN (анти-фриз/анти-краш): устройства и статус аккаунта грузятся АСИНХРОННО (без вложенного
    // QEventLoop на GUI-потоке). UI биндится на эти property; refreshDevices()/refreshAccount() лишь
    // запускают фоновый GET, результат прилетает через devicesChanged()/accountChanged().
    Q_PROPERTY(QVariantList devices READ devices NOTIFY devicesChanged)
    Q_PROPERTY(QVariantMap account READ account NOTIFY accountChanged)
    // AVPN (admin-гейт): серверный флаг devices.is_admin из /v1/account — «Панель администратора»
    // видна ТОЛЬКО помеченным устройствам. Оффлайн/401/нет ключа → m_account пуста → false.
    Q_PROPERTY(bool isAdminDevice READ isAdminDevice NOTIFY accountChanged)
    // AVPN (журнал тестирования, Tribe-Backend docs/specs/2026-09-23-tester-journal-design.md):
    // переключатель виден TestFlight/админ-устройствам или при удалённом включении из /panel
    // (/v1/account diag_journal_forced). Решения — JournalPolicy.h.
    Q_PROPERTY(bool journalVisible READ journalVisible NOTIFY journalChanged)
    Q_PROPERTY(bool journalUserOn READ journalUserOn NOTIFY journalChanged)
    Q_PROPERTY(bool journalForced READ journalForced NOTIFY journalChanged)
    Q_PROPERTY(bool journalActive READ journalActive NOTIFY journalChanged)
    Q_PROPERTY(bool journalSending READ journalSending NOTIFY journalChanged)
    Q_PROPERTY(QString journalStatus READ journalStatus NOTIFY journalChanged)
    // AVPN (i18n): язык приложения "ru"/"en"/"es" для переключателя в Tribe-настройках.
    // Хранение/цепочка ретрансляции — апстримные (SecureAppSettingsRepository::setAppLanguage →
    // appLanguageChanged → LanguageUiController → CoreController::updateTranslator → retranslate).
    Q_PROPERTY(QString appLang READ appLang NOTIFY appLangChanged)
    // AVPN (рефералы #37): GET /v1/referral → {code, link, invited, days_earned} для баннера «Поделиться».
    Q_PROPERTY(QVariantMap referral READ referral NOTIFY referralChanged)
    // AVPN (объявления P-ANN): активные server-driven объявления для этого устройства.
    // Элемент: {id:int, kind:"popup"|"inbox_only", title, body, image_url, buttons:[{id,label,action,value}]}.
    // Контент приходит уже в языке устройства; прочитанные локально/на сервере сюда не попадают.
    Q_PROPERTY(QVariantList announcements READ announcements NOTIFY announcementsChanged)
    // AVPN (Task 7): туннель на «авто-паузе для покупок» (реально down, ждём авто-возврат). // AVPN
    Q_PROPERTY(bool paused READ paused NOTIFY changed)
    // AVPN (реальные палочки): живое качество ТЕКУЩЕГО соединения, измеренное app-layer RTT-пробой
    // ЧЕРЕЗ туннель (TCP-пинг до AWG-UDP-порта не достукивается; per-node RTT остальных нод off-tunnel
    // меряет RttProbeIcmp, см. probeNodeRtt). liveBars 0..5 (EWMA+гистерезис),
    // liveRttMs — сглаженный RTT (−1 = ещё не мерили/нет связи), liveReachable — дошла ли проба.
    Q_PROPERTY(int liveRttMs READ liveRttMs NOTIFY liveQualityChanged)
    Q_PROPERTY(int liveBars READ liveBars NOTIFY liveQualityChanged)
    Q_PROPERTY(bool liveReachable READ liveReachable NOTIFY liveQualityChanged)
    // AVPN (красные палочки): true ТОЛЬКО когда проба подтверждённо не доходит (kLiveDeadStreak подряд) —
    // отличает «ещё мерю / только подключились» от «связь мертва». UI рисует 0 зелёных + все красные.
    Q_PROPERTY(bool liveDead READ liveDead NOTIFY liveQualityChanged)
    // AVPN (чипы доступности): статус сервисов через ЭТУ ноду. Список [{key,label,state,rttMs}],
    // state: -1 неизв / 0 заблок / 1 медленно(троттл) / 2 работает. Замер — с устройства через туннель.
    Q_PROPERTY(QVariantList serviceStatus READ serviceStatus NOTIFY serviceStatusChanged)
    // AVPN (панель администратора): in-app бенч соединения (BenchRunner; схема результата =
    // tools/connect-bench репо tribe-front, сводится общим summarize.sh). Меряет ТЕКУЩИЙ путь
    // (NE-туннель системный ⇒ подходит и для замера ванильной Amnezia). Итог — сигнал benchFinished.
    Q_PROPERTY(bool benchRunning READ benchRunning NOTIFY benchChanged)
    Q_PROPERTY(QString benchStage READ benchStage NOTIFY benchChanged)
    // AVPN (панель администратора): авто-свип ВСЕХ нод — на каждой: pin→connect (замер connect_ms)→
    // lite-бенч→next; в конце восстановление исходного pin/подключения. Итог — сигнал sweepFinished.
    Q_PROPERTY(bool sweepRunning READ sweepRunning NOTIFY sweepChanged)
    Q_PROPERTY(QString sweepProgress READ sweepProgress NOTIFY sweepChanged)
    // AVPN (панель администратора, авто-A/B): при подключённом Tribe одна кнопка сама меряет пару
    // bypass-on↔bypass-off: full-бенч на текущем тумблере → setBypassMasterOn(!x) (reconcile сам
    // передёргивает туннель) → второй бенч → возврат тумблера. Метки выводятся из ФАКТИЧЕСКОГО
    // состояния настроек — ошибиться меткой невозможно. Итог — abFinished (type:"ab-bypass").
    Q_PROPERTY(bool abRunning READ abRunning NOTIFY abChanged)
    Q_PROPERTY(QString abProgress READ abProgress NOTIFY abChanged)
    // AVPN (bench v5, connect{}): «Тест коннекта» — N циклов disconnect→connect→verify ТОЛЬКО
    // публичными переходами (stop()/start(), фактические состояния по changed()). Меряет сам
    // КОННЕКТ (v1-v4 меряли путь после): teardown_ms/connect_ms/handshake_ms/first_byte_ms +
    // verify (данные реально ходят). Итог — ccFinished (type:"connect-cycle").
    Q_PROPERTY(bool ccRunning READ ccRunning NOTIFY ccChanged)
    Q_PROPERTY(QString ccProgress READ ccProgress NOTIFY ccChanged)
    // AVPN (bench v5.2, мастер «Полный тест»): дирижёр поверх готовых машин — этап 1 сам
    // (коннект-цикл → авто-A/B → свип нод), два ручных гейта (Amnezia / baseline, второй скипается),
    // финал = единый мега-отчёт (ftFinished). ftStage — для карточки мастера в QML:
    // "connect0|cc|ab|sweep|wait-amnezia|bench-amnezia|wait-baseline|bench-baseline".
    Q_PROPERTY(bool ftRunning READ ftRunning NOTIFY ftChanged)
    Q_PROPERTY(QString ftStage READ ftStage NOTIFY ftChanged)
    Q_PROPERTY(QString ftProgress READ ftProgress NOTIFY ftChanged)
    // v5.4: прогресс мастера 0..100 (взвешенные этапы + доля стадии текущего бенча) — для
    // прогресс-бара; и последний мега-отчёт (живёт в движке+QSettings — переживает навигацию
    // и перезапуск, «тест не сбрасывается»).
    Q_PROPERTY(int ftPercent READ ftPercent NOTIFY ftChanged)
    Q_PROPERTY(QString lastFullTestJson READ lastFullTestJson NOTIFY ftChanged)
    // v5.5: судьба последней отправки отчёта на сервер («Отправлен ✓ (HH:mm)» / причина) — видно
    // в финальной карточке мастера, а не только мимолётным тостом.
    Q_PROPERTY(QString uploadStatus READ uploadStatus NOTIFY ftChanged)
    // AVPN (Доктор v1): попап диагностики — статус машины/стадия/процент/список стадий/резюме.
    Q_PROPERTY(bool doctorRunning READ doctorRunning NOTIFY doctorChanged)
    Q_PROPERTY(QString doctorStage READ doctorStage NOTIFY doctorChanged)
    Q_PROPERTY(int doctorPercent READ doctorPercent NOTIFY doctorChanged)
    Q_PROPERTY(QVariantList doctorStages READ doctorStages NOTIFY doctorChanged)
    // Owner test of 5.1.102: progress of the alternatives stage while it runs - {total, number,
    // name, cc, proto (the one being checked now), done: [{name, cc, proto, result}]} with result
    // "ok" | "no_data" | "unreachable" (DoctorReport.h::altNodeResult). Empty outside the stage.
    Q_PROPERTY(QVariantMap doctorAltProgress READ doctorAltProgress NOTIFY doctorChanged)
    Q_PROPERTY(QString doctorSummary READ doctorSummary NOTIFY doctorChanged)
    Q_PROPERTY(bool doctorHasProblem READ doctorHasProblem NOTIFY doctorChanged)
    // AVPN remote-config (T6): вердикт force-update (0 Ok/1 Recommend/2 Block, из ConfigService::configApplied)
    // + магазинная ссылка (urls.store_ios/store_android с сервера, фолбэк вшитый) — баннер апдейта/CTA.
    Q_PROPERTY(int updateState READ updateState NOTIFY changed)
    // AVPN (реш. владельца 2026-09-02): экран обновления обязан называть ОБЕ версии — «было → стало».
    // Без них сообщение «доступна новая версия» неотличимо от старого/ошибочного, и человек не
    // понимает, обновился он уже или нет.
    Q_PROPERTY(QString appVersion READ appVersion CONSTANT)
    Q_PROPERTY(QString appBuild READ appBuild CONSTANT)     // волна-3: номер сборки (4-й компонент TRIBE_VERSION)
    Q_PROPERTY(QString availableVersion READ availableVersion NOTIFY changed)
    Q_PROPERTY(QString storeUrl READ storeUrl NOTIFY changed)
    // AVPN (реш. владельца 2026-09-02): на десктопном macOS кнопка «Обновить» ставит новую версию
    // сама (скачивание нашего dmg + проверка подписи/нотаризации/версии). На остальных платформах
    // false — UI открывает страницу загрузки/стор, как раньше.
    // AVPN (release 148): on Windows it depends on the fresh signed config and on the service's answer,
    // so it notifies (other platforms never emit canSelfUpdateChanged: unchanged for them).
    Q_PROPERTY(bool canSelfUpdate READ canSelfUpdate NOTIFY canSelfUpdateChanged)
    // AVPN: this build may install new versions without asking, so it has the "update automatically" switch
    // (macOS: always; Windows: while the server's switch is on).
    Q_PROPERTY(bool silentUpdateAvailable READ silentUpdateAvailable NOTIFY canSelfUpdateChanged)
    // AVPN (self-update v2, реш. владельца 2026-09-22): тихая установка рекомендованной версии
    // при выключенном туннеле (тумблер, default ON; QSettings AvpnSettings/autoUpdate), ход
    // установки для UI (стадия + процент скачивания), отозванная сервером текущая версия
    // (blocked_versions → updateState 3) с откатом на сохранённую предыдущую копию, одноразовое
    // уведомление после отката. Механика — SelfUpdate.cpp + LaunchGuard.cpp.
    Q_PROPERTY(bool autoUpdate READ autoUpdate WRITE setAutoUpdate NOTIFY autoUpdateChanged)
    // AVPN «Доступ к сайтам РФ»: the effective value (BypassMaster.h, one decision); QML shows it and never stores it.
    Q_PROPERTY(bool bypassMasterOn READ bypassMasterOn NOTIFY bypassMasterOnChanged)
    // Whether the mode's sites go directly on this device (RouteBudget.h: the route budget is not 0 - false only on Android
    // 13+ at N = 0, where the apps layer alone works): the main screen's caption says so. The budget can change with the
    // server's number (and a developer build's control file): notified with the value.
    // Android userspace split (DirectSplitList.h): also true while the running session sends the sites direct inside the
    // core (no OS route) - ruSitesDirectNow below.
    Q_PROPERTY(bool bypassSitesDirect READ bypassSitesDirect NOTIFY bypassMasterOnChanged)
    // The live fact «RU sites go direct in this session» (every platform; DirectSplitList.h sessionSitesDirect): connected
    // and the running start's split carries the sites list. The main screen's caption «Российские сайты работают даже с
    // VPN» shows exactly then. Notified with bypassMasterOnChanged when it flips.
    Q_PROPERTY(bool ruSitesDirectNow READ ruSitesDirectNow NOTIFY bypassMasterOnChanged)
    // AVPN two tiers (plan 2026-12-02-premium-tiers.md 18.12): the tier's right to «Доступ к сайтам РФ» - the server's
    // access.features.ru_direct, stored (BypassMaster.h kRuDirectKey), true when the server sends none. The card shows
    // a lock when false; the switch (bypassMasterOn) is kept and the mode returns by itself with the right.
    Q_PROPERTY(bool ruDirectAllowed READ ruDirectAllowed NOTIFY bypassMasterOnChanged)
    // AVPN two tiers (contract 1.23.1, TierAccess.h): one map for the UI - { ui (features.tiers_ui), promisedDayOn
    // (features.promised_day), known, tier: premium|basic|"", hasAccess, state, endsAt, graceUntil, ruDirect,
    // ruDirectKnown, ruDirectReason, cta: { present, label, note, kind }, promisedDay: { present, available, reason,
    // nextAvailableAt, activeUntil, debtDays, label, note }, hasStats, servers, countries, ownServers, trial,
    // trialEndsAt, planLabel,
    // lockedNodes: [ { key, name, countryCode, region, proto, location, hostId } ] }. Every field absent on an older
    // server: known false, no cta, no promised day, no locked nodes - the screens behave as before.
    Q_PROPERTY(QVariantMap tierAccess READ tierAccess NOTIFY tierAccessChanged)
    // «Обещанный платёж»: POST /v1/subscription/promised-day in flight (the button shows its progress line)
    Q_PROPERTY(bool promisedDayBusy READ promisedDayBusy NOTIFY tierAccessChanged)
    Q_PROPERTY(bool selfUpdateBusy READ selfUpdateBusy NOTIFY selfUpdateChanged)
    Q_PROPERTY(bool selfUpdateBackground READ selfUpdateBackground NOTIFY selfUpdateChanged)
    Q_PROPERTY(QString selfUpdateStage READ selfUpdateStage NOTIFY selfUpdateChanged)
    Q_PROPERTY(int selfUpdatePercent READ selfUpdatePercent NOTIFY selfUpdateChanged)
    Q_PROPERTY(QString selfUpdateTarget READ selfUpdateTarget NOTIFY selfUpdateChanged)
    Q_PROPERTY(bool currentVersionBlocked READ currentVersionBlocked NOTIFY changed)
    Q_PROPERTY(bool canRollback READ canRollback NOTIFY changed)
    // Рекомендованная версия строго новее текущей и не отозвана (кнопка «Обновить» у «отозвана»).
    Q_PROPERTY(bool newerAvailable READ newerAvailable NOTIFY changed)
    Q_PROPERTY(QString previousVersion READ previousVersion NOTIFY changed)
    // «Проверить обновления…» (the macOS menu bar): a check the person asked for is under way (checkForUpdates)
    Q_PROPERTY(bool updateChecking READ updateChecking NOTIFY updateCheckingChanged)
    Q_PROPERTY(QString rollbackNotice READ rollbackNotice NOTIFY rollbackNoticeChanged)
    // AVPN backend-first (T10): интервал авто-self-heal чипов сервисов (PageConnectTribe.qml) —
    // server-tunable (numbers.probe_services_interval_ms), фолбэк вкомпиленные 180000мс (3 мин).
    Q_PROPERTY(int probeServicesIntervalMs READ probeServicesIntervalMs NOTIFY changed)
    // AVPN backend-first (Task 9): реф-вкладка — kill-switch (features.referral, default TRUE —
    // отсутствие ключа НЕ прячет вкладку). TribeBottomNav.qml прячет её при !referralEnabled.
    Q_PROPERTY(bool referralEnabled READ referralEnabled NOTIFY changed)
    // AVPN backend-first (Task 9): домен веб-кабинета (urls.cabinet) — CTA «Продлить»/«Аккаунт»
    // (PageConnectTribe/PageAccountTribe), фолбэк вкомпиленный https://tribevpn.com/account.
    Q_PROPERTY(QString cabinetUrl READ cabinetUrl NOTIFY changed)
    // AVPN backend-first (Task 9): поллинг «перенос принят» (PageAccountTribe) — server-tunable
    // (numbers.transfer_poll_ms), фолбэк 4000мс, клампы 1с..10мин.
    Q_PROPERTY(int transferPollMs READ transferPollMs NOTIFY changed)
    // AVPN backend-first-3 (Task 8): троттл авто-refresh подписки на возврат приложения в фон/
    // foreground (PageConnectTribe.qml, Qt.application.onStateChanged) — server-tunable
    // (numbers.fg_refresh_throttle_ms), фолбэк 30000мс, клампы 1с..10мин.
    Q_PROPERTY(int fgRefreshThrottleMs READ fgRefreshThrottleMs NOTIFY changed)
    // AVPN backend-first (Task 9): ретрай-поллинг рефералки (PageReferralTribe) — server-tunable
    // (numbers.referral_retry_ms), фолбэк 6000мс, клампы 1с..10мин.
    Q_PROPERTY(int referralRetryMs READ referralRetryMs NOTIFY changed)
    // AVPN (diag, Task 5 bff-3): отправка диагностики в чат поддержки — kill-switch
    // (features.support_diag, default TRUE). PageSupportTribe прячет пункт меню при false;
    // сам sendDiagReport гейтится и в C++ (TribeSupportChat).
    Q_PROPERTY(bool supportDiagEnabled READ supportDiagEnabled NOTIFY changed)
    // AVPN backend-first-3 (Task 6): перенос подписки «как SIM» — kill-switch (features.transfer,
    // default TRUE — без сервера/на старом конфиге поведение не меняется). PageAccountTribe прячет
    // карточку «Перенос на новое устройство» при false; redeemTransfer/createTransfer гейтятся
    // тем же флагом в C++ (единая воронка: deep-link tribe://transfer, Universal Link, QR-скан,
    // ввод в поле — все сходятся в redeemTransfer через AvpnDeepLinkBridge → coreController).
    Q_PROPERTY(bool transferEnabled READ transferEnabled NOTIFY changed)
    // AVPN backend-first-3 (Task 7): incident-баннер из подписанного /v1/config — единственный
    // анонимно-достижимый канал оповещения (пуш/чат требуют enrollment). Текст локализованный
    // (strings.incident_text_<lang> → _en → base через TuningStore::localizedOr), пусто = баннера
    // нет; incident_url опционален (тап → браузер). PageConnectTribe встраивает баннер в якорную
    // цепочку updateBanner → incidentBanner → autoVpnCard. Пересчёт: configApplied и setAppLang
    // эмитят changed().
    Q_PROPERTY(QString incidentText READ incidentText NOTIFY changed)
    // AVPN (фикс-волна 2026-09-22, A11): последний авто-выбор узла сделан по свежему замеру RTT
    // (true) или по весам оператора (false — замеров не было). Карточка «быстрейший узел» обещает
    // скорость только при true.
    Q_PROPERTY(bool lastSelectionMeasured READ lastSelectionMeasured NOTIFY changed)
    Q_PROPERTY(QString incidentUrl READ incidentUrl NOTIFY changed)
    // AVPN backend-first-3 (Task 7): server-driven CTA-тексты оплаты — map по ключам
    // cta_renew_traffic/cta_renew_access/cta_how_traffic/cta_how_access (localizedOr; пустые НЕ
    // кладём — QML фолбэчит на вкомпиленный qsTr-литерал). PATCH client_urls меняет CTA без релиза.
    Q_PROPERTY(QVariantMap hotTexts READ hotTexts NOTIFY changed)
    // AVPN backend-first-3 (Task 9): server-driven состав/порядок бренд-плиток онбординга
    // (lists.onboarding_brand_tiles). PageOnboardingTribe.qml держит вкомпиленный реестр
    // tileDefs (ключи-слаги — "whatsapp"/"telegram"/…); сервер может ТОЛЬКО выбрать подмножество
    // и порядок ИЗ ЭТИХ ключей (неизвестный ключ скипается на QML-стороне, новые глифы требуют
    // релиза). Пусто/отсутствие ключа → фолбэк на вкомпиленный порядок (listOr «пусто=фолбэк»).
    Q_PROPERTY(QStringList onboardingBrandTiles READ onboardingBrandTiles NOTIFY changed)
    // AVPN Scanner (plan scanner-client-plan.md §4.4-4.5, REMOTE-TUNING §1): the client switches, read-only.
    //  scannerEnabled       this build has a probe host
    //  scannerReturnHome    features.scanner_return_home: home after «Подключено» from a row (false = stay)
    //  scannerConnectOnOpen features.scanner_connect_on_open (compiled default true, only with scanner on)
    //  scannerAwgMini       features.scanner_awg_mini (false)
    Q_PROPERTY(bool scannerEnabled READ scannerEnabled NOTIFY scannerSwitchesChanged)
    Q_PROPERTY(bool scannerReturnHome READ scannerReturnHome NOTIFY scannerSwitchesChanged)
    Q_PROPERTY(bool scannerConnectOnOpen READ scannerConnectOnOpen NOTIFY scannerSwitchesChanged)
    Q_PROPERTY(bool scannerAwgMini READ scannerAwgMini NOTIFY scannerSwitchesChanged)
    // AVPN Scanner: the one notification shade (ShadeQueue.h, owned by TribeScanner; timing scan_shade_ms of
    // the manifest, compiled fallback before one): {visible, leaving, id, tone: info|success|warning,
    // text_key, args}. Empty while the scanner switch is off (then the toasts of today speak).
    Q_PROPERTY(QVariantMap shade READ shade NOTIFY shadeChanged)
    // AVPN Scanner (item 6): the Scanner's own «Запустить службу» / «Обновить службу» runs (scannerEnsureService
    // until scannerEnsureServiceFinished) - the button shows «Запускаем службу…» / «Обновляем службу…».
    Q_PROPERTY(bool scannerEnsureServiceRunning READ scannerEnsureServiceRunning NOTIFY scannerEnsureServiceRunningChanged)
public:
    // Волна-2: UI на экране (десктоп — видимость окна; мобильные — состояние приложения). Публичный:
    // им же пользуется TribeSupportChat для опроса бейджа.
    static bool uiForeground();
    static bool uplinkUp();          // волна-3: физический аплинк (UplinkMonitor)
    AvpnEngineQml(VpnConnection *conn, SecureAppSettingsRepository *store,
                  QNetworkAccessManager *nam, QObject *parent = nullptr);

    QString state() const;
    bool busy() const { return m_busy || failoverRetryPending(); }
    // AVPN (owner decision D1 of 12.12.2026, FailoverRetry.h): the intent is on and the next attempt of a failed
    // failover waits for its time. A visible pending state, like waitingUplink: the orb looks busy between the
    // attempts and a tap cancels it (decideOrbTap) - the VPN is never shown as simply off while it is still wanted.
    bool failoverRetryPending() const
    {
        return m_wantConnected && m_engine.failoverRetryWaiting() && !m_paused && m_lastTunnelState != Vpn::Connected;
    }
    bool adopting() const { return m_liveSessionPending; }
    // busy при намерении «офлайн» = идёт teardown (вкл. отмену недоехавшего коннекта). // AVPN
    bool stopping() const { return m_busy && !m_wantConnected; }
    // Our own stop is in flight (op Stopping or the stop awaits Disconnected): orb "Disconnecting…"
    // and decideOrbTap. Unlike stopping(), a foreign transition with intent off is not included.
    bool ownStopping() const
    {
        return ownStopInFlight(m_wantConnected, m_op == Op::Stopping, m_latch.awaitingStopConfirm);
    }
    bool waitingUplink() const
    {
        return m_wantConnected && m_waitUplink && !m_busy && !m_paused && m_lastTunnelState != Vpn::Connected;
    }
    // Device round of 142 (B2): the tunnel is up and the device is known to have no physical network (the tunnel is
    // kept through the loss, health pauses). The Connect caption says «Нет сети — VPN продолжит…» instead of a verdict
    // on the tunnel. The fact: UplinkMonitor.h physicalUplinkKnownDown, read by noteUplinkFact.
    Q_PROPERTY(bool tunnelUpNoUplink READ tunnelUpNoUplink NOTIFY changed)
    bool tunnelUpNoUplink() const { return m_lastTunnelState == Vpn::Connected && m_uplinkKnownDown; }
private:
    void noteUplinkFact();
    bool m_uplinkKnownDown = false;
public:
    bool lastSelectionMeasured() const { return m_lastSelectionMeasured; }
    // AVPN (macOS): идёт фоновая установка root-демона (см. Q_PROPERTY выше). Прочие ОС — false.
    bool svcInstalling() const { return m_svcInstalling; }
    // AVPN awg31-xray-v1: см. Q_PROPERTY transportMode/verifying/activeProto выше.
    QString transportMode() const;
    bool verifying() const;
    QString activeProto() const;
    QString pathCheck() const { return m_pathCheck; } // plan v3 step 5, see Q_PROPERTY
    // ---- Upstream nodes: status seam for the iOS bridge (contract §5; platform-neutral) ----
    // The tunnel owner's `upstream` status object ({state, code, seq, renewed_ms_ago, expires_in_ms,
    // revision, config_changed, applied_bytes, shadow_bytes, meter_scope}). Rules: terminal -> leave the
    // node through the dead-session path (deferred, like every leave); a newer revision -> one refresh
    // of /v1/subscription; config_changed is noted, never interrupts. The iOS bridge calls it with the
    // object of every status reply; the macOS in-process owner applies the same rules itself.
    Q_INVOKABLE void applyUpstreamTunnelStatus(const QJsonObject &upstream);
    bool dataFlowing() const { return m_dataFlowing; } // 5.1.108, see Q_PROPERTY
    // Переключатель «Авто / Amnezia / Xray» пикера (mode: "auto"|"awg"|"xray"; kill-switch не
    // нужен — локальная настройка). Режим "xray" при неподдерживаемом xray (платформа/kill-switch
    // xray_client) отклоняется с тостом. На поднятом туннеле, чей транспорт новому режиму не
    // соответствует, — реконнект ТОЛЬКО через reconcile+m_needsRestart (как pinAndReconnect).
    Q_INVOKABLE void setTransportMode(const QString &mode);

    // AVPN: статус подписки (Task 3). daysLeft<0 = бессрочно/неизвестно; trafficLimit==0 = безлимит.
    int daysLeft() const;
    QString subExpiresAt() const;
    qlonglong trafficUsed() const;
    qlonglong trafficLimit() const;
    bool subActive() const;
    bool transferredAway() const { return m_transferredAway; }
    // AVPN: «подписки нет» достоверно — снапшот говорит degraded (бэк ставит его ТОЛЬКО по
    // состоянию устройства: expired/over-quota/без tunnel_ip) И пул пуст. active+пустой пул
    // (все ноды в дренаже у подписанного юзера) сюда НЕ попадает. Без липкого члена — правда
    // пересчитывается из текущего снапшота на каждом changed().
    bool subMissing() const;
    // AVPN: см. Q_PROPERTY subLoaded/subOffline выше (решатель decideSubUiState).
    bool subLoaded() const;
    bool subOffline() const;
    // AVPN (белые списки): см. Q_PROPERTY whitelistMode/whitelistAcked выше.
    bool whitelistMode() const;
    bool whitelistAcked() const { return m_whitelistAcked; }
    Q_INVOKABLE void setWhitelistAcked(bool on);
    // AVPN (sub-grace): см. Q_PROPERTY subEnforcedStop выше.
    bool subEnforcedStop() const { return m_subEnforcedStop; }
    QString authToken() const;  // AVPN: JWT из защищённого стора (Enrollment::loadToken)

    // AVPN: реальные серверы для UI (карточка Connect + страница Серверы).
    QVariantMap currentNode() const;
    int attemptChecked() const { return m_engine.attemptChecked(); }
    QString ruSitesState() const;
    QString netRadio() const;
    int attemptTotal() const { return m_engine.attemptTotal(); }
    QVariantList nodePool() const;
    // The signal a node shows on the Connect card and in its server list row - one rule (NodeRanking.h::nodeFigure):
    // {ms, bars, failed}; listRttMs = the row's figure (nodePool / currentNode measuredRttMs).
    Q_INVOKABLE QVariantMap nodeFigure(bool upstream, bool currentLive, bool liveReachable, bool liveDead,
                                       int liveRttMs, int liveBars, int listRttMs) const;
    // AVPN (live-node picker): Pro-гейт-заглушка — выбор сервера доступен (сейчас всегда true).
    bool proSelectionEnabled() const { return true; }
    // AVPN (store-flow): compile-time флаг store-сборки (см. Q_PROPERTY storeBuild выше).
    bool storeBuild() const
    {
#ifdef TRIBE_STORE_BUILD
        return true;
#else
        return false;
#endif
    }

    // AVPN: текущее устройство (нативно). Реализация в .cpp — DeviceModel.h тянет Apple-фреймворки,
    // держим их вне этого заголовка (его инклудят многие TU).
    QString thisDeviceName() const;
    QString thisDeviceOs() const;

    // AVPN: кэш последнего async-ответа /v1/devices и /v1/account (для биндинга в QML).
    QVariantList devices() const { return m_devices; }
    QVariantMap account() const { return m_account; }
    // AVPN (admin-гейт): пустая мапа / отсутствие ключа → QVariant().toBool() == false.
    bool isAdminDevice() const { return m_account.value(QStringLiteral("is_admin")).toBool(); }
    // AVPN (журнал тестирования)
    bool journalVisible() const;
    bool journalUserOn() const;
    bool journalForced() const;
    bool journalActive() const { return avpn::TribeJournal::active(); }
    bool journalSending() const { return m_journal && m_journal->sending(); }
    QString journalStatus() const;
    Q_INVOKABLE void setJournalUserOn(bool on);
    // «Отправить накопленное»: всё новое + снимок диагностики (buildDiagReport).
    Q_INVOKABLE void sendJournalNow();

    // AVPN (i18n): текущий язык ("ru"/"en"/"es" — префикс локали) и смена из QML.
    QString appLang() const;
    Q_INVOKABLE void setAppLang(const QString &lang);
    // A provider profile's name in the app's language (UpstreamNode.h::upstreamDisplayName; contract 1.10.0):
    // the admin's own label, «<страна> n», «Белые списки n» or «Авто n» - never «Сервер n».
    QString upstreamRowName(const QString &label, bool labelCustom, int ordinal, avpn::UpstreamKind rowKind,
                            const QString &countryCode) const;
    QVariantMap referral() const { return m_referral; }   // AVPN (#37): кэш GET /v1/referral
    QVariantList announcements() const { return m_announcements; } // AVPN (P-ANN): кэш /v1/announcements

    // Control plane base URL (BACKEND §2). Можно переопределить из настроек.
    void setBaseUrl(const QString &url) { m_baseUrl = url; }
    // AVPN backend-first (2026-07-10): текущий активный edge-хост control plane — для сателлитов
    // вроде TribeSupportChat, которым нужен тот же хост, что у движка (см. apiBaseChanged).
    QString apiBase() const { return m_baseUrl; }

    // AVPN remote-config (T6, server-driven — без ребилда): фичефлаги/URL из /v1/config (ConfigService).
    // featureEnabled/configUrl читают ПОСЛЕДНИЙ применённый конфиг (LKG на старте, свежий после fetch).
    Q_INVOKABLE bool    featureEnabled(const QString &key, bool def = false) const;
    Q_INVOKABLE QString configUrl(const QString &key, const QString &def) const;
    int     updateState() const { return m_updateState; }
    QString storeUrl() const;
#if defined(Q_OS_ANDROID) || AVPN_WIN_SELF_UPDATE
    // AVPN (2026-11-16): the site APK (oss flavor) updates itself; Play builds go to the store.
    // AVPN (release 148): Windows - only with a fresh signed offer (WinUpdatePolicy.h appEligible).
    bool canSelfUpdate() const;
#else
    bool canSelfUpdate() const { return avpn::SelfUpdate::isSupported(); }
#endif
#if AVPN_WIN_SELF_UPDATE
    bool silentUpdateAvailable() const;
#else
    bool silentUpdateAvailable() const { return canSelfUpdate(); }
#endif
    bool autoUpdate() const;
    Q_INVOKABLE void setAutoUpdate(bool on);
#if defined(Q_OS_ANDROID) || AVPN_WIN_SELF_UPDATE
    bool selfUpdateBusy() const;
#else
    bool selfUpdateBusy() const { return m_selfUpdate && m_selfUpdate->running(); }
#endif
    bool selfUpdateBackground() const { return m_selfUpdateBackground; }
    QString selfUpdateStage() const { return m_selfUpdateStage; }
    int selfUpdatePercent() const { return m_selfUpdatePercent; }
    QString selfUpdateTarget() const { return m_selfUpdateTarget; }
    bool currentVersionBlocked() const { return m_updateState == 3; }
    bool newerAvailable() const;
    bool canRollback() const;
    QString previousVersion() const;
    QString rollbackNotice() const { return m_rollbackNotice; }
    Q_INVOKABLE void dismissRollbackNotice();
    // Откат на сохранённую предыдущую версию (текущая отозвана сервером). Приложение выйдет само.
    Q_INVOKABLE void rollbackToPrevious();
    // Маркетинговая версия приложения (первые три компонента APP_VERSION, без номера сборки).
    QString appVersion() const;
    QString appBuild() const;
    // Версия, которую предлагает control plane для ЭТОЙ платформы (recommended_version, при его
    // отсутствии — min_app_version). Пусто = сервер ничего не предлагает.
    QString availableVersion() const;
    // Запускает установку обновления (idempotent: повторный вызов во время установки — no-op).
    Q_INVOKABLE void startSelfUpdate();
    // Ask the server for the versions now (the config request of the periodic refresh) and say the result through
    // updateCheckFinished. A second call while one runs does nothing.
    Q_INVOKABLE void checkForUpdates();
    bool updateChecking() const { return m_updateCheckTimer.isActive(); }

    // AVPN backend-first (T10): интервал авто-self-heal чипов сервисов — см. Q_PROPERTY выше.
    int probeServicesIntervalMs() const
    { return int(avpn::TuningStore::numberOr(QStringLiteral("probe_services_interval_ms"), 180000)); }

    // AVPN backend-first (Task 9): реф-вкладка/кабинет-URL/поллинг — см. Q_PROPERTY выше.
    bool referralEnabled() const { return avpn::TuningStore::flag(QStringLiteral("referral")); }
    // AVPN (diag, Task 5 bff-3): kill-switch отправки диагностики — см. Q_PROPERTY выше.
    bool supportDiagEnabled() const { return avpn::TuningStore::flag(QStringLiteral("support_diag")); }
    // AVPN backend-first-3 (Task 6): kill-switch переноса подписки — см. Q_PROPERTY выше.
    bool transferEnabled() const { return avpn::TuningStore::flag(QStringLiteral("transfer")); }
    QString cabinetUrl() const
    {
        return avpn::TuningStore::stringOr(QStringLiteral("cabinet"),
                                            QStringLiteral("https://tribevpn.com/account"));
    }
    // AVPN backend-first-3 (Task 7): incident-баннер + hot-тексты CTA — см. Q_PROPERTY выше.
    // Дефолты пустые НАМЕРЕННО: пусто = «инцидента нет», баннер скрыт / CTA на qsTr-фолбэке.
    QString incidentText() const
    {
        return avpn::TuningStore::localizedOr(QStringLiteral("incident_text"), appLang(),
                                              QString());
    }
    QString incidentUrl() const
    {
        return avpn::TuningStore::stringOr(QStringLiteral("incident_url"), QString());
    }
    QVariantMap hotTexts() const;   // .cpp: localizedOr по 4 CTA-ключам, пустые не кладём
    int transferPollMs() const
    {
        return qBound(1000, int(avpn::TuningStore::numberOr(QStringLiteral("transfer_poll_ms"), 4000)),
                      600000);
    }
    int referralRetryMs() const
    {
        return qBound(1000, int(avpn::TuningStore::numberOr(QStringLiteral("referral_retry_ms"), 6000)),
                      600000);
    }
    // AVPN backend-first-3 (Task 8): fg-refresh троттл — см. Q_PROPERTY выше.
    int fgRefreshThrottleMs() const
    {
        return qBound(1000, int(avpn::TuningStore::numberOr(QStringLiteral("fg_refresh_throttle_ms"), 30000)),
                      600000);
    }
    // AVPN backend-first-3 (Task 9): бренд-плитки онбординга — см. Q_PROPERTY выше.
    QStringList onboardingBrandTiles() const
    { return avpn::TuningStore::listOr(QStringLiteral("onboarding_brand_tiles"), {}); }

    // --- QML API (для PageHomeTribe / PageDiagnostics) ---
    Q_INVOKABLE QVariantMap debugSnapshot() const;  // форма = DebugSnapshot.h / PageDiagnostics

    // AVPN (diag-report, Task 4 bff-3): полный диагностический text/plain отчёт для чата поддержки —
    // JSON-снапшот (версия/платформа/состояние/подписка/пул с RTT/switchLog/байпас) + хвост лога
    // приложения (<= 256 КБ). Секретов нет by construction (инвариант DebugSnapshot); итог <= 2 МБ - 4 КБ.
    Q_INVOKABLE QString buildDiagReport() const;

    // AVPN (панель администратора): запустить/прервать in-app бенч. label — метка методики
    // (baseline / tribe-bypass-on / tribe-bypass-off / amnezia). Один прогон ~1.5–2 мин, ~40 МБ трафика.
    Q_INVOKABLE void startBench(const QString &label);
    Q_INVOKABLE void cancelBench();
    bool benchRunning() const { return m_benchRunning; }
    QString benchStage() const { return m_benchStage; }

    // AVPN (панель администратора): авто-свип нод (~40-60 с и ~10 МБ на ноду). Фазовая машина поверх
    // ПУБЛИЧНЫХ переходов движка (switchToNode→start→stop — те же, что жмёт юзер из шторки;
    // CONNECT-INVARIANTS не трогаем: никаких back-to-back up, ожидание реальных состояний по changed()
    // + сторожа на фазу). После свипа восстанавливается исходное состояние (pin/авто + подключение).
    Q_INVOKABLE void startNodeSweep();
    Q_INVOKABLE void cancelNodeSweep();
    bool sweepRunning() const { return m_sweepPhase != SweepPhase::Idle; }
    QString sweepProgress() const { return m_sweepProgress; }

    // AVPN (панель администратора, авто-A/B байпаса): 2 full-бенча + 2 реконнекта (~90 МБ, ~5 мин).
    // Только при подключённом Tribe; фазовая машина поверх ПУБЛИЧНЫХ переходов (как свип нод).
    Q_INVOKABLE void startBypassAb();
    Q_INVOKABLE void cancelBypassAb();
    bool abRunning() const { return m_abPhase != AbPhase::Idle; }
    QString abProgress() const { return m_abProgress; }

    // AVPN (bench v5, connect{}): «Тест коннекта» — N циклов stop→start→verify (см. Q_PROPERTY выше).
    Q_INVOKABLE void startConnectCycle();
    Q_INVOKABLE void cancelConnectCycle();
    bool ccRunning() const { return m_ccPhase != CcPhase::Idle; }
    QString ccProgress() const { return m_ccProgress; }

    // AVPN (bench v5.3): отправка отчёта на control plane — POST /v1/bench/report (Bearer, JSON
    // как есть; отчёты без PII by construction). Копятся в БД по устройствам — анализ с прода.
    // Итог — сигнал reportUploadDone(ok, message); 404/405 = «бэк ещё не принимает» (endpoint в
    // handoff BENCH-REPORT-BACKEND-HANDOFF.md). v5.4: зовётся АВТОМАТОМ по завершении мастера
    // (quiet=true: «сервер не принимает» не ноет тостом каждый прогон — только успех/сеть).
    Q_INVOKABLE void uploadReport(const QString &json, bool quiet = false,
                                  const QString &outboxFile = QString());

    // AVPN (bench v5.2): мастер «Полный тест». fullTestContinue — подтверждение ручного шага
    // (гейт: наш туннель disconnected), fullTestSkip — пропустить baseline-шаг.
    Q_INVOKABLE void startFullTest();
    Q_INVOKABLE void cancelFullTest();
    Q_INVOKABLE void fullTestContinue();
    Q_INVOKABLE void fullTestSkip();
    bool ftRunning() const { return m_ftPhase != FtPhase::Idle; }
    QString ftStage() const;
    QString ftProgress() const { return m_ftProgress; }
    int ftPercent() const { return m_ftPercent; }
    QString lastFullTestJson() const;
    QString uploadStatus() const { return m_lastUploadStatus; }

    // AVPN (Доктор v1, 2026-07-17): пользовательская диагностика «У меня не работает» —
    // фазовая машина поверх готовых блоков (RTT-кеш/пробы, reach-кворум, WhitelistDetector,
    // lite-бенч). Спека: specs/2026-07-17-doctor-v1-design.md. Kill-switch features.diag_v2.
    // Отчёт: doctorReportJson() → uploadReport (quiet) сам; текст в тред поддержки шлёт QML
    // (TribeSupport.sendDiagReport(doctorDiagText()) — чат принадлежит своему слою).
    // full=true — «Полная диагностика» (волна UX 07-22): обзор ВСЕХ живых нод пула (кроме RU и
    // manual_only) вместо «до 3 при проблеме»; kill-switch features.doctor_full.
    Q_INVOKABLE void startDoctor(bool full = false);
    Q_INVOKABLE void cancelDoctor();
    Q_INVOKABLE QString doctorReportJson() const;  // итоговый JSON type:"doctor" (после finish)
    Q_INVOKABLE QString doctorHumanReport() const; // читаемое резюме для менеджера (текст в тред)
    Q_INVOKABLE QString doctorDiagText() const;    // buildDiagReport() + секция DOCTOR (файл-вложение)
    // AVPN (Доктор): ручной оператор — единственный путь на iOS 16+ (Apple закрыл CTCarrier).
    // Пусто = сбросить (вернуться к авто MCC-MNC). Читается в benchExtra (QSettings AvpnDiag/carrier).
    Q_INVOKABLE void setDiagCarrier(const QString &code);
    Q_INVOKABLE QString diagCarrier() const;        // текущий (ручной приоритетнее авто)
    Q_INVOKABLE QString diagCarrierAuto() const;     // авто MCC-MNC ("" если недоступно)
    // AVPN (волна UX Доктора 07-22): интро-шаги. Авто-тип сети ("wifi"/"cellular"/"ethernet"/"" =
    // неизвестно) — по нему интро решает, спрашивать ли «какой у вас интернет». Ручной выбор НЕ
    // персистится (сеть меняется между запусками) — benchExtra берёт его последним фолбэком.
    // Only upstreamNetworkKeyNow still reads it: under the tunnel its CoreTelephony fallback says "cellular" on
    // Wi-Fi. Every other reader uses networkKind().
    Q_INVOKABLE QString doctorNetType() const;
    // The one answer to "what network is the device on" ("wifi" | "cellular" | "ethernet" | "" = unknown): the
    // physical kind under any VPN, the order the Scanner uses (scanNetworkKindPick: the path monitor, the
    // interface list, then platformNetworkKind). The journal, the reports and the Doctor read it.
    Q_INVOKABLE QString networkKind() const;
    QString platformNetKind() const; // the last input of networkKind (DebugSnapshot.h::platformNetworkKind)
    Q_INVOKABLE void setDiagNetType(const QString &t);
    // Операторы РФ для плашки интро (server-driven lists.doctor_operators "MCC-MNC|Имя").
    Q_INVOKABLE QVariantList diagOperators() const;
    bool doctorRunning() const { return m_docPhase != DoctorPhase::Idle; }
    QString doctorStage() const;                   // connect|servers|services|speed|send
    int doctorPercent() const { return m_docPercent; }
    QVariantList doctorStages() const;             // [{id,status,note,country_code}] для попапа
    QVariantMap doctorAltProgress() const;         // see Q_PROPERTY doctorAltProgress
    // AVPN (02.12.2026): the popup's line in the person's language; m_docSummary (Russian) goes to the report and journal
    QString doctorSummary() const { return m_docSummary.isEmpty() ? QString() : doctor::humanSummary(m_docStages, /*shown=*/true); }
    bool doctorHasProblem() const { return m_docHasProblem; } // есть Bad/Warn → слать в поддержку

    // AVPN (панель администратора): история последних замеров по меткам (QSettings AvpnBench/*) —
    // A/B-сравнение работает между запусками (baseline утром, amnezia вечером). Пусто = не мерили.
    Q_INVOKABLE QString benchLastJson(const QString &label) const;
    Q_INVOKABLE void clearBenchHistory();
    // AVPN (авто-A/B): сводный отчёт всех собранных меток (baseline/on/off/amnezia) одним JSON
    // (type:"full-report": замеры + парные сравнения). "" пока собрано <2 меток.
    Q_INVOKABLE QString buildFullReport() const;
    Q_INVOKABLE QVariantMap benchHistoryInfo() const; // метка → ts последнего замера (карточка «N/4»)
    // Сохранить JSON-отчёт бенча файлом: desktop — путь из SystemController.getFileName (QML-диалог),
    // iOS — временный файл + нативный share sheet ФАЙЛОМ, Android — SAF (создание документа).
    Q_INVOKABLE bool saveReportFile(const QString &fileName, const QString &json) const;
    Q_INVOKABLE void bootstrap();                    // AVPN: тихая прогрузка подписки при старте (Task 11; без connect)
    Q_INVOKABLE void kickBootstrap();                // AVPN: поджать ретрай bootstrap (сеть появилась/foreground). No-op когда подписка загружена; туннель НЕ трогает
    Q_INVOKABLE void start();                        // «одна кнопка»: enroll→subscription→connect (async)
    Q_INVOKABLE void stop();
#ifdef Q_OS_WIN
    void savedProfileRequested(const QString &serverId);
    // This start is the first of a newer version and the person's last state was "VPN on" (RestoreAfterUpdate.h).
    bool updateRestoreExpected() const { return m_updateRestoreExpected; }
    bool startupIntentUnchanged() const { return m_intentSerial == 0; }
#endif
    // Orb tap: decideOrbTap (start / stop / ignored, journaled as orb_tap); programmatic
    // start()/stop() calls (Doctor, rotation) do not go through the policy.
    Q_INVOKABLE QString orbTap();
    // AVPN (review F3 of 558d79086; SystemAwake.h): the one engine entry for "a person is here" - a proof that the
    // system is fully awake. The window's input calls it (a press or key from the window system only); a test command
    // channel that speaks for a person calls it before its start()/stop() - never a faked input event. Without it a
    // programmatic start() while the system sleeps waits for the awake edge; stop() is never held. macOS desktop app;
    // a no-op elsewhere.
    void notePersonPresent();
    Q_INVOKABLE void reprobe();                      // повторный выбор ноды (re-pick)
    Q_INVOKABLE void manualSwitch();                 // принудительный свитч (как DEAD)
    Q_INVOKABLE void resetLkg();                     // очистить кэш токена/подписки (re-enroll при start)

    // AVPN (live-node picker): ручной выбор сервера из шторки + кнопка «Обновить подключение».
    //  switchToNode(nodeId) — «Закрепить» выбранную ноду (переключиться/подключиться к ней).
    //  rotateNext()         — round-robin на следующую живую ноду (кнопка «Обновить подключение»).
    //  refreshPool()        — пере-зачитать подписку/health и обновить nodePool (NOTIFY changed).
    Q_INVOKABLE void switchToNode(const QString &nodeId);
    // AVPN (server picker 2026-07-10): пин + мгновенный реконнект при онлайне (страница выбора).
    // Kill-switch features.picker_instant_reconnect=false → старая семантика switchToNode.
    Q_INVOKABLE void pinAndReconnect(const QString &nodeId);
    Q_INVOKABLE void selectAuto();   // AVPN: «Авто (быстрейший)» — авто-режим без реконнекта (снять pin)
    Q_INVOKABLE void rotateNext();
    Q_INVOKABLE void refreshPool();

    // AVPN: ЛОКАЛЬНЫЙ device_id (installation-UUID из secure-store) — тот же, что уходит на backend
    // при enroll. Доступен ВСЕГДА, без сети/подписки → раздел «Устройства» показывает ID всегда.
    Q_INVOKABLE QString localDeviceId() const;

    // AVPN (Task C): вход/восстановление по коду доступа (POST /v1/code/redeem). Синхронно.
    // 200 → РОТАЦИЯ токена (Enrollment::saveToken) → re-fetch подписки → emit changed().
    // 401 → emit error («неверный код»). 409 → emit seatLimitReached(devices[]) (UI-выбор кого отключить).
    // evictDeviceId — backend-id из devices[] для 1-seat «перенести сюда» (пусто = обычный redeem).
    Q_INVOKABLE void redeemCode(const QString &code, const QString &evictDeviceId = QString());

    // AVPN (grant-ключи): активировать промо/подарочный/компенсационный ключ TRIBE-XXXX-XXXX-XXXX
    // (POST /v1/key/redeem, Bearer; токен НЕ ротируется — начисление на текущий аккаунт). Синхронно.
    // Возвращает {granted_days, granted_gib, plan, new_expiry}; пустая мапа + emit error при провале.
    // Диспатч формата ввода (transfer-ссылка / TRIBE-… / access-code) делает QML (PageAccountTribe).
    Q_INVOKABLE QVariantMap redeemGrantKey(const QString &key);

    // AVPN (Task 13): принять перенос «как SIM» на ЭТО устройство (POST /v1/transfer/redeem). Зовётся
    // мостом диплинка (AvpnDeepLinkBridge) при tribe://transfer?t=… . 200 → РОТАЦИЯ токена внутри
    // Enrollment::redeemTransfer (saveToken) → re-fetch подписки → emit transferRedeemed()+changed().
    // 401 → error («ссылка переноса недействительна»). 409 → error («достигнут лимит устройств»).
    Q_INVOKABLE void redeemTransfer(const QString &transferToken);

    // AVPN (Task 13): выпустить перенос с ЭТОГО устройства (POST /v1/transfer, Bearer authToken).
    // Возвращает { transfer_token, deep_link } для рендера QR/копирования в UI. Пустая мапа при ошибке
    // (+ emit error). Синхронно (QEventLoop).
    Q_INVOKABLE QVariantMap createTransfer();

    // AVPN: системный share sheet для текста/ссылки (рефералка, перенос). iOS = UIActivityViewController
    // (non-blocking), Android = ACTION_SEND chooser, desktop = false → QML-fallback (copy + тост).
    Q_INVOKABLE bool shareText(const QString &text) const;
    // AVPN: share ссылки + QR-картинки одним шитом (перенос). qrPayload = та же ссылка в QR (PNG).
    // false → у платформы нет натив-шита / рендер не удался → QML-fallback (копирование + тост).
    Q_INVOKABLE bool shareTextWithQr(const QString &text, const QString &qrPayload) const;

    // AVPN: QR-картинка для СЫРОЙ строки (ссылка переноса) — data:image/svg;base64,… для Image.source.
    // Кодирует текст как есть (qrcodegen), БЕЗ амнезиевского чанк-конверта — читается системной камерой.
    // Пустая строка при ошибке кодирования.
    Q_INVOKABLE QString makeQrCode(const QString &text) const;

    // AVPN (Task 7): авто-пауза «для покупок». Опускает туннель (m_tunnel.down(), state→Paused) на
    // время покупки в РФ-приложении и АВТО-ВОЗВРАЩАЕТ его через `seconds` секунд бездействия
    // (нет foreground-API → «истёк таймер паузы» = «пользователь не дёргал → возвращаемся»).
    // Будет вызываться iOS App Intent (Task 8). Если тумблер AvpnSettings/autoPauseRu выключен —
    // intent-пауза всё равно отрабатывает (ручной вызов), просто без авто-триггера со стороны системы.
    Q_INVOKABLE void pauseForShopping(int seconds = 90);
    // AVPN: ручной выход из паузы (поднять туннель сразу, не дожидаясь таймера).
    Q_INVOKABLE void resumeFromPause();

    // AVPN (Task: Devices+Account): управление устройствами аккаунта и его статусом. Все три —
    // синхронные (QEventLoop как fetchSubscription), Bearer = authToken() (subscription_token).
    // 401/сеть → пустой результат (+ emit error для kick); UI обновляет список по changed().

    // GET /v1/devices (АСИНХРОННО) → наполняет property `devices` [{device_id, platform, label,
    // last_seen, is_current}] и эмитит devicesChanged(). Нет токена / 401 / сеть / таймаут → пустой
    // список. БЕЗ вложенного QEventLoop: зовётся из QML-таймера, nested loop здесь = re-entrancy краш.
    Q_INVOKABLE void refreshDevices();

    // DELETE /v1/devices/{id} → true при 204 (токен устройства убит, peer снят на всех нодах).
    // false при 401/404/сети (+ emit error). При успехе emit changed() (UI перечитает список).
    Q_INVOKABLE bool kickDevice(const QString &deviceId);

    // GET /v1/account (АСИНХРОННО) → наполняет property `account` {account_id, status, expires_at,
    // traffic_limit, traffic_used} и эмитит accountChanged(). Нет токена / 401 / сеть → пустая мапа.
    // ⚠️ ДВОЕ ЧАСОВ: это ЧАСЫ АККАУНТА (справочно, для саппорта/списков) — в снапшот подписки НЕ пишутся.
    Q_INVOKABLE void refreshAccount();

    // AVPN (оплата, ДВОЕ ЧАСОВ): лёгкий рефетч /v1/subscription — ЧАСЫ УСТРОЙСТВА (их продлевает
    // платёж) для бейджа ГБ/дней и CTA. Данные-only: пул/туннель не трогает (CONNECT-INVARIANTS).
    // Зовётся при возврате в foreground (после оплаты в кабинете) и тиком живого трафика (#35).
    Q_INVOKABLE void refreshSubscription();

    // DEV TOOL (TEMPORARY — remove with backend routers/devtools.py): factory-reset
    // THIS account's trial via POST /v1/dev/reset-trial (Bearer = subscription_token).
    // 2xx → refreshAccount()+bootstrap() so the header (daysLeft/traffic) updates;
    // 404 (server flag off)/401/net → emit error(). Isolated: one method, one QML row.
    Q_INVOKABLE void resetTrialDev();

    // AVPN (#37 рефералы): GET /v1/referral (АСИНХРОННО, Bearer) → property `referral`
    // {code, link, invited, days_earned} + emit referralChanged(). 401/сеть → пустая мапа.
    Q_INVOKABLE void refreshReferral();

    // AVPN (объявления P-ANN): GET /v1/announcements?platform=&lang=&app_version= (АСИНХРОННО,
    // Bearer, armTimeout — без nested loop). Успех → property announcements + LKG-персист
    // (AvpnAnnounce/lkg, мгновенный показ до сети при следующем старте); ошибка/401 → тихо,
    // текущий список НЕ затирается. Вызовы: finishBootstrapSuccess, foreground-хук QML,
    // пуш type=announcement (мост).
    Q_INVOKABLE void refreshAnnouncements();
    // Квитанция объявления: event = "shown" | "read" | "clicked" (+buttonId). Fire-and-forget
    // POST /v1/announcements/{id}/ack. "read" дополнительно персистится ЛОКАЛЬНО (синхронный
    // QSettings — грабля 500мс QML-Settings) и убирает объявление из announcements — попап не
    // мигает повторно офлайн. "shown" дедупится за сессию. Кнопка-действие (не "later"):
    // QML шлёт clicked, затем read.
    Q_INVOKABLE void ackAnnouncement(int id, const QString &event, const QString &buttonId = QString());
    Q_INVOKABLE bool announcementRead(int id) const; // локальный дубль серверного read_at
    // AVPN (announce-quiet): онбординг завершён («Приступим») — движок пишет отметку времени
    // (AvpnAnnounce/onboardDoneAt, синхронный QSettings — грабля 500мс QML-Settings) для
    // «тихого окна» попапов. Идемпотентно: повторный вызов НЕ сдвигает отметку.
    Q_INVOKABLE void markOnboardingDone();
    // AVPN (announce-quiet): true = popup-объявления сейчас молчат (N минут после онбординга,
    // numbers.announce_onboarding_quiet_min, кап 7 суток; kill-switch
    // features.announce_onboarding_quiet — false выключает окно целиком). Глушится ТОЛЬКО
    // автопоказ попапа в PageStart.maybeShowAnnouncement — бейдж/лента/пуши живут.
    Q_INVOKABLE bool announcementsQuietNow() const;

    // AVPN (оплата): «Управлять подпиской» — минт одноразовой ссылки авто-логина в web-кабинет
    // (POST /v1/cabinet/web-link, Bearer = authToken()). АСИНХРОННО (armTimeout, без nested loop).
    // Ответ ВСЕГДА приходит сигналом cabinetLinkReady(url): успех → url бэка (?wl=…, single-use,
    // TTL ~90с) + device_uuid; любая ошибка (нет токена/401/429/сеть/таймаут) → fallback
    // https://tribevpn.com/account + device_uuid (юзер войдёт сам). Минтим строго в момент тапа,
    // НЕ кэшируем. В приложении НЕТ цен/оплаты (Apple §3.1.1) — только открытие внешнего браузера.
    // intent (реш. 2026-07-03): "renew" — золотая CTA «Обновить ключ» на главной → кабинет сразу
    // выдвигает шит тарифов; пусто — «Управлять подпиской» в Настройках → чистый ЛК (шит тарифов
    // только по кнопке «Продлить» ВНУТРИ кабинета). Параметр уходит в URL как &intent=…, читает web.
    Q_INVOKABLE void requestCabinetLink(const QString &intent = QString());

    // AVPN two tiers: see Q_PROPERTY tierAccess / ruDirectAllowed / promisedDayBusy above.
    QVariantMap tierAccess() const;
    bool ruDirectAllowed() const;
    bool promisedDayBusy() const { return m_promisedDayBusy; }
    bool tiersUi() const; // /v1/config features.tiers_ui (default false)
    // A node of our own Premium servers (subscription nodes[].tier, TierAccess.h): the [Premium] badge of the Scanner rows
    // (the server list and the card read nodePool / currentNode .premium). False on an older server.
    Q_INVOKABLE bool nodePremium(const QString &nodeId) const;
    // «Обещанный платёж — ещё 1 день» (plan section 3): POST /v1/subscription/promised-day { operation_id } - one id per
    // press, reused by retries for 10 minutes (TierAccess.h). Async; the answer comes as promisedDayFinished(outcome):
    // "ok" | the server's 409/403 code | "network". On "ok" the subscription is fetched again.
    Q_INVOKABLE void requestPromisedDay();

    // AVPN (Task 9 — APNs): зарегистрировать push device token на бэке (POST /v1/devices/push-token,
    // Bearer = authToken()). body {token, platform:"ios", environment, app_version}. АСИНХРОННО (как
    // refreshAccount, без nested loop). environment: "sandbox"|"production" (TestFlight/Debug vs App
    // Store). Нет токена подписки / сеть → тихий no-op (повторится при ротации токена/реконнекте).
    // Обычно зовётся не из QML, а из движка по сигналу AvpnPushBridge::deviceTokenReady.
    Q_INVOKABLE void registerPushToken(const QString &token, const QString &environment);

    // AVPN (Task 9 — APNs): флаш отложенного push-токена ПОСЛЕ появления subscription_token.
    // Сценарий гэпа: APNs отдал device token ДО первичного авто-enroll (authToken пуст →
    // registerPushToken запомнил m_pushToken, но НЕ отправил). После успешного bootstrap/enroll
    // (Connected) subscription_token уже есть → дёргаем registerPushToken повторно; дедуп по
    // fingerprint (token|env|auth) пропустит лишний POST, если он уже ушёл (redeem-пути). No-op,
    // если push-токен пуст (desktop / разрешение не выдано).
    void flushPendingPushToken();

    // AVPN (Task 9 — APNs): отметить уведомления прочитанными на сервере (POST /v1/notifications/read,
    // Bearer). Обнуляет серверный счётчик непрочитанных → следующий пуш придёт с низким aps.badge.
    // Связан с AvpnPushBridge::readRequested (QML зовёт AvpnPush.markAllRead()). АСИНХРОННО.
    Q_INVOKABLE void markNotificationsRead();
    // AVPN (read per-элемент): POST /v1/notifications/read {"ids":[id],"read":read} — read-статус
    // одного уведомления в обе стороны. Связан с AvpnPushBridge::readItemRequested. АСИНХРОННО.
    void markNotificationReadById(qlonglong id, bool read);
    // AVPN (свайп «Удалить»): POST /v1/notifications/delete {"ids":[id]}. АСИНХРОННО.
    void deleteNotificationById(qlonglong id);
    // AVPN (центр уведомлений, серверная история): GET /v1/notifications?limit=50 (Bearer) →
    // AvpnPushBridge::setServerItems (замещение локальной ленты). Зовётся QML при открытии центра
    // (баг 2026-07-10: строка type=announcement была в БД, но пуш не дошёл → центр пуст; теперь
    // история доезжает без пуша — сервер = источник правды, контракт NotificationOut: неизвестный
    // тип рендерится generic-строкой, НЕ скрывается). АСИНХРОННО (armTimeout, без nested loop).
    Q_INVOKABLE void refreshNotifications();
    // AVPN: читается тумблером #6 — отражает текущую фазу «на паузе» для UI.
    bool paused() const { return m_paused; }
    // AVPN (реальные палочки): живое качество текущего соединения.
    int liveRttMs() const { return m_liveRtt; }
    int liveBars() const { return m_liveBars; }
    bool liveReachable() const { return m_liveReachable; }
    bool liveDead() const { return m_liveDead; }
    // AVPN (чипы доступности): текущий статус сервисов (кэш последней пробы).
    QVariantList serviceStatus() const { return m_serviceStatus; }
    // Запустить пробу сервисов через туннель (on-connect авто + по тапу из UI). No-op, если не Connected.
    Q_INVOKABLE void probeServices();
    // AVPN (выбор по скорости): прямой ICMP-замер RTT до ВСЕХ живых нод (off-tunnel). Зовётся при
    // открытии шторки выбора сервера. No-op при connected (через туннель замер смазан — держим кэш) и
    // если пул пуст. Каждый ответ → m_nodeRtt[nodeId] + emit changed() (шторка пересортируется/обновит
    // палочки вживую по мере прихода пингов). Неизмеренные/недостижимые → -1 (фолбэк на health в UI).
    Q_INVOKABLE void probeNodeRtt();
    // AVPN backend-first-3 (Task 11): RTT(мс)→палочки 0..5 для QML-списков (PageLocationsTribe) —
    // канон avpn::SignalQuality::barsForRtt (RttBands::fromTuning(), server-tunable rtt_bar*_ms),
    // чтобы список серверов и «живая» проба (m_signal) не расходились в порогах.
    Q_INVOKABLE int barsForRtt(int rttMs) const { return avpn::SignalQuality::barsForRtt(rttMs); }
    // AVPN (Task 7): состояние тумблера #6 (AvpnSettings/autoPauseRu) — для авто-инициатора (iOS
    // App Intent / Shortcuts, Task 8): проверить ПЕРЕД авто-вызовом pauseForShopping. Ручной/intent
    // вызов pauseForShopping работает независимо от этого флага.
    Q_INVOKABLE bool autoPauseEnabled() const;

    // AVPN RU-direct: тумблер «АвтоVPN» (AvpnBypass/masterOn) сменился на главном экране. Если хотим быть
    // онлайн — безопасно передёрнуть туннель через reconcile-машину (needsRestart), чтобы применился новый
    // split-конфиг (applyRuBypassSplit пересеет в guardedStart). Офлайн → применится при следующем Connect.
    Q_INVOKABLE void reapplyBypass();
    // AVPN RU-direct: ЕДИНСТВЕННО правильный вход тумблера из QML — синхронно пишет masterOn в QSettings
    // и передёргивает (reapplyBypass). ❌ НЕ полагаться на запись через QML Settings + голый reapplyBypass():
    // QML-стор флашится с батч-задержкой ~500 мс, туннель гасится быстрее → guardedStart читал СТАРОЕ
    // значение и поднимал туннель без сплита («переподключился, а сплит не активен»).
    Q_INVOKABLE void setBypassMasterOn(bool on);
    // The switch's value (avpn::bypassMasterOn, BypassMaster.h): the stored key, on when absent.
    bool bypassMasterOn() const;
    bool bypassSitesDirect() const; // avpn::bypassRouteBudgetHere() != 0 || ruSitesDirectNow()
    bool ruSitesDirectNow() const;
#if defined(Q_OS_ANDROID)
    // Android userspace split (DirectSplitList.h): the seed's full list as a file; no-op with the server switch off.
    void rebuildDirectSplitList(bool modeOn, bool liAutoOn, const avpn::BypassLists &bl);
    void refreshDirectSplitList(); // the same with the inputs read now (switch changes, config applied)
#endif
    // «Доступ к сайтам РФ», Android layer 1 (RuApps.h): the listed Russian apps excluded from the tunnel while the mode
    // is on, stored as upstream's per-app split; no app excluded while it is off. No-op off Android.
    void applyRuBypassApps(bool masterOn);
    void abRestoreBypassMaster(); // the bench's end: the switch's stored keys as before it

    // AVPN (звонки, 2026-07-03): саб-опция «RU-DNS маскировка» (AvpnBypass/dnsMaskOn, default ВКЛ).
    // OFF ⇒ DNS = бэкендовский 1.1.1.1 через туннель (честный гео для звонков/CDN), маршрутный
    // RU-байпас сохраняется. Тот же синхронный паттерн, что setBypassMasterOn (QML Settings лагает).
    Q_INVOKABLE bool bypassDnsMaskOn() const;
    Q_INVOKABLE void setBypassDnsMaskOn(bool on);

    // AVPN (китайские сервисы, 2026-07-03): тумблер «Li Auto» (AvpnBypass/liAutoOn, default ВКЛ).
    // ВКЛ ⇒ узкие /24 серверов Li Auto (команды авто api-app.lixiang.com + логин id/account.lixiang.com
    // + API-шлюзы) идут МИМО туннеля через residential РФ-IP: из-за границы команды управления авто не
    // проходят, а с прямого РФ-IP работают. Независим от masterOn (RU-байпас) — сплит включается, если
    // включён ЛЮБОЙ из тумблеров. Тот же синхронный паттерн, что setBypassMasterOn (QML Settings лагает).
    Q_INVOKABLE bool bypassLiAutoOn() const;
    Q_INVOKABLE void setBypassLiAutoOn(bool on);

    // AVPN split-DNS форвардер (iOS, эксперимент; дизайн SPLIT-DNS-FORWARDER-DESIGN.md):
    // AvpnBypass/dnsFwd, default ON (реш. 2026-07-06 после замеров FI: DNS 19мс vs 38, TTFB −12%).
    // При ON тумблер «RU-DNS маскировка» игнорируется (но живёт в UI).
    Q_INVOKABLE bool bypassDnsFwdOn() const;
    Q_INVOKABLE void setBypassDnsFwdOn(bool on);

    // AVPN in-app Legal (Privacy/Terms, PageLegalTribe): кэш с диска + тихий fetch
    // tribevpn.com/legal/<doc>.<lang>.md (LegalDocs.h). Ошибки сети молчаливые:
    // страница живёт на кэше/qrc-снапшоте. doc ∈ privacy|terms, lang ∈ ru|en.
    // ---- AVPN Scanner (CONNECT-INVARIANTS §32; plan scanner-client-plan.md §2.12, §3, §4.4) ----
    bool scannerEnabled() const { return m_scanSwitches.scanner; }
    bool scannerReturnHome() const { return m_scanSwitches.returnHome; }
    bool scannerConnectOnOpen() const { return m_scanSwitches.connectOnOpen; }
    bool scannerAwgMini() const { return m_scanSwitches.awgMini; }
    QVariantMap shade() const;
    // Enqueue a shade from anywhere (kind: "info" | "success" | "warning"; textId: the key the shade host
    // translates; args: its placeholders). No-op while the scanner switch is off.
    Q_INVOKABLE void shadeShow(const QString &kind, const QString &textId, const QStringList &args = {});
    Q_INVOKABLE void shadeTapped();
    // AVPN Scanner (item 6, desktop «служба не запущена»): ONLY from the user's tap on that state's button. Runs
    // the EXISTING service step of Connect (guardedStart, macOS desktop): the same confirm dialog, the same bundled
    // installer with the administrator prompt, or the same wait for launchd - never a tunnel start, nothing new
    // privileged. Returns at once; the end: scannerEnsureServiceFinished(ok, detail) - ok = the service runs and
    // is this app's (the page then calls TribeScanner.retry()); !ok detail (journal only): "declined" (the dialog
    // was refused) | "failed:<installer error>" | "busy" (an install already runs) | "vpn_on" (an install /
    // update would restart the service under the live tunnel: only with the VPN off) | "unsupported" (Windows: the
    // installer owns the service; iOS / Android: no service). Serves service_off (install / start) and
    // service_old / service_mismatch (update).
    Q_INVOKABLE void scannerEnsureService();
    // What that tap would do now, for an honest button text: "install" | "update" | "start" | "none" |
    // "unsupported" (DebugSnapshot.h::macServiceActionName). Reads the service files and processes: call it when
    // the state is shown, not in a binding.
    Q_INVOKABLE QString scannerServiceAction() const;
    bool scannerEnsureServiceRunning() const { return m_scanSvcBusy; }
    // Wiring (coreController.cpp, // AVPN): the engine interface of the coordinator, the switch-gated probe
    // host (the platform host is created by `make` only while features.scanner is on; `caps` until then),
    // the support report queue, then the coordinator itself (owned by this engine from here on).
    IScanEngine *scanEngine();
    IScanHost *scanHost();
    // Path engine stage 2: the platform's race probe host (coreController.cpp makes ScanPathProber over the Scanner's
    // pipeline; none = stage-1 behaviour) with the Scanner's one byte ledger (bytes left / charge), and its results.
    // GUI thread. A result carries the race's stamp (race, network generation, probe): one of an older race, an older
    // network or a cancelled probe is dropped by the race itself.
    void attachPathProber(path::IPathProber *prober, std::function<qint64()> bytesLeft, std::function<void(qint64)> charge);
    void pathProbeResult(const path::ProbeStamp &stamp, path::PathOutcome outcome, qint64 bytesSpent);
    void setScanHostFactory(const ScanHostCaps &caps, std::function<IScanHost *()> make);
    void attachSupport(TribeSupportChat *support);
    void attachScanner(TribeScanner *scanner);
    ~AvpnEngineQml() override;

    Q_INVOKABLE QString legalDocCached(const QString &doc, const QString &lang) const;
    Q_INVOKABLE void legalDocFetch(const QString &doc, const QString &lang);

signals:
#ifdef Q_OS_WIN
    void updateRestoreRequested(const QString &serverId);
#endif
    // AVPN (2026-09-02): ход установки обновления — стадия для экрана обновления и причина отказа.
    void selfUpdateProgress(const QString &text);
    void selfUpdateFailed(const QString &reason);
    void selfUpdateInstalled();
    void selfUpdateChanged();
    void updateCheckingChanged();
    void updateCheckFinished(const QString &outcome); // "newer" | "recalled" | "latest" | "offline"
    void canSelfUpdateChanged(); // AVPN (release 148): emitted on Windows only
    void autoUpdateChanged();
    void bypassMasterOnChanged();
    // AVPN two tiers: the tier / access block / locked nodes / promised-day progress changed (Q_PROPERTY tierAccess)
    void tierAccessChanged();
    // AVPN two tiers: the answer of requestPromisedDay ("ok" | code | "network")
    void promisedDayFinished(const QString &outcome);
    // AVPN two tiers (18.12): Premium -> Basic while «Доступ к сайтам РФ» is on - the one-time top shade (PageStart)
    void ruDirectRevoked();
    void rollbackNoticeChanged();
    void changed();
    void error(const QString &message);
    // AVPN upstream nodes (release A): a short non-blocking message (the notification toast, never the error
    // pop-up) - the app left an upstream node and is already connecting the next one.
    void notice(const QString &message);
    // AVPN (macOS): на старте коннекта обнаружен другой активный VPN (чужой full-tunnel/демон) →
    // конфликт маршрутов («крутится, не подключается»). UI показывает уведомление «отключите другой VPN».
    void vpnConflict(const QString &name);
    // AVPN (Task C): redeem вернул 409 (мест нет) — devices[] для UI-выбора кого отключить
    // (DELETE /v1/devices/{id} или повторный redeemCode(code, evictDeviceId)). Каждый элемент —
    // QVariantMap {deviceId, platform, label, lastSeen, isCurrent}.
    void seatLimitReached(const QVariantList &devices);
    // AVPN (Task 13): перенос «как SIM» успешно принят на это устройство (токен уже ротирован,
    // подписка перечитана). UI может показать тост/перейти на Connect.
    void transferRedeemed();
    // AVPN (device_fingerprint): redeem/transfer вернул 403 «device fingerprint mismatch» —
    // rehome-гейт бэка: устройство заштамповано другим якорем железа (защита от угона по утёкшему
    // device_id). UI: «привязано к другому аккаунту — обратитесь в поддержку», БЕЗ ретраев и БЕЗ
    // чистки локального стейта (текущая подписка устройства цела).
    void fingerprintMismatch();
    // AVPN: async-ответ /v1/devices и /v1/account готов (property devices/account обновлены).
    void devicesChanged();
    void accountChanged();
    void journalChanged(); // AVPN (журнал тестирования)
    void whitelistModeChanged();  // AVPN (белые списки): вход/выход РКН-режима whitelist
    void whitelistAckedChanged(); // AVPN (белые списки): «Понятно» нажато/сброшено
    void appLangChanged();   // AVPN (i18n): сменили язык через setAppLang
    void referralChanged();   // AVPN (#37): async-ответ /v1/referral готов (property referral обновлена)
    void announcementsChanged(); // AVPN (P-ANN): property announcements обновлена (fetch/LKG/read)
    // AVPN (оплата): готова ссылка web-кабинета (см. requestCabinetLink). Эмитится ВСЕГДА (успех или
    // fallback) — QML-кнопка не залипнет в loading. Открывать ТОЛЬКО во внешнем браузере
    // (Qt.openUrlExternally), НЕ в webview (Apple §3.1.1).
    void cabinetLinkReady(const QString &url);
    // AVPN in-app Legal: свежий markdown скачан и закэширован (после legalDocFetch)
    void legalDocReady(const QString &doc, const QString &lang, const QString &text);
    // AVPN (реальные палочки): прилетел новый замер качества (liveBars/liveRttMs/liveReachable).
    void liveQualityChanged();
    // 5.1.108: dataFlowing changed (recomputed on changed() and liveQualityChanged()).
    void dataFlowingChanged();
    // AVPN (чипы доступности): обновился статус сервисов (serviceStatus).
    void serviceStatusChanged();
    // AVPN (панель администратора): смена состояния бенча (benchRunning/benchStage).
    void benchChanged();
    // AVPN (панель администратора): бенч завершён. summary — плоская мапа для мини-таблицы в UI
    // (+ vs_baseline/vs_amnezia при наличии истории), json — полный результат (schema:1, компактный).
    void benchFinished(const QVariantMap &summary, const QString &json);
    // AVPN (панель администратора): смена состояния свипа нод (sweepRunning/sweepProgress).
    void sweepChanged();
    // AVPN (панель администратора): свип завершён. rows — [{node_id,label,connect_ms,ttfb_ms,down_mbit,
    // base_rtt_ms,loaded_rtt_ms,verdict,ok}] отсортированные (лучшие сверху), json — полный отчёт.
    void sweepFinished(const QVariantList &rows, const QString &json);
    // AVPN (авто-A/B байпаса): смена состояния (abRunning/abProgress).
    void abChanged();
    // AVPN (авто-A/B байпаса): пара замеров готова. summary — {on:{...}, off:{...}, cost:[тексты],
    // reconnect_ms}; json — полный отчёт (type:"ab-bypass": оба замера + compare).
    void abFinished(const QVariantMap &summary, const QString &json);
    // AVPN (bench v5, connect{}): смена состояния теста коннекта (ccRunning/ccProgress).
    void ccChanged();
    // AVPN (bench v5.2, мастер): смена состояния/этапа мастера.
    void ftChanged();
    // AVPN (bench v5.2, мастер): полный тест завершён — единый мега-отчёт (все секции + methodology
    // + summary). UI сразу предлагает сохранить файлом.
    void ftFinished(const QString &json);
    // AVPN (Доктор v1): прогресс/стадии попапа + финал (отчёт готов, можно слать в чат).
    void doctorChanged();
    void doctorFinished();
    // AVPN (bench v5.3): итог отправки отчёта на сервер (message — готовый текст для тоста).
    void reportUploadDone(bool ok, const QString &message);
    // AVPN (bench v5, connect{}): циклы завершены. summary — {cycles, ok_cycles, median_connect_ms,
    // median_teardown_ms, median_first_byte_ms}; json — полный отчёт (type:"connect-cycle").
    void ccFinished(const QVariantMap &summary, const QString &json);
    // AVPN backend-first (2026-07-10): control plane переключился на живой edge (edge-walk) —
    // сателлиты (TribeSupportChat) следуют за новым хостом вместо застревания на мёртвом.
    void apiBaseChanged(const QString &base);
    // AVPN (sub-grace): движок инициировал управляемое отключение «подписка истекла и грейс
    // прошёл» (см. enforceSubscriptionGrace). Парный флаг — Q_PROPERTY subEnforcedStop.
    void subscriptionEnforcedStop();
    // AVPN Scanner: one of the switches above changed (after a /v1/config apply).
    void scannerSwitchesChanged();
    // AVPN Scanner: the shade's visible item changed (re-read `shade`).
    void shadeChanged();
    // AVPN Scanner: a row tap reached «Подключено» and features.scanner_return_home is on - the Scanner page
    // goes home (plan S9: after 1 s, the page's own timer). Off (default): the user stays in the Scanner.
    void scannerReturnHomeRequested();
    // AVPN Scanner (item 6): scannerEnsureServiceRunning changed / the end of scannerEnsureService.
    void scannerEnsureServiceRunningChanged();
    void scannerEnsureServiceFinished(bool ok, const QString &detail);

private slots:
    void onTick();
    // AVPN: правдивый статус — реальное состояние VpnConnection (не маска успеха up()).
    void onConnectionStateChanged(Vpn::ConnectionState state);
    // AVPN: протокол-уровневые ошибки туннеля (ErrorCode) — наружу в error().
    void onVpnProtocolError(amnezia::ErrorCode code);
    // AVPN (Task 7): таймер паузы истёк → бездействие → поднять туннель обратно.
    void onPauseTimeout();
    // AVPN (reconcile-машина): терминальный колбэк туннеля не пришёл за таймаут → разблокировать.
    void onWatchdog();
    // 5.1.109 (R7): (re)arm m_watchdog for interval ms and remember when; freezeRearm=false starts a new
    // operation's budget (the one-time re-arm after a freeze is available again).
    void armWatchdog(int intervalMs, bool freezeRearm = false);
    // 5.1.109 (R7): ask the native layer for a fresh tunnel status (iOS / macOS NE); elsewhere the
    // daemon/service reports state changes itself - no-op.
    void requestFreshTunnelStatus();

private:
    // AVPN (reconcile-машина смены ноды): единый контур «намерение vs факт». ВСЕ подъёмы/опускания
    // туннеля идут ТОЛЬКО из терминального состояния (.connected/.disconnected/.error); смена ноды =
    // stop → дождаться Disconnected → start (никогда не up() поверх незакрытой iOS-NE-сессии). Это
    // убирает «подбираем сервер»→«Network Error» и залипания. См. memory tribe-server-switch-fix.
    void reconcile();      // привести факт (m_lastTunnelState) к намерению (m_wantConnected + pin)
    void settleOperation(const char *why); // review E1 of 18.11: the one release of the operation latches
    void syncControlPlaneEdge(bool tunnelUp); // E10: the provider session's control-plane edge
    QString m_sessionEdge;                    // E10: the session edge in force ("" = the stored edge)
    avpn::ScanNetworkNotifier m_scanNotifier; // the one notice of the network: path engine first, then the Scanner
    QString m_intentServerPin;         // J1: the last chosen server seen in the pool and its identity (a refresh that removes it
    QString m_intentServerIdentity;    //     is not a new choice)
    avpn::IntentEpoch m_intentEpoch;   // G3/H3: moves on a Stop or another choice only; stamps the attempts (DebugSnapshot.h)
    avpn::ExactRowRequest m_exactReq;  // F2: a Scanner row's one request - the exact row, the choice before it (R3), the
                                       // live session before it (S6); armed by pinAndReconnectImpl, ended by noteIntentChange
                                       // (any other action), endExactRowRequest (the owner's result) or the stop's restore
    bool m_exactRestoreReconnectNow = false; // S6: bring that session back after the row failed
    void endExactRowRequest(bool connected);
    void restoreChoiceBeforeRow(const avpn::ExactRowRequest &req);
    void endScanRowRequest(const QString &node, const char *why); // S1: the one end of a Scanner row's request
    void endScanRowRequestNotStarted(); // S1 rule 2: an attempt that never started ends the row's request, no verdict
    void checkStalledTunnelAfterThaw(qint64 stallSec, qint64 requestSentMs); // T1: the first status after a return
    void onAndroidDataStall(qint64 stallSec, qint64 measuredAtMs); // AND-76: the service's verdict -> one check per episode
    qint64 m_verifyWallStartMs = 0;  // R1: wall clock at the start of the data check
    quint64 m_verifyNetGen = 0;      // the network generation at the start of the data check
    qint64 m_verifyRxStart = -1;     // R1: the tunnel's receive counter then (-1 = unknown)
    // Windows (143, PC 30.11): did a request of this data check leave while the system routed this app into our adapter
    // (UplinkMonitor::vpnDefault)? -1 = not judged (other platforms, provider checks, no source), 0 = none yet, 1 = one did.
    int m_verifyAppPath = -1;       // (c) of 18.11: a Scanner network notice waits for our tunnel to settle
    void guardedStart();   // поднять туннель (startFlow→connect→up): op-in-flight + сторож
    // опустить туннель (requestStop+down): op-in-flight + сторож. why — кто гасит (reliability-кольцо,
    // отчёты); keepEngineSwitch — повтор прерванного свитча движка: цель/бюджет лечения/стрик
    // data-plane движка сохраняются (без requestStop).
    void guardedStop(const char *why);
    void beginStartPreparation();
    void finishStartPreparation(const QString &reason);
    void cancelStartPreparation();
    void invalidateNetworkMeasurements();
    void persistPin();
    // Path engine: the user's choice for the attempt owner - Auto (no pin), a preferred server (a server of the list,
    // tapped now or saved earlier: its transports first, then fallback with a notice) or an exact node (a Scanner
    // row: that one path, an honest error if it fails).
    void syncIntent();
    // AVPN (round mac-D3, macOS desktop): the service's lease on the intent (VpnConnection::syncKillSwitchHold).
    void syncKillSwitchHold();
    // AVPN (round mac-D4): the app's exit has begun - set once at the first aboutToQuit handler; from then on nothing new
    // starts (guardedStart, the engine's gate: ServiceEngine::setExiting) and the kill switch lease is only released.
    void beginExit();
    bool m_exiting = false;
    bool m_svcIncompatibleLogged = false; // AVPN (round mac-E2): the paused lease is logged once
    bool m_svcInstallCuredIncompatible = false; // AVPN (round mac-E3): the running install replaces an incompatible service
    QString m_svcInstallRow;                     // ... started by a Scanner row (its exact request crosses the restart)
    void restartForServiceUpdate();              // AVPN (round mac-E3)
    void takeRestartConnectAtLaunch();           // AVPN (round mac-E3)
    QString choiceJournal() const;
    // Pin a server the person tapped. A server the transport mode cannot serve switches the mode to Auto and is
    // selected (coordinator decision 9 of 18.11: the latest explicit action wins; the UI gets a notice).
    bool pinServer(const QString &nodeId, QString &err, bool exactRow = false); // S1: exactRow = a Scanner row
    // The attempt owner's journal lines, its ledger (persisted) and its result for the person. true = something
    // changed for the UI.
    bool syncAttempt();
    void giveUpAttempt(avpn::path::FailReason reason);
    avpn::path::FailReason m_retryFailure = avpn::path::FailReason::NothingProven;
    // The network as the platform sees it with the tunnel down (the facade's one networkKind() source, the
    // physical interface's subnet, the macOS gateway hash, the cellular operator and generation).
    avpn::path::NetworkObservation currentNetworkObservation() const;
    // A native tunnel state; confirmsOwnStop: it ends OUR teardown (android3 runs a, f: a status snapshot after the owner
    // gave its stop up) - not a loss, the attempt's result already decided the request.
    void applyNativeState(Vpn::ConnectionState s, bool confirmsOwnStop, bool windowsTunnelEnded = false);
    // AVPN (фикс-волна 2026-09-22, A7): pinBefore — pin движка ДО применения тела подписки/reseed
    // (перенос явного pin на соседа сохраняется, неявный pin в памяти не персистится).
    void restorePin(const QString &pinBefore);
    void restorePin() { restorePin(m_engine.pinnedNodeId()); }
    // 5.1.109 (S4.1): the stored transport-mode choice and the mode in force. The rule is
    // TransportModeGate.h (owned by the engine, transport_mode_gate_check); the facade only tells it
    // what it is doing (modeActivity - the ONE snapshot), forwards its events (syncTransportMode on
    // every changed(), on a config, on a return to the screen) and applies what comes back
    // (applyModeChange). None of these touches the tunnel.
    avpn::ModeActivity modeActivity() const;
    void syncTransportMode(const QString &why);
    void syncTransportModeIdle() { syncTransportMode(QStringLiteral("idle")); }
    void applyModeChange(const avpn::ServiceEngine::ModeChange &c);
    // The tunnel of an earlier process was looked for and no state will be reported while it is
    // down (the macOS service: the end of the daemon probe). iOS / macOS NE need no call: their
    // first tunnel status is that observation.
    void noteStartupTunnelObserved() { applyModeChange(m_engine.noteStartupObserved(modeActivity())); }
    // 5.1.109 (S4.1): journal line `xray_policy allowed= why= age_min=` at start and on a change.
    void journalXrayPolicy(bool atStart = false);
    void reliabilityEvent(const QString &event);
    // AVPN (разбор 2026-09-23): держать фоновое время iOS, пока намерение ON, а туннель не устоялся
    // (перезапуск «стоп → старт», начатый приложением, иначе замерзал между стопом и стартом).
    void syncRestartGuard();
    // AVPN (build 142): background time while the attempt owner runs (BackgroundTaskHook.h; iOS only,
    // a no-op elsewhere). Level driven: Begin when the attempt runs, End when it settles or is stopped.
    void syncAttemptBgHold();
    // AVPN (iOS data watch, build 141; TunnelWatchPlan.h, TunnelWatchStatus.h). Called only under Q_OS_IOS;
    // with features.ios_tunnel_watch / ios_on_demand_bg_arm false (default) each is a no-op for decisions.
    // plan file for the extension (contract C1); leftNodeId: the node an adopted switch of the extension left (never a spare)
    void writeTunnelWatchPlan(const char *why, const QString &leftNodeId = QString());
    // iOS stage 2 (review 12.12): the session node's last copy the subscription listed in this process - the in-place
    // rule compares spares with it when the node has left the subscription (drained, demoted) while the tunnel runs.
    avpn::SubscriptionNode m_watchSessionNode;
#ifdef Q_OS_IOS
    avpn::WatchEvidence m_watchFailures;
#endif
    void onTunnelWatchSnapshot(const QVariantMap &snapshot); // status reply with `watch` (contract C2)
    void onTunnelEngineDown();                         // status reply with `engine_down` (stage 2)
    qint64 freezeBoundaryMs() const;                   // build 142: the app's last freeze (hide / return)
    bool tunnelWatchFrozen(const char *site);          // resume freeze: hold this decision?
    bool deferWhileTunnelWatchFrozen(const char *site, std::function<void()> resume);
    void tickTunnelWatchFreeze(qint64 sinceLastTickMs); // on the existing 1 s transition tick
    void setupTunnelWatchResume();                     // builds m_watchResume (iOS only)
    // AVPN (журнал тестирования): включить/выключить по видимости/выбору/флагу сервера.
    void syncJournal();
    void adoptNativeIdentity();
    // AVPN (фикс-волна 2026-09-22, A1/A4/A5/K3) — см. AvpnEngineQml.cpp.
    // ourStopPending: a stop of ours was still unconfirmed when this fact came (read before the state cleared the latch)
    bool tryAdoptObservedTunnel(const char *why, bool ourStopPending = false);
    void identifyAdoptedSession();
    // air-D S2: the adopted provider session's stub joins the candidates (its node may not be in the pool after a relaunch).
    void restoreAdoptedUpstreamNode();
    bool unnamedProviderSession() const; // a provider session the engine cannot name: judged as one, never by whoami
    bool awaitNativeStatus();
    void onStopRetryTimer();
    void resolveUnconfirmedStop();
    // Ревью CL-A r2: стоп не подтверждён, а его никто не ведёт (терминал Connected/Error снял op и
    // сторож) — взвести ограниченный повтор или разрешить честно (DebugSnapshot::decideUnconfirmedStop).
    void driveUnconfirmedStop(const char *why);
    // Сторож старта: на время системного диалога «Разрешить VPN» (C4) — потолок натива + обычный бюджет.
    void onLiveSessionTimeout();
    // Волна-4: единая классификация исхода запроса к API (edge-walk + детектор белых списков).
    void noteApiOutcome(QNetworkReply *reply);
    // Decision 2026-11-05: /v1/subscription outcome -> its own per-edge streak (see the .cpp).
    void noteSubscriptionEdgeOutcome(QNetworkReply *reply, const QString &requestBase);
    void onForegroundDebounced();   // волна-4 (P2-4): одна пачка на возврат на экран
    void runConnectEffects();       // волна-4 (P2-3): чипы + пробы сервисов для новой сессии
    void onSelectionBudget(quint64 epoch, bool ceiling);
    void notePreparationPoolSettled(bool poolWillBeProbed);
    void saveLkgSubscriptionGuarded(const QByteArray &body, bool bodyHasNodes);
    // A6: pin из списка — персистентный; «Заменить сервер»/Доктор/свип — только в памяти.
    void switchToNodeImpl(const QString &nodeId, bool persist);
    // forceConnect — держать/поднять туннель даже если он сейчас не поднят (Доктор: туннель лежит,
    // потому что его остановил сам Доктор; пикер передаёт false — «офлайн = только цель»).
    // Plan v3 step 5 (review): who asked for the start - network memory is read/written only for
    // starts the user asked for (see StartOrigin).
    enum class StartOrigin { User, AutoTap, Rotate, Doctor, Automatic };
    // pinBefore: the pin as it was before the caller changed it itself (connectToNode), for the seat-first rollback.
    void pinAndReconnectImpl(const QString &nodeId, bool persist, bool forceConnect = false,
                             StartOrigin origin = StartOrigin::User, const QString *pinBefore = nullptr,
                             const avpn::ExactRowRequest *exact = nullptr); // exact: the Scanner row's request, armed after the intent move
    void selectAutoImpl(bool persist);
    void docRestoreSelection(); // Доктор: вернуть исходный выбор (pin или авто), не гася VPN
    // AVPN awg31-xray-v1 (спека §2.3):
    //  onTunnelUpEffects()     — побочные эффекты реального «Подключено» (пуши, чипы, живой RTT,
    //                            история транспорта); awg — сразу на Vpn::Connected, xray — после verify.
    //  the data check of a leg (startDataPathVerification): whoami through the tunnel for our nodes, the sized probe
    //                            for a provider - one result to the attempt owner (verify*), within its
    //                            data check deadline; async, без nested QEventLoop (§1).
    //  applyReseed()/applyPendingReseed() — reseed пула по pool_revision (refreshSubscription →
    //                            QTimer::singleShot(0), никогда из-под Selector::pick / sync-вызова).
    void onTunnelUpEffects();
    void verifyAttempt(int epoch);
    // failReason: reason for ServiceEngine::verifyFailed (empty = the xray probe's own reason).
    void finishVerify(int epoch, bool ok, const QString &failReason = QString());
    // The path engine puts every transport into Verifying (RunDataCheck) and, for our nodes, the
    // verification step is GET /v1/whoami through the tunnel (same API client as every /v1 call:
    // m_nam, Bearer, armTimeout; whoami uses at most 60 % of xray_verify_timeout_ms, at most 2
    // requests). Verdict (WhoamiVerdict.h): Works -> verifySucceeded + network memory;
    // NoData/BypassVpn -> verifyFailed = next path of the same attempt via step 3 of the §20 ladder
    // (no new timer, no new watchdog); CheckLimited (429/404) -> finishVerifyInconclusive: Connected
    // without the mark and without resetting the give-up streak; Inconclusive (no answer, other
    // statuses) -> the existing generate_204 check with the rest of the budget is the tiebreak
    // (passes -> CheckLimited, fails -> NoData). Upstream nodes: startUpstreamVerification.
    void startDataPathVerification();
    // Upstream nodes (decision D): one sized GET /v1/probe on the lease's tunnel_api_base through the
    // tunnel, digest computed locally (tribe-probe-v1), verdict UpstreamVerdict.h::judgeUpstreamCheck;
    // whoami is never applied to an upstream session. Same verify epoch and budget as every check.
    void startUpstreamVerification();
    void upstreamVerifyAttempt(int epoch);
    void finishUpstreamVerify(int epoch, const avpn::UpstreamVerdictResult &v, const QString &facts);
    // The lease owner asked to leave the running upstream node (deferred from the adapter's signal).
    void onUpstreamLeave(const QString &code, const QString &detail = QString());
    // Seat first (D4 of 16.11): the answer of the seat taken before switching to a provider node
    // (DebugSnapshot.h::decideSeatFirstReply), deferred from the adapter's signal; cancelSeatFirst gives a pending
    // one back (a new pick, a stop with the intent off).
    void onUpstreamPrepared(const QString &nodeId, quint64 prepareId, bool ok, const QString &code);
    void cancelSeatFirst();
    // Release A: the notice (signal notice) for leaving an upstream node by its code; no text = nothing.
    void noticeUpstreamLeft(const QString &code);
    // Point 15 (macOS desktop): on aboutToQuit, a real quit ends an upstream session (no-op elsewhere).
    void endUpstreamSessionOnQuit();
    // A newer upstream_revision was seen (lease answer, renewal, status, standby pack): one refresh.
    void noteUpstreamRevision(qint64 revision);
    // Standby pack (contract §2): fetched while the API is reachable - at start, on foreground, when the
    // revision moves, and every numbers.upstream_standby_refresh_s from the existing tick.
    void maybeRefreshStandby(const char *why, bool force = false);
    void loadStandbyPackFromDisk();
    // Pack entries without a stub in the subscription in force become pack-sourced candidates
    // (UpstreamEngine.h::standbyPackCandidates) - at pack load/fetch and before every start.
    void syncStandbyCandidates();
    QString upstreamNetworkKeyNow() const;
    void startWhoamiVerification();
    void whoamiAttempt(int epoch);
    // T1, one rule for both data checks (own whoami, the provider probe): the sink of their first-byte watch
    // (NetAwait.h::watchFirstByte) - starving / receiving again go to ServiceEngine::noteCheckStarved while this
    // check (epoch) still runs.
    std::function<void(bool)> checkStarvedSink(int epoch);
    // tiebreakDone: the verdict came from the generate_204 tiebreak and is final.
    void finishWhoami(int epoch, avpn::WhoamiVerdict v, const QString &facts, bool tiebreakDone = false);
    void finishVerifyInconclusive(int epoch);
    void refreshDataFlowing(); // 5.1.108: recompute m_dataFlowing, emit dataFlowingChanged on change
    void applyReseed(const avpn::Subscription &sub, quint64 sequence, const QString &token);
    void applyPendingReseed();
#if defined(Q_OS_MACOS) && !defined(MACOS_NE)
    // AVPN (beachball-фикс): финиш фоновой установки root-демона (главный поток, queued из worker).
    // ok → reconcile() продолжает старт (намерение живо); fail → error + счёт попытки.
    // ranInstaller (release 148): the worker ran the bundled installer (else it only waited for launchd) - the step
    // after it is DebugSnapshot.h macServiceAfterWorker (a wait that found nothing offers the repair).
    // waits = the waits for launchd this service step has had, with the one that ends here (DebugSnapshot.h macServicePlan:
    // two at most). It lives only in the worker's callback: every step begins at 0, whatever way the last one ended.
    void finishSvcInstall(bool ok, const QString &err, bool ranInstaller, int waits);
    // The privileged part of the service step in a background QThread (shared by Connect and the Scanner).
    // One at a time: m_svcInstallInFlight = the service step is taken (a dialog or a worker), m_svcInstalling = a worker runs.
    void startSvcWorker(bool needInstall, std::function<void(bool, const QString &)> done);
    // The one look after every service dialog (it pumps events): the facts as they are now into the one rule
    // (DebugSnapshot.h macServiceStepAfterAnswer); a declined update is recorded here and nowhere else.
    // waits: as in finishSvcInstall.
    enum class ServiceAsker { Connect, Scanner };
    avpn::MacServiceVerdict judgeServiceAnswer(ServiceAsker who, const avpn::MacServicePlan &asked, bool accepted, int waits);
    // May anything be started or installed now: not asleep, paused or leaving, and no tunnel in the way (DebugSnapshot.h
    // macServiceTunnelDown)? Not about the intent: the Scanner's install is valid with the intent off.
    bool serviceAnswerStands() const;
    bool serviceTunnelDown() const;
    // The answer met other facts: the step is given back and reconcile() decides from the top of the event loop.
    void reconcileAfterServiceAnswer(bool accepted);
    void finishScannerSvc(bool ok, const QString &err, bool ranInstaller, int waits);
    // The end of a Scanner's step without an installer run: it waits again for a service that is starting, or gives the
    // step back and tells the button why.
    void scannerServiceNotInstalled(bool accepted, const avpn::MacServicePlan &now, const QString &err, int waits);
    // Release 148: the service is installed but does not run after the wait - the repair dialog (one confirmation, then
    // the bundled installer with one administrator password); false = declined (errOut: the honest line).
    bool offerServiceRepair(QString *errOut);
    // Release 149: may this tap still see the repair offer? true notes it (once per tap, DebugSnapshot.h
    // MacServiceRepairLatch); false is journalled - the caller ends with its honest line instead of a second dialog.
    bool takeServiceRepairOffer(const char *origin);
    // Release 148: the service's not-running reason (MacServiceInstaller.h macServiceDiag) as one log line and journal
    // event - the crash report's log tail and diag.log carry it.
    void logServiceDiag(const char *why);
    // 5.1.108: Xray is supported only when the installed service carries tun2socks
    // (MacServiceInstaller::macXrayRuntimePresent -> NodeRotation.h::xrayPlatformRuntimeReady).
    // Called at construction and on every start after the service check/install.
    // 5.1.109 (S4.1): losing tun2socks takes effect at once; gaining it while "Xray" is the choice -
    // only while nothing is running (TransportModeGate::nextRuntimeGate - the same "nothing is
    // running" as the mode admission); with another choice - at once. true = the gate changed.
    bool refreshXrayRuntimeGate(const QString &why);

#endif
#if defined(AMNEZIA_DESKTOP) && !defined(MACOS_NE)
    // Волна-3 (2026-09-28): wake-перехват общий для всего десктопа (macOS/Windows/Linux).
    // AVPN (macOS wake-реконнект, спека 2026-07-17-macos-wake-reconnect-design.md): «закрыл крышку —
    // утром VPN off». Wake — НАША операция, а не внешний обрыв: демон туннель через ночь держит,
    // рвал его ванильный reconnectToVpn (stop+start в неготовую сеть) + наш 20с-сторож + §13.
    // Перехват: на каждом Connected срезаем ванильные подписки rep→VpnConnection (hook) и слушаем
    // wakeup/networkChanged сами; сначала проверка живости (HEAD generate_204 через туннель),
    // рестарт — только если туннель реально мёртв, и ТОЛЬКО через reconcile (m_needsRestart:
    // m_op взведён → §13-гард weAreOperating держит намерение). Ретраи — по reachabilityChanged,
    // кап wakeRestartMaxTriesTuned. Kill-switch features.wake_restart (false = ваниль).
    void hookDaemonWakeSignals();     // подписка + срез ванильного пути (зов: onConnectionStateChanged/Connected)
    void onDaemonWakeup();            // сигнал wakeup реплики демона (queued)
    void onDaemonNetworkChanged();    // сигнал networkChanged реплики (та же обработка)
    // asleepS: the measured sleep of the awake edge (macOS); -1 = every other entry (SystemAwake.h wakeProbePlan)
    void daemonWakeEvent(const char *why, qint64 asleepS);
    void wakeLivenessProbe(int epoch); // async HEAD через туннель; мёртв → wakeTunnelDead; epoch: the chain's
    bool holdWakeProbeForUplink();    // no uplink and the plan needs it: the chain waits (true)
    void wakeProbeUplinkBack();       // the uplink returned: the chain that waits for it sends its probe
    void endWakeProbeChain();         // the tunnel went down: the chain in flight ends at whatever step it is
    void wakeTunnelDead();            // the verdict "dead": who acts on it (SystemAwake.h wakeDeadAction)
    void wakeKick();                  // ретрай подъёма по появлению сети (кап tries)
    bool wakeProbeEngineLive() const; // the engine's input of SystemAwake.h wakeProbeDecision (per platform)
#endif
    // AVPN (owner's Mac 24.11.2026, cause F; SystemAwake.h): the one fact "the system is fully awake" and the one gate
    // of the engine's own automation. heldBySystemSleep(what) is called once at the entry of each automatic mechanism
    // (reconcile, daemonWakeEvent, wakeKick, onTick, measureLiveProbe, startDataPathVerification); true = do nothing
    // now. The attempt owner reads the same fact in its context (ServiceEngine::setSystemAwake). Sources: the macOS
    // desktop app only (AvpnSystemSleep.mm, the service's wakeup); elsewhere the gate is a constant false.
#if defined(Q_OS_MACOS) && !defined(MACOS_NE)
    bool heldBySystemSleep(avpn::SleepHeld what);
    bool noteSleepSignal(avpn::SleepSignal s); // true: this observation was the awake edge (its evaluation ran)
    void enterSystemSleep();
    void leaveSystemSleep();
#else
    static constexpr bool heldBySystemSleep(avpn::SleepHeld) { return false; } // no "will sleep" source here
#endif
    avpn::SystemAwake m_systemAwake;
#if defined(Q_OS_MACOS) && !defined(MACOS_NE)
    // AVPN (BUG-6, адопция при перезапуске GUI): демон держит туннель после выхода GUI, но на
    // холодном старте протокол (LocalSocketController) не создаётся до клика Connect — факт
    // «connected» демона никто не спрашивает. Стартовая проба: свой QLocalSocket → {"type":"status"}
    // → connected==true → адопт (намерение + adoptTunnelConnected + onConnectionStateChanged).
    // m_adoptedNoProto: туннель адоптирован БЕЗ живого протокола — пользовательский stop обязан
    // гасить демона напрямую ({"type":"deactivate"}), иначе выключение станет ноль-оп (§13a-зеркало).
    void probeDaemonTunnelOnStartup();
    void daemonDirectDeactivate();
    bool m_adoptedNoProto = false;
    // AVPN (round mac-C, DaemonAdoptHint.h): the daemon's own words about the tunnel the startup probe adopts (its
    // transport, its peer's endpoint) - the engine names the node by them, as for a session this GUI started.
    avpn::DaemonAdoptHint m_daemonAdoptHint;
#endif
    // AVPN (sub-grace): из onTick при connected — «подписка истекла и грейс прошёл» → управляемый
    // stop() (тот же путь, что пользовательский: намерение OFF + reconcile) + subscriptionEnforcedStop().
    void enforceSubscriptionGrace();

    // AVPN: холодный bootstrap подписки С РЕТРАЕМ, полностью АСИНХРОННЫЙ (armTimeout, БЕЗ вложенного
    // QEventLoop на GUI-потоке — тот же паттерн, что refreshDevices/refreshAccount). Цепочка:
    // tryBootstrapSubscription → (нет токена? bootstrapEnrollAsync) → bootstrapFetchAsync →
    // finishBootstrapSuccess | onBootstrapAttemptFailed (переарм m_bootstrapRetryTimer, вечный цикл).
    // 401-самохил (стейл-токен из стора): clearToken → bootstrapEnrollAsync → повторный fetch РОВНО
    // один раз (та же логика Enrollment::decideAuthRecovery, что в синхронном ensureSubscription).
    // Терминальные исходы (410 transferred; 401 на свежем токене) ОСТАНАВЛИВАЮТ цепочку — вечный
    // ретрай только для транзиентного (сеть/HTTP 5xx/429).
    void tryBootstrapSubscription();
    void bootstrapEnrollAsync(bool reEnrolled);                    // POST /v1/trial (async)
    void bootstrapFetchAsync(const QString &token, bool tokenFromStore, bool reEnrolled); // GET /v1/subscription (async)
    void finishBootstrapSuccess(const QByteArray &body);           // парс + LKG + probeNodeRtt + changed()
    void flushWhitelistEpisodes(); // AVPN (белые списки): отправка очереди эпизодов после восстановления сети
    void onBootstrapAttemptFailed();                               // переарм таймера (BootstrapRetry.h)
    void stopBootstrapTerminal();                                  // 410/невосстановимый 401 — цепочку не переармируем

    // AVPN RU-direct (единый «Доступ к сайтам РФ», флаг AvpnBypass/masterOn, default ON): перед коннектом
    // сеет split-tunnel репозиторий — routeMode=VpnAllExceptSites + весь рунет CIDR (ru_prefixes.h) →
    // рунет идёт МИМО туннеля через реальный residential РФ-IP (бьёт датацентр-детект Госуслуг/Кинопоиска;
    // Ozon-приложение — реальный IP телефона). Кросс-платформенно (iOS excludeRoutes / macOS маршруты).
    // OFF → не трогаем (юзер сам рулит с экрана «Защита»). DNS=Яндекс ставится в VpnConnectionTunnelControl.
    void applyRuBypassSplit();

    // AVPN remote-config (T6): carve-out API/edge-хоста из RU-bypass CIDR — тот же инвариант, что
    // carveOutIpFromSites в applyRuBypassSplit (control plane ВСЕГДА в туннеле), но переиспользуемый:
    //  · rebuildApiCarveOut(sites) — применяет вырез к конкретному сев-набору; вызывается ВНУТРИ
    //    applyRuBypassSplit РОВНО там же, где раньше был инлайн-блок (behaviour-preserving extraction).
    //  · rebuildApiCarveOut() — вызывается из ConfigService::activeEdgeChanged: резолвит НОВЫЙ активный
    //    edge-хост в m_apiHostIps (async QHostInfo, тот же паттерн, что в конструкторе для исходного
    //    m_baseUrl). Живой туннель НЕ передёргивает (разбор 2026-09-23): свежий carve-out уедет со
    //    следующим обычным стартом (applyRuBypassSplit → rebuildApiCarveOut(sites)).
    void rebuildApiCarveOut(QMap<QString, QStringList> &sites) const;
    void rebuildApiCarveOut();
    // AVPN (разбор 2026-09-23): IP хостов control plane (все edge-кандидаты) → m_apiHostIps заранее.
    void resolveApiCarveHosts(const QStringList &hosts);
    // Release 147 (F6): the host of a provider session's tunnel_api_base joins the carve list (§14.5).
    void carveTunnelApiHost(const QString &base);
    // RU split review round 2 (F1): a provider start's tunnel API hosts against the ranges it installs (bringUpUpstream).
    avpn::RuSplitApiHosts ruSplitApiHostGate(const QStringList &bases);
    // Device round air-I review F4: the hosts asked before without a public address yet, asked again (api_reset owner).
    void resolveApiCarveHostsStillMissing();
    // ЕДИНЫЙ список carve-IP (вкомпиленный фолбэк + m_apiHostIps) — для выреза И для стампа сева
    // (bypassSeedStamp): один источник исключает дрейф «carve изменился, а стамп не заметил».
    QStringList apiCarveIps() const;

    // AVPN remote-config (T6): если сервер прислал probeTargets — переопределить m_svcProbe маппингом
    // ProbeTarget→ServiceProbeConfig (telegram→Mtproto, youtube/instagram→Goodput); иначе НЕ трогаем
    // вшитые дефолты из конструктора (см. AvpnEngineQml.cpp:278-292).
    void applyRemoteProbeTargets(const avpn::RemoteConfig &cfg);

    // AVPN backend-first (T16): цели QualityProbe (живые палочки) следуют за edge-walk (m_baseUrl)
    // и urls.quality_probe_url; вызывается из activeEdgeChanged и configApplied. Конструкторный
    // setEndpoints (AvpnEngineQml.cpp:268-269) — только сид до первого вызова.
    void refreshQualityEndpoints();
    // The live probe's first-party ping for the current transport (avpn::liveProbePingUrl: on Xray
    // the whoami edge, never the Xray entry host). measureLiveProbe() re-targets the probe when the
    // transport changed since the endpoints were set, then measures.
    QString livePingUrl() const;
    void measureLiveProbe();

    // AVPN backend-first (Task 4): пер-сервисный kill-switch чипов (lists.service_chips_disabled).
    // Фильтрует m_svcCfgsAll (полный список — ctor-дефолт или remote probeTargets из
    // applyRemoteProbeTargets) → отключённые ключи НЕ попадают в m_svcProbe (не пробятся, не тратят
    // трафик) И не попадают в m_serviceStatus (чип пропадает из UI — QML дата-driven, без правок).
    // Пустой/отсутствующий список → фильтр не убирает ничего (TuningStore::listOr «пусто=фолбэк»),
    // поведение байт-в-байт как до задачи. Существующие состояния (works/slow/blocked) сохраняются
    // по key для сервисов, оставшихся включёнными — список ПЕРЕСТРАИВАЕТСЯ целиком, не мержится point-wise.
    // Вызывается из ctor (сид), applyRemoteProbeTargets (сервер сменил цели) и probeServices() (каждый
    // прогон подхватывает свежий disabled-список — живой цикл без отдельного хука на configApplied).
    void rebuildServiceChips();
    // AVPN BUG-13 (2026-07-30): сбросить все чипы в «не проверено» (state=-1, синий) — зовётся
    // на входе в connected, чтобы вердикты прошлой сессии не выдавались за текущие.
    void resetServiceChipsToUnknown();

    ServiceEngine               m_engine;
    VpnConnectionTunnelControl  m_tunnel;     // живёт здесь, отдаётся движку
    SecureAppSettingsRepository *m_store = nullptr;
    QNetworkAccessManager       *m_nam = nullptr;
    VpnConnection               *m_conn = nullptr;
    QTimer                       m_healthTimer;
    // AVPN backend-first (H-3 бэклога): фоновый LKG-рефреш подписки по серверному интервалу
    // (numbers.subscription_refresh_interval_s из /v1/config). Периодический, не singleShot;
    // старт — из configApplied (не в конструкторе, интервал ещё неизвестен).
    QTimer                       m_subRefreshTimer;
    // AVPN (реальные палочки): app-layer RTT-проба через туннель + сглаживание в 0..5 баров.
    QualityProbe                *m_probe = nullptr;   // создаётся в конструкторе (владелец — this)
    SignalQuality                m_signal;            // EWMA+гистерезис (чистая логика, протестирована)
    int                          m_liveRtt = -1;      // сглаженный RTT, мс (−1 = нет данных)
    int                          m_liveBars = 0;      // 0..5
    bool                         m_liveReachable = false;
    bool                         m_liveDead = false;     // проба подтверждённо не доходит → 0 зелёных + все красные
    avpn::LiveProof              m_liveProof = avpn::LiveProof::None; // 5.1.108 / R50 2: DebugSnapshot.h::dataFlowingNow
    bool                         m_dataFlowing = false;  // 5.1.108: cached dataFlowing (refreshDataFlowing)
    int                          m_liveFailStreak = 0;   // неуспешных проб подряд (анти-фликер до «мертво»)
    static constexpr int         kLiveDeadStreak = 2;    // фолбэк; серверный оверрайд numbers.live_dead_streak (TuningStore)
    // AVPN (чипы доступности): проба сервисов через туннель + кэш статусов для QML.
    ServiceProbe                *m_svcProbe = nullptr;
    QVariantList                 m_serviceStatus;     // [{key,label,state,rttMs}] — обновляется по месту
    // AVPN backend-first (Task 4): ПОЛНЫЙ (нефильтрованный) список сервисов — источник правды для
    // rebuildServiceChips(); ctor-дефолт (telegram/youtube/instagram) либо замещён applyRemoteProbeTargets.
    QList<ServiceProbeConfig>    m_svcCfgsAll;
    QSet<QString>                m_svcRetried;        // ключи, уже получившие авто-ретрай Unknown (сброс на probeServices)
    // AVPN чипы v2 (2026-07-12, анти-флап): гистерезис показа per-key (ChipLogic::chipHystStep —
    // ухудшение после N подряд + быстрая пере-проба, восстановление сразу) + бюджет confirm-переппроб
    // на серию. Сбрасываются на транзиенте туннеля (нода могла смениться — первый вердикт новой ноды
    // принимается сразу) и НЕ сбрасываются на self-heal (иначе гистерезис бессмыслен).
    QHash<QString, avpn::ChipHyst> m_chipHyst;
    QHash<QString, int>          m_chipConfirms;      // key → потрачено confirm-переппроб этой серии
    // AVPN (выбор по скорости): прямой RTT до нод (off-tunnel) + кэш измерений по nodeId.
    IRttProbe                   *m_rttProbe = nullptr; // владелец — this (QObject-parent)
    QHash<QString, int>          m_nodeRtt;            // nodeId → измеренный RTT мс (−1/нет = неизвестно)
    quint64                     m_rttEpoch = 0;
    bool                        m_rttInFlight = false;
    bool                        m_preparingStart = false;
    bool                        m_startPrepared = false;
    quint64                     m_startPreparationEpoch = 0;
    quint64                     m_subscriptionSequence = 0;
    quint64                     m_bootstrapSequence = 0;
    QString                     m_savedPin;
    QString                     m_savedPinCountry; // review E8: the country of the saved preference
    QString                     m_xrayPolicyJournaled; // 5.1.109: the last journalled xray_policy reason
    QElapsedTimer               m_reliabilityClock;
    QTimer                      m_transitionTimer;
    // 5.1.109 (R7): wall time of the previous m_transitionTimer tick (-1 = none yet) - a late tick means
    // the process was frozen (DebugSnapshot.h::decideDeadlineTick).
    qint64                      m_lastTransitionTickMs = -1;
    // AVPN (фикс-волна 2026-09-22, A1): бывший m_requireConfirmedDown разделён на два смысла —
    // m_latch.awaitingStopConfirm (МЫ просили стоп) и m_latch.needStatusBeforeStart (после Error на
    // iOS/MACOS_NE; адопт и health не блокирует). См. DebugSnapshot.h::TeardownLatch.
    TeardownLatch               m_latch;
    avpn::TribeJournalUploader *m_journal = nullptr;     // журнал тестирования: досылка
    QTimer                      m_journalTimer;          // журнал тестирования: 15 мин, пока на экране
    QString                     m_journalLastState;      // журнал тестирования: прошлое состояние для перехода
    bool                        m_attemptBgHeld = false; // build 142: the attempt's background-time hold is open
    avpn::RestartGuardLatch     m_restartGuard;          // разбор 2026-09-23: удержание фонового времени iOS
    // AVPN (iOS data watch, build 141): the hand-over at a return of the app - the resume freeze, the
    // background hold and the decisions that wait (TunnelWatchResume.h). Null outside iOS.
    std::unique_ptr<avpn::TunnelWatchResume> m_watchResume;
    SessionGeneration           m_stopGeneration;        // поколение гасимой сессии (A4: runtime/конфигурации)
    int                         m_statusRequestAttempts = 0; // запросы статуса в текущем ожидании
    QTimer                      m_statusRetryTimer;      // backoff запросов статуса (1/2/4 с)
    QTimer                      m_killSwitchHoldTimer;   // AVPN (round mac-D3): renews the lease on the intent
    int                         m_stopRetries = 0;       // повторы стопа после дедлайна (≤2)
    QTimer                      m_stopRetryTimer;        // backoff повторов стопа (2/4 с)
    // Ревью CL-A r2 (K3/C4): системный диалог «Разрешить VPN» в пути — сторож старта не рвёт коннект.
    bool                        m_permissionPromptPending = false;
    int                         m_tunnelBuildSeq = -1; // Android local build: the service's start being built (seq)
    QVariantMap                 m_serviceSessionMeta;  // Android (android2 P7): the session the VPN service runs (STATUS)
    quint64                     m_judgedAttempt = 0;   // the attempt whose result syncAttempt judged last (startRefusal)
    quint64                     m_notStartedAttempt = 0; // S1 rule 2: the attempt that ended inside connect()
    qint64                      m_thawStallArmedMs = 0;   // T1: the real return the one stall judgement is armed for
    bool                        m_stallEpisodeJudged = false; // AND-76 (Android): this stall episode started its check
    // K3: после liveSessionFound ждём реальный статус профиля ограниченно (без вечного m_busy);
    // Disconnected/Error до Connected — не внешний обрыв, а сорвавшийся Connect (повтор старта).
    bool                        m_liveSessionPending = false;
    QTimer                      m_liveSessionTimer;
    qint64                      m_lastTunnelTransitionMs = -1;   // волна-4: момент последнего наблюдённого перехода туннеля
    qint64                      m_lastOwnOpMs = -1;              // волна-4: момент своего guardedStart/guardedStop (окно «своего» события сети)
    qint64                      m_lastResumeMs = -1;             // волна-4: последний выход на экран
    qint64                      m_lastHiddenMs = -1;             // волна-4: последний уход в фон/скрытие
    qint64                      m_lastInactiveMs = -1;           // волна-4: начало текущего Inactive
    bool                        m_hiddenSeen = false;            // волна-4: была заморозка/скрытие с прошлого Active
    QTimer                      m_fgTimer;                       // волна-4: дебаунс координатора выхода на экран
    QString                     m_lastEffectsNode;               // волна-4 (P2-3): нода последних проб сервисов
    qint64                      m_lastEffectsMs = -1;
    bool                        m_effectsPending = false;        // волна-4: пробы отложены до выхода на экран
    qint64                      m_restartRequestedMs = -1;       // волна-4 (P1-6): когда взведён m_needsRestart
    qint64                      m_componentLostMs = -1;          // волна-4: когда пришёл daemonLost
    // A10/A11: подготовка старта — пул освежён (или refresh провалился) / раунд RTT завершён.
    bool                        m_prepPoolSettled = false;
    bool                        m_prepRoundDone = false;
    bool                        m_lastSelectionMeasured = false;
    // A12: момент последней пересылки outbox по фронту Connected (троттл 10 мин).
    qint64                      m_lastOutboxConnectedFlushMs = -1;
    // A16: схлопывание повторов в кольце reliability-лога.
    ReliabilityRing             m_reliabilityRing;
    bool                        m_userIntentKnown = false;
    QString                     m_lastIntentGeneration;
    // AVPN (панель администратора): in-app бенч (создаётся в конструкторе, владелец — this).
    BenchRunner                 *m_bench = nullptr;
    bool                         m_benchRunning = false;
    QString                      m_benchStage;
    // AVPN (панель администратора): фазовая машина авто-свипа нод. Продвигается ТОЛЬКО из
    // sweepAdvance() (по changed()) и sweepGuardFired() (сторож фазы) — реентерабельность исключена
    // отложенным продвижением (singleShot(0)); m_sweepEpoch отбрасывает стейл-колбэки.
    enum class SweepPhase { Idle, WaitDown, WaitUp, Bench, RestoreWaitDown, RestoreWaitUp };
    SweepPhase                   m_sweepPhase = SweepPhase::Idle;
    int                          m_sweepEpoch = 0;
    int                          m_sweepIdx = 0;
    QStringList                  m_sweepQueue;        // nodeId в порядке обхода
    QJsonArray                   m_sweepResults;      // полные lite-результаты + ошибки per node
    QString                      m_sweepProgress;     // «2/5 · POLAND» для UI
    QString                      m_sweepOrigPin;      // исходный pin ("" = авто)
    bool                         m_sweepOrigConnected = false;
    QElapsedTimer                m_sweepConnT;        // замер connect_ms текущей ноды
    QTimer                       m_sweepGuard;        // сторож текущей фазы

    // AVPN (авто-A/B байпаса): фазовая машина «бенч A → toggle+реконнект → бенч B → возврат».
    // Тот же каркас, что свип: продвижение из abAdvance() (queued по changed()) + сторож фазы;
    // m_abEpoch отбрасывает стейл. Реконнект делаем НЕ сами — setBypassMasterOn → reapplyBypass →
    // reconcile (needsRestart) передёргивает туннель штатно; мы только ждём фактических состояний.
    enum class AbPhase { Idle, BenchA, WaitDown, WaitUp, BenchB, RestoreDown, RestoreUp };
    AbPhase                      m_abPhase = AbPhase::Idle;
    int                          m_abEpoch = 0;
    bool                         m_abOrigOn = true;    // исходный AvpnBypass/masterOn (вернём в конце)
    // The switch's stored key before the bench (BypassMaster.h; invalid = absent), put back exactly at its end: a bench
    // never leaves a choice behind (abRestoreBypassMaster).
    QVariant                     m_abOrigStored;
    bool                         m_abOrigLiAuto = true; // v5.5: исходный liAutoOn — off-фаза A/B гасит
                                                        // и его (иначе «bypass-off» ≠ ваниль: split_on
                                                        // остаётся из-за Li Auto default-ON)
    QJsonObject                  m_abFirst, m_abSecond; // замер 1 (исходный тумблер) и 2 (инверсный)
    double                       m_abSwitchMs = -1, m_abRestoreMs = -1; // длительность реконнектов
    QElapsedTimer                m_abConnT;
    QTimer                       m_abGuard;
    QString                      m_abProgress;

    void abEnterPhase(AbPhase ph, int guardMs);
    void abOnBenchDone(const QJsonObject &result); // benchFinished при фазе BenchA/BenchB
    void abAdvance();
    void abGuardFired();
    void abStartBench(bool second);
    void abFail(const QString &reason); // прервать, вернуть исходный тумблер, error() наружу
    void abFinish();

    // AVPN (bench v5, connect{}): «Тест коннекта» — N циклов stop→wait down→start→wait connected→
    // →handshake (poll readStats, где платформа отдаёт)→first byte (HEAD 204)→next. Тот же каркас,
    // что свип/A/B: продвижение по changed() (queued) + сторож фазы + эпоха против стейла.
    // Настройки/тумблеры НЕ трогаем; тест заканчивается подключённым (последняя фаза — Verify).
    enum class CcPhase { Idle, Down, Up, Handshake, Verify };
    CcPhase       m_ccPhase = CcPhase::Idle;
    int           m_ccEpoch = 0;
    int           m_ccCycle = 0;                    // текущий цикл (0-based)
    static constexpr int kCcCycles = 3;
    QJsonArray    m_ccCycles;                       // [{teardown_ms,connect_ms,handshake_ms,first_byte_ms,verify_ok,error?}]
    QJsonObject   m_ccCur;                          // собираемый цикл
    QElapsedTimer m_ccT;                            // таймер текущей фазы
    qint64        m_ccConnEpochSec = 0;             // момент подключения (гейт свежести handshake)
    int           m_ccHsPolls = 0;                  // счётчик поллов handshake (сторож по числу)
    QTimer        m_ccGuard;
    QString       m_ccProgress;
    void ccEnterPhase(CcPhase ph, int guardMs);
    void ccAdvance();
    void ccGuardFired();
    void ccPollHandshake();
    void ccVerify();          // HEAD generate_204 через туннель + rx-рост (data-plane правда)
    void ccNextCycle();       // зафиксировать m_ccCur и перейти к следующему циклу/финишу
    void ccFail(const QString &reason);
    void ccFinish();

    // AVPN (bench v5.2): мастер «Полный тест» — дирижёр. НЕ содержит измерительной логики:
    // последовательно зовёт готовые машины и ждёт их *Finished (подключено в конструкторе);
    // зависший шаг добивает сторож (шаг помечается error, мастер идёт дальше — частичный отчёт
    // ценнее прерванного). Ручные фазы Wait* сторожа не имеют (юзер может отойти).
    enum class FtPhase { Idle, Connect0, Cc, Ab, Sweep, WaitAmnezia, BenchAmnezia,
                         WaitBaseline, BenchBaseline };
    FtPhase     m_ftPhase = FtPhase::Idle;
    int         m_ftEpoch = 0;
    QJsonArray  m_ftSteps;      // methodology: [{step, ts, status}]
    QString     m_ftProgress;
    int         m_ftPercent = 0;
    QString     m_lastUploadStatus; // v5.5: итог последней отправки на сервер
    QTimer      m_ftGuard;
    void ftUpdatePercent();     // из ftEnter + changed-сигналов под-машин (пока ftRunning)
    double benchStageFrac() const; // доля прогресса текущего бенча по m_benchStage (0..1)
    void ftEnter(FtPhase ph, int guardMs = 0); // 0 = без сторожа (ручные фазы)
    void ftRecord(const char *step, const char *status);
    void ftStepDone(FtPhase donePhase, bool ok); // продвижение по *Finished/сторожу
    void ftFinish();
    QString assembleMegaReport() const; // buildFullReport + methodology + summary (+baseline-suspect)
    QJsonObject benchExtra() const;     // контекст замера: факты конфигурации + тип сети

    // AVPN (Доктор v2, активная): пользовательская диагностика — канон машин (enum+epoch+guard),
    // дирижёр поверх готовых блоков. Доктор САМ поднимает VPN и проверяет РЕАЛЬНУЮ работу через
    // туннель (Connect поднимает туннель если выключен → ждёт connected → проба данных; Services
    // гоняет чипы WhatsApp/TG/YT/IG через туннель; Speed — бенч через туннель). Сторож фазы
    // (clampStageTimeoutMs) гасит зависшую стадию честным вердиктом и идёт дальше — частичный
    // отчёт ценнее прерванного (урок ftStepDone). Спека: 2026-07-17-doctor-v1-design.md.
    // AltNodes — опциональная фаза: при проблеме на текущей ноде проверяем до 2 лучших
    // альтернатив (переключение + проба данных) — различает «нода сломана» от «сеть/оператор»;
    // рабочая альтернатива найдена → ОСТАЁМСЯ на ней (активная модель: юзеру сразу хорошо).
    // RuSplit — опциональная фаза: при включённом «Доступе к сайтам РФ» пробы RU-корпуса
    // (Яндекс/VK/Аэрофлот) — сплит обязан вести их напрямую (кейс владельца с аэрофлотом).
    // Network (D-3) — ПЕРВАЯ стадия, до подъёма туннеля: captive-детект (generate_204 ->
    // редирект/чужое тело = портал), сигналы платформы (поколение сотовой/metered/roaming)
    // и форс-прогон дифф-проб «белых списков» (валиден только при опущенном туннеле).
    enum class DoctorPhase { Idle, Network, Connect, Servers, Services, RuSplit, Speed, AltNodes, Send };
    DoctorPhase m_docPhase = DoctorPhase::Idle;
    int         m_docEpoch = 0;
    QTimer      m_docGuard;
    QList<doctor::StageResult> m_docStages;
    int         m_docPercent = 0;
    QString     m_docSummary;
    bool        m_docHasProblem = false; // финал: есть Bad/Warn (слать в тред поддержки)
    QJsonObject m_docReport;          // итог buildReport (живёт до следующего запуска)
    QJsonObject m_docBenchFull;       // полный JSON lite-бенча Speed-стадии (в extra отчёта)
    qint64      m_docRx0 = 0;         // срез rx для проверки «данные идут»
    bool        m_docWasConnected = false; // VPN был поднят ДО теста (не опускать в конце)
    bool        m_docConnecting = false;   // фаза Connect ждёт connected по changed()
    bool        m_docSawProgress = false;  // видели connecting/selecting: disconnected ПОСЛЕ
                                           // этого = остановили извне (а не «ещё не стартовали»)
    bool        m_docBenchStarted = false; // Speed-стадию запустил доктор (для cancel)
    QStringList m_docAltQueue;        // nodeId альтернатив на проверку (до 3, самые быстрые по RTT)
    int         m_docAltIdx = -1;     // текущая альтернатива (-1 = не начали)
    QStringList m_docAltNames;        // человеческие имена проверенных
    QList<bool> m_docAltOks;          // итог per-альтернатива (стабильна = обе пробы прошли)
    QVariantList m_docAltDetails;     // per-нода факты: name/cc/handshake/rx/rtt/обе пробы/verdict
    QVariantList m_docAltCand;        // очередь-кандидаты (nodeId+name+cc) для деталей
    bool        m_docAltUp = false;   // owner test of 5.1.102: the current alternative's tunnel came up
    qint64      m_docAltRx0 = 0;      // rx на момент connected альтернативы (рост = данные идут)
    int         m_docAltIcmpMs = -1;  // ICMP 1.1.1.1 через туннель на альтернативе
    qint64      m_docAltHsSec = -1;   // возраст handshake на альтернативе
    bool        m_docAltProbe1 = false; // результат первой пробы (до re-probe)
    QString     m_docOrigNode;        // nodeId на момент старта AltNodes (для возврата)
    QString     m_docOrigPin;         // исходный pin (пуст = был авто-режим)
    bool        m_docFull = false;    // «Полная диагностика»: обзор всех нод (кроме RU/manual_only)
    bool        m_docNodeScan = false; // plan v3 step 5: features.node_scan at Doctor start (services/speed trims)
    bool        m_docAltHadProblem = false; // была ли проблема ДО обзора альтернатив (решает пересадку)
    // Критик полноты (U1): проблема только «далеко» (data-plane цел) — пересадка лишь на ноду с
    // RTT лучше текущего на 30 %+ (doctorAltRttBetterEnough); m_docAltCurRtt — RTT текущей.
    bool        m_docAltFarOnly = false;
    int         m_docAltCurRtt = -1;
    QString     m_diagNetManual;      // ручной тип сети из интро (не персистится)
    void docEnter(DoctorPhase ph);    // фаза + сторож + процент + doctorChanged
    QStringList m_docRuNames;         // RU-корпус: имена проверяемых сайтов
    QList<bool> m_docRuOks;           // результаты (порядок = m_docRuNames)
    int         m_docRuPending = 0;
    // D-3: стадия Network + ICMP-через-туннель + A/B-замер мимо туннеля
    int  m_docNetCaptive = -1;        // -1 не проверялось / 0 нет / 1 портал
    int  m_docNetWl = -1;             // форс-раунд белых списков: -1 не гонялся / 0 норм / 1 сигнатура
    int  m_docNetPending = 0;         // незавершённые async-пробы стадии Network
    int  m_docTunIcmpMs = -1;         // ICMP 1.1.1.1 ЧЕРЕЗ туннель (fire-and-collect в Connect)
    IRttProbe *m_docPing = nullptr;   // отдельный инстанс (m_rttProbe гейтится connected⇒cancel)
    // D-6 (блок-профиль эндпоинта): ICMP до IP ТЕКУЩЕЙ ноды МИМО туннеля (host-route WG) —
    // различает причину смерти ноды у оператора: IP-блэкхол / фильтр по размеру / верхние слои
    int  m_docEpMs = -1;              // Connect: маленький echo до эндпоинта, -1 = нет ответа
    int  m_docEpBig = -1;             // Connect: большой DF-echo, -1 не мерили / 0 дроп / 1 ок
    bool m_docEpTried = false;
    int  m_docAltEpMs = -1;           // то же для текущей альтернативы перебора
    int  m_docAltEpBig = -1;
    bool m_docAltEpTried = false;
    QString docEpProbeStart(std::function<void(bool)> bigSink); // -> IP цели "ep" ("" = пропуск)
    double m_docSpeedDown = -1;       // партиалы Speed на время A/B-замера (сторож не теряет бенч)
    int    m_docSpeedIdle = 0, m_docSpeedLoaded = 0;
    bool   m_docSpeedCollapsed = false;
    void docStartNetwork();           // captive + сигналы + форс-whitelist (первая стадия)
    void docNetMaybeDone();           // сведение параллельных проб Network -> networkStage
    // AVPN (IPv6-волна 2026-09-08): -1 не проверяли | 0 нет | 1 у САМОЙ СЕТИ есть глобальный
    // IPv6 (мимо туннеля). Срез QNetworkInterface -> чистая Ipv6Presence.h::hasOffTunnelGlobalV6.
    // Гейт features.ipv6_notice (kill-switch, default true): false -> всегда -1, Доктор молчит.
    int  detectLanIpv6() const;
    void docStartConnect();           // вход фазы Connect (вынесен из startDoctor)
    void docDirectSpeed(double down, int idle, int loaded, bool collapsed); // A/B мимо туннеля
    void crashFlushPending();         // CR-1: отправка pending краш-отчётов (kill-switch crash_report)
    // BUG-7: персистентный outbox /v1/bench/report — отчёт, не ушедший из-за сети
    // (мёртвый туннель!), доезжает после восстановления/перезапуска.
    void outboxEnqueue(const QString &json);
    void outboxFlush();
    QSet<QString> m_reportsInFlight;
    bool m_outboxWasConnected = false; // фронт connected → отложенный flush
    void docStartRuSplit();           // пробы RU-корпуса (или сразу Speed при выкл. сплите)
    void docStartAltNodes();          // собрать очередь альтернатив (или сразу Send)
    void docAltNext();                // переключиться на следующую альтернативу
    void docAltVerify();              // проба 1 данных на альтернативе (сразу после connected)
    void docAltVerify2();             // проба 2 (после ~keepalive) — ловит задержанный blackhole
    void docAltRecord(bool probe2);   // свести обе пробы в per-нода деталь -> docAltNext
    void docStageDone(const doctor::StageResult &r); // записать стадию и перейти к следующей
    void docGuardFired();             // стадия не уложилась в сторож -> вердикт и дальше
    void docConnectAdvance();         // реакция на changed() в фазе Connect (поднялся/упал туннель)
    void docVerifyDataplane();        // проба generate_204 через туннель + рост rx -> connectStage
    void docStartServers();
    void docStartServices();
    void docServicesDone();           // plan v3 step 5: services verdict from the chips known now (allDone or guard)
    void docStartSpeed();
    void docFinish();                 // buildReport + upload(quiet) + doctorFinished
    static QString bypassLabel(bool on)
    { return on ? QStringLiteral("tribe-bypass-on") : QStringLiteral("tribe-bypass-off"); }

    QString sweepNodeLabel(const QString &nodeId) const; // display-имя из пула снапшота
    void sweepEnterPhase(SweepPhase ph, int guardMs);
    void sweepAdvance();       // реакция на changed(): проверка достижения целевого состояния фазы
    void sweepGuardFired();    // фаза не завершилась за сторож — зафиксировать ошибку и дальше
    void sweepNextNode();      // pin следующей ноды (или переход к восстановлению)
    void sweepStartBench();    // lite-бенч на подключённой ноде
    void sweepNodeFailed(const QString &reason);
    void sweepBeginRestore();
    void sweepFinish();        // сборка отчёта + emit sweepFinished + сброс в Idle
    QString                      m_baseUrl = QStringLiteral("https://api.tribevpn.com");
    // AVPN remote-config (T6): оркестратор /v1/config+/v1/edges (fetch/ed25519-verify/LKG/edge-walk,
    // см. ConfigService.h) + снапшот последнего применённого конфига (featureEnabled/configUrl/
    // storeUrl читают отсюда) + вердикт force-update (см. updateState()).
    avpn::ConfigService          *m_configSvc = nullptr;
    avpn::SelfUpdate *m_selfUpdate = nullptr;  // AVPN: установка обновления (macOS desktop)
    // AVPN (self-update v2): ход установки для UI + планировщик тихой установки.
    bool    m_selfUpdateBackground = false;
    QString m_selfUpdateStage;
    int     m_selfUpdatePercent = -1;          // -1 = процент неизвестен (сервер не дал размер)
    QString m_selfUpdateTarget;                // версия, которую ставим
    bool    m_selfUpdateTunnelCancel = false;  // тихая установка отложена переходом туннеля/тумблером (не попытка, без паузы)
    bool    m_daemonProbed = false;            // проба демона на старте отработала: Unknown ≠ «VPN выкл»
    void finishUpdateCheck(bool answered);
    QTimer  m_updateCheckTimer;                // the deadline of checkForUpdates; active = a check runs
    bool    m_freshConfig = false;             // был хотя бы один /v1/config из сети (не LKG-кеш)
    bool    tunnelSteadyForUpdate() const;     // туннель не в переходе (вкл или выкл) — можно перезапускаться
    QString m_rollbackNotice;                  // одноразовое «версию X вернули к Y»
    void    ensureSelfUpdate();
    void    startSelfUpdateInternal(bool background);
#if defined(Q_OS_ANDROID)
    void    startAndroidSelfUpdate();          // AVPN (2026-11-16): site APK on the person's tap
    void    orderAndroidAutoUpdate();          // AVPN (release 157): the same without a tap (TribeAutoUpdate.kt)
    bool    m_androidUpdateWired = false;
#endif
#if AVPN_WIN_SELF_UPDATE
    // AVPN (release 148): silent self-update through the service (platforms/windows/avpn_selfupdate_win.cpp).
    void    startWindowsSelfUpdate(bool background);
    void    winUpdateAfterLaunch();            // only with a durable hand-off record: the desktop shortcut
    void    winUpdateSettle(int round);        // ... and the outcome of that hand-off by its request id
    void    winUpdateApply(const avpn::WinUpdate::PendingRecord &rec, bool answered,
                           const avpn::WinUpdate::Status &status); // each final state's own outcome
    bool    winHandOffUnsettled() const;       // the durable record of a hand-off is still there
    void    openDownloadLink();
    bool    m_winUpdateWired = false;
    bool    m_winUpdateRefused = false;        // the service said "never in this run" (old service, no offer)
    bool    m_winSettling = false;             // winUpdateSettle's question chain is running
#endif
    void    maybeAutoUpdate();
    void    launchGuardFlushReport();
    // AVPN server-driven АнтиВПН (Task 10): оркестратор /v1/bypass-lists (подписанный fetch/LKG/
    // анти-downgrade). Kill-switch remote_bypass_lists — ВНУТРИ сервиса (onRemoteConfigApplied):
    // при флаге=false кладёт пустой invalid снапшот в BypassListStore и ставит фетч на паузу.
    // Точки чтения (applyRuBypassSplit / VpnConnectionTunnelControl) проверяют только bl.valid.
    avpn::BypassListService      *m_bypassListSvc = nullptr;
    avpn::RemoteConfig            m_remoteCfg;
    // AVPN (diag-report, Task 4 bff-3): epoch последнего configApplied (ConfigService) —
    // в отчёте отдаём возраст; 0 = ещё не применялся (ключ в JSON опускается).
    qint64                        m_lastConfigAppliedEpoch = 0;
    int                           m_updateState = 0; // 0 Ok / 1 Recommend / 2 Block / 3 текущая отозвана
    // AVPN RU-direct carve-out (2026-07-05): актуальные IP хоста API (async QHostInfo из
    // конструктора; T6 — дополняется резолвом НОВОГО edge-хоста при activeEdgeChanged, см.
    // rebuildApiCarveOut()). Сев applyRuBypassSplit исключает их (+ вкомпиленный фолбэк) из
    // байпаса — control plane всегда через туннель, см. CidrCarve.h.
    QList<QHostAddress>          m_apiHostIps;
    QHash<QString, QStringList>  m_apiHostIpsByHost;          // AVPN Scanner: the same IPs per host (knownHostIps)
    QStringList                  m_apiCarveHostsAsked;        // review F4: every host resolveApiCarveHosts was asked for
    void refreshRuSitesDirectNow(const QString &st); // the live fact from the running start's applied result (every change, every tick)
    QString                      m_lastDirectSplitStamp; // AVPN Android userspace split: the stamp of the written list file
    bool                         m_directSplitListsLoaded = false; // R1: the signed list of this process loaded (constructor)
    bool                         m_adoptSplitReapplyAsked = false; // F10 (audit 12.12): the adopted session was restarted once
    bool                         m_ruSitesDirectNow = false; // the live «RU sites go direct in this session» (DirectSplitList.h)
    QString                      m_lastBypassSeedStamp; // AVPN: стамп последнего доехавшего сева АнтиВПН (BypassSeedStamp.h) — скип пересева при неизменных входах
    bool                         m_busy = false;
    // AVPN (macOS, beachball-фикс): установка root-демона идёт в фоновом потоке; флаг гейтит
    // повторный вход guardedStart (reconcile может тикать во время установки) и питает свойство
    // svcInstalling. На не-macOS всегда false.
    bool                         m_svcInstalling = false;
    bool                         m_svcInstallInFlight = false;
    bool                         m_svcUpgradeDeclined = false;     // волна-3: отказ от обновления работающей службы — раз за сессию
    // Release 149 (macOS desktop): the person's taps (Connect, a Scanner row, the Scanner's service button) and the one
    // repair offer per tap (DebugSnapshot.h MacServiceRepairLatch).
    quint64                      m_svcTapGen = 0;
    avpn::MacServiceRepairLatch  m_svcRepairLatch;
    // AVPN (macOS wake-реконнект): состояние wake-операции. wakeProbing — дедуп пробы живости
    // (wakeup+networkChanged летят пачкой); wakeRestartPending — наш рестарт в полёте, ретраи по
    // reachabilityChanged восстанавливают намерение (это НЕ авто-коннект §13 — операция наша);
    // wakeTries — счётчик против капа wakeRestartMaxTriesTuned. Не-macOS: не используются.
    bool                         m_wakeProbing = false;
    int                          m_wakeProbeAttempt = 0;   // AVPN seamless roaming: повторы пробы до рестарта
    int                          m_wakeProbeEpoch = 0;     // AVPN (24.11.2026): the probe chain in flight; a sleep or the tunnel's end ends it
    avpn::WakeProbePlan          m_wakeProbePlan;          // its schedule (SystemAwake.h)
    // > 0: the chain waits for the physical uplink; every return counts up, the last one sends the probe
    int                          m_wakeProbeHold = 0;
    bool                         m_wakeRestartPending = false;
    int                          m_wakeTries = 0;
    bool                         m_transferredAway = false; // AVPN: 410 transferred (подписка уехала на другое устройство)
    // AVPN two tiers (contract 1.23.0): the last parsed tier / access block and our Premium node ids (nodes[].tier) of
    // the subscription in force - display only, the pool is the engine's. Fed by every parsed body (LKG, bootstrap,
    // refresh) through noteTierAccess; "live" re-applies the RU split when the tier's right changes.
    avpn::TierAccess             m_tierAccess;
    QSet<QString>                m_premiumNodeIds;
    bool                         m_promisedDayBusy = false;
    void noteTierAccess(const QByteArray &body, bool live);
#ifdef AVPN_DEV_TOOLS
    QByteArray                   m_lastTierBody;      // the dev tier patch re-applies on top of it (noteTierAccess)
    QDateTime                    m_devTierStamp;
    bool                         m_devExpired = false; // the patch's dev_expired / dev_sheet (tierAccess map)
    bool                         m_devForceUi = false; // a patch is present: features.tiers_ui / promised_day on
    QString                      m_devSheet;
#endif
    int                          m_pendingRedeemAttempts = 0; // AVPN: ретраи redeemTransfer, пока движок занят bootstrap'ом (холодный старт по диплинку)
    QString                      m_pendingRedeemToken;        // AVPN: токен с уже запланированным busy-ретраем (второй таймер не плодим)
    QString                      m_lastRedeemedToken;         // AVPN: успешно принятый токен — дедуп повторных сканов того же QR (иначе 401-тост поверх успеха)
    // AVPN (reconcile-машина смены ноды): намерение vs факт + защита от гонок/шторма. См. reconcile().
    Vpn::ConnectionState         m_lastTunnelState = Vpn::Unknown; // ФАКТ: реальное состояние туннеля
    // Upstream nodes (point 15): what ends the process - a quit unless our own relaunch said otherwise.
    avpn::AppExitKind            m_appExitKind = avpn::AppExitKind::Quit;
    int                          m_trafficSyncTicks = 0;           // AVPN (#35): счётчик health-тиков для ре-синка /v1/account (каждый 5-й ≈20с)
    bool                         m_wantConnected = false;          // НАМЕРЕНИЕ: туннель должен быть поднят
    bool                         m_needsRestart  = false;          // цель сменилась на подключённом → stop→start
    QString                      m_restartOrigin;                  // волна-2: кто взвёл m_needsRestart (журнал reconcile_restart:<origin>)
    int                          m_bgProbeTick = 0;                // волна-2: тики health в фоне между редкими пробами
    qint64                       m_lastNetChangeMs = -1;           // волна-2: момент последней смены сети (свежесть кэша RTT)
    // AVPN awg31-xray-v1: верификация xray (см. startXrayVerification): epoch гейтит стейл-ответы
    // (сменился туннель/стоп → ответ старой серии выбрасывается), clock — бюджет, ms/ok — факты
    // последней верификации для отчётов бенча/диагностики (benchExtra.transport).
    int                          m_verifyEpoch = 0;
    QElapsedTimer                m_verifyClock;
    int                          m_verifyAttempts = 0;
    int                          m_whoamiAnswered = 0;             // whoami tries with an HTTP answer (whoamiNext cap)
    qint64                       m_lastVerifyMs = -1;
    int                          m_lastVerifyOk = -1;              // -1 не было, 0 провал, 1 успех
    // AVPN (независимое ревью волны, MAJOR-3): было ли у последней успешной верификации
    // доказательство rx ЧЕРЕЗ туннель (false = источник статистики молчал, приняли с оговоркой).
    bool                         m_lastVerifyRxProof = false;
    // Plan v3 step 5: data-path check (whoami) - verdict for QML (pathCheck), facts of the last
    // answer for the journal/bench report, network-memory key of the current attempt.
    QString                      m_pathCheck;
    // AVPN upstream nodes (lane L1):
    bool                         m_upstreamFlagWasOn = false; // R11: features.upstream_nodes at the last config
    qint64                       m_upstreamRefreshAskedRev = 0; // the newest revision a refresh was asked for
    bool                         m_upstreamFallbackVerify = false; // the generate_204 fallback runs for an upstream node
    int                          m_upstreamVerifyAttempts = 0;
    qint64                       m_upstreamFirstProbeMs = -1; // m_verifyClock at the check's first probe (T1 share)
    qint64                       m_standbyFetchedWallMs = 0;  // wall clock of the last successful pack fetch
    qint64                       m_standbyLastTryWallMs = 0;  // wall clock of the last attempt (throttle)
    int                          m_standbyEntries = -1;       // -1 = no usable pack
    QString                      m_standbyNetKey;
    QHash<QString, qint64>       m_accessAsnByNet;            // local network key -> access ASN of the last direct acquire
    QString                      m_lastWhoamiFacts;
    bool                         m_whoamiTiebreak = false;         // generate_204 runs as the whoami tiebreak
    // Who asked for the next start (set by start/reprobe/rotate/Doctor) and the snapshot for the current attempt
    // (guardedStart); the engine's own heals inside the attempt inherit it. One-shot (25.12.2026): User = a Connect made
    // with the VPN off that nothing has served yet - only such a start offers the update of a working macOS service. It
    // ends (endPersonStart) with its attempt, with a tunnel that is up, with the person's Stop, and when another event
    // decides when the start goes: the network's return, a lost service, the wake. An intent dropped otherwise (a
    // declined install, an external loss) may leave it: it is read only while the intent is on, and the one automatic
    // step that turns an off intent on (wakeKick) ends it. A dialog that is open does not: the tap still waits.
    StartOrigin                  m_startOrigin = StartOrigin::Automatic;
    StartOrigin                  m_attemptOrigin = StartOrigin::Automatic;
    void endPersonStart() { if (m_startOrigin == StartOrigin::User) m_startOrigin = StartOrigin::Automatic; }
    int                          m_lastVerifyTtfbMs = -1;          // first byte of the data check that passed
    int                          m_lastUpstreamTtfbMs = -1;
    int                          m_attemptCheckedShown = 0;
    int                          m_attemptTotalShown = 0;
    bool                         m_opInFlight    = false;          // start/stop в полёте — ждём терминального
    bool                         m_inSyncNetCall = false;          // AVPN (краш-фикс): внутри вложенного
                                                                   // QEventLoop (awaitReply) → запрет повторного
                                                                   // входа guardedStart. НЕ сбрасывается сменой
                                                                   // состояния (в отличие от m_opInFlight) — иначе
                                                                   // reconcile внутри цикла застекал бы 2-й loop.exec
    bool                         m_resumeOnNewNetwork = false;     // a lost session's failover found nothing: one attempt on the next network
    quint64                      m_resumeNetworkGen = 0;           // the network generation it failed on
    bool                         m_waitUplink = false;             // волна-3: старт ждёт физический аплинк (попытки не считаются)
    bool                         m_componentLost = false;          // волна-3: §16-сторож сообщил о мёртвом демоне (следующий Disconnected = Component)
    // AVPN (sub-grace): флаг для UI «движок сам погасил туннель по истечению подписки» (Q_PROPERTY
    // subEnforcedStop) + гард однократности, пока идёт остановка. Оба сбрасывает явный start().
    bool                         m_subEnforcedStop = false;
    bool                         m_graceStopInFlight = false;
    enum class Op { None, Starting, Stopping };
    Op                           m_op = Op::None;                  // что сейчас в полёте (для обработки терминала)
    QTimer                       m_watchdog;                       // единый сторож (НЕ накапливаем singleShot)
    // 5.1.109 (R7): when m_watchdog was armed (wall ms) and whether this operation was already re-armed
    // once after a late (frozen-process) firing - armWatchdog / onWatchdog.
    qint64                       m_watchdogArmedMs = -1;
    bool                         m_watchdogFreezeRearmed = false;
    bool                         m_bootstrapped = false; // AVPN: bootstrap() УСПЕШНО выполнен (Task 11)
    qint64                       m_lastFgRefreshMs = 0;  // AVPN (store-flow E): троттл engine-level foreground-рефреша подписки (30с)
    bool                         m_bootstrapInFlight = false; // AVPN: цепочка ретраев идёт (дедуп QML-вызовов)
    int                          m_bootstrapRetries = 0;      // AVPN: счётчик попыток фетча подписки (бэкофф → вечный медленный цикл, BootstrapRetry.h)
    QTimer                       m_bootstrapRetryTimer;       // AVPN: единый таймер ретрая (member, НЕ singleShot-фабрика) — kickBootstrap() может его поджать
    WhitelistDetector           *m_whitelistDetector = nullptr; // AVPN (белые списки): nullptr на десктопе (гейт платформ)
    RuSplitSentinel             *m_ruSentinel = nullptr; // AVPN (D-3 п.26): дозор RU-сайтов (все платформы)
    bool                         m_whitelistAcked = false;      // AVPN (белые списки): «Понятно» текущего эпизода
    qint64                       m_whitelistEpisodeStartMs = 0; // AVPN (белые списки): старт активного эпизода (для телеметрии)
    bool                         m_whitelistEpisodesSent = false; // AVPN (белые списки): одна попытка отправки за сессию
    // AVPN (Task 7): авто-пауза «для покупок».
    QTimer                       m_pauseTimer;           // singleShot: истёк → бездействие → resume
    bool                         m_paused = false;       // туннель реально down, ждём авто-возврат
    bool                         m_wasConnected = false; // был ли активный туннель ДО паузы (нужно ли поднимать)
    // AVPN: кэш последних async-ответов /v1/devices и /v1/account (см. refreshDevices/refreshAccount).
    QVariantList                 m_devices;
    QVariantMap                  m_account;
    QVariantMap                  m_referral;   // AVPN (#37): кэш GET /v1/referral {code,link,invited,days_earned}
    QVariantList                 m_announcements;       // AVPN (P-ANN): активные объявления (fetch/LKG)
    QSet<int>                    m_announceShownAcked;  // AVPN (P-ANN): дедуп shown-ack за сессию
    void loadAnnouncementsLkg();                        // AVPN (P-ANN): LKG из QSettings при старте
    void persistAnnouncementsLkg();                     // AVPN (P-ANN): персист текущего списка
    // AVPN (Task 9 — APNs): последний device token/окружение от AvpnPushBridge — для ПЕРЕ-регистрации
    // после ротации subscription_token (redeemCode/redeemTransfer: старый токен на сервере сброшен).
    QString                      m_pushToken;
    QString                      m_pushEnv;
    QString                      m_pushPlatform; // "ios"|"android" из deviceTokenReady (пусто = легаси iOS)
    // AVPN (Task 9): запрос разрешения на пуши — один раз, после первого успешного коннекта (persist).
    bool                         m_pushPermissionAsked = false;
    // AVPN (Task 9): один device token-POST за сессию на пару (token,env) — без дублей на каждый коннект.
    QString                      m_pushTokenSent;

    // ---- AVPN Scanner (CONNECT-INVARIANTS §32) ----
    // The ONLY three engine entries the Scanner reaches the tunnel through (the coordinator's
    // UserConnectForScan / CancelPendingConnect / ConnectRow via IScanEngine; nothing else calls them):
    //  scanUserConnect()  - path (b): the ordinary start() from VPN off (StartOrigin::User), recorded as the
    //                       Scanner's own connect (m_scanOwnConnect);
    //  scanCancelPendingConnect() - path (c): the ordinary stop() of THAT connect, only before «Подключено»
    //                       as the orb shows it and never while the app is being terminated
    //                       (DebugSnapshot.h::decideScanCancel), journalled either way;
    //  connectToNode()    - path (a): the user-start bookkeeping of start() when the tunnel is down, the order
    //                       hint (ServiceEngine::setAttemptOrder, head = the tapped row), then
    //                       pinAndReconnectImpl(force, StartOrigin::User) - review F4.
    // Not Q_INVOKABLE on purpose: QML reaches them only through TribeScanner's machine.
    friend class ScanEngineAdapter;
    QString relayEntrySuffix() const; // AVPN: shared by the Scanner and server list.
    void scanUserConnect();
    void scanCancelPendingConnect();
    bool scanOwnConnectShownConnected() const; // «Подключено» as the orb shows it (S1, build 140)
    void connectToNode(const QString &nodeId, const QStringList &attemptOrder, qint64 hintTtlMs,
                       bool machineUserOrigin, bool machineForce);
#ifdef Q_OS_WIN
    QString m_pendingProfileId;
    bool m_updateRestoreExpected = false;
    void observeSavedProfile(Vpn::ConnectionState state, const QString &serverId);
    void startForDiagnostics();
    void noteUserStart(bool recordIntent = true);
    void stopSession();
#else
    void noteUserStart();        // the user-start bookkeeping shared by start() and connectToNode()
#endif
    void noteIntentChange();     // every action on the intent moves m_intentSerial (start/stop/pin/auto/rotate)
    void scanApplySwitches(const char *why);
    static ScannerSwitches scanSwitchesNow(); // AVPN: build capability and Scanner options
#if defined(Q_OS_ANDROID)
    bool scanDefaultNetworkCellularOrUnknown() const; // AVPN android probe process: amendment A-2's fact
#endif
    void scanSyncState();        // live status -> coordinator, the row tap's chain, the own connect latch
    void scanNotifyNetwork();
    void scanStartReportCheck(const QString &reportId, const QJsonObject &report, bool withConnection);
    void scanCheckStageDone(const doctor::StageResult &r);   // progress of the report check
    void scanCheckSubmit();                                   // the schema-5 report into the support queue
    void scanCheckDelivery(bool guardFired);                  // the shade follows the support thread result
    void scanCheckFinish(bool sent, bool notify = true);
    void scanRefuseReportCheck(const QString &reportId, const char *why);
    void scanJournal(const QString &line, const QJsonObject &fields); // reliability ring + testing journal
    // The RU corpus (lists.rusplit_watch) through the current path, the Doctor's request semantics (GET cut
    // after the headers, any HTTP answer < 500 = reachable), each request bounded by transferTimeoutMs.
    void docBeginRun(bool full, bool nodeScan); // the run state of startDoctor, shared with the Scanner's check
    bool                         m_scanNetHooked = false;     // iOS: the app path monitor's change hook is set
    bool                         m_scanSvcBusy = false;       // the Scanner's service step runs (item 6)
    qint64                       m_scannerOffRefreshAskMs = 0; // the last /v1/config refresh asked for scanner_off
    void scanServiceDone(const QString &result, const QString &message);
    avpn::ScannerSwitches        m_scanSwitches;
    TribeScanner                *m_scanner = nullptr;        // owned (child), deleted first in the destructor
    TribeSupportChat            *m_support = nullptr;        // owned by CoreController, outlives this engine
    std::unique_ptr<ScanEngineAdapter> m_scanAdapter;
    std::unique_ptr<GatedScanHost> m_scanHost;
    QString                      m_configPubKeyHex;          // the /v1/config key (the coordinator verifies with it)
    quint64                      m_intentSerial = 0;
    quint64                      m_processEpoch = 0;          // random per process: a record of another one is stale
    quint64                      m_scanConnectSerial = 0;
    avpn::ScanOwnConnect         m_scanOwnConnect;
    avpn::ScanRowAttempt         m_scanRow;
    avpn::UpstreamSeatFirst      m_seatFirst;                 // a provider pick waiting for its seat (live tunnel kept)
    QString                      m_scanLastCurrent;           // the last ScanCurrent sent (dedupe, never secret)
    // The full check of «Проверить и отправить отчёт» = the Doctor pipeline in scan mode (no start(), no
    // alternatives, the report into the support queue).
    struct ScanCheck {
        bool active = false;
        QString machineReportId;  // the machine's report id (reportCheckDone answers it)
        QString reservation;      // TribeSupportChat::reserveReport() token until submitReport
        QJsonObject machineReport;
        bool withConnection = false;
        QString queueReportId;    // the queue's report id after submitReport
        bool submitted = false;
        bool answered = false;
    };
    ScanCheck                    m_scanCheck;
};

} // namespace avpn

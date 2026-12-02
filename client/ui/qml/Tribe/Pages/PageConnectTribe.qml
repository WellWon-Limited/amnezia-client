import QtQuick
import QtQuick.Controls
import QtQuick.Shapes
import Qt5Compat.GraphicalEffects as Fx

import ".."              // Theme
import "../components" // TribeFlag (круглый флаг по country_code) и др.
import "../../Controls2" // PageType
import "../ScanReplacePick.js" as ScanReplacePick

// AVPN: Connect-экран (звёздное небо + горы во всю ширину + орб-сфера). Горы full-bleed и
// заходят на нижнюю часть круга. Синий = Theme.accent (#7ca2d0, финал). UI: переписан 2026-06.
PageType {
    id: root

    readonly property color blueAccent: Theme.color.accent
    readonly property color blue300: "#93C5FD"
    readonly property color blue400: "#60A5FA"
    readonly property color blue600: "#2563EB"
    readonly property color slate400: Theme.color.text2
    readonly property color slate500: Theme.color.text3
    readonly property color slate900: "#0F172A"

    // previewSim: визуальная симуляция (off→Поиск…→Connected) ТОЛЬКО для превью-демо.
    // false = орб ходит в РЕАЛЬНЫЙ движок (TribeEngine), а не в ванильный ConnectionController. // AVPN
    property bool previewSim: false
    property bool simConnected: false
    property bool simConnecting: false

    // AVPN (фикс рассинхрона орба): состояние орба берём из TribeEngine (наша стейт-машина), а НЕ из
    // ванильного ConnectionController — иначе орб решал stop/start по чужому состоянию и расходился с
    // движком (повторный Connect делал stop, смена ноды «не коннектила»). Фолбэк на ConnectionController
    // только если движка нет (не наш кейс на проде).
    readonly property bool isOn:  previewSim ? simConnected
                                  : (hasEngine ? (TribeEngine.state === "connected") : ConnectionController.isConnected)
    readonly property bool isBusy: previewSim ? simConnecting
                                  : (hasEngine ? TribeEngine.busy : ConnectionController.isConnectionInProgress)
    // AVPN: «Connecting…»+спиннер — ТОЛЬКО на пути вверх. Движковый busy взводится и на stop(),
    // и при выключении орб мигал «Connecting…» (стоп быстрый — сбивало с толку, реш. 2026-07-03).
    // Направление — ИЗ ДВИЖКА (TribeEngine.stopping = busy && !wantConnected): переживает пересоздание
    // страницы (таб-свитч), покрывает отмену недоехавшего коннекта и teardown из шторки (selectAuto).
    // Гард на undefined — старый бинарь без свойства ведёт себя как раньше (busy = Connecting).
    readonly property bool engineStopping: hasEngine && TribeEngine.stopping === true
    // F1 (round 2): the intent waits for the physical network - the orb looks pending, the caption says why, a tap cancels
    readonly property bool waitingNet: hasEngine && TribeEngine.waitingUplink === true
    readonly property bool showBusy: (isBusy && !engineStopping) || waitingNet
    // Our own stop in flight (not a foreign transition with intent off): orb "Disconnecting…".
    readonly property bool engineOwnStopping: hasEngine && TribeEngine.ownStopping === true
    // Волна-4 (P1-4): подхват уже живой сессии — «Проверяем…», а не «Connecting…».
    readonly property bool adopting: hasEngine && TribeEngine.adopting === true
    // Connect audit 2026-11-04: the engine confirmed the live probe fails (red bars, no ms) while the
    // tunnel is up. The caption says so instead of promising a secure connection; orb unchanged.
    readonly property bool liveDeadNow: hasEngine && TribeEngine.liveDead === true
    // Device round of 142 (B2, airplane mode): the tunnel is kept through a network loss and the checks pause. While the
    // device is known to have no network the caption says so in the neutral colour - neither «Защита активна» nor the
    // amber «трафик не проходит» - and the ONLINE badge waits. Undefined on older binaries = as before.
    readonly property bool noNetHeld: isOn && hasEngine && TribeEngine.tunnelUpNoUplink === true
    // Device test of 142 (second round): while one attempt walks its candidates the engine says how far it got
    // (attemptChecked of attemptTotal; 0 / undefined = no walk - the caption stays «Подключаемся…»).
    // the shown node is not the person's choice (a manual pick replaced by another node); undefined on older binaries
    readonly property bool choiceElsewhere: curNode.choiceNodeId !== undefined && String(curNode.choiceNodeId) !== ""
                                            && curNode.choiceIsShown === false
    // the person chose a server (Scanner / server list tap): the card says so and offers the way back to Auto
    readonly property bool hasChoice: curNode.choiceNodeId !== undefined && String(curNode.choiceNodeId) !== ""
    // disconnected with a choice the engine already knows fails on this network (the node pool row's
    // lastAttemptFailed = the path ledger says suspect / dead here); the pool is read only while this can show
    readonly property bool choiceFailsHere: {
        if (!hasEngine || !hasChoice || isOn || isBusy || choiceElsewhere)
            return false
        const pool = TribeEngine.nodePool || []
        for (let i = 0; i < pool.length; ++i)
            if (pool[i] && String(pool[i].nodeId) === String(curNode.choiceNodeId))
                return pool[i].lastAttemptFailed === true
        return false
    }
    readonly property int attemptTotalNow: hasEngine && TribeEngine.attemptTotal !== undefined ? Number(TribeEngine.attemptTotal) : 0
    readonly property int attemptCheckedNow: hasEngine && TribeEngine.attemptChecked !== undefined ? Number(TribeEngine.attemptChecked) : 0

    // AVPN awg31-xray-v1: фаза «туннель поднят, но трафик ещё не подтверждён» (xray: «Подключено»
    // только после DNS+HTTPS через туннель — инвариант волны). Гард `=== true` — старый бинарь без
    // свойства ведёт себя как раньше. activeProtoNow/curProtoVersion — бейдж транспорта на карточке.
    readonly property bool verifyingNow: hasEngine && TribeEngine.verifying === true
    readonly property string activeProtoNow: hasEngine ? String(TribeEngine.activeProto || "") : ""
    // Plan v3 step 5 (features.node_scan): итог проверки пути через выход (GET /v1/whoami) —
    // "" | "checking" | "works" | "no_data" | "bypass" | "limited" (см. AvpnEngineQml pathCheck).
    // Гард String(... || "") — старый бинарь без свойства ведёт себя как раньше.
    readonly property string pathCheckNow: hasEngine ? String(TribeEngine.pathCheck || "") : ""
    // «Данные идут» (бейдж ONLINE) — одно свойство движка для главной и списка серверов (5.1.108):
    // туннель поднят, живая проба через туннель прошла или whoami сказал works; no_data/bypass и
    // подтверждённо мёртвая проба запрещают. От серверного флага node_scan не зависит.
    readonly property bool dataFlowingNow: isOn && !noNetHeld && hasEngine && TribeEngine.dataFlowing === true
    // Проверка не прошла, движок уже поднимает следующий путь той же попытки.
    readonly property bool nextPathNow: showBusy && !verifyingNow
                                        && (pathCheckNow === "no_data" || pathCheckNow === "bypass")
    readonly property string curProtoVersion: String(root.curNode.protoVersion || "")
    // 5.1.108: протокол под именем узла — активный, пока туннель поднят (в т. ч. на проверке трафика),
    // иначе тот, что поднимет следующий старт (страна или режим Amnezia/Xray выбраны; при «Авто» без
    // выбранной страны движок отдаёт пусто — бейджа нет, чтобы он не мигал между равными узлами).
    readonly property bool protoLive: (isOn || verifyingNow) && activeProtoNow.length > 0
    readonly property string shownProto: protoLive ? activeProtoNow : String(root.curNode.nextProto || "")
    readonly property string shownProtoVersion: protoLive ? curProtoVersion
                                                          : String(root.curNode.nextProtoVersion || "")

    // AVPN (haptics): терминальные отклики коннекта — по ФАЗЕ, не по isOn: при реконнекте из
    // пикера isOn мигает false→true, а фаза идёт on→busy→on (одна success в конце). Играет ТОЛЬКО
    // если взведено действием пользователя и app активно (Haptic.playArmed) — автофейловер и
    // фоновые реконнекты беззвучны.
    readonly property string hapticPhase: isOn ? "on" : (isBusy ? "busy" : "off")
    onHapticPhaseChanged: {
        if (hapticPhase === "on") Haptic.playArmed("success")
        else if (hapticPhase === "off") Haptic.playArmed("light")
    }

    signal requestTab(int index)
    signal requestSettings()
    signal requestNotifications()
    signal requestAdminServers()  // AVPN: админ-просмотр пула нод (только Dev.adminMode)
    signal requestServerPicker()  // AVPN: страница выбора сервера (замена шторки TribeNodeSheet)
    signal requestSupportChat(string draft)  // AVPN (store-flow 2026-07-11): CTA мобилок → чат с черновиком
    signal requestDoctor()        // AVPN (Доктор v1): кнопка «Доктор» → попап диагностики (хост PageStart)
    signal requestScanner()       // AVPN (Scanner): the home button «Сканер» -> PageScannerTribe on its choice, no scan (owner 02.12, after 145)
    signal requestScannerPage()   // AVPN (Scanner): the server card -> PageScannerTribe on its choice, no scan (owner 02.12)
    signal requestPremiumSheet(string reason) // AVPN two tiers: the global Premium sheet (PageStart) - "ru" | "ended"
    signal pageNotice(string text)            // a short notice: PageStart shows the top shade (the toast with the scanner off)

    // ── AVPN two tiers (plan docs/plans/2026-12-02-premium-tiers.md, contract 1.23.0; TribeEngine.tierAccess) ──
    // Every field comes from the server; an older server sends none and this page is as before: no tier line, the old
    // gold CTA, no promised day, «Доступ к сайтам РФ» follows the switch alone.
    readonly property var tierAccess: (hasEngine && TribeEngine.tierAccess) ? TribeEngine.tierAccess : ({})
    readonly property bool tierKnown: tierAccess.known === true
    readonly property string tierKind: String(tierAccess.tier || "")
    readonly property var accessCta: tierAccess.cta || ({})
    readonly property var promisedDay: tierAccess.promisedDay || ({})
    readonly property bool accessPromised: String(tierAccess.state || "") === "promised"
    // «Доступ к сайтам РФ» is a Premium right (18.12): locked only when the server says false; the switch is kept
    readonly property bool ruLocked: hasEngine && TribeEngine.ruDirectAllowed === false
    function isoDate(iso) {
        if (!iso) return null
        const d = new Date(String(iso))
        return isNaN(d.getTime()) ? null : d
    }
    // contract 1.23.1: the server's text of the tier line (access.plan_label) first; else the trial mark (access.trial -
    // the trial runs on premium), else the tier. An older server: «Premium» / «Basic».
    readonly property bool onTrial: tierAccess.trial === true
    readonly property string tierName: String(tierAccess.planLabel || "") !== "" ? String(tierAccess.planLabel)
                                       : onTrial ? qsTr("Пробный Premium")
                                       : tierKind === "basic" ? "Basic" : "Premium"
    // «до 14.01.2027»; the promised day: «обещанный день до 04.12 в 14:05»
    readonly property string tierDetail: {
        if (accessPromised) {
            const p = isoDate(promisedDay.activeUntil || tierAccess.endsAt)
            return p ? qsTr("обещанный день до %1 в %2").arg(Qt.formatDateTime(p, "dd.MM")).arg(Qt.formatDateTime(p, "HH:mm"))
                     : qsTr("обещанный день")
        }
        const d = isoDate((onTrial && tierAccess.trialEndsAt) || tierAccess.endsAt || (hasEngine ? TribeEngine.subExpiresAt : ""))
        return d ? qsTr("до %1").arg(Qt.formatDateTime(d, "dd.MM.yyyy")) : ""
    }
    // features.tiers_ui (/v1/config, default false) draws the tier line, badges, locks and the Premium sheet
    readonly property bool tiersUi: tierAccess.ui === true
    readonly property bool showTierLine: tiersUi && tierKnown && subLoadedNow && !subExpired
    // the end of access said honestly (lab section 6): the grace hour while the tunnel holds, then the moment it ended
    readonly property string accessCaption: {
        const st = String(tierAccess.state || "")
        const end = isoDate(tierAccess.endsAt)
        if (!end) return ""
        if (st === "grace") {
            const g = isoDate(tierAccess.graceUntil)
            if (!g)
                return qsTr("Доступ закончился в %1").arg(Qt.formatDateTime(end, "HH:mm"))
            // a grace that ends on another day (24 h for builds before the short grace) says its date
            return g.toDateString() === end.toDateString()
                   ? qsTr("Доступ закончился в %1 — VPN отключится в %2").arg(Qt.formatDateTime(end, "HH:mm")).arg(Qt.formatDateTime(g, "HH:mm"))
                   : qsTr("Доступ закончился в %1 — VPN до %2, %3").arg(Qt.formatDateTime(end, "HH:mm"))
                         .arg(Qt.formatDateTime(g, "dd.MM")).arg(Qt.formatDateTime(g, "HH:mm"))
        }
        if (st === "expired")
            return qsTr("Доступ закончился %1 в %2").arg(Qt.formatDateTime(end, "dd.MM")).arg(Qt.formatDateTime(end, "HH:mm"))
        return ""
    }
    // «Обещанный платёж — ещё 1 день» (plan 3, 18.7; contract 1.23.0): drawn only when the server says available and
    // features.promised_day is on; its words come from the server (access.promised_day.label / note)
    readonly property bool showPromise: subExpired && promisedDay.available === true && tierAccess.promisedDayOn === true
    readonly property bool promiseBusy: hasEngine && TribeEngine.promisedDayBusy === true
    // the server's renewal button (access.cta): the same words on every platform; absent - today's gold CTA
    readonly property bool serverCta: accessCta.present === true

    // AVPN: центр уведомлений — счётчик непрочитанных. Реальные пуши (#9) идут через мост
    // AvpnPush (APNs/FCM → C++ → QML). В dev-превью моста нет → фолбэк 2 (mock-бейдж).
    readonly property bool hasPush: (typeof AvpnPush !== "undefined")
    readonly property int unreadCount: hasPush ? Number(AvpnPush.unreadCount) : 2

    // AVPN: бейдж подписки. Реактивные Q_PROPERTY на TribeEngine (NOTIFY changed): trafficUsed/
    // trafficLimit/daysLeft/subActive — читают загруженную Subscription через движок. Гард на
    // undefined-движок (dev-превью) с литеральными фолбэками.
    readonly property bool hasEngine:     (typeof TribeEngine !== "undefined")
    // Волна-2: «экран виден». На macOS Qt.application.state — фокус приложения, не видимость окна
    // (qcocoa шлёт только didBecomeActive/didResignActive); на десктопе берём состояние окна.
    readonly property bool uiOnScreen: (Qt.platform.os === "osx" || Qt.platform.os === "windows" || Qt.platform.os === "linux")
        ? (Window.visibility !== Window.Minimized && Window.visibility !== Window.Hidden)
        : Qt.application.state === Qt.ApplicationActive
    // AVPN (оплата): гард двойного тапа по золотой CTA — ждём cabinetLinkReady (приходит всегда).
    property bool ctaLinking: false
    readonly property real trafficUsedB:  hasEngine ? Number(TribeEngine.trafficUsed)  : 0
    readonly property real trafficLimitB: hasEngine ? Number(TribeEngine.trafficLimit) : 0
    readonly property bool subActive:     (hasEngine && TribeEngine.subActive !== undefined) ? TribeEngine.subActive : true
    // AVPN (store-flow, 2026-07-09): store-сборка (-DTRIBE_STORE_BUILD=ON) — золотая CTA ведёт
    // НЕ в web-кабинет, а в Настройки на карточку «Активировать ключ» (+ чат поддержки там же).
    readonly property bool storeBuild:    root.hasEngine && TribeEngine.storeBuild === true
    // Решение владельца 2026-07-11: на iOS/Android оплата ТОЛЬКО через чат поддержки (все сборки) —
    // золотая CTA открывает чат с черновиком «Хочу продлить доступ» (отправляет юзер САМ, автоответчик
    // бэка отвечает персональной ссылкой). Web-кабинет из приложения — только desktop.
    readonly property bool mobilePlatform: Qt.platform.os === "ios" || Qt.platform.os === "android"
    // AVPN: триал/подписка исчерпаны → монетизационный CTA «Получить ключ» вместо ротации.
    // Исчерпан, если: подписка неактивна, ИЛИ дней не осталось (0), ИЛИ лимит трафика выбран.
    // Гейт daysLeft >= 0: ПОКА данные не загружены (пустой снапшот, daysLeft = -1) CTA не показываем —
    // «не знаем» ≠ «истёк»; после foreground-рефетча /v1/subscription состояние догонит правду.
    // AVPN (перенос «как SIM»): подписка уехала на другое устройство (бэк отвечает 410) — главная
    // ведёт себя как при закончившейся подписке: золотая CTA вместо ротации (числа бейджа могут
    // быть стейл из LKG — им не верим, 410 терминален).
    readonly property bool transferredAwayNow: root.hasEngine && TribeEngine.transferredAway === true
    // AVPN (баг 2026-07-10): subMissing — бэк авторитетно ответил «подписки нет» (200, nodes:[]).
    // Без него устройство с expires_at:null (daysLeft = -1) не проходило гейт daysLeft >= 0 и
    // вместо CTA видело вечную «загрузку» (ни серверов, ни оффера) до перезахода.
    readonly property bool subMissingNow: root.hasEngine && TribeEngine.subMissing === true
    // AVPN (жалоба 2026-09-29 «пишет безлимит, а серверов нет»): «не загружено» ≠ «безлимит».
    // До первого разобранного тела подписки лимит 0 и дни -1 значат «не знаем» — шапка и карточка
    // говорят «Загрузка…» / «Нет связи»; «∞» остаётся только у ЗАГРУЖЕННОЙ подписки с лимитом 0
    // (unlimited-группы). dev-превью без движка — как загруженная (литеральные фолбэки).
    readonly property bool subLoadedNow: !root.hasEngine || TribeEngine.subLoaded === true
    readonly property bool subOfflineNow: root.hasEngine && TribeEngine.subOffline === true
    // AVPN (sub-grace): движок сам погасил туннель «подписка истекла и грейс прошёл» —
    // подпись у орба показывает причину вместо обычного «Подключиться…». Флаг живёт в движке
    // (сбрасывается явным start()), поэтому переживает пересоздание страницы.
    readonly property bool subEnforcedStopNow: root.hasEngine && TribeEngine.subEnforcedStop === true
    // AVPN (белые списки, сценарий 16 спеки): активный РКН-режим whitelist — данные подписки
    // в эпизоде это стейл-LKG, а платёжный web-link при мёртвой сети не откроется → золотая
    // CTA и update-баннер подавлены (гейты ниже), подпись у орба объясняет причину.
    readonly property bool whitelistModeNow: root.hasEngine && TribeEngine.whitelistMode === true
    readonly property bool subExpired: root.hasEngine && !root.whitelistModeNow && (root.transferredAwayNow
                              || root.tierAccess.devExpired === true   // developer builds' tier patch only (test rig)
                              || root.subMissingNow
                              || (TribeEngine.daysLeft >= 0 && (!root.subActive
                              || (TribeEngine.daysLeft === 0)
                              || (root.trafficLimitB > 0 && root.trafficUsedB >= root.trafficLimitB))))
    // Причина CTA для текста кнопки: подписка/срок живы, кончился ТОЛЬКО трафик → «Продлить трафик»
    // (иначе юзер видит «Обновить ключ» при непросроченном сроке и не понимает, что случилось —
    // реальный кейс did=40: expires_at в будущем, а 4 GiB триала выбраны). Гард как у subExpired:
    // при !hasEngine subExpired=false → до TribeEngine не дойдёт (короткое замыкание). // AVPN
    readonly property bool ctaTrafficOnly: root.subExpired && root.subActive
                              && (TribeEngine.daysLeft !== 0)
                              && (root.trafficLimitB > 0 && root.trafficUsedB >= root.trafficLimitB)
    // остаток трафика: «∞» при безлимите/неизвестно (limit 0 или NaN). Компактно: ≥1024 ГиБ → «N TB»,
    // иначе «N GB»; хвост «.0» убираем (чтобы влезало в узкое macOS-окно). Двоичная база (ГиБ, бэк подтвердил).
    function fmtTrafficLeft() {
        if (!hasEngine) return "3.2 GB"                // dev-превью: литеральный фолбэк
        if (!subLoadedNow) return subOfflineNow ? qsTr("Нет связи") : qsTr("Загрузка…")
        // безлимит (подписка загружена, лимит 0): «UNLIM» (owner 02.12, plan 18.8 - also the trial)
        if (!(trafficLimitB > 0)) return "UNLIM"
        var leftB = Math.max(0, trafficLimitB - trafficUsedB)
        if (isNaN(leftB)) return "∞"
        var gib = leftB / 1073741824                   // 1024³
        if (gib >= 1024)
            return (gib / 1024).toFixed(1).replace(/\.0$/, "") + " TB"
        return gib.toFixed(1).replace(/\.0$/, "") + " GB"
    }
    // daysLeft<0 = бессрочно/неизвестно → «∞»; иначе «N дн.»
    readonly property string daysLeftText: !hasEngine ? qsTr("12 дн.")
                              : (TribeEngine.daysLeft >= 0 ? qsTr("%1 дн.").arg(TribeEngine.daysLeft)
                                                          : qsTr("∞"))

    // AVPN: реальный сервер из подписки (карточка внизу). Гард на undefined currentNode (иначе краш).
    readonly property var curNode: (hasEngine && TribeEngine.currentNode) ? TribeEngine.currentNode
                                             : ({ region: "", ip: "", hasNode: false })

    // iOS: PageController.safeArea* реализован только для Android → берём максимум с SafeArea
    // (Qt 6.9+, реактивный UIKit-инсет). БЕЗ этого на холодном старте iOS PageController=0 →
    // верх съезжает под чёлку, и «чинится» только после пересоздания страницы (смена вкладки).
    readonly property real safeTop: Math.max(PageController.safeAreaTopMargin, SafeArea.margins.top)

    // Мобайл: сцена (орб + горы + подпись) опущена на ~20% высоты экрана, но так, чтобы
    // подпись не наезжала на карточку сервера (низ сцены ≥ 24px над bottomBlock).
    // Шапку, бейдж, карточку и кнопку не трогаем (реш. 2026-06-11).
    readonly property bool isMobile: Qt.platform.os === "ios" || Qt.platform.os === "android"
    readonly property real sceneShift: {
        if (!isMobile) return 0
        // невысокие экраны (15 Pro / 14 и ниже): места под сцену не хватает — сжатие вверх (ниже)
        if (sceneDeficit > 0) return -sceneOrbSqueeze
        // орб теперь под баннером АнтиВПН: header (safeTop+16+40) + отступ lg (24) + баннер (68)
        // + 56 (кольцо 32 + зазор lg) — база на 72 ниже старой (76)
        var orbBase = safeTop + 16 + 40 + 24 + 68 + 56
        var captionBottom = orbBase + 256 + 30 + 18   // орб + отступ подписи + высота подписи
                            + (root.showTierLine ? root.tierLineRoom : 0)   // AVPN two tiers: the tier line under it
        var maxShift = bottomBlock.y - captionBottom - 24
        // прежний целевой сдвиг (~20% высоты − 44) уменьшен ещё на 72 — ровно настолько сцену
        // уже опустил баннер сверху (итого −116)
        return Math.max(0, Math.min(Math.round(root.height * 0.20) - 116, maxShift))
    }
    // AVPN (девайс-фидбек 2026-09-29, iPhone 15 Pro): подпись «Защита активна…» наезжала на
    // карточку — формула выше умеет только опускать сцену и при нехватке места давала 0. По РЕАЛЬНОЙ
    // геометрии: между баннером АнтиВПН и bottomBlock должны влезть отступ орба (32 + lg), орб,
    // отступ подписи (30), подпись и минимум 16 до карточки. Не влезает — сначала поджимаем отступ
    // над орбом (до 16), затем отступ подписи (до 16). Большие экраны сюда не попадают (дефицит 0).
    readonly property real sceneRoom: bottomBlock.y - (autoVpnCard.y + autoVpnCard.height)
                                      - (32 + Theme.space.lg) - orb.height - 30
                                      - connectCaption.implicitHeight - 16
                                      - (root.showTierLine ? root.tierLineRoom : 0)
    readonly property real sceneDeficit: isMobile ? Math.max(0, -sceneRoom) : 0
    // AVPN two tiers (lab section 1): the caption rises by 18 and the tier line (24) stands 10 under it - 16 more below
    readonly property real tierLineRoom: 10 + 24 - 18
    readonly property real sceneOrbSqueeze: Math.min(sceneDeficit, 32 + Theme.space.lg - 16)
    readonly property real sceneCaptionSqueeze: Math.min(sceneDeficit - sceneOrbSqueeze, 30 - 16)

    // «Заменить сервер» (refreshBtn): a live connection -> the next live node (rotateNext, CONNECT-INVARIANTS §11);
    // off or an ended attempt -> the server choice; busy -> nothing. One function, so a test harness presses exactly
    // this button. Returns what it did.
    // Owner 02.12, with the Scanner on: a live connection -> the background scan picks a proven server that is not the
    // live one, else the next one of the list (ScanReplace.qml, §32 p. 13); off -> the Scanner page, no scan (the server
    // choice is the Scanner). The decision: ScanReplacePick.pressAction.
    function onReplaceServerClicked() {
        const a = ScanReplacePick.pressAction({
            hasEngine: root.hasEngine, busy: root.hasEngine && TribeEngine.busy === true, running: ScanReplace.running,
            isOn: root.isOn, scanner: ScanSwitches.scanner, hasScanner: typeof TribeScanner !== "undefined" })
        if (a === "server_choice")
            root.requestServerPicker()
        else if (a === "scanner_open")
            root.requestScanner()
        else if (a === "scan_replace" && !ScanReplace.start())
            return "busy"
        else if (a === "rotate_next")
            TribeEngine.rotateNext()   // round-robin на следующую живую ноду (заворот) // AVPN
        return a
    }
    // The server card's tap (owner 02.12): with the Scanner on it opens the Scanner page on its choice (no scan; the
    // old server list stays one tap away there, «Все серверы»); Scanner off - the server list, as before. Without a
    // subscription the tap only retries it now (complaint 2026-09-29). Returns what it did.
    function onServerCardClicked() {
        if (root.subOfflineNow) {
            Haptic.play("light")
            TribeEngine.kickBootstrap()
            return "retry_subscription"
        }
        if (ScanSwitches.scanner) {
            root.requestScannerPage()
            return "scanner"
        }
        root.requestServerPicker()
        return "server_choice"
    }

    function onOrbClicked() {
        if (!previewSim && typeof TribeEngine !== "undefined") {
            // AVPN (белые списки): тап по коннекту при активном режиме — вернуть попап-объяснение
            // (юзер мог забыть, почему не работает), саму попытку НЕ блокируем (§3.5 спеки:
            // вдруг детект устарел — попытка идёт своим чередом).
            if (TribeEngine.whitelistMode === true)
                TribeEngine.setWhitelistAcked(false)
            // The tap policy lives in the engine (orbTap -> decideOrbTap, journaled as orb_tap):
            // off -> start, a shown "Connected" -> stop, "Checking…" -> ignored, our own stop in
            // flight ("Disconnecting…") -> the stop is re-issued, never a restart (as upstream).
            // Haptics only for a real start/stop: medium on, light off; arm() guards the terminal
            // feedback (success/light/error on the actual transition).
            const decision = String(TribeEngine.orbTap())
            if (decision === "start" || decision === "stop") {
                Haptic.play(decision === "start" ? "medium" : "light")
                Haptic.arm()
            }
            return
        }
        Haptic.play(!(isOn || isBusy) ? "medium" : "light")
        Haptic.arm()
        if (previewSim) {
            if (simConnected) { simConnected = false; return }
            simConnecting = true; simTimer.restart()
        } else if (ServersUiController.getServersCount() === 0) {
            // нет ни движка, ни конфигурации — не уводим в ванильный wizard.
            // Гостевой trial (без аккаунта) подключится вместе с control plane (POST /v1/trial).
            PageController.showNotificationMessage(qsTr("Серверы сервиса запускаются — пробный доступ появится в ближайшем обновлении, аккаунт не нужен"))
        } else {
            ConnectionController.connectButtonClicked()
        }
    }

    // ошибки движка: тост показывает host-обработчик в PageStart (единая точка, работает
    // на любой вкладке) — здесь ТОЛЬКО побочный эффект хаптики, тост не дублировать
    Connections {
        target: typeof TribeEngine !== "undefined" ? TribeEngine : null
        ignoreUnknownSignals: true
        function onError(message) {
            Haptic.playArmed("error") // AVPN (haptics): ошибка коннекта после действия юзера
        }
        // AVPN upstream nodes (release A): the app left a provider node and is connecting the next one -
        // the short non-blocking toast (closes by itself), never the error pop-up. Only an upstream node
        // emits it (features.upstream_nodes off: never).
        function onNotice(message) {
            if (!ScanSwitches.scanner)   // Scanner on: the top shade in PageStart shows it on every page
                PageController.showNotificationMessage(message)
        }
        // AVPN (device_fingerprint): rehome-гейт 403 при переносе по диплинку/QR — диплинк может
        // прилететь, когда живёт только эта вкладка. Терминально: тост без ретраев.
        function onFingerprintMismatch() {
            PageController.showErrorMessage(qsTr("Это устройство привязано к другому аккаунту. Обратитесь в поддержку — мы поможем."))
        }
        // AVPN (оплата): ссылка web-кабинета готова (успех или fallback). Гард по ctaLinking —
        // сигнал общий на движок, не реагируем на запросы других страниц (кнопка в Настройках).
        function onCabinetLinkReady(url) {
            if (!root.ctaLinking) return
            root.ctaLinking = false
            Qt.openUrlExternally(url)
        }
        // AVPN two tiers: the promised day's answer - a short notice; on "ok" the engine fetches the subscription again
        // and the screen follows it (the access block, the tier line «обещанный день до …»)
        function onPromisedDayFinished(outcome) {
            if (outcome === "ok") {
                Haptic.play("success")
                root.pageNotice(qsTr("Обещанный день включён — можно подключаться"))
                return
            }
            Haptic.play("error")
            // contract 1.23.0: 409 not_expired | debt_unpaid | cooldown | fingerprint_cooldown | no_fingerprint |
            // traffic_exhausted | ip_limit | capacity | already_granted; 403 blocked | brand; 404 disabled
            root.pageNotice(outcome === "network" ? qsTr("Нет связи с Tribe — попробуйте ещё раз")
                            : (outcome === "cooldown" || outcome === "fingerprint_cooldown" || outcome === "already_granted")
                              ? qsTr("Обещанный день уже был — снова можно позже")
                            : outcome === "debt_unpaid" ? qsTr("Прошлый обещанный день ещё не оплачен")
                            : outcome === "not_expired" ? qsTr("Доступ ещё действует")
                            : outcome === "capacity" ? qsTr("Сейчас все места заняты — попробуйте через несколько минут")
                            : qsTr("Обещанный день сейчас недоступен"))
        }
        // AVPN (sub-grace): движок сам погасил туннель — подписка истекла и грейс прошёл.
        // Готовый механизм тостов страницы; подпись у орба дублирует причину (subEnforcedStopNow).
        function onSubscriptionEnforcedStop() {
            PageController.showNotificationMessage(
                qsTr("VPN отключён: подписка истекла. Продлите доступ, чтобы продолжить."))
        }
        // AVPN (macOS): обнаружен другой активный VPN → конфликт маршрутов/демонов. Предупреждаем.
        function onVpnConflict(name) {
            PageController.showNotificationMessage(
                qsTr("Обнаружен другой активный VPN (%1). Отключите его — Tribe VPN может не подключиться из-за конфликта.").arg(name))
        }
    }

    // AVPN (Task 13): активация после покупки по диплинку → re-fetch подписки (бейдж оживёт).
    Connections {
        target: (typeof AvpnDeepLink !== "undefined") ? AvpnDeepLink : null
        ignoreUnknownSignals: true
        function onActivated(token, accountId) {
            if (typeof TribeEngine !== "undefined" && typeof TribeEngine.bootstrap === "function")
                TribeEngine.bootstrap()
            PageController.showNotificationMessage(qsTr("Доступ активирован на этом устройстве"))
        }
    }

    // AVPN (оплата): возврат приложения в foreground (например, из Safari после оплаты в кабинете) —
    // освежить ЧАСЫ УСТРОЙСТВА (GET /v1/subscription, их продлевает платёж): новый expires_at/трафик
    // приедет в бейдж, CTA «Обновить ключ» погаснет сам. refreshAccount — справочно (account_id,
    // списки в Настройках), в бейдж НЕ пишет. Троттл 30с, чтобы не дёргать бэк на каждый свап
    // приложений. Синхронный bootstrap() тут по-прежнему НЕ зовём (блокирующий QEventLoop в момент
    // резюма — риск watchdog, CONNECT-INVARIANTS); вместо него kickBootstrap — он лишь поджимает
    // таймер ретрая, если подписка ТАК И НЕ загрузилась (фикс «на сотовой ∞ навсегда»), и no-op
    // после успеха. ВНЕ троттла: дёшев, а ждать 30с с пустым пулом нельзя.
    // Волна-4 (2026-09-29, P2-4): выход на экран обрабатывает ОДИН координатор в движке
    // (AvpnEngineQml: только возврат после реальной заморозки/скрытия, дебаунс 1 с, одна пачка:
    // kickBootstrap + подписка с троттлом + конфиг раз в 15 мин). Раньше здесь был второй
    // обработчик (ещё refreshSubscription + refreshAccount на КАЖДЫЙ Inactive→Active) — 5–8
    // запросов на открытие, их таймауты кормили смену API-эджа.

    // AVPN (Task 11): bootstrap НЕ зовём из Component.onCompleted — он делает блокирующий сетевой
    // вызов (вложенный QEventLoop), а во время построения QML это вызывает re-entrancy и краш
    // (QQuickItem::setFocus на недостроенном элементе). Движок сам дефер-вызывает bootstrap из
    // конструктора уже ПОСЛЕ показа окна (QTimer::singleShot) — безопасно, как обычный start().
    Timer { id: simTimer; interval: 1500; onTriggered: { root.simConnecting = false; root.simConnected = true } }

    // AVPN RU-direct: «Доступ к сайтам РФ» shows the engine's value (BypassMaster.h, owner 26.11: the stored switch, on when
    // absent). This page does not store the switch (its old QtCore Settings object wrote the default on the first load);
    // the one writer is TribeEngine.setBypassMasterOn. Without an engine (preview) it shows on.
    readonly property bool ruAccessOn: hasEngine ? TribeEngine.bypassMasterOn === true : true
    // Whether the mode's sites go directly here (RouteBudget.h): false only on Android 13+ at a route budget of 0, where
    // the mode's apps layer alone works - the card's secondary line says so (owner 26.11). Preview: true.
    readonly property bool ruSitesDirect: hasEngine ? TribeEngine.bypassSitesDirect === true : true
    // The caption says what is applied (round 59 review, finding 1): only with the switch ON and the site routes not
    // applied - off, every app goes through the VPN and the card keeps its offer line.
    readonly property bool ruAppsOnlyCaption: ruAccessOn && !ruSitesDirect

    // AVPN: иконка «RU-шар» (редизайн 2026-07-02, по эталон-скрину): тёмная скруглённая плитка,
    // внутри круг с мягким диагональным сине-красным градиентом (RU-мотив, НЕ триколор-полосы)
    // и белым «RU». Хардкод-цвета шара — сценические (бренд-мотив, вне палитры токенов).
    component AutoVpnIcon: Item {
        id: avIcon
        property bool active: true
        property bool locked: false   // AVPN two tiers: Basic - the ball dimmed to .55 (lab card «ru-access»)
        // круглая подложка — РОВНО по контуру шара (совпадающие круги); видна когда шар притушен.
        // Сам Item остаётся 52×52 для выравнивания 1:1 с иконкой карточки сервера
        Rectangle {
            width: ruBall.width; height: ruBall.height
            anchors.centerIn: parent
            radius: width / 2
            color: Qt.rgba(0x0F/255, 0x17/255, 0x2A/255, 0.8)
        }
        // круг-шар с градиентом (~87% подложки — тонкий тёмный кант; синий верх-право → красный низ-лево).
        // Ширина ЧЁТНАЯ: нечётная в чётном родителе даёт полупиксельный офсет, и слой-маска
        // снапится к пикселю не так, как кольцо → шар «уезжает» влево-вверх от контура.
        Item {
            id: ruBall
            width: 2 * Math.round(avIcon.width * 0.87 / 2); height: width
            anchors.centerIn: parent
            opacity: avIcon.locked ? 0.55 : (avIcon.active ? 1.0 : 0.4)
            Behavior on opacity { NumberAnimation { duration: Theme.motion.normal } }
            layer.enabled: true
            layer.effect: Fx.OpacityMask {
                maskSource: Rectangle { width: ruBall.width; height: ruBall.height; radius: width / 2 }
            }
            Fx.LinearGradient {
                anchors.fill: parent
                start: Qt.point(width * 0.85, 0); end: Qt.point(width * 0.15, height)
                gradient: Gradient {
                    GradientStop { position: 0.0;  color: "#4E7FCB" }   // scenic: RU-шар синий
                    GradientStop { position: 0.45; color: "#4E7FCB" }
                    GradientStop { position: 1.0;  color: "#C1524E" }   // scenic: RU-шар красный
                }
            }
            Text {
                anchors.centerIn: parent
                text: "RU"; color: "white"
                font.family: Theme.font.display
                font.pixelSize: Math.round(parent.height * 0.42)
                font.weight: Theme.font.wBold
            }
        }
        // контурное кольцо вокруг шара: НЕ по самому краю (там его съедает антиалиасинг маски),
        // а с зазором 2px — тонкий читаемый контур, концентричный шару
        Rectangle {
            width: ruBall.width + 6; height: width   // чётная ширина — интовый офсет центрирования
            anchors.centerIn: parent
            radius: width / 2
            color: "transparent"
            border.width: 1; border.color: Qt.rgba(0x64/255, 0x74/255, 0x8B/255, 0.55)
        }
    }

    // ── фон ─────────────────────────────────────────────────────────────
    Rectangle { anchors.fill: parent; color: Theme.color.bg800 }

    // ── звёздное небо (full-bleed, верхняя зона) ────────────────────────
    Item {
        id: starField
        anchors.top: parent.top; anchors.left: parent.left; anchors.right: parent.right
        height: 400; clip: true; z: 0   // выше = звёзды тянутся ниже, ближе к орбу
        property var starsData: []
        Component.onCompleted: {
            var arr = []
            for (var i = 0; i < 32; i++)
                arr.push({ tx: Math.random(), ty: Math.random() * 0.6,
                           s: Math.random() * 1.8 + 1, o: Math.random() * 0.6 + 0.15,
                           d: Math.random() * 2600 })
            starsData = arr
        }
        Repeater {
            model: starField.starsData
            delegate: Rectangle {
                width: modelData.s; height: modelData.s; radius: width / 2; color: "white"
                x: modelData.tx * starField.width; y: modelData.ty * starField.height
                opacity: modelData.o
                SequentialAnimation on opacity {
                    // Волна «как апстрим» (2026-09-28): мерцание — только при активном окне. Бесконечные
                    // анимации звёзд крутили рендер и в фоне (подозрение на ~10% CPU у Mac владельца, 28.09).
                    // Волна-2: на macOS ApplicationActive = фокус, не видимость; берём видимость окна.
                    running: !Theme.motion.reduceMotion && root.uiOnScreen
                    loops: Animation.Infinite
                    NumberAnimation { from: modelData.o; to: modelData.o * 0.25; duration: 1400; easing.type: Easing.InOutSine }
                    NumberAnimation { from: modelData.o * 0.25; to: modelData.o; duration: 1400; easing.type: Easing.InOutSine }
                    PauseAnimation { duration: modelData.d }
                }
            }
        }
        Rectangle {
            anchors.fill: parent
            gradient: Gradient {
                GradientStop { position: 0.0; color: Qt.rgba(0x1E/255, 0x3A/255, 0x8A/255, 0.10) }
                GradientStop { position: 0.55; color: "transparent" }
                GradientStop { position: 1.0; color: Theme.color.bg800 }
            }
        }
    }

    // ── header: бренд-марк + Tribe VPN + бейдж подписки ─────────────────
    Item {
        id: header
        anchors.top: parent.top; anchors.left: parent.left; anchors.right: parent.right
        anchors.topMargin: 16 + root.safeTop
        anchors.leftMargin: Theme.space.xl; anchors.rightMargin: Theme.space.lg
        height: 40; z: 10

        Item {
            id: brand
            anchors.left: parent.left; anchors.verticalCenter: parent.verticalCenter
            width: brandMark.width + 10 + brandText.width
            height: brandText.height

            Row {  // brand-mark: 5 баров сигнала (пропорции лого-SVG 16/28/36/26/18), высота = капсам,
                   // низ баров — на базовой линии wordmark (одна линия с текстом)
                id: brandMark
                anchors.left: parent.left
                anchors.bottom: brandText.baseline
                spacing: 2
                Rectangle { width: 3; height: 7;  radius: 1.5; color: "#EEF3F9";        anchors.bottom: parent.bottom }
                Rectangle { width: 3; height: 12; radius: 1.5; color: "#EEF3F9";        anchors.bottom: parent.bottom }
                Rectangle { width: 3; height: 16; radius: 1.5; color: root.blueAccent;  anchors.bottom: parent.bottom }
                Rectangle { width: 3; height: 12; radius: 1.5; color: "#EEF3F9";        anchors.bottom: parent.bottom }
                Rectangle { width: 3; height: 8;  radius: 1.5; color: "#EEF3F9";        anchors.bottom: parent.bottom }
            }
            Text {
                id: brandText
                anchors.left: brandMark.right; anchors.leftMargin: 10
                text: "Tribe VPN"; color: "#EEF3F9"
                font.family: Theme.font.display; font.pixelSize: Theme.font.h2; font.weight: Theme.font.wExtra
                font.letterSpacing: Theme.font.trackTight * Theme.font.h2
            }
        }
        // AVPN: админ-вход в просмотр пула нод (server/stack, vector). Только Dev.adminMode.
        // Маленькая иконка справа от бренда; тап → requestAdminServers() → PageLocationsTribe (админ).
        Rectangle {
            id: adminServersBtn
            visible: Dev.adminMode
            anchors.left: brand.right; anchors.leftMargin: Theme.space.md
            anchors.verticalCenter: parent.verticalCenter
            width: 36; height: 36
            radius: Theme.radius.pill
            color: adminMa.containsMouse ? Theme.color.surface2 : Theme.color.surface1
            border.width: 1; border.color: Theme.color.border
            Behavior on color { ColorAnimation { duration: 160 } }
            // иконка «server/stack» (Tabler "stack", 24-grid → 22px)
            Shape {
                anchors.centerIn: parent
                width: 22; height: 22
                preferredRendererType: Shape.CurveRenderer
                ShapePath {
                    strokeColor: Theme.color.text1; fillColor: "transparent"; strokeWidth: 1.7
                    capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                    PathSvg { path: "M12 3 L21 8 L12 13 L3 8 Z M3 12 L12 17 L21 12 M3 16 L12 21 L21 16" }
                }
            }
            MouseArea { id: adminMa; anchors.fill: parent; hoverEnabled: true
                cursorShape: Qt.PointingHandCursor; onClicked: root.requestAdminServers() }
        }

        // бейдж подписки + колокол уведомлений (прижаты вправо одной Row); // AVPN
        Row {
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            spacing: Theme.space.sm

            // бейдж подписки (одна строка): остаток трафика (real) + дни (real daysLeft).
            // тап → Профиль (заменяет шестерёнку). subActive гейтит цвет рамки.
            // Отступы компактные (md внутри, sm до колокола): широкий текст «9.8 TB · 369 дн.»
            // с жирным паддингом визуально уползал к логотипу, отрываясь от колокола.
            Rectangle {
                anchors.verticalCenter: parent.verticalCenter
                width: statRow.width + 2 * Theme.space.md
                height: 36
                radius: Theme.radius.pill
                color: statMa.containsMouse ? Theme.color.surface2 : Theme.color.surface1
                border.width: 1
                // до загрузки подписки рамка нейтральная («Загрузка…»), жёлтая — «Нет связи» и истёкшая
                border.color: root.subOfflineNow ? Theme.color.warning
                            : (!root.subLoadedNow || root.subActive) ? Theme.color.border : Theme.color.warning
                Behavior on color { ColorAnimation { duration: 160 } }
                Row {
                    id: statRow
                    anchors.centerIn: parent
                    spacing: Theme.space.sm
                    Text { text: root.fmtTrafficLeft(); color: root.subLoadedNow ? Theme.color.text1 : Theme.color.text2; font.family: Theme.font.mono; font.pixelSize: 13; anchors.verticalCenter: parent.verticalCenter }
                    Rectangle { visible: root.subLoadedNow; width: 3; height: 3; radius: 1.5; color: root.slate500; anchors.verticalCenter: parent.verticalCenter }
                    Text { visible: root.subLoadedNow; text: root.daysLeftText; color: Theme.color.text1; font.family: Theme.font.mono; font.pixelSize: 13; anchors.verticalCenter: parent.verticalCenter }
                }
                MouseArea { id: statMa; anchors.fill: parent; hoverEnabled: true
                    cursorShape: Qt.PointingHandCursor; onClicked: root.requestSettings() }
            }

            // колокол уведомлений (vector Tabler "bell") + бейдж непрочитанных
            Rectangle {
                id: bellBtn
                anchors.verticalCenter: parent.verticalCenter
                width: 36; height: 36
                radius: Theme.radius.pill
                color: bellMa.containsMouse ? Theme.color.surface2 : Theme.color.surface1
                border.width: 1; border.color: Theme.color.border
                Behavior on color { ColorAnimation { duration: 160 } }
                // путь в сетке 24 → шейп 24×24, масштаб ВОКРУГ ЦЕНТРА (иначе иконка уезжала
                // вправо-вниз: центр 24-пути = 12, центр 22-бокса = 11). // AVPN
                Shape {
                    anchors.centerIn: parent
                    width: 24; height: 24
                    scale: 22 / 24; transformOrigin: Item.Center
                    preferredRendererType: Shape.CurveRenderer
                    ShapePath {
                        strokeColor: Theme.color.text1; fillColor: "transparent"; strokeWidth: 1.7
                        capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                        PathSvg { path: "M6 8 a6 6 0 0 1 12 0 c0 7 3 9 3 9 H3 s3 -2 3 -9z M10.5 21 a2 2 0 0 0 3 0" }
                    }
                }
                // бейдж непрочитанных (красный кружок с числом)
                Rectangle {
                    visible: root.unreadCount > 0
                    width: 16; height: 16; radius: 8
                    color: Theme.color.danger
                    anchors.right: parent.right; anchors.top: parent.top
                    anchors.rightMargin: -2; anchors.topMargin: -2
                    Text {
                        anchors.centerIn: parent
                        text: root.unreadCount > 9 ? "9+" : String(root.unreadCount)
                        color: "#FFFFFF"
                        font.family: Theme.font.body; font.pixelSize: 10; font.weight: Theme.font.wBold
                    }
                }
                MouseArea { id: bellMa; anchors.fill: parent; hoverEnabled: true
                    cursorShape: Qt.PointingHandCursor; onClicked: root.requestNotifications() }
            }
        }
    }

    // AVPN (реш. владельца 2026-09-23): верхний баннер обновления убран — обновление показывает
    // TribeUpdateCard на месте карточки сервера (нижний блок, см. serverCard).

    // AVPN backend-first-3 (Task 7): incident-баннер из подписанного /v1/config (strings.
    // incident_text_<lang>) — оповещение об инцидентах ВСЕМ (вкл. анонимов без enrollment).
    // Тот же приём, что updateBanner (:492-496): скрытый схлопывается в implicitHeight 0 и
    // topMargin 0 — autoVpnCard/orb не двигаются ни на пиксель; видимый вставляет себя в
    // якорную цепочку updateBanner → incidentBanner → autoVpnCard без правки констант sceneShift.
    TribeIncidentBanner {
        id: incidentBanner
        anchors.top: header.bottom
        anchors.topMargin: visible ? Theme.space.md : 0
        anchors.left: parent.left; anchors.right: parent.right
        anchors.leftMargin: root.isMobile ? Theme.space.xl : Theme.space.lg
        anchors.rightMargin: root.isMobile ? Theme.space.xl : Theme.space.lg
        z: 10
    }

    // ── карточка «АвтоVPN» — НАД кнопкой Connect (перенос из bottomBlock, реш. 2026-07-02):
    //    РФ-сайты всегда работают (единый тумблер РФ-доступа AvpnBypass/masterOn) ──
    Rectangle {
        id: autoVpnCard
        anchors.top: incidentBanner.bottom; anchors.topMargin: Theme.space.lg
        anchors.left: parent.left; anchors.right: parent.right
        anchors.leftMargin: root.isMobile ? Theme.space.xl : Theme.space.lg
        anchors.rightMargin: root.isMobile ? Theme.space.xl : Theme.space.lg
        // ниже серверной карточки (84) — компактный баннер 68 px; its height follows its text like the kit's other cards
        // (content + margins) only when the content needs more - the Android 13+ caption in 3 lines on a narrow screen
        // (phone 27.11: a fixed 68 px clipped it). Every other text fits in 68 px, so the card is 68 px as before.
        implicitHeight: Math.max(68, avCardTexts.implicitHeight + 2 * Theme.space.md); height: implicitHeight
        radius: Theme.radius.xl
        color: Qt.rgba(0x1E/255, 0x29/255, 0x3B/255, 0.40)
        border.width: 1; border.color: Qt.rgba(0x33/255, 0x41/255, 0x55/255, 0.5)
        z: 10
        Item {
            anchors.fill: parent; anchors.leftMargin: Theme.space.lg; anchors.rightMargin: Theme.space.lg
            AutoVpnIcon {
                id: avCardIcon
                width: 52; height: 52
                anchors.left: parent.left; anchors.verticalCenter: parent.verticalCenter
                active: root.ruAccessOn
                locked: root.ruLocked
            }
            TribeToggle {
                id: avCardToggle
                visible: !root.ruLocked   // AVPN two tiers: Basic - the lock below instead of the switch (the switch is kept)
                anchors.right: parent.right; anchors.verticalCenter: parent.verticalCenter
                checked: root.ruAccessOn
                // тост при переключении убран (реш. 2026-07-02) — состояние видно по текстовке баннера
                onToggled: {
                    // the engine writes the choice synchronously and re-applies the tunnel (setBypassMasterOn); the
                    // switch then follows the engine's value again
                    if (root.hasEngine) TribeEngine.setBypassMasterOn(checked)
                    checked = Qt.binding(function() { return root.ruAccessOn })
                }
            }
            // AVPN two tiers (plan 18.12, lab card «ru-access»): «Доступ к сайтам РФ» is a Premium right - on Basic a lock in a
            // 40 circle instead of the switch, «Доступно в тарифе Premium» in gold, a tap opens the Premium sheet. The stored
            // switch is not touched: after a payment the mode comes back by itself.
            Rectangle {
                id: avCardLock
                visible: root.ruLocked
                width: 40; height: 40
                radius: Theme.radius.pill
                anchors.right: parent.right; anchors.verticalCenter: parent.verticalCenter
                color: Theme.color.glass
                border.width: 1; border.color: Theme.color.border
                TribeStrokeIcon {
                    anchors.centerIn: parent
                    width: 19; height: 19
                    icon: "lock"
                    tint: Theme.color.text2
                    weight: 2
                }
            }
            Column {
                visible: root.ruLocked
                anchors.left: avCardIcon.right; anchors.leftMargin: Theme.space.md
                anchors.right: avCardLock.left; anchors.rightMargin: Theme.space.sm
                anchors.verticalCenter: parent.verticalCenter
                spacing: 0
                Text {
                    width: parent.width
                    text: qsTr("Доступ к сайтам РФ")
                    color: "white"; elide: Text.ElideRight
                    fontSizeMode: Text.HorizontalFit; minimumPixelSize: 10
                    font.family: Theme.font.display; font.pixelSize: 16; font.weight: Theme.font.wBold
                }
                Text {
                    width: parent.width
                    text: qsTr("Доступно в тарифе Premium")
                    color: Theme.color.cta; elide: Text.ElideRight
                    fontSizeMode: Text.HorizontalFit; minimumPixelSize: 9
                    font.family: Theme.font.body; font.pixelSize: 11
                }
            }
            Column {
                id: avCardTexts
                visible: !root.ruLocked
                // отступы уже (md/sm, не lg/md) — обе текстовки влезают без обрезки // AVPN
                anchors.left: avCardIcon.right; anchors.leftMargin: Theme.space.md
                anchors.right: avCardToggle.left; anchors.rightMargin: Theme.space.sm
                anchors.verticalCenter: parent.verticalCenter
                spacing: 0   // подзаголовок вплотную к заголовку (реш. 2026-07-02)
                // текстовки зависят от тумблера (реш. 2026-07-02): off = оффер, on = подтверждение
                Text {
                    width: parent.width
                    text: root.ruAccessOn ? qsTr("Доступ к сайтам РФ включён")
                                               : qsTr("Надоело выключать VPN?")
                    color: "white"; elide: Text.ElideRight
                    fontSizeMode: Text.HorizontalFit; minimumPixelSize: 10
                    font.family: Theme.font.display; font.pixelSize: 16; font.weight: Theme.font.wBold
                }
                // AVPN (Scanner, variant B 18.11): the «Сайты РФ» status left the Scanner with its card; when the
                // engine's background RU check (RuSplitSentinel) says the sites do not open, the banner says so.
                // WAITS FOR THE ENGINE: TribeEngine.ruSitesState "ok" | "bad" | "unknown" (not sent yet).
                // The switch on and the site routes not applied (Android 13+ at a route budget of 0, owner 26-27.11): the
                // same secondary line says what the mode does on this phone - at its normal size, wrapped, never cut (the
                // card grows with it); no fitting to a box (phone 27.11: the shrink-to-fit cut the text and looped).
                Text {
                    readonly property bool sitesBad: root.ruAccessOn && root.hasEngine && root.ruSitesDirect
                                                     && TribeEngine.ruSitesState === "bad"
                    width: parent.width
                    text: root.ruAppsOnlyCaption
                          ? qsTr("Российские приложения — напрямую, сайты РФ — через VPN.")
                          : sitesBad ? qsTr("Сайты РФ сейчас не открываются")
                          : root.ruAccessOn ? qsTr("Теперь VPN выключать не нужно.")
                                               : qsTr("Ozon, WB, Госуслуги, Банки, Kinopoisk")
                    color: sitesBad ? Theme.color.warning : root.slate500; elide: Text.ElideRight
                    wrapMode: root.ruAppsOnlyCaption ? Text.WordWrap : Text.NoWrap
                    fontSizeMode: root.ruAppsOnlyCaption ? Text.FixedSize : Text.HorizontalFit; minimumPixelSize: 9
                    font.family: Theme.font.body; font.pixelSize: 11
                }
            }
        }
        // AVPN two tiers: on Basic the whole card opens the Premium sheet (no switch to press)
        MouseArea {
            anchors.fill: parent
            visible: root.ruLocked
            cursorShape: Qt.PointingHandCursor
            Accessible.role: Accessible.Button
            Accessible.name: qsTr("Доступ к сайтам РФ — доступно в тарифе Premium")
            onClicked: { Haptic.play("selection"); if (root.tiersUi) root.requestPremiumSheet("ru") }
        }
    }

    // ── ОРБ (центрирован, z10) ──────────────────────────────────────────
    Item {
        id: orb
        width: 256; height: 256
        anchors.horizontalCenter: parent.horizontalCenter
        // якорь ПОД карточкой «АвтоVPN»: внешнее кольцо (r=160) выступает на 32px за Item орба
        // (256×256), поэтому марджин = 32 + видимый зазор lg от кольца до карточки.
        // Десктоп: добавочный сдвиг 16 (итерации 2026-07-02: 36 → 0 после тайтлбара → 16 финал) —
        // сцена чуть ниже, но подпись НЕ заходит на круг. // AVPN
        anchors.top: autoVpnCard.bottom
        anchors.topMargin: 32 + Theme.space.lg + (root.isMobile ? root.sceneShift : 16)
        z: 10

        // внешнее свечение (КРУГЛОЕ — задаём радиусы = половине ширины, иначе квадрат)
        Fx.RadialGradient {
            anchors.centerIn: parent
            width: 360; height: 360
            horizontalRadius: width / 2
            verticalRadius: height / 2
            scale: root.isOn ? 1.2 : (root.showBusy ? 1.1 : 1.0)
            Behavior on scale { NumberAnimation { duration: 700; easing.type: Easing.InOutSine } }
            SequentialAnimation on opacity {
                running: root.showBusy && !Theme.motion.reduceMotion; loops: Animation.Infinite
                NumberAnimation { from: 0.6; to: 0.3; duration: 700 }
                NumberAnimation { from: 0.3; to: 0.6; duration: 700 }
            }
            opacity: root.isOn ? 0.5 : (root.showBusy ? 0.6 : 0.22)
            gradient: Gradient {
                GradientStop { position: 0.0;  color: root.isOn ? root.blueAccent : (root.showBusy ? root.blue400 : Qt.rgba(1,1,1,1)) }
                GradientStop { position: 0.42; color: root.isOn ? Qt.rgba(0x3E/255,0x80/255,0xED/255,0.45) : Qt.rgba(1,1,1,0.22) }
                GradientStop { position: 0.72; color: "transparent" }
                GradientStop { position: 1.0;  color: "transparent" }
            }
        }

        // ── КОНЦЕНТРИЧЕСКИЕ КОНТУРЫ (5 шт; шаг и толщина ПЛАВНО УБЫВАЮТ к центру) ──
        // Радиусы 160 / 138 / 119 / 102 / 87 → gap 22/19/17/15 (к центру меньше).
        // r=119 ≈ периметр кнопки (240) — самый заметный, ЧУТЬ толще; по нему идёт дуга-спиннер.
        // Рендер через Shape (CurveRenderer) — гарантированно гладкие круги (не ломаные линии).
        // Белые контуры, все тонкие/неброские, ярче на синей кнопке. Хардкоды — сценические. // AVPN (scenic)
        property bool ringActive: root.showBusy

        // 2 ВНЕШНИХ контура (вне кнопки) — под сферой.
        Shape {
            anchors.centerIn: parent; width: 340; height: 340
            preferredRendererType: Shape.CurveRenderer; antialiasing: true
            ShapePath { fillColor: "transparent"; strokeWidth: 0.75            // r1 внешний (самый бледный)
                strokeColor: Qt.rgba(1,1,1, root.isOn ? 0.14 : 0.10)
                PathAngleArc { centerX: 170; centerY: 170; radiusX: 160; radiusY: 160; startAngle: 0; sweepAngle: 360 } }
            ShapePath { fillColor: "transparent"; strokeWidth: 0.9             // r2
                strokeColor: Qt.rgba(1,1,1, root.isOn ? 0.18 : 0.12)
                PathAngleArc { centerX: 170; centerY: 170; radiusX: 138; radiusY: 138; startAngle: 0; sweepAngle: 360 } }
        }

        // основная сфера (кнопка) — белая (idle/connecting) / синяя (connected)
        Rectangle {
            id: sphere
            anchors.centerIn: parent
            width: 240; height: 240; radius: 120
            gradient: Gradient {
                GradientStop { position: 0.0; color: root.isOn ? root.blue300 : "white" }
                GradientStop { position: 1.0; color: root.isOn ? root.blue600 : "#F1F5F9" }
            }
            scale: orbMa.pressed ? 0.97 : 1.0
            Behavior on scale { NumberAnimation { duration: 160; easing.type: Easing.OutCubic } }
        }

        // 3-й (ПЕРИМЕТР кнопки, r=119) + 2 ВНУТРЕННИХ контура — ПОВЕРХ кнопки (видны на синей).
        Shape {
            anchors.centerIn: parent; width: 256; height: 256
            preferredRendererType: Shape.CurveRenderer; antialiasing: true
            ShapePath { fillColor: "transparent"; strokeWidth: 1.25           // r3 периметр — чуть толще, самый заметный
                strokeColor: Qt.rgba(1,1,1, root.isOn ? 0.34 : 0.16)
                PathAngleArc { centerX: 128; centerY: 128; radiusX: 119; radiusY: 119; startAngle: 0; sweepAngle: 360 } }
            ShapePath { fillColor: "transparent"; strokeWidth: 0.9            // r4 внутр.
                strokeColor: Qt.rgba(1,1,1, root.isOn ? 0.20 : 0.08)
                PathAngleArc { centerX: 128; centerY: 128; radiusX: 102; radiusY: 102; startAngle: 0; sweepAngle: 360 } }
            ShapePath { fillColor: "transparent"; strokeWidth: 0.75           // r5 внутр. — гаснет к центру
                strokeColor: Qt.rgba(1,1,1, root.isOn ? 0.12 : 0.05)
                PathAngleArc { centerX: 128; centerY: 128; radiusX: 87; radiusY: 87; startAngle: 0; sweepAngle: 360 } }
        }

        // Вращающаяся дуга-спиннер ИДЁТ ПО 3-му контуру (периметр кнопки, r=119) — только connecting.
        // КОНУСОМ: голова толстая (5px) → к хвосту всё тоньше (0.5px). Цвет сплошной blue300 (без прозрачности).
        // Толщину вдоль штриха QML не сужает → набираем дугу из сегментов с убывающей strokeWidth.
        Item {
            id: spinnerArc
            anchors.centerIn: parent; width: 256; height: 256
            visible: orb.ringActive
            readonly property int  segs: 28
            readonly property real span: 180          // суммарный угол дуги, ° (50% круга)
            readonly property real step: span / segs
            readonly property real headW: 6.5   // голова чуть толще (было 5.0)
            readonly property real tailW: 1.0   // хвост тоже чуть плотнее (было 0.5)
            Repeater {
                model: spinnerArc.segs
                Shape {
                    anchors.fill: parent
                    preferredRendererType: Shape.CurveRenderer; antialiasing: true
                    ShapePath {
                        fillColor: "transparent"; strokeColor: root.blue300; capStyle: ShapePath.RoundCap
                        // index 0 = ХВОСТ (тонкий, сзади) → последний = ГОЛОВА (толстая, по ходу движения CW)
                        strokeWidth: spinnerArc.tailW + (spinnerArc.headW - spinnerArc.tailW) * (index / (spinnerArc.segs - 1))
                        PathAngleArc {
                            centerX: 128; centerY: 128; radiusX: 119; radiusY: 119
                            startAngle: -90 + index * spinnerArc.step
                            sweepAngle: spinnerArc.step + 0.8     // лёгкое перекрытие — без швов (штрих непрозрачный)
                        }
                    }
                }
            }
            RotationAnimation on rotation {
                running: orb.ringActive && !Theme.motion.reduceMotion
                from: 0; to: 360; duration: 1050; loops: Animation.Infinite
            }
        }

        Text {
            anchors.centerIn: parent; z: 40
            text: root.engineOwnStopping ? "Disconnecting…"
                  : root.showBusy ? (root.adopting ? "Checking…" : "Connecting…") : (root.isOn ? "Connected" : "Connect")
            color: root.isOn ? "white" : root.slate900
            font.family: Theme.font.display; font.pixelSize: 26; font.weight: Theme.font.wBold
        }

        MouseArea { id: orbMa; anchors.fill: sphere; cursorShape: Qt.PointingHandCursor; onClicked: root.onOrbClicked() }
    }

    // ── ГОРЫ (FULL-BLEED, 1:1 с эталонным React-макетом: 3 слоя, каждый —
    //    градиент, растворяющийся в фон #0A111D к нижней кромке) ───────────
    Item {
        id: mtn
        anchors.left: parent.left; anchors.right: parent.right
        anchors.top: orb.top; anchors.topMargin: 88   // top-[120px] макета при орбе на +32
        height: 250; z: 20
        Shape {
            width: 1000; height: 320
            transform: Scale { xScale: mtn.width / 1000; yScale: 250 / 320 }
            preferredRendererType: Shape.CurveRenderer
            // дальний misty-план (farMountainGrad). SVG-градиенты в эталоне привязаны к bbox
            // КАЖДОГО слоя (objectBoundingBox), поэтому y1 = вершина слоя, не 0.
            ShapePath {
                strokeWidth: 0; fillColor: "transparent"
                fillGradient: LinearGradient {
                    x1: 0; y1: 130; x2: 0; y2: 320
                    GradientStop { position: 0.0; color: Qt.rgba(0x1E/255,0x29/255,0x3B/255,0.35) }
                    GradientStop { position: 1.0; color: "#0A111D" }
                }
                PathSvg { path: "M 0,200 L 100,160 L 200,190 L 320,140 L 410,180 L 500,130 L 590,180 L 680,140 L 820,180 L 920,150 L 1000,180 L 1000,320 L 0,320 Z" }
            }
            // средний план (midMountainGrad)
            ShapePath {
                strokeWidth: 0; fillColor: "transparent"
                fillGradient: LinearGradient {
                    x1: 0; y1: 150; x2: 0; y2: 320
                    GradientStop { position: 0.0; color: Qt.rgba(0x1E/255,0x24/255,0x30/255,0.75) }
                    GradientStop { position: 1.0; color: "#0A111D" }
                }
                PathSvg { path: "M 0,240 L 120,190 L 240,230 L 350,165 L 430,200 L 500,150 L 570,200 L 660,160 L 780,210 L 900,170 L 1000,200 L 1000,320 L 0,320 Z" }
            }
            // передний план (frontMountainGrad) — тоже градиент, НЕ сплошной.
            // Левый склон (550,220→640,180) ПАРАЛЛЕЛЕН подъёму среднего (570,200→660,160),
            // отступ 20 — скала «вписана в силуэт тени», грани не пересекаются (эталон 2026-06-10).
            ShapePath {
                strokeWidth: 0; fillColor: "transparent"
                fillGradient: LinearGradient {
                    x1: 0; y1: 170; x2: 0; y2: 320
                    GradientStop { position: 0.0; color: Qt.rgba(0x15/255,0x1B/255,0x28/255,0.90) }
                    GradientStop { position: 1.0; color: "#0A111D" }
                }
                PathSvg { path: "M 0,280 L 150,230 L 280,260 L 380,190 L 450,220 L 500,170 L 550,220 L 640,180 L 750,240 L 880,200 L 1000,240 L 1000,320 L 0,320 Z" }
            }
        }
    }

    // подпись под орбом (поверх гор)
    Text {
        id: connectCaption
        anchors.horizontalCenter: parent.horizontalCenter
        // AVPN two tiers: a long line (the end of access with the grace's date) wraps inside the page margins instead
        // of running past the window's edges
        width: Math.min(implicitWidth, root.width - 2 * Theme.space.xl)
        wrapMode: Text.WordWrap
        // мобайл: чуть ниже орба; десктоп: ровно на lg ВЫШЕ карточки — тот же зазор, что чипы↔карточка // AVPN
        anchors.top: root.isMobile ? orb.bottom : undefined
        anchors.topMargin: 30 - root.sceneCaptionSqueeze - (root.showTierLine ? 18 : 0)
        anchors.bottom: root.isMobile ? undefined : bottomBlock.top
        anchors.bottomMargin: Theme.space.lg + (root.showTierLine ? tierLine.height + 10 : 0)
        // AVPN two tiers: the end of access said honestly (accessCaption) - only where the caption would say the plain
        // on / off line, never over a phase of the connection
        readonly property bool accessShown: root.accessCaption !== "" && !root.waitingNet && !root.verifyingNow
                                            && !root.nextPathNow && !root.whitelistModeNow && !root.engineOwnStopping
                                            && !root.showBusy
        z: 30; horizontalAlignment: Text.AlignHCenter
        // AVPN (sub-grace): движок сам отключил по истечению подписки → показываем причину
        // (CTA «Продлить доступ» уже есть ниже — subExpired ведёт на золотую кнопку).
        // AVPN (белые списки): в активном режиме подпись объясняет причину — экран не врёт
        // «Подключиться…», когда сеть зарезана оператором (попап мог быть уже закрыт).
        // AVPN awg31-xray-v1: фаза проверки трафика (xray поднят, «Подключено» ещё не объявлено) —
        // подпись честно объясняет, чего ждём; иначе экран врал бы «Подключиться — нажмите кнопку».
        // Plan v3 step 5: подпись следует вердикту проверки пути; не прошла — честно говорим, что
        // пробуем следующий путь. Пройденная проверка — бейдж ONLINE на карточке сервера, не текст
        // (владелец, тест 5.1.102).
        text: root.waitingNet ? qsTr("Нет сети — подключимся, когда она появится")
              : root.verifyingNow ? qsTr("Проверяем трафик…")
              : root.nextPathNow ? (root.pathCheckNow === "bypass"
                                    ? qsTr("Трафик шёл мимо VPN — пробуем другой путь")
                                    : qsTr("Сервер не пропускает данные — пробуем другой путь"))
              : root.whitelistModeNow ? qsTr("Сеть ограничена оператором — подключитесь к Wi-Fi")
              // Device test of 142: while the orb said «Connecting…» the caption still asked to tap it. The
              // caption follows the orb's phase: our own stop, taking over a live session, connecting.
              : root.engineOwnStopping ? qsTr("Отключаемся…")
              : root.showBusy ? (root.adopting ? qsTr("Проверяем…")
                                 : root.attemptTotalNow > 1 ? qsTr("Ищем рабочий сервер — пробуем %1 из %2")
                                                                  .arg(root.attemptCheckedNow).arg(root.attemptTotalNow)
                                 : qsTr("Подключаемся…"))
              : connectCaption.accessShown ? root.accessCaption
              : root.isOn ? (root.noNetHeld ? qsTr("Нет сети — VPN продолжит, когда сеть вернётся")
                             : root.liveDeadNow ? qsTr("Подключено, трафик не проходит")
                                                : qsTr("Защита активна — ваше соединение безопасно"))
                          : (root.subEnforcedStopNow ? qsTr("Доступ приостановлен — подписка истекла")
                                                     : qsTr("Подключиться — нажмите кнопку выше"))
        color: (root.whitelistModeNow || root.nextPathNow || (root.isOn && root.liveDeadNow && !root.noNetHeld))
               ? Theme.color.warning : root.slate400
        // AVPN two tiers: the end of access is said in the warning tone
        Binding on color { when: connectCaption.accessShown; value: Theme.color.warning }
        font.family: Theme.font.body; font.pixelSize: Theme.font.monoData; font.weight: Theme.font.wMedium
    }

    // AVPN two tiers (plan 1.2, lab section 1): the tier under the caption - «Premium · до 14.01.2027», «Пробный Premium ·
    // до …», «Basic · до …», «Premium · обещанный день до 04.12 в 14:05». Only when the server sends the tier.
    TribeTierLine {
        id: tierLine
        visible: root.showTierLine
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: root.isMobile ? connectCaption.bottom : undefined
        anchors.topMargin: 10
        anchors.bottom: root.isMobile ? undefined : bottomBlock.top
        anchors.bottomMargin: Theme.space.lg
        z: 30
        kind: root.tierKind
        name: root.tierName
        detail: root.tierDetail
    }

    // ── низ: карточка сервера + кнопка обновить (z30 — выше основания гор) ──
    Column {
        id: bottomBlock
        anchors.bottom: parent.bottom; anchors.left: parent.left; anchors.right: parent.right
        anchors.bottomMargin: Theme.space.lg
        // десктоп: боковые отступы чуть меньше (lg вместо xl) — чипам/карточке больше ширины // AVPN
        anchors.leftMargin: root.isMobile ? Theme.space.xl : Theme.space.lg
        anchors.rightMargin: root.isMobile ? Theme.space.xl : Theme.space.lg
        spacing: Theme.space.lg
        z: 30

        // карточка сервера — тап открывает страницу выбора сервера (PageServersTribe). // AVPN
        // (карточка «АвтоVPN» перенесена НАД орб — см. autoVpnCard выше, реш. 2026-07-02)
        // обновление — НА МЕСТЕ карточки сервера, пока новая версия доступна (реш. владельца
        // 2026-09-23); та же геометрия, нижний блок не прыгает. Белые списки: ссылка всё равно
        // не откроется — карточка подавлена, виден сервер.
        TribeUpdateCard {
            id: updateCard
            width: parent.width
            suppressed: root.whitelistModeNow
            onUpdateRequested: updateGate.openSoft()
        }

        Rectangle {
            id: serverCard
            visible: !updateCard.shouldShow
            width: parent.width; implicitHeight: 80; height: 80
            radius: 24
            color: Qt.rgba(0x1E/255, 0x29/255, 0x3B/255, 0.40)
            border.width: 1; border.color: Qt.rgba(0x33/255, 0x41/255, 0x55/255, 0.5)
            // press-scale (как у кнопок) — тактильный отклик при тапе по карточке
            scale: serverCardMa.pressed ? 0.985 : 1.0
            Behavior on scale { NumberAnimation { duration: Theme.motion.fast; easing.type: Easing.OutCubic } }
            Item {
                anchors.fill: parent; anchors.leftMargin: Theme.space.lg; anchors.rightMargin: Theme.space.lg
                z: 1   // above the whole-card tap area: the Scanner button wins, the rest falls through to it
                // якорная раскладка (не Row-позиционер): флаг слева, сигнал-блок справа с симметричным
                // отступом lg, имя/IP — между ними. // AVPN
                // иконка региона: КРУГЛЫЙ флаг по country_code «во всю плашку» (SVG из flagKit,
                // не эмодзи), иначе тёмная плашка с Tabler "world".
                TribeFlag {
                    id: regionFlag
                    width: 52; height: 52
                    anchors.left: parent.left; anchors.verticalCenter: parent.verticalCenter
                    code: root.curNode.hasNode ? (root.curNode.countryCode || "") : ""
                    // a white-list profile: the white disc with a black globe (currentNode.upstreamKind)
                    whitelist: root.curNode.hasNode && root.curNode.upstream === true && root.curNode.upstreamKind === "whitelist"
                    fallback: Component {
                        Rectangle {
                            radius: width / 2
                            color: Qt.rgba(0x0F/255,0x17/255,0x2A/255,0.8)
                            border.width: 1; border.color: Qt.rgba(0x33/255,0x41/255,0x55/255,0.5)
                            Shape {
                                anchors.centerIn: parent; width: 26; height: 26
                                preferredRendererType: Shape.CurveRenderer
                                ShapePath {
                                    strokeColor: root.blueAccent; fillColor: "transparent"; strokeWidth: 1.8
                                    capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                                    PathSvg { path: "M13 2 a11 11 0 1 0 0.01 0z M2 13 h22 M13 2 a16 16 0 0 1 0 22 a16 16 0 0 1 0 -22z" }
                                }
                            }
                        }
                    }
                }
                // Слева имя, под ним бейдж протокола и мелкая подпись («Авто» / статус без узла);
                // справа компактный кластер: ONLINE вплотную к палочкам (сверху) и мс (снизу). // AVPN
                // Владелец, тест 5.1.102 (2026-11-05): строки «IP: …» больше нет; «данные идут» — бейдж
                // ONLINE. 5.1.108: протокол переехал под имя и виден до подключения (shownProto),
                // ONLINE — по свойству движка dataFlowing (живая проба через туннель или whoami works).
                Item {
                    id: infoCol
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.left: regionFlag.right; anchors.leftMargin: Theme.space.lg
                    anchors.right: parent.right
                    height: Math.max(textCol.implicitHeight, cluster.height)

                    // палочки/мс показываем ТОЛЬКО когда подключены к живому узлу. // AVPN
                    readonly property bool sig: root.isOn && root.curNode.hasNode
                    readonly property bool reachable: root.hasEngine && TribeEngine.liveReachable === true
                    // мёртвая связь = движок подтвердил неудачу пробы (kLiveDeadStreak подряд). // AVPN
                    readonly property bool dead: root.hasEngine && TribeEngine.liveDead === true
                    // Device test of 142: the bars and ms follow the same rule as this node's server list row
                    // (TribeEngine.nodeFigure): a provider node shows its Scanner figure or none, never the live
                    // probe; our own node the live probe; a dead probe red bars.
                    readonly property var fig: root.hasEngine
                        ? TribeEngine.nodeFigure(root.curNode.upstream === true, infoCol.sig, infoCol.reachable,
                                                 infoCol.dead, Number(TribeEngine.liveRttMs), Number(TribeEngine.liveBars),
                                                 root.curNode.measuredRttMs === undefined ? -1 : Number(root.curNode.measuredRttMs))
                        : ({ ms: -1, bars: -1, failed: false })
                    readonly property real cellH: Theme.badge.height

                    Item {
                        id: cluster
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        // AVPN two tiers (owner 02.12): ONLINE left the cluster for the badge row under the name
                        // ([Premium] [protocol] [ONLINE]); the cluster is the signal alone
                        width: sigCol.visible ? sigCol.width : 0
                        height: 2 * infoCol.cellH + Theme.badge.stackGap

                        // ── палочки (верх) и мс (низ) — на линиях бейджей ──
                        Column {
                            id: sigCol
                            visible: infoCol.sig
                            anchors.right: parent.right
                            anchors.verticalCenter: parent.verticalCenter
                            spacing: Theme.badge.stackGap
                            readonly property real cellW: Math.max(topBars.width, msText.implicitWidth)
                            Item {
                                width: sigCol.cellW; height: infoCol.cellH
                                LoadBars {
                                    id: topBars
                                    anchors.right: parent.right
                                    // owner 02.12: the bars stand on the base line of their cell, as in every list
                                    anchors.bottom: parent.bottom
                                    // мёртвая связь → красные; своя нода — живая проба (мин. 1), провайдерская —
                                    // цифра сканера или пустой трек (nodeFigure). // AVPN
                                    failed: infoCol.fig.failed === true
                                    level: Math.max(0, Number(infoCol.fig.bars))
                                }
                            }
                            Item {
                                width: sigCol.cellW; height: infoCol.cellH
                                // число мс — виден, когда проба дошла. // AVPN
                                Text {
                                    id: msText
                                    anchors.right: parent.right
                                    anchors.verticalCenter: parent.verticalCenter
                                    visible: Number(infoCol.fig.ms) >= 0
                                    text: Number(infoCol.fig.ms) + qsTr(" мс")
                                    color: root.slate500
                                    font.family: Theme.font.mono; font.pixelSize: Theme.font.micro
                                }
                            }
                        }
                    }

                    // The chosen server does not answer on this network (choiceFailsHere): a ghost round Scanner button on the
                    // right, the bottom «Сканер» button's look and its own signal (requestScanner), 44 pt target
                    Rectangle {
                        id: scanHint
                        visible: root.choiceFailsHere && ScanSwitches.replacesDoctor
                        width: Theme.tap.min; height: Theme.tap.min; radius: Theme.radius.pill
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        color: scanHintMa.containsMouse ? Theme.color.sceneButtonHover : "transparent"
                        border.width: 1
                        border.color: scanHintMa.containsMouse ? Theme.color.sceneButtonBorderHover : Theme.color.sceneButtonBorder
                        Accessible.role: Accessible.Button
                        Accessible.name: qsTr("Открыть Сканер - найти работающий сервер")
                        Accessible.onPressAction: root.requestScanner()
                        TribeStrokeIcon {
                            anchors.centerIn: parent
                            width: 20; height: 20
                            icon: "radar"
                            tint: Theme.color.accent
                            weight: 1.8
                        }
                        MouseArea {
                            id: scanHintMa
                            anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
                            onClicked: { Haptic.play("light"); root.requestScanner() }
                        }
                    }

                    // ── слева: имя сервера и вторая строка (режим «Авто» или статус без узла) ──
                    Column {
                        id: textCol
                        anchors.left: parent.left
                        anchors.right: cluster.left
                        anchors.rightMargin: (cluster.width > 0 ? Theme.space.md : 0)
                                             + (scanHint.visible ? scanHint.width + Theme.space.md : 0)
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: Theme.badge.stackGap
                        Text {
                            id: nodeName
                            width: parent.width
                            // AVPN upstream nodes: a provider node without a country - a neutral word, never a code
                            text: root.curNode.hasNode ? (root.curNode.name || root.curNode.countryCode
                                                          || (root.curNode.upstream === true ? qsTr("Сервер") : ""))
                                  : !root.subLoadedNow ? (root.subOfflineNow ? qsTr("Нет связи с Tribe")
                                                                             : qsTr("Загружаем серверы…"))
                                  : qsTr("Умный выбор сервера")
                            color: "white"; elide: Text.ElideRight
                            // the tag and the bars are on this line: a long name steps down to the body size before it is
                            // cut (device round 13, B1: «Великобритани…»); it is elided only when it is truly too long
                            fontSizeMode: Text.HorizontalFit
                            minimumPixelSize: Theme.font.bodyS
                            font.family: Theme.font.display; font.pixelSize: Theme.font.h3; font.weight: Theme.font.wBold
                        }
                        // Вторая строка: бейдж протокола (5.1.108 — под именем, до подключения тоже) и
                        // мелкая подпись. AVPN (реш. владельца 2026-09-02): «Авто» — только когда сервер
                        // выбрал движок, тем же кеглем/цветом, что мс; без узла — статус подбора.
                        Row {
                            id: subRow
                            // The badge's own condition, read by the badge and by this row: a child's `visible` is its
                            // EFFECTIVE visibility (it includes this row's), so the row reading it was a binding loop
                            // that also kept the row hidden when the protocol came after it (android1 D3, shot 29)
                            readonly property bool hasProto: root.shownProto.length > 0
                            // AVPN two tiers (owner 02.12): one badge row under the name - [Premium] [protocol] [ONLINE],
                            // small badges so the row fits beside the signal; no «Авто» caption
                            readonly property bool premium: root.curNode.hasNode && root.curNode.premium === true
                            width: parent.width
                            visible: hasProto || premium || root.dataFlowingNow || subText.text.length > 0
                            spacing: Theme.space.sm
                            TribePremiumBadge {
                                id: premiumBadge
                                small: true
                                anchors.verticalCenter: parent.verticalCenter
                                visible: subRow.premium
                            }
                            TribeLabelBadge {
                                id: protoBadge
                                small: true
                                anchors.verticalCenter: parent.verticalCenter
                                visible: subRow.hasProto
                                readonly property bool xray: root.shownProto === "xray"
                                // AVPN upstream nodes: a provider profile is Xray, not necessarily Reality -
                                // the same word as its badge in the server list
                                label: xray ? (root.curNode.upstream === true ? qsTr("Xray") : qsTr("Xray Reality"))
                                            : (root.shownProtoVersion.length > 0
                                               ? qsTr("Amnezia v%1").arg(root.shownProtoVersion)
                                               : qsTr("Amnezia"))
                                fg: xray ? Theme.color.xray : Theme.color.accent
                                fill: xray ? Theme.color.badgeXray : Theme.color.badgeAccent
                            }
                            // «Данные идут» (5.1.108, dataFlowing) - the same ONLINE as the server list, now in the row
                            TribeLabelBadge {
                                id: onlineBadge
                                small: true
                                anchors.verticalCenter: parent.verticalCenter
                                visible: root.dataFlowingNow
                                label: qsTr("ONLINE")
                                fg: Theme.color.connected
                                fill: Theme.color.badgeOn
                            }
                            Text {
                                id: subText
                                anchors.verticalCenter: parent.verticalCenter
                                width: subRow.width - (subRow.hasProto ? protoBadge.width + subRow.spacing : 0)
                                                    - (premiumBadge.visible ? premiumBadge.width + subRow.spacing : 0)
                                                    - (onlineBadge.visible ? onlineBadge.width + subRow.spacing : 0)
                                visible: text.length > 0
                                elide: Text.ElideRight
                                // owner 02.12 (plan 18.6): no «Авто» under the server's name
                                text: root.curNode.hasNode ? ""
                                      : !root.subLoadedNow ? (root.subOfflineNow ? qsTr("Повторяем автоматически")
                                                                                 : qsTr("Секунду…"))
                                      // one text in Auto, as the Auto card of the server list (U4/V5)
                                      : qsTr("Сервис подберёт быстрейший узел")
                                textFormat: Text.PlainText
                                color: root.slate500
                                font.family: Theme.font.mono; font.pixelSize: Theme.font.micro
                            }
                        }
                        // The chosen server does not answer on this network (no node connected): the line has the whole text column
                        // under the badge, not what the badge leaves on its row (device round 13, B3: «в этой сети не отве…»)
                        Text {
                            width: parent.width
                            visible: root.curNode.hasNode && !(root.curNode.auto === true && !root.choiceElsewhere) && root.choiceFailsHere
                            text: qsTr("в этой сети не отвечает")
                            textFormat: Text.PlainText
                            elide: Text.ElideRight
                            color: root.slate500
                            font.family: Theme.font.mono; font.pixelSize: Theme.font.micro
                        }
                        // The person's chosen server did not work on this network and the card names the node CONNECTED now
                        // (currentNode.choiceNodeId / choiceName / choiceIsShown from the engine): one yellow line.
                        // The cluster's two rows stand beside the name and the badge row. Below the badge row this line
                        // runs under the cluster on one line; without a badge row it is the second line, the ms row, so it
                        // keeps the text column and wraps to two lines (android1 D4: it ran under «184 ms», shot 29)
                        Text {
                            width: subRow.visible ? infoCol.width : parent.width
                            visible: root.choiceElsewhere
                            text: qsTr("%1 в этой сети не отвечает").arg(String(root.curNode.choiceName || ""))
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                            maximumLineCount: subRow.visible ? 1 : 2
                            elide: Text.ElideRight
                            color: Theme.color.warning
                            font.family: Theme.font.body; font.pixelSize: Theme.font.caption
                        }
                    }
                }
            }
            // тап по всей карточке → страница выбора сервера (PageServersTribe). Шеврон убран. // AVPN
            MouseArea {
                id: serverCardMa
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                // AVPN (жалоба 2026-09-29): без подписки список серверов пуст — тап = «повторить
                // сейчас» (kickBootstrap поджимает таймер ретрая), а не переход в пустой пикер.
                // Owner 02.12: with the Scanner on the card opens the Scanner (onServerCardClicked).
                onClicked: root.onServerCardClicked()
            }
        }

        // ── чипы доступности сервисов ЧЕРЕЗ текущую ноду (Telegram/YouTube/Instagram) ──
        // Замер с устройства через туннель (ServiceProbe): 🟢 работает / 🟡 медленно(троттл) / 🔴 заблок.
        // Тап по чипу → перепроверить. Видны ВСЕГДА (и ДО подключения / в авто-режиме) — чтобы раскладка
        // не «прыгала»: до коннекта статусы -1 (серый дот «…») + приглушённая прозрачность = неактивны;
        // тап перепроверяет только когда подключены. // AVPN
        TribeServiceChips {
            width: parent.width
            // AVPN two tiers (lab section 6): while access is over the chips give way to the promised day's button
            visible: root.hasEngine && !root.showPromise
                     && TribeEngine.serviceStatus !== undefined && TribeEngine.serviceStatus.length > 0
            opacity: root.isOn ? 1.0 : 0.4   // не подключены → серые/неактивные
            model: root.hasEngine ? TribeEngine.serviceStatus : []
            onRecheck: if (root.hasEngine && root.isOn) TribeEngine.probeServices()
        }
        // AVPN (девайс-фидбек 2026-07-10): на RU-ноде чипы меряют РФ-egress честно, но показания
        // контринтуитивны («YouTube зелёный, Telegram красный») — юзер читает их как поломку.
        // Однострочная подсказка объясняет контекст. Видна только на подключённой RU-ноде.
        Text {
            width: parent.width
            // root.curNode (не сырой TribeEngine.currentNode): гард от undefined + карта уже
            // построена одним вызовом C++-геттера на changed(), а не вторым (ревью E2/D5).
            visible: root.isOn && root.hasEngine
                     && String(root.curNode.countryCode || "").toUpperCase() === "RU"
            text: qsTr("Российский сервер: доступность сервисов — как внутри РФ")
            textFormat: Text.PlainText
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            color: Theme.color.text3
            font.family: Theme.font.body
            font.pixelSize: Theme.font.caption
        }
        // AVPN: редкий авто-self-heal чипов, пока подключены. Чипы youtube/instagram теперь GOODPUT
        // (качают ~128 КБ каждый), а статус цензуры/троттлинга меняется медленно (не раз в секунды) —
        // поэтому 3 мин, а не 12с (иначе лишний фоновый трафик). Мгновенно — тап по чипу (onRecheck).
        // Движок делает первую пробу при коннекте (~1.5с, DNS-warm). При обрыве таймер стоит (running←isOn).
        Timer {
            // AVPN backend-first (T10): интервал — server-tunable (numbers.probe_services_interval_ms
            // через TribeEngine.probeServicesIntervalMs), фолбэк 180000мс (3 мин) без engine/офлайн.
            interval: root.hasEngine ? TribeEngine.probeServicesIntervalMs : 180000
            repeat: true
            // Волна «как апстрим» (2026-09-28): в фоне чипов никто не видит — 128 КБ проб не качаем.
            running: root.isOn && root.hasEngine && root.uiOnScreen
            onTriggered: TribeEngine.probeServices()
        }

        // ── нижний слот: два состояния одной геометрии (52/lg) ──────────────
        // subExpired → ЗОЛОТАЯ кнопка «Получить ключ» (CTA, монетизация).
        // иначе      → кнопка «Обновить подключение» (ротация ноды).
        // ────────────────────────────────────────────────────────────────────

        // AVPN two tiers (plan 3, 18.7; lab section 6): «Обещанный платёж — ещё 1 день» - a button in the frame of the
        // scene buttons above the gold one, the same words on every platform. The server decides whether it is offered
        // (access.promised_day); the answer comes as promisedDayFinished (Connections above).
        TribePromisedDayButton {
            width: parent.width
            visible: root.showPromise
            mode: root.promiseBusy ? "run" : "ready"
            title: String(root.promisedDay.label || "")
            note: String(root.promisedDay.note || "")
            onClicked: if (root.hasEngine) TribeEngine.requestPromisedDay()
        }

        // AVPN two tiers (plan 18.3, owner 02.12): the server's renewal button (access.cta) - «Как продлить доступ» and
        // «Тарифы и оплата — на сайте tribevpn.com», the same on every platform including iPhone; it opens the cabinet
        // through the one-time web link (as the desktop's button always did). kind "info" = the same words, no action
        // (the App Store fallback without a release). Without access.cta the gold button below is today's.
        TribeGoldCta {
            width: parent.width
            visible: root.subExpired && root.serverCta
            text: String(root.accessCta.label || "") !== "" ? String(root.accessCta.label) : qsTr("Как продлить доступ")
            note: String(root.accessCta.note || "") !== "" ? String(root.accessCta.note) : qsTr("Тарифы и оплата — на сайте tribevpn.com")
            interactive: String(root.accessCta.kind || "") !== "info"
            onClicked: {
                if (!root.hasEngine || root.ctaLinking) return
                Haptic.play("medium")
                root.ctaLinking = true
                TribeEngine.requestCabinetLink("renew")   // the answer comes in onCabinetLinkReady (ctaLinking)
            }
        }

        // ЗОЛОТАЯ CTA «Обновить ключ» — в личный кабинет с JWT-авторизацией (триал исчерпан). // AVPN
        Rectangle {
            id: ctaBtn
            visible: root.subExpired && !root.serverCta   // AVPN two tiers: the server's button replaces it
            width: parent.width; height: 52; radius: Theme.radius.lg
            gradient: Gradient {
                GradientStop { position: 0.0; color: ctaMa.pressed ? Theme.color.ctaDeep : Theme.color.cta }
                GradientStop { position: 1.0; color: Theme.color.ctaDeep }
            }
            scale: ctaMa.pressed ? 0.985 : 1.0
            Behavior on scale { NumberAnimation { duration: 160; easing.type: Easing.OutCubic } }
            Row {
                anchors.centerIn: parent; spacing: 10
                // иконка ключа (lucide "key-round", 24-grid → 20px)
                Shape {
                    width: 20; height: 20; anchors.verticalCenter: parent.verticalCenter
                    transform: Scale { xScale: 20/24; yScale: 20/24 }
                    preferredRendererType: Shape.CurveRenderer
                    ShapePath { strokeColor: Theme.color.bg900; fillColor: "transparent"; strokeWidth: 2
                        capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                        PathSvg { path: "M2.586 17.414 A2 2 0 0 0 2 18.828 V21 a1 1 0 0 0 1 1 h3 a1 1 0 0 0 1 -1 v-1 a1 1 0 0 1 1 -1 h1 a1 1 0 0 0 1 -1 v-1 a1 1 0 0 1 1 -1 h.172 a2 2 0 0 0 1.414 -.586 l.814 -.814 a6.5 6.5 0 1 0 -4 -4z M15.5 7.5 a.5 .5 0 1 0 .01 0z" } }
                }
                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    // мобилки: CTA ведёт в чат — текст честный вопрос (он же уходит черновиком);
                    // desktop: кнопка открывает кабинет — повелительная форма.
                    // AVPN backend-first-3 (Task 7): текст server-driven (TribeEngine.hotTexts,
                    // strings.cta_*_<lang> через localizedOr) — фолбэк = прежний вкомпиленный qsTr.
                    text: root.ctaTrafficOnly
                          ? (root.mobilePlatform
                             ? ((root.hasEngine && TribeEngine.hotTexts["cta_how_traffic"]) ? TribeEngine.hotTexts["cta_how_traffic"] : qsTr("Как продлить трафик?"))
                             : ((root.hasEngine && TribeEngine.hotTexts["cta_renew_traffic"]) ? TribeEngine.hotTexts["cta_renew_traffic"] : qsTr("Продлить трафик")))
                          : (root.mobilePlatform
                             ? ((root.hasEngine && TribeEngine.hotTexts["cta_how_access"]) ? TribeEngine.hotTexts["cta_how_access"] : qsTr("Как продлить доступ?"))
                             : ((root.hasEngine && TribeEngine.hotTexts["cta_renew_access"]) ? TribeEngine.hotTexts["cta_renew_access"] : qsTr("Продлить доступ")))
                    color: Theme.color.bg900
                    font.family: Theme.font.body; font.pixelSize: Theme.font.bodyM; font.weight: Theme.font.wBold
                }
            }
            MouseArea {
                id: ctaMa; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
                onClicked: {
                    // AVPN (store-flow 2026-07-11): iOS/Android — оплата ТОЛЬКО через чат поддержки
                    // (все сборки, единый UX с полиси сторов): черновик «Хочу продлить доступ»
                    // отправляет юзер сам → автоответчик бэка присылает персональную ссылку.
                    if (root.mobilePlatform) {
                        // черновик = текст кнопки (кнопка-вопрос отправляет ровно этот вопрос) —
                        // поэтому тот же hotTexts-оверрайд, что у надписи (Task 7), иначе инвариант
                        // «уходит ровно этот вопрос» ломался бы при серверном тексте;
                        // «продл»/«renew»/«renov» распознаёт интент-гейт автоответчика (PR #298)
                        root.requestSupportChat(root.ctaTrafficOnly
                                                ? ((root.hasEngine && TribeEngine.hotTexts["cta_how_traffic"]) ? TribeEngine.hotTexts["cta_how_traffic"] : qsTr("Как продлить трафик?"))
                                                : ((root.hasEngine && TribeEngine.hotTexts["cta_how_access"]) ? TribeEngine.hotTexts["cta_how_access"] : qsTr("Как продлить доступ?")))
                        return
                    }
                    // Desktop store-сборок нет, но контракт сохраняем: НИКАКИХ платёжных переходов.
                    if (root.storeBuild) {
                        root.requestSettings()
                        return
                    }
                    // Оплата — ВНЕШНИЙ сайт (Apple §10: в апке нет цен/IAP). Одноразовый web-link
                    // (POST /v1/cabinet/web-link, авто-логин, TTL ~90с) вместо JWT в query —
                    // долгоживущий токен не светится в истории браузера/логах. Устройство вшито в сам
                    // wl-токен (дни зачислятся на ЭТО устройство). Ошибка/нет движка → голый кабинет. // AVPN
                    if (root.hasEngine && typeof TribeEngine.requestCabinetLink === "function") {
                        if (root.ctaLinking) return
                        root.ctaLinking = true
                        // intent=renew: с золотой CTA кабинет сразу выдвигает шит тарифов
                        // (из «Управлять подпиской» в Настройках — чистый ЛК, без intent). // AVPN
                        TribeEngine.requestCabinetLink("renew")  // ответ всегда придёт в onCabinetLinkReady
                    } else {
                        // без движка язык приложения недоступен — берём язык системы (сайт провалидирует);
                        // домен — TribeEngine.cabinetUrl (server-driven urls.cabinet), литерал ТОЛЬКО
                        // в dev-превью без движка. // AVPN backend-first (Task 9)
                        Qt.openUrlExternally((root.hasEngine ? TribeEngine.cabinetUrl : "https://tribevpn.com/account")
                                             + "?intent=renew&lang=" + Qt.locale().name.split("_")[0])
                    }
                }
            }
        }

        // AVPN (Доктор v1, реш. владельца 2026-07-17): нижняя строка = кнопка «Доктор» слева
        // (компактная, диагностика «не работает») + «Сменить сервер» справа (на остаток ширины).
        // AVPN (Scanner, artboard 16.11): with the `scanner` switch on and `doctor_legacy` off the row is
        // «Заменить сервер» | «Сканер» - the Doctor's slot, same size, moved to the right; switch off = as before.
        Row {
            width: parent.width
            spacing: Theme.space.md
            visible: !root.subExpired

        // AVPN (Доктор v1): кнопка «Доктор» — полная диагностика. Стиль строки «Сменить сервер»
        // (прозрачный фон + бордер, hover-заливка, height 52). Гейт kill-switch features.diag_v2.
        Rectangle {
            id: doctorBtn
            visible: (!root.hasEngine || TribeEngine.featureEnabled("diag_v2", true)) && !ScanSwitches.replacesDoctor
            width: visible ? Math.round((parent.width - Theme.space.md) * 0.38) : 0
            height: 49; radius: 16
            color: doctorMa.containsMouse ? Qt.rgba(0x1E/255,0x29/255,0x3B/255,0.5) : "transparent"
            border.width: 1
            border.color: doctorMa.containsMouse ? Qt.rgba(0x3E/255,0x80/255,0xED/255,0.5) : Qt.rgba(0x33/255,0x41/255,0x55/255,0.8)
            Behavior on color { ColorAnimation { duration: 160 } }
            Row {
                anchors.centerIn: parent; spacing: 8
                Shape {
                    width: 24; height: 24; anchors.verticalCenter: parent.verticalCenter
                    scale: 20/24; transformOrigin: Item.Center
                    preferredRendererType: Shape.CurveRenderer
                    ShapePath {
                        strokeColor: root.blueAccent; fillColor: "transparent"; strokeWidth: 2
                        capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                        PathSvg { path: "M22 12 L18 12 L15 21 L9 3 L6 12 L2 12" }   // activity/пульс
                    }
                }
                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    text: qsTr("Доктор")
                    color: "#DBEAFE"; font.family: Theme.font.body
                    font.pixelSize: Theme.font.bodyS; font.weight: Theme.font.wMedium
                }
            }
            MouseArea {
                id: doctorMa
                anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
                onClicked: { Haptic.play("light"); root.requestDoctor() }
            }
        }

        // кнопка «Обновить коннект» → round-robin на следующую живую ноду (TribeEngine.rotateNext,
        // круговой обход от текущей с заворотом). Активна только при подключении; на время свитча — busy. // AVPN
        // Off / an ended attempt: opens the server choice (round 142, air-C) - see the MouseArea below.
        Rectangle {
            id: refreshBtn
            width: parent.width - (doctorBtn.visible ? doctorBtn.width + parent.spacing : 0)
                                - (scannerBtn.visible ? scannerBtn.width + parent.spacing : 0)
            height: 49; radius: 16
            // AVPN (2026-07-17): без opacity-приглушения — единый стиль с кнопкой «Доктор»
            // (реш. владельца: обе кнопки строки выглядят идентично). Действие при !isOn - the server choice
            // (round 142, air-C: it was a start).
            color: refreshMa.containsMouse ? Qt.rgba(0x1E/255,0x29/255,0x3B/255,0.5) : "transparent"
            border.width: 1
            border.color: refreshMa.containsMouse ? Qt.rgba(0x3E/255,0x80/255,0xED/255,0.5) : Qt.rgba(0x33/255,0x41/255,0x55/255,0.8)
            Behavior on color { ColorAnimation { duration: 160 } }
            Row {
                anchors.centerIn: parent; spacing: 10
                // иконка обновления (Tabler refresh, 24-grid → ровно в 20px, по центру).
                // На время свитча — бесконечное вращение. // AVPN
                Shape {
                    id: refreshIcon
                    // 24×24 = система координат путей (24-сетка) → Item.Center=(12,12)=центр иконки.
                    // scale-конвенс (а НЕ transform:Scale{origin 0,0}) → и масштаб, и вращение вокруг
                    // центра → крутится ровно вокруг своей оси, без биения. // AVPN
                    width: 24; height: 24; anchors.verticalCenter: parent.verticalCenter
                    scale: 20/24; transformOrigin: Item.Center
                    preferredRendererType: Shape.CurveRenderer
                    RotationAnimation on rotation {
                        running: ((root.hasEngine && TribeEngine.busy) || ScanReplace.running) && !Theme.motion.reduceMotion
                        from: 0; to: 360; duration: 900; loops: Animation.Infinite
                    }
                    ShapePath { strokeColor: root.blueAccent; fillColor: "transparent"; strokeWidth: 2
                        capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                        PathSvg { path: "M20 11 a8.1 8.1 0 0 0 -15.5 -2 M4 5 v4 h4" } }
                    ShapePath { strokeColor: root.blueAccent; fillColor: "transparent"; strokeWidth: 2
                        capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                        PathSvg { path: "M4 13 a8.1 8.1 0 0 0 15.5 2 M20 19 v-4 h-4" } }
                }
                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    // AVPN: «Подбираем сервер…» ТОЛЬКО в авто-режиме (узел выбирает движок). При РУЧНОМ
                    // выборе (curNode.pinned) сервер уже задан — показываем «Подключаемся…», не «подбираем».
                    // macOS: на время фоновой установки root-демона — честный статус установки
                    // (=== true — гард на старый бинарь без свойства). // AVPN
                    // AVPN awg31-xray-v1: verifying — отдельная фаза («трафик ещё не подтверждён»),
                    // она приходит УЖЕ после подъёма туннеля, поэтому проверяется первой.
                    // Owner 02.12 (Scanner on): the background scan of «Заменить сервер» and its move say so until the
                    // engine's own busy texts take over (ScanReplace.qml)
                    text: ScanReplace.state === "scanning" ? ScanTexts.replaceScanning
                          : (ScanReplace.state === "switching" && !(root.hasEngine && TribeEngine.busy)) ? ScanTexts.replaceSwitching
                          : !(root.hasEngine && TribeEngine.busy) ? qsTr("Заменить сервер")
                          // our own stop is no server pick (device round 3: «Подбираем сервер…» while disconnecting)
                          // R5 (device round 4): one state source with the orb - our own stop only (engineOwnStopping)
                          : root.engineOwnStopping ? qsTr("Отключаемся…")
                          : root.engineStopping ? qsTr("Заменить сервер")
                          : (root.verifyingNow ? qsTr("Проверяем трафик…")
                          : (TribeEngine.svcInstalling === true ? qsTr("Устанавливаем…")
                          : (root.curNode.pinned === true ? qsTr("Подключаемся…") : qsTr("Подбираем сервер…"))))
                    color: "#DBEAFE"; font.family: Theme.font.body; font.pixelSize: Theme.font.bodyS; font.weight: Theme.font.wMedium
                }
            }
            MouseArea {
                id: refreshMa; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
                // Device round of 142 (air-C): with the VPN off this press connected at once to the pinned server
                // (TribeEngine.start). The button replaces the server of a live connection (rotateNext,
                // CONNECT-INVARIANTS §11); with nothing to replace - off, or an attempt that ended - it opens the
                // server choice. It never starts a connection by itself: the orb does. Busy (connecting, switching,
                // stopping): nothing.
                onClicked: root.onReplaceServerClicked()
            }
        }

        // AVPN (Scanner): «Сканер» — the Doctor button's style and size, Lucide radar, right of «Заменить сервер»
        Rectangle {
            id: scannerBtn
            visible: ScanSwitches.replacesDoctor
            width: visible ? Math.round((parent.width - Theme.space.md) * 0.38) : 0
            height: 49; radius: Theme.radius.lg   // the row's height (Doctor / «Заменить сервер»)
            color: scannerMa.containsMouse ? Theme.color.sceneButtonHover : "transparent"
            border.width: 1
            border.color: scannerMa.containsMouse ? Theme.color.sceneButtonBorderHover : Theme.color.sceneButtonBorder
            Behavior on color { ColorAnimation { duration: Theme.motion.fast } }
            Accessible.role: Accessible.Button
            Accessible.name: ScanTexts.homeButton
            Row {
                anchors.centerIn: parent; spacing: Theme.space.sm
                TribeStrokeIcon {
                    width: 20; height: 20; anchors.verticalCenter: parent.verticalCenter
                    icon: "radar"
                    tint: Theme.color.accent
                    weight: 1.8
                }
                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    text: ScanTexts.homeButton
                    color: Theme.color.sceneButtonText; font.family: Theme.font.body
                    font.pixelSize: Theme.font.bodyS; font.weight: Theme.font.wMedium
                }
            }
            MouseArea {
                id: scannerMa
                anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
                onClicked: { Haptic.play("light"); root.requestScanner() }
            }
        }
        } // Row (Доктор + Сменить сервер | Сменить сервер + Сканер)
    }

    // AVPN (белые списки): попап «Действуют "Белые списки"» — функция ГЛАВНОГО экрана
    // (попытка подключения): хост здесь, а не в PageStart (реш. владельца 2026-07-12 —
    // на уведомлениях/других вкладках не показывать). Вкладки существуют по одной
    // (clear+replace) — при уходе с главной попап уничтожается вместе со страницей
    // (депт-контракт «назад» чинится в Component.onDestruction шита). z:150 — выше
    // контента страницы (max z:40), ниже force-update гейта (z:9999).
    TribeWhitelistSheet {
        z: 150
        anchors.fill: parent
    }

    // AVPN (Task 7): force-update блокер (remote-config, updateState===2) — поверх ВСЕГО (z:9999
    // внутри компонента), включая шторку и попап объявления: несовместимая версия важнее любого
    // другого UI. Неснимаем — см. комментарии в TribeUpdateGate.qml (drawerDepth back-guard).
    TribeUpdateGate {
        id: updateGate
    }

    // AVPN (объявления P-ANN): попап рассылки живёт НЕ здесь, а глобальным слоем в
    // PageStart (реш. 2026-07-10: поверх ЛЮБОГО экрана, вкладки его не прячут).

}

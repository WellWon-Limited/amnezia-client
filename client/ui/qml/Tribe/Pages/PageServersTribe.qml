pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts

import ".."              // Theme
import "../components"
import "../../Controls2" // PageType
import "../ServerListOrder.js" as ServerListOrder

// AVPN (server picker 2026-07-10): полноэкранный выбор сервера — замена шторки TribeNodeSheet.
// Поиск, «Авто (быстрейший)», строки локаций (флаг + бейджи транспортов + RTT + бары). Одна
// строка = одна ЛОКАЦИЯ: пинится ЛУЧШАЯ нода локации на момент тапа. Переключение — сигналами
// через PageStart (уход со страницы СНАЧАЛА, движок ПОТОМ — CONNECT-INVARIANTS §5);
// реконнект-семантика — в TribeEngine.pinAndReconnect (kill-switch features.picker_instant_reconnect).
// AVPN awg31-xray-v1 (спека 2026-09-01 §2.3): у локации может быть несколько транспортов
// (Amnezia/Xray) — бейджи в строке + селектор режима «Авто / Amnezia / Xray» над списком.
// AVPN upstream nodes (release A, point 16; contract 1.10.0, owner 17.11): a provider profile (role `upstream`) is
// an ordinary row - our label (the engine never passes the server's text, never «Сервер N»), the Xray badge. A
// country profile («<страна> n») has its flag; a white-list profile («Белые списки n», role upstreamKind
// "whitelist") the kit's neutral globe tile; the provider's balancer ("auto") is never a row (the engine keeps it
// for Auto). Figures: the Scanner's latest result on this network (nodePool, no ICMP target), else none. The
// engine keys each as a location of its own (never merged with ours); provider country rows come after ours in
// the engine's order (tier, then pool order), white-list rows after them. Flag off: no such row exists.
// No measurement (owner's register, 11.11): «—» and the bars' idle track - never a health guess drawn as signal.
// AVPN two tiers (plan 18.11, lab card premium-tiers frames 06/07/08 «srv-all», «srv-de-premium», «srv-de-base»): the
// panel is laid out as the Scanner. No search and no «Авто (быстрейший)» card (owner 18.6: the protocol is the mode,
// the fastest server is «Заменить сервер» and the Scanner). Two levels on one page:
//  - the countries (scopeKey ""): «ВСЕ СТРАНЫ · N СЕРВЕРОВ», one row per country (flag, name, «N серверов», chevron),
//    no badges; a country appears once (our rows and provider country rows of one code together), the white-list
//    profiles are one entry «Белые списки». A count holds the country's rows as listed before plus the servers this
//    device's tier does not open (TribeEngine.tierAccess.lockedNodes): Basic still sees the country of our servers.
//    Order: «Белые списки» first (as in the country menu and the artboard), then by count (most servers first), a tie
//    by the place of the country's first row in the row order; the order is kept while the page is on screen by the
//    rows' own rule (ServerListOrder.keepShownOrder: a new country goes last, a country that left is dropped).
//    The mode selector stays above the countries (the protocol choice must stay reachable; a deviation from the
//    artboard, reported to the owner).
//  - a country (scopeKey = its code, "whitelist"): «<СТРАНА> · N СЕРВЕРОВ», its rows exactly as the rows before (same
//    order rule, same tap, same figures) with one badge row [Premium][transports][ONLINE], then its locked servers
//    (TribeLockedRow, a tap asks the host for the Premium sheet). Back (header, edge swipe, Android Back) returns to
//    the countries; from the countries it leaves the page.
// The foot (scanner switch on): the country button (TribeCountryMenu: «Все страны», «Белые списки», the countries
// with counts - a choice moves the panel to that level) and «Сканировать» (primary, radar) = requestScanner().
// The desktop test rig (its servers / choose / mode commands) reads shownKeys / rowsByKey as before: on the countries
// level shownKeys holds every row (the list of rows is not drawn there), on a country only that country's rows.
PageType {
    id: root

    signal back()
    signal pickNode(string nodeId)
    signal pickAuto()
    // AVPN awg31-xray-v1: смена режима транспорта — тоже через PageStart (движок может
    // переподнять туннель ⇒ инвариант §5 «уход с UI выбора сначала» действует и здесь).
    signal pickTransport(string mode)
    // AVPN (Scanner): the pinned «Запустить сканер» (the second entry into the Scanner; back returns here)
    signal requestScanner()
    // a short notice for the host (PageStart: the top shade, or the toast with the scanner switch off)
    signal pageNotice(string text)
    // AVPN two tiers (plan 18.4): a locked server was tapped - the host (PageStart) opens the global Premium sheet
    signal requestPremiumSheet(string reason)


    // iOS: PageController.safeArea* только для Android → max с SafeArea (как PageNotificationsTribe)
    readonly property real safeTop: Math.max(PageController.safeAreaTopMargin, SafeArea.margins.top)

    readonly property bool hasEngine: (typeof TribeEngine !== "undefined")
    readonly property var pool: hasEngine ? (TribeEngine.nodePool || []) : []
    // гард undefined currentNode — как в PageLocationsTribe (страница до первой подписки)
    readonly property var cur: (hasEngine && TribeEngine.currentNode) ? TribeEngine.currentNode : ({})
    // Device test of 142 (second round): what the person CHOSE (Auto or a server) and what is CONNECTED now are two
    // facts. The engine's currentNode.choiceNodeId ("" = Auto) names the choice; the row of the choice is the
    // selected one (the Auto card's look), the connected row wears ONLINE. A binary without choiceNodeId: as before
    // (the shown node is both).
    readonly property bool hasChoice: cur.choiceNodeId !== undefined
    readonly property string choiceId: hasChoice ? String(cur.choiceNodeId) : ""
    readonly property bool autoMode: hasChoice ? choiceId === "" : !cur.pinned
    // ONLINE у строки текущей страны — то же свойство движка, что бейдж ONLINE на главной (5.1.108):
    // данные идут через туннель (живая проба или whoami works), от флага node_scan не зависит.
    // Device round of 142 (B2): no ONLINE while the device is known to have no network (the home says «Нет сети»).
    readonly property bool onlineNow: hasEngine && TribeEngine.state === "connected"
                                      && TribeEngine.dataFlowing === true && TribeEngine.tunnelUpNoUplink !== true
    property string query: ""

    // AVPN awg31-xray-v1: режим транспорта — факт из движка (=== undefined на старом бинаре ⇒ "auto").
    readonly property string transportMode: (hasEngine && TribeEngine.transportMode)
                                            ? TribeEngine.transportMode : "auto"
    // Транспорты, реально представленные в пуле (живые ноды) и умеемые клиентом. Селектор
    // прячем, пока транспорт один — он нужен только там, где есть из чего выбирать (или когда
    // ручной режим уже включён и из него надо уметь выйти).
    readonly property bool xrayInPool: hasEnginePool("xray")
    readonly property bool awgInPool: hasEnginePool("awg")
    readonly property bool showTransportSelector: xrayInPool || root.transportMode !== "auto"

    function hasEnginePool(proto) {
        for (let i = 0; i < pool.length; ++i) {
            const n = pool[i]
            if (!n || n.alive !== true || n.transportSupported === false)
                continue
            if (String(n.proto || "awg") === proto)
                return true
        }
        return false
    }

    // Группировка alive-нод по ЛОКАЦИЯМ + фильтр + сортировка «быстрые СВЕРХУ» (страница читается
    // сверху вниз — осознанная инверсия шторочного rankFastestAtBottom). Лучшая нода локации:
    // min measuredRttMs; без замера — max health, потом max weight.
    // МЕМОИЗАЦИЯ (ревью 2026-07-10): движок эмитит общий changed() часто (тик ~4с, RTT-ответы по
    // одной ноде), а реассайн model новым JS-массивом = полный reset ListView (пересоздание
    // делегатов, сброс скролла). Пересобираем массив ТОЛЬКО при реальном изменении содержимого.
    // Device round of 142 (A4, iPhone Air): between a look at the list and the tap the rows re-sorted on a latency
    // update (changed(), ~4 s) and a tap aimed at «Финляндия 1» selected «Эстония 2». A look cannot be detected, so the
    // order is not tied to touches: it is taken when the page opens and kept while the page is on screen
    // (ServerListOrder.js). Leaving the page and coming back opens it anew - a fresh sort; so does the person's own
    // change of the transport mode (it greys rows; grey rows go down). Every update refreshes only the rows' values
    // (rowsByKey) in place: the model (shownKeys) stays the same array, the delegates live on, and a press and its tap
    // stay on one row. A server that leaves or joins changes the order (dropped / appended at the end) - not while the
    // list is moving or a row is pressed: that waits for the release.
    property var rowsByKey: ({})        // location key -> its row (values: figure, badges, choice, ONLINE ...)
    property string rowsKey: ""
    property var orderKeys: []          // every location in the order taken at open (the search filters it)
    property var shownKeys: []          // the ListView's model: orderKeys that match the search
    property bool orderPending: false
    property bool resortPending: false
    property string pressedKey: ""      // the row under a finger (its press -> release)
    readonly property bool listTouched: list.moving || list.dragging || pressedKey !== ""
    readonly property var emptyRow: ({ key: "", cc: "", name: "", nodeId: "", region: "", rtt: -1, bars: -1, upstream: false,
                                       group: 0, badges: [], disabled: false, modeOnly: false, reason: "",
                                       attemptFailed: false, isCurrent: false, isChosen: false, premium: false,
                                       country: "", countryName: "" })

    // ── the two levels (plan 18.11) ──
    // "" = the countries; a country code, "whitelist" (the white-list profiles) or "??" (rows without a country code)
    property string scopeKey: ""
    // our servers this device's tier does not open (Basic): [{ key, name, countryCode, region, proto, location, hostId }];
    // an older server or binary has none - the panel is then the same for everyone
    readonly property var lockedNodes: {
        if (!hasEngine || TribeEngine.tierAccess === undefined || TribeEngine.tierAccess === null)
            return []
        const l = TribeEngine.tierAccess.lockedNodes
        return (l && l.length !== undefined) ? l : []
    }
    onLockedNodesChanged: rebuildCountries(false)
    property var countryKeys: []        // the countries level's model: country keys in the order on screen
    property var countryByKey: ({})     // country key -> { key, cc, whitelist, name, count } (values in place)
    property string countryJson: ""
    property int levelTotal: 0          // every row of the list + every locked server
    property int whitelistCount: 0
    property var menuCountries: []      // TribeCountryMenu.countries: [{ cc, count, name }] in the countries' order
    property var lockedShown: []        // the locked servers of the country on screen: [{ key, name, cc }]
    readonly property var emptyCountry: ({ key: "", cc: "", whitelist: false, name: "", count: 0 })
    readonly property var scopeEntry: root.countryByKey[root.scopeKey] || root.emptyCountry
    readonly property int levelCount: root.scopeKey === "" ? root.levelTotal : root.scopeEntry.count
    // the section label: «ВСЕ СТРАНЫ · 222 СЕРВЕРА» / «ГЕРМАНИЯ · 19 СЕРВЕРОВ» (the Scanner's words, upper case)
    readonly property string levelLabel: ScanTexts.scopeTitle
                                         .arg(root.scopeKey === "" ? ScanTexts.allCountries
                                                                   : (root.scopeEntry.name || root.scopeKey))
                                         .arg(ScanTexts.servers(root.levelCount)).toUpperCase()

    function matchesQuery(r, q) {
        return q === "" || r.name.toLowerCase().includes(q) || r.cc.toLowerCase().includes(q)
               || r.region.toLowerCase().includes(q)
    }
    // resort: take the sort order now (the page opens, the transport mode changed); else keep the order on screen
    function rebuildCountries(resort) {
        if (resort === true)
            root.resortPending = true
        const next = computeCountries()
        const byKey = {}
        const sortedKeys = []
        for (let i = 0; i < next.length; ++i) {
            byKey[next[i].key] = next[i]
            sortedKeys.push(next[i].key)
        }
        if (root.listTouched) {
            // a row still on screen keeps its last values until the order follows (never an empty row under a finger)
            for (let j = 0; j < root.orderKeys.length; ++j)
                if (byKey[root.orderKeys[j]] === undefined && root.rowsByKey[root.orderKeys[j]] !== undefined)
                    byKey[root.orderKeys[j]] = root.rowsByKey[root.orderKeys[j]]
        }
        const key = JSON.stringify(byKey)
        if (key !== root.rowsKey) {
            root.rowsKey = key
            root.rowsByKey = byKey            // values in place: same model, same delegates
        }
        if (root.listTouched) {
            root.orderPending = true
            return
        }
        root.orderPending = false
        const order = root.resortPending ? sortedKeys : ServerListOrder.keepShownOrder(root.orderKeys, sortedKeys)
        root.resortPending = false
        if (!ServerListOrder.sameOrder(order, root.orderKeys))
            root.orderKeys = order
        applyQuery()
        rebuildCountryLevel()
    }
    // a row of the level on screen: every row on the countries level (the test channel lists them all), else the rows
    // of the chosen country
    function inScope(r) {
        return root.scopeKey === "" || r.country === root.scopeKey
    }
    // fromTop: the level changed - the list starts at its top (else the scroll position is kept)
    function applyQuery(fromTop) {
        const q = root.query.trim().toLowerCase()
        const shown = []
        for (let i = 0; i < root.orderKeys.length; ++i) {
            const r = root.rowsByKey[root.orderKeys[i]]
            if (r !== undefined && root.inScope(r) && root.matchesQuery(r, q))
                shown.push(root.orderKeys[i])
        }
        if (ServerListOrder.sameOrder(shown, root.shownKeys))
            return
        const top = list.originY - list.topMargin
        const offset = fromTop === true ? 0 : list.contentY - top
        root.shownKeys = shown
        if (offset > 0) {
            // a new array resets the view to the top: put it back where the person left it (clamped to the end)
            const end = Math.max(0, list.contentHeight + list.topMargin + list.bottomMargin - list.height)
            list.contentY = list.originY - list.topMargin + Math.min(offset, end)
        }
    }
    // The countries level from the rows in their order on screen and the locked servers (called where the row order is
    // applied, so it waits for a release the same way). Values update in place (countryByKey); the order of the
    // countries changes only when a country comes or goes (keepShownOrder), never under a finger.
    function rebuildCountryLevel() {
        const byKey = {}
        const firstAt = {}
        const names = {}      // country key -> the names of its rows (the fallback of the country's name)
        let total = 0
        const add = function(k, at) {
            if (byKey[k] !== undefined)
                return
            byKey[k] = { key: k, cc: (k === "whitelist" || k === "??") ? "" : k, whitelist: k === "whitelist",
                         name: "", count: 0 }
            firstAt[k] = at
            names[k] = []
        }
        for (let i = 0; i < root.orderKeys.length; ++i) {
            const r = root.rowsByKey[root.orderKeys[i]]
            if (r === undefined)
                continue
            const k = r.country || "??"
            add(k, i)
            byKey[k].count += 1
            if (byKey[k].name === "" && r.countryName)
                byKey[k].name = r.countryName
            names[k].push(r.name)
            total += 1
        }
        const shownLocked = []
        for (let j = 0; j < root.lockedNodes.length; ++j) {
            const n = root.lockedNodes[j]
            if (!n)
                continue
            const cc = String(n.countryCode || "").toUpperCase()
            const k = /^[A-Z]{2}$/.test(cc) ? cc : "??"
            add(k, root.orderKeys.length + j)
            byKey[k].count += 1
            const name = String(n.name || cc)
            names[k].push(name)
            total += 1
            if (k === root.scopeKey)
                shownLocked.push({ key: String(n.key || ("lock:" + j)), name: name, cc: cc })
        }
        let scanNames = null   // the Scanner's names, read once and only when a country has no name of its own
        for (const k in byKey)
            if (byKey[k].name === "") {
                if (scanNames === null)
                    scanNames = root.scannerCountryNames()
                byKey[k].name = root.countryNameFor(k, names[k], scanNames)
            }
        const sorted = Object.keys(byKey).sort(function(a, b) {
            if ((a === "whitelist") !== (b === "whitelist"))
                return a === "whitelist" ? -1 : 1
            return (byKey[b].count - byKey[a].count) || (firstAt[a] - firstAt[b])
        })
        const json = JSON.stringify(byKey)
        if (json !== root.countryJson) {
            root.countryJson = json
            root.countryByKey = byKey
        }
        const order = ServerListOrder.keepShownOrder(root.countryKeys, sorted)
        if (!ServerListOrder.sameOrder(order, root.countryKeys))
            root.countryKeys = order
        root.levelTotal = total
        root.whitelistCount = byKey["whitelist"] !== undefined ? byKey["whitelist"].count : 0
        const menu = []
        for (let m = 0; m < order.length; ++m)
            if (order[m] !== "whitelist" && order[m] !== "??")
                menu.push({ cc: order[m], count: byKey[order[m]].count, name: byKey[order[m]].name })
        if (JSON.stringify(menu) !== JSON.stringify(root.menuCountries))
            root.menuCountries = menu
        if (JSON.stringify(shownLocked) !== JSON.stringify(root.lockedShown))
            root.lockedShown = shownLocked
    }
    // the Scanner's country names (its view names every pool country, TribeScanner.cpp): code -> name
    function scannerCountryNames() {
        const out = {}
        if (typeof TribeScanner === "undefined" || !TribeScanner.view || !TribeScanner.view.bar)
            return out
        const bar = TribeScanner.view.bar
        const lists = [bar.countries || [], bar.scope_countries || []]
        for (let l = 0; l < lists.length; ++l)
            for (let i = 0; i < lists[l].length; ++i) {
                const c = lists[l][i]
                const cc = c ? String(c.cc || "").toUpperCase() : ""
                if (cc !== "" && c.name && out[cc] === undefined)
                    out[cc] = String(c.name)
            }
        return out
    }
    // A country's name: the engine's (nodePool countryName, when the binary gives it - taken in rebuildCountryLevel),
    // else the Scanner's, else the name its rows share without the ordinal («Германия 1», «Германия 2» -> «Германия»),
    // else the code.
    function countryNameFor(k, rowNames, scanNames) {
        if (k === "whitelist")
            return ScanTexts.whitelists
        if (scanNames && scanNames[k] !== undefined)
            return scanNames[k]
        const seen = {}
        let best = "", bestN = 0
        for (let i = 0; i < (rowNames || []).length; ++i) {
            const base = String(rowNames[i] || "").replace(/\s+\d+$/, "").trim()
            if (base === "")
                continue
            seen[base] = (seen[base] || 0) + 1
            if (seen[base] > bestN) {
                best = base
                bestN = seen[base]
            }
        }
        return best !== "" ? best : k
    }
    // The level on screen: "" = the countries, else a country key (a country row, the country menu; the test channel
    // can call it too). Returns what it did.
    function setScope(k) {
        const next = String(k || "")
        if (next === root.scopeKey)
            return "same"
        root.scopeKey = next
        root.applyQuery(true)
        root.rebuildCountryLevel()     // the locked servers of the new level
        list.positionViewAtBeginning()
        return next === "" ? "countries" : "country"
    }
    // header back, the edge swipe, Android Back / Escape (PageStart.onEscapePressed -> systemBack): a country goes
    // back to the countries, the countries leave the page (to Connect, as the header's back always did)
    function navBack() {
        if (root.scopeKey !== "") {
            root.setScope("")
            return "countries"
        }
        root.back()
        return "back"
    }
    function systemBack() { navBack() }

    // Review R50 5: the waiting order follows once the release has been delivered - Qt emits pressedChanged before
    // clicked, and a new model array destroys the delegate whose onClicked was about to run (the tap was lost).
    function followWaitingOrder() {
        if (!root.listTouched && root.orderPending)
            root.rebuildCountries(false)
    }
    onListTouchedChanged: if (!listTouched && orderPending) Qt.callLater(root.followWaitingOrder)

    // AVPN awg31-xray-v1: ключ строки — движковый `location` (host_id, фолбэк country_code+region);
    // старый бинарь поля не отдаёт ⇒ фолбэк на страну, поведение как раньше.
    function locationKeyOf(n) {
        const loc = String(n.location || "")
        return loc.length > 0 ? loc : ("cc:" + String(n.countryCode || "??").toUpperCase())
    }

    // Лучшая нода из списка: min measuredRttMs; без замера — max health, потом max weight.
    function bestOf(nodes) {
        let best = nodes[0]
        for (let j = 1; j < nodes.length; ++j) {
            const a = nodes[j], b = best
            const am = a.measuredRttMs >= 0, bm = b.measuredRttMs >= 0
            if (am && (!bm || a.measuredRttMs < b.measuredRttMs)) { best = a; continue }
            if (!am && !bm && ((a.health || 0) > (b.health || 0)
                    || ((a.health || 0) === (b.health || 0) && (a.weight || 0) > (b.weight || 0))))
                best = a
        }
        return best
    }

    function computeCountries() {
        const byLoc = {}
        const firstAt = {}   // AVPN upstream nodes: the engine's order of a location (its first pool row)
        for (let i = 0; i < pool.length; ++i) {
            const n = pool[i]
            if (!n || n.alive !== true) continue
            // contract 1.10.0: the provider's balancer is an Auto candidate only (nodePool already leaves it out)
            if (n.upstream === true && n.upstreamKind === "auto") continue
            const key = root.locationKeyOf(n)
            if (!byLoc[key]) { byLoc[key] = []; firstAt[key] = i }
            byLoc[key].push(n)
        }
        const mode = root.transportMode
        const out = []
        for (const key in byLoc) {
            const nodes = byLoc[key]
            // Пригодные для пина: клиент умеет протокол (transportSupported) И ручной режим его
            // разрешает. Task 10 остаётся в силе: неподдерживаемая нода «best» не становится —
            // тап по ней упирался бы в сторожа движка.
            const usable = []
            let anySupported = false
            for (let j = 0; j < nodes.length; ++j) {
                const n = nodes[j]
                const proto = String(n.proto || "awg")
                if (n.transportSupported === false) continue
                anySupported = true
                if (mode === "awg" && proto === "xray") continue
                if (mode === "xray" && proto !== "xray") continue
                usable.push(n)
            }
            const disabled = usable.length === 0
            const best = root.bestOf(disabled ? nodes : usable)
            // AVPN upstream nodes: a provider profile row (its location holds only itself); a white-list profile
            // has no country - no flag, the neutral tile (TribeFlag fallback).
            const isUp = best.upstream === true
            const isWl = isUp && best.upstreamKind === "whitelist"
            const cc = isWl ? "" : String(best.countryCode || "??").toUpperCase()
            // Имя локации: движок отдаёт подпись самой ноды, иначе подпись соседа по хосту (AWG),
            // иначе название страны (nodePool, pickerDisplay) — код региона («ee») не показываем.
            // A provider row always has the engine's name (upstreamRowName).
            const name = String(best.name || cc)
            let isCur = false, isChosen = false
            for (let k = 0; k < nodes.length; ++k) {
                if (cur.nodeId && nodes[k].nodeId === cur.nodeId) isCur = true
                if (root.choiceId !== "" && nodes[k].nodeId === root.choiceId) isChosen = true
            }
            if (!root.hasChoice) isChosen = isCur
            // Бейджи транспортов локации: порядок — из движкового `transports` (== transport_rank),
            // версия/поддержка — из представителя каждого протокола. Активный (поднятый) транспорт
            // движок кладёт в activeProto строк ЭТОЙ локации (пусто, если туннель не здесь).
            const byProto = {}
            for (let m = 0; m < nodes.length; ++m) {
                const p = String(nodes[m].proto || "awg")
                if (!byProto[p]) byProto[p] = nodes[m]
            }
            const order = (best.transports && best.transports.length > 0)
                          ? best.transports : Object.keys(byProto)
            const activeProto = String(nodes[0].activeProto || "")
            const badges = []
            for (let t = 0; t < order.length; ++t) {
                const p = String(order[t])
                const bn = byProto[p]
                if (!bn) continue
                badges.push({ proto: p,
                              version: String(bn.protoVersion || ""), // "2"/"3"/"3.1"; xray — пусто
                              supported: bn.transportSupported !== false,
                              active: activeProto.length > 0 && activeProto === p })
            }
            // The off-tunnel figure belongs to the location (its exit host), not to the transport the mode lets
            // through: a mode switch keeps it (coordinator 18.11) - the best row's own figure, else a sibling's.
            let figure = best
            if (!(best.measuredRttMs >= 0))
                for (let f = 0; f < nodes.length; ++f)
                    if (nodes[f].measuredRttMs >= 0) { figure = nodes[f]; break }
            out.push({ key: key, cc: cc, name: name, nodeId: best.nodeId,
                       region: String(best.region || ""),   // the search matches it (applyQuery)
                       rtt: figure.measuredRttMs,
                       // -1 = no measurement (own: no ICMP answer yet; provider: no Scanner result on this
                       // network): the idle track, never the server's health drawn as five green bars
                       bars: figure.measuredBars >= 0 ? figure.measuredBars : -1,
                       // order only (unmeasured own rows keep their old place): not shown
                       healthRank: Math.round((best.health || 0) * 5),
                       upstream: isUp,
                       // 0 own, 1 provider country, 2 white-list (no group in the artboard: placed last)
                       group: isWl ? 2 : (isUp ? 1 : 0),
                       tier: isUp ? Number(best.upstreamTier || 0) : 0,
                       order: isUp ? firstAt[key] : 0,
                       badges: badges,
                       disabled: disabled,
                       // greyed only by the transport mode (the client can raise it): a tap switches to «Авто» (V7)
                       modeOnly: disabled && anySupported,
                       // причина серой строки: транспорт есть, но не тот режим — или клиент его не умеет
                       reason: !disabled ? ""
                               : (anySupported ? qsTr("недоступно для этого режима")
                                               : qsTr("недоступно в этой версии")),
                       // V6: the engine's per-network evidence (nodePool lastAttemptFailed, undefined on older
                       // binaries): the last connect attempt through this row on THIS network failed
                       attemptFailed: best.lastAttemptFailed === true,
                       isCurrent: isCur,
                       isChosen: isChosen,
                       // AVPN two tiers: our Premium server (nodePool premium; absent on an older binary = none);
                       // a provider row never
                       premium: !isUp && best.premium === true,
                       // the countries level: one entry per code, the white-list profiles one entry of their own
                       country: isWl ? "whitelist" : (/^[A-Z]{2}$/.test(cc) ? cc : "??"),
                       countryName: isWl ? "" : String(best.countryName || "") })
        }
        out.sort(function(a, b) {
            if (a.disabled !== b.disabled) return a.disabled ? 1 : -1   // серые — вниз
            // AVPN upstream nodes: provider country rows after ours, white-list rows after them, each in the
            // engine's order (tier, then pool)
            if (a.group !== b.group) return a.group - b.group
            if (a.upstream) return (a.tier - b.tier) || (a.order - b.order)
            const am = a.rtt >= 0, bm = b.rtt >= 0
            if (am !== bm) return am ? -1 : 1
            if (am) return a.rtt - b.rtt
            return b.healthRank - a.healthRank
        })
        return out
    }

    // V7: the beat between the mode switching to «Авто» (visible on this page) and selecting the tapped server
    Timer {
        id: modePick
        property string nodeId: ""
        interval: Theme.motion.slow * 2
        onTriggered: if (nodeId !== "") root.pickNode(nodeId)
    }

    // The page's taps, one function each (the row, the «Авто» card, a mode segment), so every caller of a tap takes
    // the same path with the same guards. Each returns what the tap did.
    // A row (its values: rowsByKey of its location key): a row the mode cannot serve switches the mode to «Авто» first
    // (device test of 142, second round: never a dead end), a grey row says why, the chosen row only goes back, else
    // the host pins it.
    function tapRow(entry) {
        if (entry.modeOnly) {
            root.pageNotice(qsTr("Режим соединения — «Авто»: у этого сервера нет транспорта %1")
                                .arg(root.transportMode === "xray" ? "Xray" : "Amnezia"))
            Haptic.play("selection"); Haptic.arm()
            modePick.nodeId = entry.nodeId
            root.pickTransport("auto")
            modePick.restart()
            return "mode_auto_then_pick"
        }
        // AVPN awg31-xray-v1: серая локация (клиент не умеет транспорт) — честный тост
        if (entry.disabled) {
            if (typeof PageController !== "undefined")
                PageController.showNotificationMessage(entry.reason)
            return "disabled"
        }
        // уже выбрана вручную — no-op (не дёргаем реконнект)
        if (entry.isChosen && !root.autoMode) { root.back(); return "already_chosen" }
        Haptic.play("selection"); Haptic.arm() // AVPN (haptics): итог реконнекта отыграет PageConnectTribe
        root.pickNode(entry.nodeId)
        return "picked"
    }
    // AVPN (девайс-приёмка 2026-09-02): уже в авто — НИЧЕГО не делаем и остаёмся на экране. Раньше повторный тап
    // уводил на главный, что читалось как «кнопка выключила авто».
    function tapAuto() {
        if (root.autoMode) return "already_auto"
        Haptic.play("selection"); Haptic.arm() // AVPN (haptics): итог реконнекта отыграет PageConnectTribe
        root.pickAuto()
        return "picked"
    }
    // a segment of the mode selector, only while the selector is shown
    function tapMode(key) {
        if (!root.showTransportSelector) return "hidden"
        return transportSelector.tapSegment(key)
    }
    // a country row: its servers (the second level)
    function tapCountry(key) {
        Haptic.play("selection")
        return root.setScope(key)
    }
    // a locked server (Basic): the Premium sheet, never a pin (the device has no key there)
    function tapLocked(entry) {
        root.requestPremiumSheet("locked")
        return "premium_sheet"
    }

    onQueryChanged: applyQuery()                  // the search filters the order on screen, never re-sorts it
    // AVPN awg31-xray-v1: смена режима меняет серые строки - the person's own act: a fresh sort (grey rows go down)
    onTransportModeChanged: rebuildCountries(true)
    Connections {
        target: root.hasEngine ? TribeEngine : null
        ignoreUnknownSignals: true
        function onChanged() { root.rebuildCountries(false) }
    }

    Rectangle { anchors.fill: parent; color: Theme.color.bg800 }

    // AVPN upstream nodes: placeholder of a row without a flag - the kit's "globe" stroke icon on the flag tile.
    Component {
        id: globeTile
        Rectangle {
            radius: width / 2
            color: Theme.color.surface3
            border.width: 1
            border.color: Theme.color.border
            TribeStrokeIcon {
                anchors.centerIn: parent
                width: parent.width * 0.5
                height: parent.height * 0.5
                icon: "globe"
                tint: Theme.color.text3
            }
        }
    }

    // свайп слева-направо = «назад» (жалоба 2026-07-11); on a country - back to the countries
    TribeEdgeBack { onTriggered: root.navBack() }

    // Замер RTT всех нод при открытии (async ICMP; при connected — no-op, показываем кэш).
    Component.onCompleted: {
        rebuildCountries(true)   // the page opens: the order is taken here and kept while it is on screen
        if (hasEngine) TribeEngine.probeNodeRtt()
    }
    // refreshPool — СИНХРОННЫЙ nested-loop → ТОЛЬКО отложенно, не из кадра показа (как в шторке).
    Timer {
        interval: 350; running: root.hasEngine; repeat: false
        onTriggered: TribeEngine.refreshPool()
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.topMargin: root.safeTop
        spacing: 0

        TribeHeader {
            Layout.fillWidth: true
            title: qsTr("Выбор сервера")
            showBack: true
            // ТОЛЬКО root.back() → PageStart вернёт на Connect. НЕ PageController.closePage()
            // (страница открыта через replace, depth<=1 → closePage прячет окно).
            // A country goes back to the countries first (navBack); the countries call root.back().
            onBackClicked: root.navBack()
        }

        // ── AVPN awg31-xray-v1: режим транспорта («Авто / Amnezia / Xray») ──
        // Видим только когда есть из чего выбирать (в пуле больше одного транспорта) или когда
        // ручной режим уже включён — из него надо уметь выйти. Движок — авторитет: он может
        // отклонить режим (тост от фасада) и сам решает, переподнимать ли туннель.
        // Plan 18.11: on the countries level only (the artboard has no selector; kept so the protocol stays reachable).
        Text {
            visible: root.showTransportSelector && root.scopeKey === ""
            Layout.leftMargin: Theme.page.margin(root.width)
            Layout.topMargin: Theme.space.md
            text: qsTr("РЕЖИМ СОЕДИНЕНИЯ")
            color: Theme.color.text3
            font.family: Theme.font.body
            font.pixelSize: Theme.font.caption
            font.weight: Theme.font.wSemibold
            font.letterSpacing: Theme.font.trackCaption * Theme.font.caption
        }

        TribeTransportSelector {
            id: transportSelector
            visible: root.showTransportSelector && root.scopeKey === ""
            Layout.fillWidth: true
            Layout.leftMargin: Theme.page.margin(root.width)
            Layout.rightMargin: Theme.page.margin(root.width)
            Layout.topMargin: Theme.space.sm
            mode: root.transportMode
            awgAvailable: root.awgInPool
            xrayAvailable: root.xrayInPool
            // §5: страница движок не зовёт — сигнал уходит в PageStart
            onModeRequested: (m) => root.pickTransport(m)
        }

        // AVPN (Scanner, artboard 16.11): with the `scanner` switch on the hint under the mode is removed (the
        // mode is visible anyway); switch off = as before
        Text {
            visible: root.showTransportSelector && !ScanSwitches.scanner && root.scopeKey === ""
            Layout.fillWidth: true
            Layout.leftMargin: Theme.page.margin(root.width)
            Layout.rightMargin: Theme.page.margin(root.width)
            Layout.topMargin: Theme.space.sm
            text: root.transportMode === "awg"
                      ? qsTr("Только транспорт Amnezia (AmneziaWG)")
                      : (root.transportMode === "xray"
                             ? qsTr("Только транспорт Xray (VLESS Reality)")
                             : qsTr("Сервис выберет лучший транспорт"))
            wrapMode: Text.WordWrap
            textFormat: Text.PlainText
            color: Theme.color.text3
            font.family: Theme.font.body
            font.pixelSize: Theme.font.caption
        }

        // ── the level on screen: the countries (countryList) or a country's servers (list). The section label is the
        // lists' header and scrolls with them (artboard .sec-label.in-list: 4 above, the row gap 8 under it). Wrapper
        // Item: the empty state is NOT a child of a ListView (Flickable children are reparented into contentItem,
        // whose height is 0 with an empty model -> centerIn is unreliable) ──
        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.leftMargin: Theme.page.margin(root.width)
            Layout.rightMargin: Theme.page.margin(root.width)

            Component {
                id: sectionLabel
                Item {
                    width: parent ? parent.width : 0
                    height: root.levelCount > 0 ? labelText.implicitHeight + Theme.space.xs + Theme.space.sm : 0
                    visible: root.levelCount > 0
                    Text {
                        id: labelText
                        y: Theme.space.xs
                        width: parent.width
                        text: root.levelLabel
                        textFormat: Text.PlainText
                        elide: Text.ElideRight
                        color: Theme.color.text3
                        font.family: Theme.font.body
                        font.pixelSize: Theme.font.caption
                        font.weight: Theme.font.wSemibold
                        font.letterSpacing: Theme.font.trackCaption * Theme.font.caption
                    }
                }
            }

            // ── a country's servers: the rows as before (one row = one location), then its locked servers ──
            ListView {
                id: list
                anchors.fill: parent
                visible: root.scopeKey !== ""
                clip: true
                topMargin: Theme.space.sm   // воздух над лейблом — скроллится со списком
                // AVPN (Scanner): air under the last row inside the scroll, above the pinned button
                bottomMargin: ScanSwitches.scanner ? Theme.space.lg : 0
                spacing: Theme.space.sm
                header: sectionLabel
                // the order on screen (location keys); a row's values come from root.rowsByKey in place
                model: root.shownKeys
                boundsBehavior: Flickable.StopAtBounds

                // AVPN two tiers (artboard srv-de-base, kit lockedRow without the protocol): the servers of this country
                // the device's tier does not open - in place below the rows, a tap asks for the Premium sheet
                footer: Column {
                    width: list.width
                    topPadding: (list.count > 0 && root.lockedShown.length > 0) ? Theme.space.sm : 0
                    spacing: Theme.space.sm
                    Repeater {
                        model: root.lockedShown
                        delegate: TribeLockedRow {
                            id: lockedItem
                            required property var modelData
                            width: list.width
                            label: lockedItem.modelData.name
                            countryCode: lockedItem.modelData.cc
                            onTapped: root.tapLocked(lockedItem.modelData)
                        }
                    }
                }

                delegate: Rectangle {
                    id: row
                    required property string modelData   // the location key
                    readonly property var d: root.rowsByKey[row.modelData] || root.emptyRow
                    width: ListView.view.width
                    implicitHeight: 66
                    radius: Theme.radius.lg
                    // AVPN awg31-xray-v1: локация без транспорта под текущий режим — серая
                    opacity: row.d.disabled ? 0.5 : 1.0
                    color: row.d.isChosen ? Theme.color.chipSelected : Theme.color.surface1
                    border.width: 1
                    border.color: row.d.isChosen ? Theme.color.accent : Theme.color.border
                    Behavior on color { ColorAnimation { duration: Theme.motion.fast } }
                    Behavior on border.color { ColorAnimation { duration: Theme.motion.fast } }

                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: Theme.space.md
                        anchors.rightMargin: Theme.space.lg
                        spacing: Theme.space.md

                        TribeFlag {
                            Layout.preferredWidth: 38
                            Layout.preferredHeight: 38
                            code: row.d.cc
                            // AVPN upstream nodes: a provider row without a country - the kit's globe on a
                            // flag tile (own rows keep their previous look)
                            fallback: row.d.upstream ? globeTile : null
                            whitelist: row.d.group === 2   // a white-list profile: the white disc with a black globe
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            // the column takes what the flag and the signal leave - its badges never push the signal out
                            Layout.preferredWidth: 0
                            Layout.minimumWidth: 0
                            spacing: 3
                            Text {
                                Layout.fillWidth: true
                                text: row.d.name
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                color: Theme.color.text1
                                font.family: Theme.font.display
                                font.pixelSize: Theme.font.bodyS + 1
                                font.weight: Theme.font.wBold
                            }
                            // AVPN awg31-xray-v1: бейджи ТРАНСПОРТОВ локации — под именем, от начала
                            // строки, порядок = серверный transport_rank. Активный (поднятый)
                            // подсвечен акцентом; неподдерживаемый клиентом — приглушён.
                            // (Заменило одиночную пилюлю версии AWG; заодно чинит «3.1» — версия
                            // теперь приходит строкой, а не сравнивается с "2"/"3".)
                            // AVPN two tiers (plan 18.5): one badge row - [Premium] first (our Premium server only),
                            // then the transports, then ONLINE
                            RowLayout {
                                id: badgeRow
                                Layout.alignment: Qt.AlignLeft
                                Layout.maximumWidth: parent.width
                                clip: true
                                spacing: Theme.space.xs
                                visible: row.d.premium === true || row.d.badges.length > 0
                                         || (row.d.isCurrent && root.onlineNow)
                                // the connected row: [Premium] [the protocol in use] [ONLINE] - the badge row of the home
                                // card (owner 02.12); the location's other protocol would push ONLINE out of the row
                                readonly property bool onlineRow: row.d.isCurrent && root.onlineNow
                                readonly property bool anyActive: {
                                    for (let i = 0; i < row.d.badges.length; ++i)
                                        if (row.d.badges[i].active) return true
                                    return false
                                }
                                TribePremiumBadge {
                                    visible: row.d.premium === true
                                    small: true
                                }
                                Repeater {
                                    model: row.d.badges
                                    delegate: TribeTransportBadge {
                                        required property var modelData
                                        visible: !badgeRow.onlineRow || !badgeRow.anyActive || modelData.active
                                        transport: modelData.proto
                                        version: modelData.version
                                        active: modelData.active
                                        supported: modelData.supported
                                        // xray «Подключено» только после пробы — пока идёт проверка,
                                        // бейдж честно жёлтый, а не зелёный/акцентный
                                        verifying: root.hasEngine && TribeEngine.verifying === true
                                    }
                                }
                                // Пройденная проверка данных через выход — тот же бейдж ONLINE, что на
                                // главной (малый вариант), только у строки, где поднят туннель
                                // (владелец, тест 5.1.102).
                                TribeLabelBadge {
                                    visible: row.d.isCurrent && root.onlineNow
                                    small: true
                                    label: qsTr("ONLINE")
                                    fg: Theme.color.connected
                                    fill: Theme.color.badgeOn
                                }
                            }

                            // серая строка: транспорта под текущий режим тут нет (или клиент его не умеет)
                            Text {
                                visible: row.d.disabled
                                Layout.fillWidth: true
                                text: row.d.reason
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                color: Theme.color.text3
                                font.family: Theme.font.body
                                font.pixelSize: Theme.badge.text
                            }
                        }

                        // AVPN: справа — палочки сигнала, под ними скорость (RTT). Палочки чуть
                        // уменьшены (scale) и подняты; скорость выровнена по их центру.
                        ColumnLayout {
                            id: sigCol
                            Layout.alignment: Qt.AlignVCenter
                            spacing: 3
                            // one rule with the Connect card (TribeEngine.nodeFigure): the row carrying the tunnel -
                            // own: the live probe, provider: its Scanner figure or none; other rows their figure
                            readonly property bool currentLive: row.d.isCurrent && root.hasEngine
                                                                && TribeEngine.state === "connected"
                            // a row whose last attempt on this network failed shows no figure (an ICMP answer is not
                            // a working path: device test of 142, «~34 мс» green on a node that never handshook)
                            // a row the mode cannot serve (greyed) or whose last attempt here failed: no figure
                            readonly property var fig: ((row.d.attemptFailed || row.d.disabled) && !sigCol.currentLive)
                                ? ({ ms: -1, bars: -1, failed: false })
                                : root.hasEngine
                                ? TribeEngine.nodeFigure(row.d.upstream === true, sigCol.currentLive,
                                                         TribeEngine.liveReachable === true, TribeEngine.liveDead === true,
                                                         Number(TribeEngine.liveRttMs), Number(TribeEngine.liveBars),
                                                         Number(row.d.rtt))
                                : ({ ms: Number(row.d.rtt), bars: Number(row.d.bars), failed: false })
                            LoadBars {
                                Layout.alignment: Qt.AlignHCenter
                                scale: 0.9
                                transformOrigin: Item.Bottom
                                // no measurement (bars -1): the idle track (UI-DESIGN §3, idle .4)
                                failed: sigCol.fig.failed === true
                                level: Math.max(0, Number(sigCol.fig.bars))
                            }
                            Text {
                                Layout.alignment: Qt.AlignHCenter
                                text: Number(sigCol.fig.ms) >= 0 ? qsTr("~%1 мс").arg(sigCol.fig.ms) : "—"
                                textFormat: Text.PlainText
                                color: Theme.color.text3
                                font.family: Theme.font.mono
                                font.pixelSize: Theme.font.caption
                            }
                        }
                    }

                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        // a pressed row holds the order (root.listTouched): the delegate under the finger lives until
                        // the release, so the tap acts on the row of the press (row.d = that location's values now)
                        onPressedChanged: {
                            if (pressed)
                                root.pressedKey = row.modelData
                            else if (root.pressedKey === row.modelData)
                                root.pressedKey = ""
                        }
                        Component.onDestruction: if (root.pressedKey === row.modelData) root.pressedKey = ""
                        onClicked: root.tapRow(row.d)
                    }
                }
            }

            // ── the countries (artboard ptCountryRow): flag 38, name, «N серверов», chevron; no badges ──
            ListView {
                id: countryList
                anchors.fill: parent
                visible: root.scopeKey === ""
                clip: true
                topMargin: Theme.space.sm
                bottomMargin: ScanSwitches.scanner ? Theme.space.lg : 0
                spacing: Theme.space.sm
                boundsBehavior: Flickable.StopAtBounds
                header: sectionLabel
                // the countries in the order on screen; a country's values come from root.countryByKey in place
                model: root.countryKeys

                delegate: Rectangle {
                    id: countryItem
                    required property string modelData   // the country key
                    readonly property var c: root.countryByKey[countryItem.modelData] || root.emptyCountry
                    width: ListView.view.width
                    implicitHeight: Theme.scan.rowHeight
                    radius: Theme.radius.lg
                    color: countryTap.pressed ? Theme.color.surface2 : Theme.color.surface1
                    border.width: 1
                    border.color: countryTap.pressed ? Theme.color.border2 : Theme.color.border
                    Behavior on color { ColorAnimation { duration: Theme.motion.fast } }

                    Accessible.role: Accessible.Button
                    Accessible.name: countryItem.c.name + ", " + ScanTexts.servers(countryItem.c.count)
                    Accessible.onPressAction: root.tapCountry(countryItem.modelData)

                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: Theme.space.md
                        anchors.rightMargin: Theme.space.lg
                        spacing: Theme.space.md

                        TribeFlag {
                            Layout.preferredWidth: Theme.scan.flag
                            Layout.preferredHeight: Theme.scan.flag
                            code: countryItem.c.cc
                            fallback: globeTile
                            whitelist: countryItem.c.whitelist === true
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: Theme.badge.stackGap
                            Text {
                                Layout.fillWidth: true
                                text: countryItem.c.name
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                color: Theme.color.text1
                                font.family: Theme.font.display
                                font.pixelSize: Theme.font.bodyS + 1
                                font.weight: Theme.font.wBold
                            }
                            Text {
                                Layout.fillWidth: true
                                text: ScanTexts.servers(countryItem.c.count)
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                color: Theme.color.text3
                                font.family: Theme.font.body
                                font.pixelSize: Theme.font.caption
                            }
                        }

                        TribeStrokeIcon {
                            Layout.preferredWidth: 18
                            Layout.preferredHeight: 18
                            icon: "chevron-right"
                            tint: Theme.color.text3
                            weight: 2
                        }
                    }

                    MouseArea {
                        id: countryTap
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        // a pressed country holds the order too (root.listTouched via pressedKey)
                        onPressedChanged: {
                            if (pressed)
                                root.pressedKey = "country:" + countryItem.modelData
                            else if (root.pressedKey === "country:" + countryItem.modelData)
                                root.pressedKey = ""
                        }
                        Component.onDestruction: if (root.pressedKey === "country:" + countryItem.modelData) root.pressedKey = ""
                        onClicked: root.tapCountry(countryItem.modelData)
                    }
                }
            }

            // пустые состояния: пул не загружен / в стране не осталось серверов (сиблинг ListView —
            // центрируется по вьюпорту, не по нулевому contentItem)
            Column {
                anchors.centerIn: parent
                width: parent.width - 2 * Theme.space.xl
                visible: root.scopeKey === "" ? countryList.count === 0
                                              : (list.count === 0 && root.lockedShown.length === 0)
                spacing: Theme.space.md
                // AVPN (жалоба 2026-09-29): подписка ещё не пришла и попытки проваливаются —
                // честное «нет связи» + ручной повтор вместо вечного «загружаются».
                readonly property bool offline: root.pool.length === 0 && root.hasEngine
                                                && TribeEngine.subMissing !== true
                                                && TribeEngine.subOffline === true
                Text {
                    width: parent.width
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                    // AVPN (баг 2026-07-10): «нет подписки» ≠ «грузится» — при авторитетном пустом
                    // пуле (subMissing: бэк ответил 200 с nodes:[]) честный текст вместо вечной «загрузки».
                    text: root.pool.length === 0
                              ? ((root.hasEngine && TribeEngine.subMissing === true)
                                     ? qsTr("Нет активного доступа")
                                     : parent.offline
                                           ? qsTr("Нет связи с сервером Tribe. Повторяем автоматически")
                                           : qsTr("Загружаем серверы…"))
                              : qsTr("Ничего не найдено")
                    textFormat: Text.PlainText
                    color: Theme.color.text3
                    font.family: Theme.font.body
                    font.pixelSize: Theme.font.bodyS
                }
                TribeButton {
                    visible: parent.offline
                    anchors.horizontalCenter: parent.horizontalCenter
                    variant: "glass"
                    text: qsTr("Повторить")
                    onClicked: TribeEngine.kickBootstrap()
                }
            }
        }

        // the room of the pinned foot (scanBand below: it sits over the page's tap-outside catcher of the country menu)
        Item {
            visible: ScanSwitches.scanner
            Layout.fillWidth: true
            Layout.preferredHeight: scanBand.height
        }
    }

    // a TAP outside the open country menu closes it; a swipe outside does nothing (the catcher holds the touch so the
    // list under the menu does not scroll) - the Scanner's pattern for this menu
    MouseArea {
        anchors.fill: parent
        z: 5
        visible: countryMenu.opened
        TapHandler {
            gesturePolicy: TapHandler.DragThreshold
            onTapped: countryMenu.close()
        }
    }

    // AVPN (plan 18.11, artboard scanFoot + .scan-foot.even): the foot as the Scanner's - the country button (fixed slot,
    // Theme.scan.menuButtonMax) and «Сканировать» (primary, radar), the same gap above and below (space.md), bg800 with
    // a hairline on top. Scanner switch off: no band (as before).
    Rectangle {
        id: scanBand
        visible: ScanSwitches.scanner
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        z: 10
        height: Theme.scan.barHeight + 2 * Theme.space.md
        color: Theme.color.bg800
        Rectangle { width: parent.width; height: 1; color: Theme.color.border }

        RowLayout {
            id: bandRow
            anchors.fill: parent
            anchors.leftMargin: Theme.page.margin(root.width)
            anchors.rightMargin: Theme.page.margin(root.width)
            anchors.topMargin: Theme.space.md
            anchors.bottomMargin: Theme.space.md
            spacing: Theme.space.md

            TribeCountryMenu {
                id: countryMenu
                Layout.preferredWidth: implicitWidth
                Layout.preferredHeight: Theme.scan.barHeight
                countries: root.menuCountries
                total: root.levelTotal
                whitelist: root.whitelistCount
                selected: root.scopeKey === "??" ? "" : root.scopeKey
                // menu bottom = 4 px under the band's top edge (artboard .mn bottom: calc(100% - 4px))
                menuLift: Theme.space.md - 4
                // up to Theme.scan.menuButtonMax, never squeezing «Сканировать» below its own text (360 px phones)
                maxButtonWidth: Math.max(Theme.scan.barHeight * 2,
                                         Math.min(Theme.scan.menuButtonMax,
                                                  bandRow.width - bandRow.spacing - scanButton.textNeed))
                // owner 02.12 (lab .dd.fixed): one width - the widest entry's (172), narrowed only on small screens
                fixedWidth: maxButtonWidth
                onChosen: (cc) => root.setScope(cc)
            }

            TribeButton {
                id: scanButton
                // the label plus 12 px a side (implicitWidth carries TribeButton's own 24 a side)
                readonly property real textNeed: Math.ceil(implicitWidth - 2 * Theme.space.xl + 2 * Theme.space.md)
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                Layout.preferredHeight: Theme.scan.barHeight
                padding: 0
                leftPadding: Theme.space.lg
                rightPadding: Theme.space.lg
                variant: "primary"
                strokeIcon: "radar"
                text: ScanTexts.scanScope
                onClicked: { Haptic.play("light"); root.requestScanner() }
            }
        }
    }
}

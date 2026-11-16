pragma Singleton

import QtQuick

// AVPN: every user-facing string of the Scanner («Сканер») in ONE place (artboard
// design/systems/tribe-backend/lab/vpn-scanner @ 9ac7ccff: vpn-scanner.js + vpn-scanner-kit.js texts).
// Strings are readonly qsTr properties (retranslated by the engine); callers fill numbers with .arg().
// Text keys of ShadeQueue.h / ScanMachine.h map to strings here (shadeText). Numbers keep their units with a
// no-break space, as on the artboard. Plan scanner-client-plan.md §4 «Strings».
QtObject {
    id: t

    // ── screen ──
    readonly property string title: qsTr("Сканер")
    readonly property string netWifi: qsTr("Wi‑Fi")
    readonly property string netCellular: qsTr("Сотовая")
    readonly property string checkedNow: qsTr("Проверено только что")
    readonly property string checkedAgo: qsTr("Проверено %1 мин назад")
    readonly property string sectionNow: qsTr("РАБОТАЮТ СЕЙЧАС")
    readonly property string stageConnecting: qsTr("Подключаемся…")
    readonly property string stageReach: qsTr("Проверяем доступность · %1 из %2")
    readonly property string stageReachShort: qsTr("Проверяем доступность")
    readonly property string stageData: qsTr("Проверяем передачу данных · рабочих %1 из %2")
    readonly property string stageSelf: qsTr("Проверяем ваше подключение")
    readonly property string waitRows: qsTr("Рабочие ноды появятся здесь")
    readonly property string waitMore: qsTr("Ищем ещё… до %1 с")
    readonly property string legend: qsTr("работает у других в вашей сети — по обезличенным отчётам устройств того же оператора")
    readonly property string crowdName: qsTr("Работает у других в вашей сети")
    readonly property string markName: qsTr("Скан завершён")

    // ── rows ──
    readonly property string rowWorks: qsTr("Работает")
    readonly property string rowSlow: qsTr("Медленно")
    readonly property string rowNotVerified: qsTr("Не проверено")
    readonly property string rowConnecting: qsTr("Подключение…")
    readonly property string rowConnected: qsTr("Подключено")
    readonly property string rowFailed: qsTr("Не удалось")
    readonly property string speedFast: qsTr("быстро")
    readonly property string speedMedium: qsTr("средне")
    readonly property string rowCheckOnConnect: qsTr("Проверим при подключении")
    readonly property string ms: qsTr("%1 мс")
    readonly property string msApprox: qsTr("~%1 мс")

    // ── card «Ваше подключение» ──
    readonly property string cardTitle: qsTr("Ваше подключение")
    readonly property string cardOff: qsTr("VPN не подключён")
    readonly property string cardServer: qsTr("Сервер")
    readonly property string cardServices: qsTr("Сервисы")
    readonly property string cardSites: qsTr("Сайты РФ")
    readonly property string cardSpeed: qsTr("Скорость")
    readonly property string cardByButton: qsTr("по кнопке")
    readonly property string sitesOk: qsTr("работают")
    readonly property string sitesBad: qsTr("не открываются")
    readonly property string sitesOff: qsTr("выключено")
    readonly property string speedComfortable: qsTr("комфортно")
    readonly property string speedSlow: qsTr("медленно")
    readonly property string cardCheck: qsTr("Проверить и отправить отчёт")
    readonly property string cardChecking: qsTr("Проверяем…")

    // ── bottom bar ──
    readonly property string allCountries: qsTr("Все страны")
    readonly property string stop: qsTr("Остановить")
    readonly property string retry: qsTr("Повторить")
    readonly property string retryInS: qsTr("Повторить через %1 с")
    readonly property string retryInMin: qsTr("Повторить через %1 мин")
    readonly property string hintCost: qsTr("Скан потратит до %1 МБ")
    readonly property string hourLimit: qsTr("Лимит сканов в мобильной сети на этот час")

    // ── empty result ──
    readonly property string emptyCellTitle: qsTr("В мобильной сети сейчас ничего не работает")
    readonly property string emptyCellText: qsTr("Подключитесь к Wi‑Fi — через него VPN обычно работает. Когда телефон подключится, откройте приложение — проверим ещё раз сами.")
    readonly property string emptyCellOk: qsTr("Понял, подключусь к Wi‑Fi")
    readonly property string emptyWifiTitle: qsTr("В этой сети Wi‑Fi сейчас ничего не работает")
    readonly property string emptyWifiText: qsTr("Попробуйте мобильный интернет или другую сеть Wi‑Fi.")
    readonly property string emptyWifiOk: qsTr("Понял")
    readonly property string report: qsTr("Отправить отчёт в поддержку")
    readonly property string reportSending: qsTr("Отправляем отчёт…")

    // ── shades (ShadeQueue text keys) ──
    readonly property string foundOne: qsTr("Найдена 1 рабочая нода")
    readonly property string foundFormOne: qsTr("Найдено %1 рабочая нода")
    readonly property string foundFormFew: qsTr("Найдено %1 рабочие ноды")
    readonly property string foundFormMany: qsTr("Найдено %1 рабочих нод")
    readonly property string seatsBusy: qsTr("Сейчас все места заняты — подключаем следующую")
    readonly property string connectFailedNext: qsTr("Не удалось подключиться — подключаем следующую")
    readonly property string connectFailedLater: qsTr("Не удалось подключиться — проверьте снова через минуту")
    readonly property string reportSent: qsTr("Отчёт отправлен в поддержку")
    readonly property string reportQueued: qsTr("Отчёт уйдёт, когда появится связь")

    // ── entry points ──
    readonly property string homeButton: qsTr("Сканер")
    readonly property string serversButton: qsTr("Запустить сканер")

    // ── «Новые тексты» of the artboard (17.11): awaiting the owner's wording — change them here only ──
    readonly property string pauseTitle: qsTr("Пауза между сканами")
    readonly property string pauseText: qsTr("Повторный скан — через полминуты после прошлого.")
    readonly property string limitTitle: hourLimit   // «был подписью; теперь заголовок» (state 22)
    readonly property string engineTitle: qsTr("Не удалось запустить проверку")
    readonly property string engineText: qsTr("Попробуйте ещё раз через минуту.")
    readonly property string serviceTitle: qsTr("Служба Tribe VPN не запущена")
    readonly property string serviceText: qsTr("Проверка идёт через службу приложения. Нажмите «Повторить» — приложение запустит её снова.")
    readonly property string sectionLast: qsTr("ПРОШЛЫЙ РЕЗУЛЬТАТ")
    readonly property string fallbackHint: qsTr("VPN выключен — чтобы проверить ноды, нужно подключиться")
    readonly property string connectAndScan: qsTr("Подключиться и проверить")
    readonly property string networkChanged: qsTr("Сеть сменилась — проверяем заново")
    readonly property string queueFull: qsTr("Отчёты ждут связи: %1. Новая проверка — после отправки")
    readonly property string liveChecking: qsTr("проверяем загрузку…")

    // ── helpers (read the properties above, so bindings follow a retranslation) ──
    function plural(n, one, few, many) {
        const a = n % 10, b = n % 100
        return a === 1 && b !== 11 ? one : ((a >= 2 && a <= 4 && (b < 12 || b > 14)) ? few : many)
    }
    function found(n) {
        return n === 1 ? t.foundOne : t.plural(n, t.foundFormOne, t.foundFormFew, t.foundFormMany).arg(n)
    }
    function netCaption(net) {
        return net === "wifi" ? t.netWifi : (net === "cellular" ? t.netCellular : "")
    }
    function checked(min) {
        return min < 0 ? "" : (min === 0 ? t.checkedNow : t.checkedAgo.arg(min))
    }
    function megabytes(bytes) {
        const mb = bytes / 1048576
        return Number(mb).toLocaleString(Qt.locale(), "f", Math.round(mb) === mb ? 0 : 1)
    }
    // ScanMachine shade keys + the app's own; "" = no text (the host shows nothing)
    function shadeText(key, args, reportsPending) {
        const a = args || []
        switch (key) {
        case "scan_found": return t.found(Number(a[0] || 0))
        case "connect_failed_next": return t.connectFailedNext
        case "connect_failed_later": return t.connectFailedLater
        case "report_sent": return t.reportSent
        case "report_queued": return t.reportQueued
        case "report_queue_full": return t.queueFull.arg(a.length > 0 ? a[0] : reportsPending)
        case "network_changed": return t.networkChanged
        case "seats_busy_next": return t.seatsBusy
        case "scan_budget": return t.hourLimit
        }
        return ""
    }
}

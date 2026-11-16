import QtQuick

import ".."   // Theme, ScanTexts, ScanSwitches

// AVPN: the one host of the top shade over every Tribe page (PageStart, z 210; plan scanner-client-plan.md §4).
// Two modes:
//  - engine: TribeEngine runs ShadeQueue.h (one queue for the app, hold scan_shade_ms, coalescing, warnings
//    first) and emits shadeShow(id, tone, textKey, args) / shadeHide(id); a tap goes back as shadeTapped().
//    textKey "notice" carries a ready text in args[0] (the engine's own notices).
//  - local fallback (a binary without that API, the dev preview, the mock scenes): the same rules in short -
//    one visible, FIFO with warnings first, identical requests coalesced, info / success older than 3 s
//    dropped, at most 3 waiting, hold holdMs (1500 compiled), a tap hides at once.
// Only while the `scanner` switch is on: with it off nothing here ever shows (today's toasts stay).
Item {
    id: host

    property real safeTop: 0
    readonly property bool hasEngine: typeof TribeEngine !== "undefined"
    readonly property bool engineDriven: hasEngine && typeof TribeEngine.shadeTapped === "function"
    readonly property int holdMs: (hasEngine && Number(TribeEngine.shadeHoldMs) > 0) ? Number(TribeEngine.shadeHoldMs) : 1500
    readonly property int staleMs: 3000
    readonly property int maxPending: 3
    readonly property bool active: ScanSwitches.scanner

    anchors.left: parent ? parent.left : undefined
    anchors.right: parent ? parent.right : undefined
    anchors.top: parent ? parent.top : undefined
    height: shade.height

    property double currentId: 0
    property var pending: []          // local mode: [{tone, text, at}]
    property bool leaving: false

    function reportsPending() {
        return (typeof TribeSupport !== "undefined" && TribeSupport.reportsPending !== undefined)
               ? TribeSupport.reportsPending : 0
    }
    function textOf(key, args) {
        if (key === "notice")
            return (args && args.length > 0) ? String(args[0]) : ""
        return ScanTexts.shadeText(key, args, host.reportsPending())
    }

    // ── engine mode ──
    Connections {
        target: host.engineDriven ? TribeEngine : null
        ignoreUnknownSignals: true
        function onShadeShow(id, tone, textKey, args) {
            const text = host.textOf(textKey, args)
            if (!host.active || text === "") { TribeEngine.shadeTapped(); return }
            host.currentId = id
            shade.tone = tone
            shade.text = text
            shade.shown = true
        }
        function onShadeHide(id) {
            if (id === host.currentId) shade.shown = false
        }
    }

    // ── local mode ──
    function enqueue(tone, text) {
        if (!active || engineDriven || !text) return
        const key = tone + "|" + text
        if (shade.shown && !leaving && (shade.tone + "|" + shade.text) === key) return
        for (let i = 0; i < pending.length; ++i)
            if (pending[i].tone + "|" + pending[i].text === key) return
        const next = pending.slice()
        next.push({ tone: tone, text: text, at: Date.now() })
        while (next.length > maxPending) {
            let drop = -1
            for (let j = 0; j < next.length && drop < 0; ++j)
                if (next[j].tone !== "warning") drop = j
            next.splice(drop < 0 ? 0 : drop, 1)
        }
        pending = next
        showNext()
    }
    function enqueueKey(tone, key, args) { enqueue(tone, textOf(key, args)) }
    function showNext() {
        if (shade.shown || leaving) return
        const now = Date.now()
        const list = pending.filter(p => p.tone === "warning" || now - p.at <= staleMs)
        if (list.length === 0) { pending = []; return }
        let pick = list.findIndex(p => p.tone === "warning")
        if (pick < 0) pick = 0
        const p = list[pick]
        list.splice(pick, 1)
        pending = list
        shade.tone = p.tone
        shade.text = p.text
        shade.shown = true
        holdTimer.restart()
    }
    function hideLocal() {
        if (!shade.shown) return
        holdTimer.stop()
        shade.shown = false
        leaving = true
        freeTimer.restart()
    }
    Timer { id: holdTimer; interval: host.holdMs; onTriggered: host.hideLocal() }
    Timer { id: freeTimer; interval: Theme.motion.slow; onTriggered: { host.leaving = false; host.showNext() } }

    // the Scanner coordinator's shades when no engine queue exists (mock / partial binaries)
    Connections {
        target: (!host.engineDriven && typeof TribeScanner !== "undefined") ? TribeScanner : null
        ignoreUnknownSignals: true
        function onShadeRequested(tone, textKey, args) { host.enqueueKey(tone, textKey, args) }
    }

    TribeShade {
        id: shade
        safeTop: host.safeTop
        onTapped: {
            if (host.engineDriven) TribeEngine.shadeTapped()
            else host.hideLocal()
        }
    }
}

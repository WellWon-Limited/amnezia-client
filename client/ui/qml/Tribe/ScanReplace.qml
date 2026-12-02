pragma Singleton

import QtQuick

import "ScanReplacePick.js" as Pick

// AVPN: «Заменить сервер» with the Scanner on (owner 02.12) - one replace run, kept for the app's life (the home page
// is rebuilt on every tab switch; the run is not). The press starts it (PageConnectTribe.onReplaceServerClicked):
//   scanning  - the Scanner's own scan of the whole pool in the background (TribeScanner.show() as the page does,
//               chooseCountry(""), retry()); the home button says «Ищем рабочий сервер…»;
//   switching - the scan ended: the first proven row of the machine's order that is not the live connection gets the
//               machine's row tap (TribeScanner.tapRow -> ConnectRow -> AvpnEngineQml::connectToNode, the same path as
//               a row tapped on the Scanner page, with its next-row chain); nothing usable (an empty result, a scan the
//               machine refused - the 30 s pause, the hour's budget, no service) -> the shade says so and the engine's
//               regular «Заменить сервер» moves to the next server of the list (TribeEngine.rotateNext, never the
//               live one). A row the engine refuses before touching the tunnel (TribeScanner.connectRefused - e.g. a
//               provider row this build cannot pin) is skipped for the next proven row; none left - the same fallback.
//               The button says «Переключаем сервер…» until the engine's own busy texts take over;
//   idle      - the engine is done (or never went busy). The VPN stopped or switching by the time the scan ended
//               (the orb, the engine's own healing): the run ends without a move - it never connects by itself.
// No timer: the scan's own deadline (scan_stop_ms) ends it. The Scanner page owns the scan screen while it is open
// (pageOpened / pageClosing); leaving the page while the run scans cancels the run with the scan - nothing moves.
// Decisions: ScanReplacePick.js (pure, tests/check_scan_replace.sh). CONNECT-INVARIANTS §32 p. 13.
QtObject {
    id: run

    readonly property bool hasEngine: typeof TribeEngine !== "undefined"
    readonly property bool hasScanner: typeof TribeScanner !== "undefined"
    property string state: "idle"           // idle | scanning | switching
    readonly property bool running: state !== "idle"
    property bool ownsScreen: false         // this run opened the scan screen (TribeScanner.show) and closes it
    property bool pageOpen: false           // the Scanner page is on screen: it owns the scan screen
    property bool sawBusy: false            // switching: the engine went busy for the move
    property bool ranScan: false            // scanning: the machine ran this run's scan (its phase was a scan's)
    property string lastOutcome: ""         // pick | fallback | cancelled | refused (tests, journal)
    property string pickedId: ""            // switching: the row tapped, until the engine answers
    property var tried: []                  // rows this run tapped (never twice)
    readonly property bool engineBusy: hasEngine && TribeEngine.busy === true

    function liveNodeId() {
        if (!hasEngine || !TribeEngine.currentNode)
            return ""
        return String(TribeEngine.currentNode.nodeId || "")
    }

    // The press: true = the run started (the caller does nothing else).
    function start() {
        if (running || !hasScanner || !hasEngine)
            return false
        state = "scanning"
        ranScan = false
        lastOutcome = ""
        tried = []
        pickedId = ""
        if (!pageOpen && TribeScanner.screenOpen !== true) {
            ownsScreen = true
            if (typeof TribeScanner.show === "function")
                TribeScanner.show()
        }
        TribeScanner.chooseCountry("")
        TribeScanner.retry()
        ranScan = Pick.scanning(TribeScanner.view)
        // a scan the machine refused at once (the pause, the budget, the server's switch) never ran: decide now
        Qt.callLater(run.evaluate)
        return true
    }

    function evaluate() {
        if (state !== "scanning")
            return
        if (Pick.scanning(TribeScanner.view))
            ranScan = true
        decide()
    }

    // The scan ended (or the engine refused the row tapped before): tap the next proven row, else the list's next server.
    // A row the machine does not take at once is skipped; one the engine refuses later comes back here (onViewChanged).
    function decide() {
        for (;;) {
            const liveOn = TribeEngine.state === "connected" && !engineBusy
            const d = Pick.step(TribeScanner.view, liveNodeId(), ranScan, liveOn, tried)
            if (d.act === "wait")
                return
            if (d.act === "cancel") {    // the person stopped or moved the VPN meanwhile: nothing moves
                finish("cancelled")
                return
            }
            if (d.act === "fallback")
                break
            tried = tried.concat([d.id])
            state = "switching"
            pickedId = d.id
            sawBusy = engineBusy
            TribeScanner.tapRow(d.id)
            if (Pick.rowTaken(TribeScanner.view, d.id)) {
                lastOutcome = "pick"
                Qt.callLater(run.followEngine)
                return
            }
            // the machine did not take the tap: the next row
        }
        state = "switching"
        pickedId = ""
        lastOutcome = tried.length > 0 ? "refused" : "fallback"
        sawBusy = engineBusy
        if (typeof TribeScanner.showShade === "function")
            TribeScanner.showShade("info", "replace_fallback", [])
        TribeEngine.rotateNext()
        Qt.callLater(run.followEngine)
    }

    // switching ends when the engine's move ends (busy, then not), when the tapped row is connected, or - for the list's
    // rotation - at once when the engine did not go busy (rotateNext refused: its own error toast)
    function followEngine() {
        if (state !== "switching")
            return
        if (engineBusy) {
            sawBusy = true
            return
        }
        if (sawBusy || pickedId === "" || Pick.rowConnected(TribeScanner.view, pickedId))
            finish(lastOutcome)
    }
    onEngineBusyChanged: followEngine()

    function finish(outcome) {
        lastOutcome = outcome
        state = "idle"
        pickedId = ""
        releaseScreen()
    }

    function retryAfterRefusal() {
        if (state !== "switching" || pickedId === "" || sawBusy || engineBusy
                || Pick.rowTaken(TribeScanner.view, pickedId))
            return
        decide()
    }

    function releaseScreen() {
        if (ownsScreen && !pageOpen && hasScanner)
            TribeScanner.close()
        ownsScreen = false
    }

    // The Scanner page: it shows the same scan while it is open and closes the scan screen when it leaves.
    function pageOpened() {
        pageOpen = true
        ownsScreen = false
    }
    function pageClosing() {
        pageOpen = false
        if (state === "scanning") {     // the person left the scan: it stops with the page, nothing moves
            state = "idle"
            lastOutcome = "cancelled"
        }
    }

    property Connections scannerLink: Connections {
        target: run.hasScanner ? TribeScanner : null
        ignoreUnknownSignals: true
        // later, never inside the coordinator's own view refresh (a tap from there would re-enter its dispatch)
        function onViewChanged() {
            if (run.state === "scanning") {
                if (Pick.scanning(TribeScanner.view))
                    run.ranScan = true
                Qt.callLater(run.evaluate)
            } else if (run.state === "switching" && run.pickedId !== "") {
                // the engine refused the tapped row before touching the tunnel (TribeScanner.connectRefused: the row is
                // back to its verdict, the engine never went busy) - the next row, else the list's next server
                if (!run.sawBusy && !run.engineBusy && !Pick.rowTaken(TribeScanner.view, run.pickedId))
                    Qt.callLater(run.retryAfterRefusal)
                else
                    Qt.callLater(run.followEngine)
            }
        }
    }
}

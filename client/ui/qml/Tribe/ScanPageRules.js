.pragma library
// The Scanner page's own decisions (owner 02.12, after testing 145 on the iPhone), pure - tests:
// core/serviceEngine/tests/check_scan_replace.sh (scan_replace_check.qml). The page only calls them and does what they
// say; the scan itself stays the machine's (TribeScanner).

function scanning(view) {
    const p = view ? String(view.phase || "idle") : "idle"
    return p === "preparing" || p === "connecting" || p === "reach" || p === "data"
}

function rowsOf(view) {
    return view && Array.isArray(view.rows) ? view.rows : []
}

// The radar rings are the page's second Scan button (owner: «кружочки» and «Сканировать» start a scan, nothing else
// does). o = { scanning, choosing, chooseAction: scan | show | connect, gated: the bar counts the pause / the hour,
// gateText: the bar's own words for that wait, barKind: the view's bar button, retryEnabled }:
//   none     - a scan runs (the bar says «Остановить»);
//   wait     - no scan can start now: say why with the bar's own words (the 30 s pause, the hour's limit) - never a
//              silent tap;
//   connect  - the VPN is off and the scan needs it (switch scanner_connect_on_open off): say what the button says;
//   scan     - the choice: «Сканировать» of the selected scope (scanSelected);
//   rescan   - a finished result (10 available, empty, stopped): «Сканировать снова» of the shown scope (retry).
function ringsAction(o) {
    if (o.scanning)
        return "none"
    if (o.gated)
        return "wait"
    if (o.choosing) {
        if (o.chooseAction === "connect")
            return "connect"
        return o.chooseAction === "scan" ? "scan" : "wait"
    }
    if (o.barKind === "connect_and_scan")
        return "connect"
    return o.retryEnabled === false ? "wait" : "rescan"
}

// The id of the row the engine runs now (state connected), "" = none.
function liveRow(view) {
    const rows = rowsOf(view)
    for (let i = 0; i < rows.length; ++i)
        if (String(rows[i].state || "") === "connected")
            return String(rows[i].id || "")
    return ""
}

function anyConnecting(view) {
    const rows = rowsOf(view)
    for (let i = 0; i < rows.length; ++i)
        if (String(rows[i].state || "") === "connecting")
            return true
    return false
}

// After a row tap (owner: after a successful connect go home): home once the attempt the tap started has ended on a
// connected row that is not the one that was live before the tap (the tapped row, or the next row of its chain), no
// row still connects and no scan runs. liveBefore = liveRow(view) at the tap; sawAttempt = a row showed «Подключение…»
// (or the live row changed) since the tap. A failed chain (nothing connected) stays on the Scanner.
function rowConnectDone(view, liveBefore, sawAttempt) {
    if (!sawAttempt || scanning(view) || anyConnecting(view))
        return false
    const live = liveRow(view)
    return live !== "" && live !== String(liveBefore || "")
}

// Back from the background (owner: «при возврате из фона показывать главную»): the home screen when the VPN is
// connected and nothing is under way on the page - no scan, no row connecting, no «Заменить сервер» run, the engine not
// busy. o = { cameBack, connected, busy, scanning, rowConnecting, replaceRunning }.
function homeOnReturn(o) {
    return !!o.cameBack && !!o.connected && !o.busy && !o.scanning && !o.rowConnecting && !o.replaceRunning
}

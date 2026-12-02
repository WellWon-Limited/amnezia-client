.pragma library
// «Заменить сервер» with the Scanner on (owner 02.12): the decisions of one replace run, pure (tests:
// core/serviceEngine/tests/check_scan_replace.sh). The run itself - the calls, its state on the home button - is
// ScanReplace.qml. Nothing here picks by its own rule: the order is the Scanner machine's (TribeScanner.view.rows,
// ScanMachine.h), the move is the machine's row tap (ConnectRow, CONNECT-INVARIANTS §32 p. 2 (a)), and the fallback is
// the engine's own «Заменить сервер» of the regular list (rotateNext, §4) - one mechanism each, no parallel logic.

// A row the person can be moved to: proven to pass data on this network in this scan (works / slow, not a cached
// row, not «Не проверено»), takes taps, and is not the live connection.
function movable(row) {
    if (!row || String(row.id || "") === "")
        return false
    const state = String(row.state || "")
    if (state !== "works" && state !== "slow")
        return false
    const flags = Array.isArray(row.flags) ? row.flags : []
    const blocked = ["current", "cache", "dimmed", "not_tappable", "unverified", "live_unverified", "verifying"]
    for (let i = 0; i < blocked.length; ++i)
        if (flags.indexOf(blocked[i]) !== -1)
            return false
    return true
}

// The first movable row in the machine's order (its ranking: the list as it stands on the screen), "" = none.
// liveNodeId: the engine's live node, never the target even when its row lacks the «current» flag. tried: rows this run
// already tapped (a row the engine refused - e.g. a provider row this build cannot pin - is not tapped twice).
function pickRow(view, liveNodeId, tried) {
    const rows = view && Array.isArray(view.rows) ? view.rows : []
    const live = String(liveNodeId || "")
    const skip = Array.isArray(tried) ? tried : []
    for (let i = 0; i < rows.length; ++i) {
        const id = String(rows[i] ? rows[i].id : "")
        if (movable(rows[i]) && (live === "" || id !== live) && skip.indexOf(id) === -1)
            return id
    }
    return ""
}

function scanning(view) {
    const p = view ? String(view.phase || "idle") : "idle"
    return p === "preparing" || p === "connecting" || p === "reach" || p === "data"
}

// What the run does with the view now (release 145 review, F1/F2):
//   wait     - a scan runs (its own deadline ends it - no timer of ours);
//   cancel   - nothing moves: the person stopped or moved the VPN meanwhile (liveOn false), or this run's scan was
//              cancelled or suspended before it finished (phase idle: Stop / back / leaving the Scanner page, Android's
//              suspendForBackground), or the scan never started and was not refused either;
//   pick     - a scan that reached its end (done, a stopped scan's partial result, empty) proved a row: tap it;
//   keep     - that scan proved no other row (only the live one, failures, «Не проверено», rows the engine refused):
//              stay on the live server and say so - never a node the scan did not prove (F1);
//   fallback - the scan could not run (refused at the start: the 30 s pause, the hour's budget, no service, no
//              manifest; or a NoScan after the start) and no fresh result says anything: the list's next server.
// o = { live: the engine's live node id, ranScan: this run's scan ran, refusedAtStart: the machine refused this run's
// retry() at once, liveOn: the engine still holds the live connection (connected, not busy), tried: rows tapped }.
// A result the run did not scan itself (refused at the start) counts only while its check is at most a minute old
// (view.checked_ago_min).
function step(view, o) {
    if (scanning(view))
        return { act: "wait", id: "" }
    if (o.liveOn === false)
        return { act: "cancel", id: "" }
    const phase = view ? String(view.phase || "idle") : "idle"
    const ended = phase === "done" || phase === "empty"
    if (o.ranScan) {
        if (!ended)
            return { act: phase === "no_scan" ? "fallback" : "cancel", id: "" }
    } else if (o.refusedAtStart) {
        const ago = view ? Number(view.checked_ago_min ?? -1) : -1
        if (!ended || !(ago >= 0 && ago <= 1))
            return { act: "fallback", id: "" }
    } else {
        return { act: "cancel", id: "" }
    }
    const id = pickRow(view, o.live, o.tried)
    return id !== "" ? { act: "pick", id: id } : { act: "keep", id: "" }
}

// The machine took the tap: the row now connects (or is already the connected one). After the engine refused the row
// (TribeScanner.connectRefused: the pin failed before the tunnel was touched) the row is no longer connecting.
function rowTaken(view, id) {
    const rows = view && Array.isArray(view.rows) ? view.rows : []
    for (let i = 0; i < rows.length; ++i) {
        if (String(rows[i].id) !== String(id))
            continue
        const s = String(rows[i].state || "")
        return s === "connecting" || s === "connected"
    }
    return false
}

// The tapped row reached «Подключено» (the engine's move is done even if it never showed busy).
function rowConnected(view, id) {
    const rows = view && Array.isArray(view.rows) ? view.rows : []
    for (let i = 0; i < rows.length; ++i)
        if (String(rows[i].id) === String(id))
            return String(rows[i].state || "") === "connected"
    return false
}

// The «Заменить сервер» press (PageConnectTribe.onReplaceServerClicked). o = { hasEngine, busy, running, isOn,
// scanner, hasScanner }:
//   busy          - a connect / switch / stop or a replace run is under way: nothing;
//   scanner_open  - VPN off, Scanner on: the Scanner page opens on its choice, no scan (the server choice is the Scanner;
//                   the button never connects by itself - device round 142, air-C);
//   server_choice - VPN off, Scanner off: the server list, as before;
//   scan_replace  - connected, Scanner on: the background scan picks the next server (ScanReplace.qml);
//   rotate_next   - connected, Scanner off: the next server of the regular list, as before.
function pressAction(o) {
    if (!o.hasEngine)
        return "no_engine"
    if (o.busy || o.running)
        return "busy"
    if (!o.isOn)
        return o.scanner ? "scanner_open" : "server_choice"
    return (o.scanner && o.hasScanner) ? "scan_replace" : "rotate_next"
}

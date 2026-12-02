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

// What the run does with the view now: wait while the scan runs (its own deadline ends it - no timer of ours);
// once it ended (done, empty, refused, stopped) move to the best row, or fall back to the regular list.
// ranScan: this run saw its scan run. Without it (the machine refused the retry: the 30 s pause after the last scan,
// the hour's budget) the rows on the screen are an earlier scan's - taken only while that check is at most a minute
// old (view.checked_ago_min), never an older result or the network's cache.
// liveOn: the engine still holds the live connection the press was about (state connected, not busy) - else the
// person stopped or moved it meanwhile, or the engine is healing it: the run ends without a move (a row tap would
// connect a VPN the person switched off; rotateNext over an engine's own switch would race it).
function step(view, liveNodeId, ranScan, liveOn, tried) {
    if (scanning(view))
        return { act: "wait", id: "" }
    if (liveOn === false)
        return { act: "cancel", id: "" }
    if (!ranScan) {
        const ago = view ? Number(view.checked_ago_min ?? -1) : -1
        if (!(ago >= 0 && ago <= 1))
            return { act: "fallback", id: "" }
    }
    const id = pickRow(view, liveNodeId, tried)
    return id !== "" ? { act: "pick", id: id } : { act: "fallback", id: "" }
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
//   scanner_scan  - VPN off, Scanner on: the Scanner page opens and scans (the server choice is the Scanner now;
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
        return o.scanner ? "scanner_scan" : "server_choice"
    return (o.scanner && o.hasScanner) ? "scan_replace" : "rotate_next"
}

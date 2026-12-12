// Owner 02.12: «Заменить сервер» with the Scanner on - the pure decisions of one replace run
// (ui/qml/Tribe/ScanReplacePick.js), by behaviour. Run headless by check_scan_replace.sh: `qml` offscreen,
// exit code = the number of failed checks.
import QtQuick
import "../../../ui/qml/Tribe/ScanReplacePick.js" as Pick
import "../../../ui/qml/Tribe/ScanPageRules.js" as Rules

QtObject {
    property int failed: 0
    property int checks: 0
    function eq(got, want, what) {
        checks += 1
        if (JSON.stringify(got) !== JSON.stringify(want)) {
            failed += 1
            console.log("FAIL " + what + ": got " + JSON.stringify(got) + ", want " + JSON.stringify(want))
        }
    }
    function row(id, state, flags) { return { id: id, state: state, flags: flags || [] } }
    function view(phase, rows, ago) { return { phase: phase, rows: rows, checked_ago_min: ago === undefined ? 0 : ago } }

    Component.onCompleted: {
        // ---- the pick: the machine's order, the first proven row that is not the live one ----
        const live = row("de1", "connected", ["current"])
        eq(Pick.pickRow(view("done", [live, row("ee2", "works"), row("nl1", "works")]), "de1"), "ee2",
           "the first proven row after the live one")
        eq(Pick.pickRow(view("done", [row("nl1", "slow"), row("ee2", "works")]), ""), "ee2",
           "the list's ranking: a slow row goes after a working one wherever it stands")
        // launch audit 12.12: 290 ms above 45 ms - the lower ms wins, not the place on the list
        const msRow = function (id, ms, speed) { const r = row(id, "works"); r.ms = ms; r.speed = speed || "fast"; return r }
        eq(Pick.pickRow(view("done", [live, msRow("fi1", 290), msRow("ee2", 45)]), "de1"), "ee2", "45 ms over 290 ms above it")
        eq(Pick.pickRow(view("done", [live, msRow("ee2", 45), msRow("fi1", 290)]), "de1"), "ee2", "the same in the other order")
        eq(Pick.pickRow(view("done", [msRow("a", 40, "slow"), msRow("b", 300, "medium")]), ""), "b", "a slow class row after the others whatever its ms")
        eq(Pick.pickRow(view("done", [msRow("a", -1), msRow("b", 120)]), ""), "b", "no figure ranks last")
        eq(Pick.pickRow(view("done", [msRow("a", 80), msRow("b", 80)]), ""), "a", "equal: the place on the list")
        eq(Pick.pickRow(view("done", [msRow("a", 45), msRow("b", 290)]), "", ["a"]), "b", "a tried row is skipped")
        eq(Pick.pickRow(view("done", [row("de1", "works", ["current"]), row("ee2", "works")]), ""), "ee2",
           "a row flagged current (the live connection of the machine) is never the target")
        eq(Pick.pickRow(view("done", [row("de1", "works"), row("ee2", "works")]), "de1"), "ee2",
           "the engine's live node is never the target, even without the current flag")
        eq(Pick.pickRow(view("done", [row("a", "not_verified", ["unverified"]), row("b", "failed", ["dimmed"]),
                                     row("c", "works", ["cache"]), row("d", "works", ["not_tappable"]),
                                     row("e", "connecting", ["verifying", "current"])]), ""), "",
           "never a row without a proof of this scan: «Не проверено», «Не удалось», cache, not tappable, connecting")
        eq(Pick.pickRow(view("done", [row("a", "works", ["cache"]), row("b", "works", ["crowd"])]), ""), "b",
           "the crowd mark does not block (a mark, never a verdict)")
        eq(Pick.pickRow(view("done", [live]), "de1"), "", "only the live connection: nothing to pick")
        eq(Pick.pickRow(view("empty", []), ""), "", "an empty result: nothing")
        eq(Pick.pickRow(null, ""), "", "no view: nothing")
        eq(Pick.pickRow({ phase: "done" }, ""), "", "a view without rows: nothing")

        // ---- the step (release 145 review F1/F2): wait while the scan runs; a scan that reached its end picks or keeps the
        // live server; a cancelled / suspended scan never moves; only a scan that could not run falls back ----
        function S(v, o) {
            const x = { live: "de1", ranScan: true, refusedAtStart: false, liveOn: true, tried: [] }
            for (const k in (o || {})) x[k] = o[k]
            return Pick.step(v, x)
        }
        for (const p of ["preparing", "connecting", "reach", "data"])
            eq(S(view(p, [row("ee2", "works")])).act, "wait", "a scan runs (" + p + "): wait")
        eq(S(view("done", [live, row("ee2", "works")])), { act: "pick", id: "ee2" }, "done: pick")
        eq(S(view("done", [live, row("ee2", "works")], 3)), { act: "pick", id: "ee2" },
           "this run's own scan: its result whatever the age figure says")
        // F1: the scan ran to its end and proved no other server -> the live one stays, never a node it did not prove
        eq(S(view("done", [live])), { act: "keep", id: "" }, "F1 done, only the live row: keep")
        eq(S(view("done", [live, row("fi4", "failed", ["dimmed", "not_tappable"]), row("il1", "not_verified", ["unverified"])])),
           { act: "keep", id: "" }, "F1 done, failures and «Не проверено» only: keep, never one of them")
        eq(S(view("empty", [])), { act: "keep", id: "" }, "F1 empty result: keep")
        eq(S(view("done", [live, row("ee2", "works")]), { tried: ["ee2"] }), { act: "keep", id: "" },
           "F1 every proven row refused by the engine: keep (no rotateNext onto an unproven node)")
        const partial = view("done", [live, row("ee2", "works")]); partial.partial = true
        eq(S(partial), { act: "pick", id: "ee2" }, "a stopped scan's partial result is an end: pick")
        // F2: cancelled / suspended -> nothing moves
        eq(S(view("idle", [live, row("ee2", "works")])), { act: "cancel", id: "" },
           "F2 the run's scan was cancelled (idle after it ran: Stop, back, leaving, Android suspend): no move")
        eq(S(view("idle", [row("ee2", "works")], 0), { ranScan: false, refusedAtStart: false }), { act: "cancel", id: "" },
           "F2 the scan never ran and was not refused (suspended before it started): no move")
        eq(S(view("done", [live, row("ee2", "works")]), { liveOn: false }), { act: "cancel", id: "" },
           "the VPN was stopped or is switching when the scan ends: no move (a row tap would connect it)")
        eq(S(view("reach", []), { liveOn: false }).act, "wait", "a scan still runs: wait, whatever the VPN does")
        // only a scan that could not run falls back to the list
        eq(S(view("no_scan", [row("ee2", "works", ["cache"])]), { ranScan: false, refusedAtStart: true }), { act: "fallback", id: "" },
           "refused at the start (no service, budget, no manifest) with the cache only: fallback")
        eq(S(view("no_scan", [])), { act: "fallback", id: "" }, "a NoScan after the start (the host refused it): fallback")
        eq(S(view("done", [live, row("ee2", "works")], 0), { ranScan: false, refusedAtStart: true }), { act: "pick", id: "ee2" },
           "refused (the 30 s pause) right after a scan: its fresh rows are used")
        eq(S(view("done", [live, row("ee2", "works")], 1), { ranScan: false, refusedAtStart: true }), { act: "pick", id: "ee2" },
           "a scan a minute ago still counts")
        eq(S(view("done", [live], 0), { ranScan: false, refusedAtStart: true }), { act: "keep", id: "" },
           "F1 the fresh scan a moment ago proved no other server: keep")
        eq(S(view("done", [live, row("ee2", "works")], 2), { ranScan: false, refusedAtStart: true }), { act: "fallback", id: "" },
           "an older result never moves the tunnel onto its rows: fallback")
        eq(S(view("done", [live, row("ee2", "works")], -1), { ranScan: false, refusedAtStart: true }), { act: "fallback", id: "" },
           "an unknown age never moves the tunnel onto its rows: fallback")
        eq(S(view("idle", [row("ee2", "works")], 0), { ranScan: false, refusedAtStart: true }), { act: "fallback", id: "" },
           "refused at the start with nothing finished on the screen: fallback")

        eq(Pick.pickRow(view("done", [live, row("up:1", "works"), row("ee2", "works")]), "de1", ["up:1"]), "ee2",
           "a row this run already tapped (the engine refused it) is not tapped again: the next one")
        eq(Pick.rowConnected(view("done", [row("ee2", "connected", ["current"])]), "ee2"), true, "the tapped row is connected")
        eq(Pick.rowConnected(view("done", [row("ee2", "connecting", ["verifying"])]), "ee2"), false, "still connecting")

        // ---- the machine took the tap ----
        eq(Pick.rowTaken(view("done", [row("ee2", "connecting", ["verifying", "current"])]), "ee2"), true, "taken: connecting")
        eq(Pick.rowTaken(view("done", [row("ee2", "connected", ["current"])]), "ee2"), true, "taken: connected")
        eq(Pick.rowTaken(view("done", [row("ee2", "works")]), "ee2"), false, "not taken: the row did not change")
        eq(Pick.rowTaken(view("done", []), "ee2"), false, "not taken: the row is gone")

        // ---- the press ----
        const base = { hasEngine: true, busy: false, running: false, isOn: true, scanner: true, hasScanner: true }
        function press(o) { const x = {}; for (const k in base) x[k] = base[k]; for (const k in o) x[k] = o[k]; return Pick.pressAction(x) }
        eq(press({}), "scan_replace", "connected, Scanner on: the background scan")
        eq(press({ scanner: false }), "rotate_next", "connected, Scanner off: the list's next server, as before")
        eq(press({ hasScanner: false }), "rotate_next", "connected, no coordinator in this binary: as before")
        eq(press({ isOn: false }), "scanner_open", "off, Scanner on: the Scanner page opens on its choice (no scan)")
        eq(press({ isOn: false, scanner: false }), "server_choice", "off, Scanner off: the server list, as before")
        eq(press({ busy: true }), "busy", "the engine is busy: nothing")
        eq(press({ running: true }), "busy", "a replace run is under way: nothing")
        eq(press({ hasEngine: false }), "no_engine", "no engine: nothing")

        // ---- the Scanner page (owner 02.12, after 145): the rings, the way home ----
        function R(o) {
            const x = { scanning: false, choosing: true, chooseAction: "scan", gated: false, barKind: "retry", retryEnabled: true }
            for (const k in o) x[k] = o[k]
            return Rules.ringsAction(x)
        }
        eq(R({}), "scan", "rings on the choice: «Сканировать»")
        eq(R({ scanning: true }), "none", "rings while a scan runs: nothing (the bar says «Остановить»)")
        eq(R({ gated: true }), "wait", "rings in the 30 s pause / the hour: the wait message, never silence")
        eq(R({ choosing: false, gated: true }), "wait", "rings on a result in the pause: the wait message")
        eq(R({ chooseAction: "show", gated: true }), "wait", "rings when only «Показать результат» is possible: the wait message")
        eq(R({ chooseAction: "connect" }), "connect", "rings with the VPN off and no auto-connect: say what the button says")
        eq(R({ choosing: false }), "rescan", "rings after a finished scan (10 available): scan again")
        eq(R({ choosing: false, barKind: "connect_and_scan" }), "connect", "rings on a result with the VPN off: say so")
        eq(R({ choosing: false, retryEnabled: false }), "wait", "rings when the bar's button is disabled: the wait message")

        const vr = function (rows, phase) { return { phase: phase || "done", rows: rows } }
        const before = vr([row("de1", "connected", ["current"]), row("ee2", "works")])
        eq(Rules.liveRow(before), "de1", "the live row")
        eq(Rules.rowConnectDone(vr([row("de1", "connected", ["current"]), row("ee2", "connecting", ["verifying"])]), "de1", true), false,
           "the tapped row still connects: stay")
        eq(Rules.rowConnectDone(vr([row("de1", "works"), row("ee2", "connected", ["current"])]), "de1", true), true,
           "the tapped row connected: home")
        eq(Rules.rowConnectDone(vr([row("de1", "works"), row("ee2", "connected", ["current"])]), "de1", false), false,
           "no attempt seen since the tap: stay")
        eq(Rules.rowConnectDone(vr([row("de1", "connected", ["current"]), row("ee2", "failed", ["dimmed"])]), "de1", true), false,
           "the chain failed, the old server still live: stay on the Scanner")
        eq(Rules.rowConnectDone(vr([row("ee2", "connected", ["current"])], "reach"), "", true), false, "a scan runs: stay")
        eq(Rules.rowConnectDone(vr([row("ee2", "connected", ["current"])]), "", true), true, "VPN was off, the row connected: home")
        eq(Rules.anyConnecting(vr([row("ee2", "connecting")])), true, "a row connects")

        function H(o) {
            const x = { cameBack: true, connected: true, busy: false, scanning: false, rowConnecting: false, replaceRunning: false }
            for (const k in o) x[k] = o[k]
            return Rules.homeOnReturn(x)
        }
        eq(H({}), true, "back from the background, connected, idle: home")
        eq(H({ connected: false }), false, "not connected: stay")
        eq(H({ scanning: true }), false, "a scan runs: never interrupted")
        eq(H({ rowConnecting: true }), false, "a row connects: never interrupted")
        eq(H({ busy: true }), false, "the engine connects or switches: stay")
        eq(H({ replaceRunning: true }), false, "«Заменить сервер» runs: stay")
        eq(H({ cameBack: false }), false, "not back from the background: stay")

        // ---- the end of a scan: the same rows move to their sorted places, a row that joined is inserted at its place
        // (owner question 12.12; review of PR #34: no rebuild under the finger when the last row is faster) ----
        const apply = function (shown, ops) {
            const s = shown.slice()
            for (let i = 0; i < ops.length; ++i) {
                if (ops[i][0] === "move") s.splice(ops[i][2], 0, s.splice(ops[i][1], 1)[0])
                else s.splice(ops[i][1], 0, ops[i][2])
            }
            return s
        }
        const moved = function (ops) { return ops.filter(o => o[0] === "move").length }
        const sh = ["a", "b", "c", "d"], want = ["c", "a", "d", "b"]
        const op = Rules.reorderOps(sh, want)
        eq(op !== null && JSON.stringify(apply(sh, op)) === JSON.stringify(want) && moved(op) === op.length, true,
           "a reorder becomes moves of the same rows")
        eq(Rules.reorderOps(sh, sh), [], "the same order: nothing to do")
        const op2 = Rules.reorderOps(["a", "b"], ["b", "a", "x"])
        eq(op2 !== null && JSON.stringify(apply(["a", "b"], op2)) === JSON.stringify(["b", "a"]), true,
           "a row that joined after the shown ones: the shown ones move, the new one is appended later")
        const op3 = Rules.reorderOps(["a", "b"], ["a", "x", "b"])
        eq(op3 !== null && JSON.stringify(apply(["a", "b"], op3)) === JSON.stringify(["a", "x", "b"]) && moved(op3) === 0, true,
           "a joined row between shown ones: inserted at its place, the shown rows are not rebuilt")
        const op4 = Rules.reorderOps(["a", "b"], ["c", "b", "a", "y"])
        eq(op4 !== null && JSON.stringify(apply(["a", "b"], op4)) === JSON.stringify(["c", "b", "a"]), true,
           "the scan's last row is the fastest: it is inserted first and the shown rows move under it")
        eq(Rules.reorderOps(["a", "b"], ["a"]), null, "a shown row left: build anew")
        eq(Rules.reorderOps([], ["a"]), null, "nothing shown: build anew")
        // a random order of shown rows with joined ones mixed in always ends as the prefix of wanted, never as a rebuild
        let seed = 7
        const rnd = function (n) { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n }
        let fuzzOk = true
        for (let round = 0; round < 300; ++round) {
            const pool = []
            for (let k = 0; k < 2 + rnd(6); ++k) pool.push("r" + k)
            const w = pool.slice()
            for (let k = w.length - 1; k > 0; --k) { const j = rnd(k + 1); const t = w[k]; w[k] = w[j]; w[j] = t }
            const shownR = pool.filter(() => rnd(3) !== 0)
            if (shownR.length === 0) continue
            const o = Rules.reorderOps(shownR, w)
            let last = 0
            for (let k = 0; k < shownR.length; ++k) last = Math.max(last, w.indexOf(shownR[k]) + 1)
            if (o === null || JSON.stringify(apply(shownR, o)) !== JSON.stringify(w.slice(0, last))) fuzzOk = false
        }
        eq(fuzzOk, true, "300 random end-of-scan updates: moves and inserts reach the machine's order")

        console.log("scan_replace_check: " + (failed ? failed + " of " + checks + " checks FAILED" : "OK (" + checks + " checks)"))
        Qt.exit(failed)
    }
}

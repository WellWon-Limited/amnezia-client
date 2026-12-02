// Owner 02.12: «Заменить сервер» with the Scanner on - the pure decisions of one replace run
// (ui/qml/Tribe/ScanReplacePick.js), by behaviour. Run headless by check_scan_replace.sh: `qml` offscreen,
// exit code = the number of failed checks.
import QtQuick
import "../../../ui/qml/Tribe/ScanReplacePick.js" as Pick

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
        eq(Pick.pickRow(view("done", [row("nl1", "slow"), row("ee2", "works")]), ""), "nl1",
           "the machine's order is the ranking: a slow row first stays first (no re-sort of ours)")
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

        // ---- the step: wait while the scan runs, then pick or fall back ----
        for (const p of ["preparing", "connecting", "reach", "data"])
            eq(Pick.step(view(p, [row("ee2", "works")]), "de1", true).act, "wait", "a scan runs (" + p + "): wait")
        eq(Pick.step(view("done", [live, row("ee2", "works")]), "de1", true), { act: "pick", id: "ee2" }, "done: pick")
        eq(Pick.step(view("done", [live]), "de1", true), { act: "fallback", id: "" }, "done, nothing proven: fallback")
        eq(Pick.step(view("empty", []), "de1", true), { act: "fallback", id: "" }, "empty: fallback")
        eq(Pick.step(view("no_scan", [row("ee2", "works", ["cache"])]), "de1", false), { act: "fallback", id: "" },
           "a refused scan with the cache only: fallback")
        eq(Pick.step(view("idle", [row("ee2", "works")], 0), "de1", false), { act: "pick", id: "ee2" },
           "refused (the 30 s pause) right after a scan: its fresh rows are used")
        eq(Pick.step(view("done", [row("ee2", "works")], 1), "de1", false), { act: "pick", id: "ee2" },
           "a scan a minute ago still counts")
        eq(Pick.step(view("done", [row("ee2", "works")], 2), "de1", false), { act: "fallback", id: "" },
           "an older result never moves the tunnel")
        eq(Pick.step(view("done", [row("ee2", "works")], -1), "de1", false), { act: "fallback", id: "" },
           "an unknown age never moves the tunnel")
        eq(Pick.step(view("done", [row("ee2", "works")], 5), "de1", true), { act: "pick", id: "ee2" },
           "this run's own scan: its result whatever the age figure says")

        eq(Pick.step(view("done", [live, row("ee2", "works")]), "de1", true, false), { act: "cancel", id: "" },
           "the VPN was stopped or is switching when the scan ends: no move (a row tap would connect it)")
        eq(Pick.step(view("done", [live, row("ee2", "works")]), "de1", true, true), { act: "pick", id: "ee2" },
           "still connected: pick")
        eq(Pick.step(view("reach", []), "de1", true, false).act, "wait", "a scan still runs: wait, whatever the VPN does")

        eq(Pick.pickRow(view("done", [live, row("up:1", "works"), row("ee2", "works")]), "de1", ["up:1"]), "ee2",
           "a row this run already tapped (the engine refused it) is not tapped again: the next one")
        eq(Pick.step(view("done", [live, row("up:1", "works")]), "de1", true, true, ["up:1"]), { act: "fallback", id: "" },
           "every proven row refused: the list's next server")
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
        eq(press({ isOn: false }), "scanner_scan", "off, Scanner on: the Scanner page scans")
        eq(press({ isOn: false, scanner: false }), "server_choice", "off, Scanner off: the server list, as before")
        eq(press({ busy: true }), "busy", "the engine is busy: nothing")
        eq(press({ running: true }), "busy", "a replace run is under way: nothing")
        eq(press({ hasEngine: false }), "no_engine", "no engine: nothing")

        console.log("scan_replace_check: " + (failed ? failed + " of " + checks + " checks FAILED" : "OK (" + checks + " checks)"))
        Qt.exit(failed)
    }
}

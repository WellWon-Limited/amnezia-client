#!/bin/bash
# Owner 02.12 (Scanner navigation and «Заменить сервер»): the server card opens the Scanner, the Scanner buttons open it
# and scan, «Заменить сервер» with the Scanner on runs the background scan and moves to a proven server that is not the
# live one (else the list's next server), the scan bar's gaps are equal.
#   A  the decisions by behaviour: tests/scan_replace_check.qml runs ui/qml/Tribe/ScanReplacePick.js headless
#      (Qt's `qml`, offscreen);
#   B  where they are wired - each line fails if its call site is reverted:
#      N1 the card's tap goes through onServerCardClicked: Scanner on -> requestScannerPage, off -> requestServerPicker;
#      N2 the Scanner buttons (requestScanner) open the page with scanOnOpen, the card without; the page scans on open
#         through its own scanSelected (the button's press) and only when the button would scan;
#      N3 the choice keeps the server list reachable («Все серверы» -> requestServerPicker);
#      R1 «Заменить сервер» decides by ScanReplacePick.pressAction; scan_replace starts ScanReplace;
#      R2 ScanReplace moves only through the machine's row tap (TribeScanner.tapRow) or the engine's rotateNext - never
#         pinAndReconnect / switchToNode / connectToNode of its own, never a timer;
#      R3 the page hands the scan screen over (pageOpened / pageClosing before close);
#      B1 the scan bar: one gap above and below (edgeGap, a Theme token);
#      F1 (release 145 review) a scan that reached its end and proved no other server keeps the live one - the shade
#         replace_keep, finish("kept"), no rotateNext;
#      F2 only a refusal at the start decides at once (refusedAtStart); Stop / back on the Scanner page end the run
#         (personStopped) - a cancelled or suspended scan never moves (the decisions: A);
#      F3 PageStart.onError asks ScanReplace.swallowError first; it swallows only inside the tap chain (switching, a
#         row tapped, the engine not busy yet);
#      Q1 ScanReplace.qml and ScanReplacePick.js are in qml.qrc and the singleton in qmldir.
# --mutate: each mutation below is applied to the source in place (restored after), and this check must fail on it.
# Run by the check sweep (every check_*.sh of this directory).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$(cd "$HERE/../../.." && pwd)"
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
T="$CLIENT/ui/qml/Tribe"
QRC="$CLIENT/ui/qml/qml.qrc"
if [ "${1:-}" = "--mutate" ]; then
    MUT=(
      "current-row-target@@ui/qml/Tribe/ScanReplacePick.js@@const blocked = [\"current\", @@const blocked = ["
      "refused-row-retapped@@ui/qml/Tribe/ScanReplacePick.js@@ && skip.indexOf(id) === -1@@"
      "stale-result-trusted@@ui/qml/Tribe/ScanReplacePick.js@@if (!ended || !(ago >= 0 && ago <= 1))@@if (!ended)"
      "F1-keep-becomes-fallback@@ui/qml/Tribe/ScanReplacePick.js@@: { act: \"keep\", id: \"\" }@@: { act: \"fallback\", id: \"\" }"
      "F1-keep-falls-through@@ui/qml/Tribe/ScanReplace.qml@@                finish(\"kept\")@@                break"
      "F2-cancelled-scan-falls-back@@ui/qml/Tribe/ScanReplacePick.js@@phase === \"no_scan\" ? \"fallback\" : \"cancel\"@@phase === \"no_scan\" ? \"fallback\" : \"fallback\""
      "F2-never-ran-moves@@ui/qml/Tribe/ScanReplacePick.js@@    } else {\n        return { act: \"cancel\", id: \"\" }\n    }@@    }"
      "F2-refusal-decided-later@@ui/qml/Tribe/ScanReplace.qml@@        refusedAtStart = !ranScan@@        refusedAtStart = true"
      "F2-stop-not-told@@ui/qml/Tribe/Pages/PageScannerTribe.qml@@        ScanReplace.personStopped()   // F2: «Остановить»@@        // F2: «Остановить»"
      "F2-back-not-told@@ui/qml/Tribe/Pages/PageScannerTribe.qml@@        if (scanning) ScanReplace.personStopped()@@        if (false) ScanReplace.personStopped()"
      "F3-errors-not-swallowed@@ui/qml/Pages2/PageStart.qml@@            if (ScanReplace.swallowError(message))\n                return\n@@"
      "F3-swallows-the-move@@ui/qml/Tribe/ScanReplace.qml@@if (state !== \"switching\" || pickedId === \"\" || sawBusy)@@if (state !== \"switching\" || pickedId === \"\")"
      "bar-gaps-unequal@@ui/qml/Tribe/components/TribeScanBar.qml@@anchors.topMargin: root.edgeGap@@anchors.topMargin: Theme.space.sm"
      "card-opens-old-list@@ui/qml/Tribe/Pages/PageConnectTribe.qml@@            root.requestScannerPage()\n            return \"scanner\"@@            root.requestServerPicker()\n            return \"scanner\""
    )
    caught=0; missed=0
    for m in "${MUT[@]}"; do
        name="${m%%@@*}"; rest="${m#*@@}"; rel="${rest%%@@*}"; rest="${rest#*@@}"; from="${rest%%@@*}"; to="${rest#*@@}"
        f="$CLIENT/$rel"; bk="$(mktemp /tmp/scan-replace-mut.XXXXXX)"; cp "$f" "$bk"
        if ! python3 -I - "$f" "$from" "$to" <<'PY'
import sys
p, a, b = sys.argv[1], sys.argv[2].encode().decode('unicode_escape').encode('latin-1').decode('utf-8'), sys.argv[3].encode().decode('unicode_escape').encode('latin-1').decode('utf-8')
s = open(p, encoding='utf-8').read()
if s.count(a) != 1:
    sys.exit(1)
open(p, 'w', encoding='utf-8').write(s.replace(a, b))
PY
        then echo "MUTATION $name: anchor not found once - BROKEN"; rm -f "$bk"; missed=$((missed + 1)); continue; fi
        if bash "$0" >/dev/null 2>&1; then echo "MUTATION $name: MISSED"; missed=$((missed + 1)); else echo "MUTATION $name: caught"; caught=$((caught + 1)); fi
        cp "$bk" "$f"; rm -f "$bk"
    done
    echo "check_scan_replace --mutate: $caught caught, $missed missed or broken"
    [ "$missed" -eq 0 ]; exit $?
fi
fail=0
bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
body_of() {
    code "$2" | awk -v pat="$1" 'index($0, pat) && !on { on = 1; depth = 0 }
        on { print; n = gsub(/\{/, "{"); m = gsub(/\}/, "}"); depth += n - m; if (depth <= 0 && (n > 0 || m > 0)) exit }'
}
has() { printf '%s\n' "$1" | grep -F -- "$2" > /dev/null; }

# ---- A ----
if [ ! -x "$QT/bin/qml" ]; then
    bad "A: no Qt qml runner at $QT/bin/qml (set QT_ROOT)"
else
    out="$(QT_QPA_PLATFORM=offscreen QT_QPA_PLATFORM_PLUGIN_PATH="$QT/plugins/platforms" "$QT/bin/qml" "$HERE/scan_replace_check.qml" 2>&1)"
    rc=$?
    printf '%s\n' "$out" | grep -E 'FAIL|scan_replace_check' | sed 's/^qml: //'
    printf '%s\n' "$out" | grep -q 'scan_replace_check: OK' && [ "$rc" -eq 0 ] || bad "A: the decisions failed (exit $rc)"
fi

# ---- B ----
CONNECT="$T/Pages/PageConnectTribe.qml"; SCANNER="$T/Pages/PageScannerTribe.qml"; START="$CLIENT/ui/qml/Pages2/PageStart.qml"
card="$(body_of 'function onServerCardClicked() {' "$CONNECT")"
has "$card" 'root.requestScannerPage()' && has "$card" 'root.requestServerPicker()' && has "$card" 'if (ScanSwitches.scanner)' \
    || bad "N1: the card's tap must open the Scanner with the switch on, the server list without"
has "$(code "$CONNECT")" 'onClicked: root.onServerCardClicked()' || bad "N1: the card's MouseArea must call onServerCardClicked()"
has "$(body_of 'function onRequestScanner() {' "$START")" '"servers" : "home", true)' || bad "N2: the Scanner buttons open the page with a scan"
has "$(code "$START")" 'function onRequestScannerPage() { root.openScanner("home", false) }' || bad "N2: the card opens the page without a scan"
has "$(body_of 'function openScanner(origin, scan) {' "$START")" 'scanOnOpen: scan === true' || bad "N2: openScanner hands scanOnOpen to the page"
has "$(code "$SCANNER")" 'if (scanOnOpen && choosing && chooseAction === "scan")' || bad "N2: the page scans on open only when its button would scan"
has "$(code "$SCANNER")" 'scanSelected()' || bad "N2: the page scans through its own scanSelected()"
has "$(body_of 'function openServerList() {' "$SCANNER")" 'root.requestServerPicker()' || bad "N3: «Все серверы» opens the server list"
has "$(code "$SCANNER")" 'onClicked: root.openServerList()' || bad "N3: the «Все серверы» row calls openServerList()"

rep="$(body_of 'function onReplaceServerClicked() {' "$CONNECT")"
has "$rep" 'ScanReplacePick.pressAction(' && has "$rep" 'ScanReplace.start()' || bad "R1: «Заменить сервер» decides by pressAction and starts ScanReplace"
SR="$(code "$T/ScanReplace.qml")"
has "$SR" 'TribeScanner.tapRow(d.id)' || bad "R2: the move is the machine's row tap"
has "$SR" 'TribeEngine.rotateNext()' || bad "R2: the fallback is the engine's rotateNext"
for forbidden in pinAndReconnect switchToNode connectToNode 'Timer {' 'setTimeout'; do
    has "$SR" "$forbidden" && bad "R2: ScanReplace.qml must not use $forbidden"
done
destr="$(body_of 'Component.onDestruction: {' "$SCANNER")"
has "$destr" 'ScanReplace.pageClosing()' || bad "R3: the page tells the run it leaves"
[ "$(printf '%s\n' "$destr" | grep -n 'ScanReplace.pageClosing()' | cut -d: -f1)" -lt "$(printf '%s\n' "$destr" | grep -n 'TribeScanner.close()' | cut -d: -f1)" ] 2>/dev/null \
    || bad "R3: pageClosing() comes before TribeScanner.close()"
has "$(code "$SCANNER")" 'ScanReplace.pageOpened()' || bad "R3: the page takes the scan screen over (pageOpened)"

# F1 / F2 / F3
keep="$(printf '%s\n' "$SR" | awk '/if \(d.act === "keep"\)/{on=1} on{print} on && /return/{exit}')"
has "$keep" 'TribeScanner.showShade("info", "replace_keep", [])' && has "$keep" 'finish("kept")' \
    || bad "F1: a scan that proved no other server keeps the live one (replace_keep, finish(\"kept\"))"
has "$keep" 'rotateNext' && bad "F1: keeping the live server never rotates"
has "$SR" 'refusedAtStart = !ranScan' && has "$SR" '        if (refusedAtStart)' || bad "F2: only a refusal at the start decides at once"
has "$(body_of 'function personStopped() {' "$T/ScanReplace.qml")" 'finish("cancelled")' || bad "F2: personStopped ends the run without a move"
has "$(body_of 'function stopScan() {' "$SCANNER")" 'ScanReplace.personStopped()' || bad "F2: «Остановить» tells the run"
has "$(body_of 'function showChoice() {' "$SCANNER")" 'if (scanning) ScanReplace.personStopped()' || bad "F2: back from a running scan tells the run"
onerr="$(body_of 'function onError(message) {' "$START")"
[ "$(printf '%s\n' "$onerr" | sed -n 2p | tr -d ' ')" = "if(ScanReplace.swallowError(message))" ] || bad "F3: PageStart.onError asks ScanReplace.swallowError first"
has "$(body_of 'function swallowError(message) {' "$T/ScanReplace.qml")" 'if (state !== "switching" || pickedId === "" || sawBusy)' \
    || bad "F3: only errors inside the tap chain (switching, a row tapped, the engine not busy yet) are swallowed"

BAR="$(code "$T/components/TribeScanBar.qml")"
has "$BAR" 'readonly property real edgeGap: Theme.space.' && has "$BAR" 'implicitHeight: col.implicitHeight + 2 * edgeGap' \
    && has "$BAR" 'anchors.topMargin: root.edgeGap' || bad "B1: the scan bar keeps one gap (a Theme token) above and below"

grep -qF '<file>Tribe/ScanReplace.qml</file>' "$QRC" || bad "Q1: Tribe/ScanReplace.qml is not in qml.qrc"
grep -qF '<file>Tribe/ScanReplacePick.js</file>' "$QRC" || bad "Q1: Tribe/ScanReplacePick.js is not in qml.qrc"
grep -qF 'singleton ScanReplace 1.0 ScanReplace.qml' "$T/qmldir" || bad "Q1: ScanReplace is not a singleton in qmldir"

[ "$fail" -eq 0 ] && echo "check_scan_replace: OK"
exit "$fail"

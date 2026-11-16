pragma Singleton

import QtQuick

// AVPN: the Scanner's client switches as QML reads them (plan scanner-client-plan.md §4, §6 G6), in one place.
// The engine (AvpnEngineQml, lane L6b) owns the values (server features, TuningStore); this file only adds the
// compiled fallbacks of a binary or an engine without them:
//   scanner          absent -> false: no Scanner entry point anywhere, today's UI unchanged (S9);
//   doctor_legacy    absent -> false: the old Doctor sheet stays only where it is today when the Scanner is off;
//   scanner_return_home absent -> false: after «Подключено» the user stays in the Scanner (owner 15.11).
// scanner_connect_on_open is read by the coordinator (ScanOpen.connectOnOpen), never here: the screen only draws
// what the view says (NoScan vpn_off -> «Подключиться и проверить»).
QtObject {
    readonly property bool hasEngine: typeof TribeEngine !== "undefined"
    readonly property bool scanner: hasEngine && TribeEngine.scannerEnabled === true
    readonly property bool doctorLegacy: hasEngine && TribeEngine.doctorLegacy === true
    readonly property bool returnHome: hasEngine && TribeEngine.scannerReturnHome === true
    // The home button row and the chat's «run_diag» open the Scanner instead of the Doctor sheet.
    readonly property bool replacesDoctor: scanner && !doctorLegacy
}

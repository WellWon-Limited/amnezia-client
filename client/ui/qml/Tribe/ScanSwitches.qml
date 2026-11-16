pragma Singleton

import QtQuick

// AVPN: the Scanner's client switches as QML reads them (plan scanner-client-plan.md §4, §6 G6), in one place.
// The coordinator owns the values (TribeScanner: `enabled` = features.scanner, `doctorLegacy` =
// features.doctor_legacy, NOTIFY switchesChanged; scanner-api-note.md (b)); this file only adds the compiled
// fallbacks of a binary without them:
//   scanner             absent -> false: no Scanner entry point anywhere, today's UI unchanged (S9);
//   doctor_legacy       absent -> false;
//   scanner_return_home absent -> false: after «Подключено» the user stays in the Scanner (owner 15.11).
// scanner_connect_on_open is the coordinator's (ScanOpen.connectOnOpen): the screen only draws what the view says
// (NoScan vpn_off -> «Подключиться и проверить»).
QtObject {
    readonly property bool hasScanner: typeof TribeScanner !== "undefined"
    readonly property bool scanner: hasScanner && TribeScanner.enabled === true
    readonly property bool doctorLegacy: hasScanner && TribeScanner.doctorLegacy === true
    readonly property bool returnHome: hasScanner && TribeScanner.returnHome === true
    // The home button row and the chat's «run_diag» open the Scanner instead of the Doctor sheet.
    readonly property bool replacesDoctor: scanner && !doctorLegacy
}

pragma Singleton

import QtQuick

// AVPN: the engine and coordinator expose the same build capability and return-home option.
// scanner_connect_on_open is the coordinator's (ScanOpen.connectOnOpen): the screen only draws what the view says
// (NoScan vpn_off -> «Подключиться и проверить»).
QtObject {
    readonly property bool hasEngine: typeof TribeEngine !== "undefined" && TribeEngine.scannerEnabled !== undefined
    readonly property bool hasScanner: typeof TribeScanner !== "undefined"
    readonly property bool scanner: hasEngine ? TribeEngine.scannerEnabled === true
                                              : (hasScanner && TribeScanner.enabled === true)
    readonly property bool returnHome: hasEngine ? TribeEngine.scannerReturnHome === true
                                                 : (hasScanner && TribeScanner.returnHome === true)
}

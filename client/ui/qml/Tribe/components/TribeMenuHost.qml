import QtQuick

import ".."   // ScanSwitches

// AVPN (macOS menu bar, platforms/macos/TribeMenuBar.h): carries out the menu's requests on the screen, each through
// the entry its button uses. Lives in PageStart, macOS desktop only (the only build with the TribeMenu object).
Item {
    id: menuHost

    property var host: null    // PageStart
    property var pages: null   // its page stack
    property var shade: null   // the top shade (TribeShadeHost)

    readonly property bool ready: host !== null && host.avpnNav && !host.onboardingActive
                                  && !host.isControlsDisabled && !host.isTabBarDisabled
    onReadyChanged: TribeMenu.navReady = ready
    Component.onCompleted: TribeMenu.navReady = ready
    Component.onDestruction: TribeMenu.navReady = false

    // the home page, opened first when another one is shown
    function home() {
        if (!host.currentPageIs("PageConnectTribe.qml"))
            host.goAvpnTab(0)
        return pages.currentItem
    }

    Connections {
        target: TribeMenu
        function onRequested(action) {
            if (!menuHost.ready)
                return
            if (action === "orb")
                menuHost.home().onOrbClicked()
            else if (action === "servers" && !menuHost.host.currentPageIs("PageServersTribe.qml")
                     && !(ScanSwitches.scanner && menuHost.host.currentPageIs("PageScannerTribe.qml")))
                menuHost.home().onServerCardClicked()
            else if (action === "scanner" && !menuHost.host.currentPageIs("PageScannerTribe.qml"))
                menuHost.home().requestScanner()
            else if (action === "settings" && !menuHost.host.currentPageIs("PageAccountTribe.qml"))
                menuHost.host.goAvpnTab(3)
            else if (action === "support" && !menuHost.host.currentPageIs("PageSupportTribe.qml"))
                menuHost.host.goAvpnTab(1)
            else if (action === "update")
                menuHost.home().openUpdate()
        }
    }

    Connections {
        target: TribeEngine
        function onUpdateCheckFinished(outcome) {
            if (outcome === "newer" && menuHost.ready)
                menuHost.home().openUpdate()
            else if (outcome === "recalled" && menuHost.ready)
                menuHost.home()   // its card says so and offers the way back
            else
                menuHost.say(outcome)
        }
    }

    function say(outcome) {
        const warning = outcome === "offline"
        const text = warning ? qsTr("Не удалось проверить обновления — нет связи с Tribe")
                   : outcome === "newer" ? qsTr("Доступна %1").arg(TribeEngine.availableVersion)
                   : outcome === "recalled" ? qsTr("Поставьте новую версию")
                   : qsTr("У вас последняя версия — %1").arg(TribeEngine.appVersion)
        if (ScanSwitches.scanner)
            shade.enqueue(warning ? "warning" : "info", text)
        else
            PageController.showNotificationMessage(text)
    }
}

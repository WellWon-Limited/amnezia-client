import QtQuick
import QtQuick.Layouts

import ".."   // Theme, Haptic

// AVPN two tiers (lab card premium-tiers section 4 «lock-sheet»; plan 18.4, owner 02.12): the Premium sheet - a tap on a
// locked server, on the locked «Доступ к сайтам РФ» or on a row while access is over. Not about one server: what the
// whole of Tribe gives - «Tribe VPN — быстрый и надёжный», «Более 20 стран и быстрые Premium серверы», three tiles
// (servers, countries, UNLIM; the figures from the server, else what this device's list holds), the perks, and the one
// gold button «Как продлить доступ» with «Тарифы и оплата — на сайте tribevpn.com» (the same on every platform; it
// opens the cabinet through the one-time web link). No prices anywhere in the app.
// The overlay contract of UI-DESIGN 8a.1 (as TribeResultSheet): drawer depth on open, close(viaController), the
// controller's closeTopDrawer, the compensation on destruction. The host (PageStart) keeps the bottom nav below it.
Item {
    id: sheet
    visible: opened
    z: 188

    property bool   opened: false
    property string reason: "locked"       // locked | ru | ended
    property int    depthIndex: 0
    property real   safeTop: 0
    property real   bottomInset: 0          // the bottom nav's height: the sheet ends above it
    signal ctaRequested()                   // the host opens the cabinet (TribeEngine.requestCabinetLink)
    // the one-time top shade of a Premium -> Basic change with «Доступ к сайтам РФ» on (PageStart, plan 18.12); kept here
    // so the Tribe layer's translations carry it
    readonly property string ruRevokedText: qsTr("Доступ к сайтам РФ — в Premium. Сейчас все сайты идут через VPN")

    readonly property bool hasEngine: typeof TribeEngine !== "undefined"
    readonly property var access: (hasEngine && TribeEngine.tierAccess) ? TribeEngine.tierAccess : ({})
    readonly property var cta: access.cta || ({})
    readonly property bool ended: reason === "ended"
    // access.stats (contract 1.23.0 LockSheetStats: live figures); without them the sheet shows no figures
    readonly property bool hasStats: access.hasStats === true
    readonly property int servers: Number(access.servers || 0)
    readonly property int countries: Number(access.countries || 0)
    // access.cta.kind "info" (the App Store fallback) or a store build without a server's word: the words, no action
    readonly property bool ctaActive: cta.present === true ? cta.kind !== "info"
                                                           : !(hasEngine && TribeEngine.storeBuild === true)

    function plural(n, one, few, many) {
        const lang = hasEngine ? String(TribeEngine.appLang || "ru") : "ru"
        if (lang !== "ru")
            return n === 1 ? one : many
        const a = n % 10, b = n % 100
        return (a === 1 && b !== 11) ? one : ((a >= 2 && a <= 4 && (b < 12 || b > 14)) ? few : many)
    }

    function show(why) {
        if (opened)
            return
        reason = why || "locked"
        opened = true
        depthIndex = PageController.incrementDrawerDepth()
    }
    function close(viaController) {
        if (!opened)
            return
        opened = false
        depthIndex = 0
        if (!viaController)
            PageController.decrementDrawerDepth()
    }

    Connections {
        target: PageController
        enabled: sheet.opened
        function onCloseTopDrawer() {
            if (sheet.depthIndex === PageController.getDrawerDepth())
                sheet.close(true)
        }
    }
    Component.onDestruction: {
        if (opened)
            PageController.decrementDrawerDepth()
    }

    Rectangle {
        anchors.fill: parent
        anchors.bottomMargin: sheet.bottomInset
        color: Theme.color.bg800
        MouseArea { anchors.fill: parent }   // the page under the sheet gets no taps
        TribeEdgeBack { onTriggered: sheet.close() }

        TribeHeader {
            id: header
            anchors.top: parent.top
            anchors.topMargin: sheet.safeTop
            anchors.left: parent.left
            anchors.right: parent.right
            showBack: true
            onBackClicked: sheet.close()
        }

        Flickable {
            id: body
            anchors.top: header.bottom
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: foot.top
            contentWidth: width
            contentHeight: col.implicitHeight + Theme.space.xs
            clip: true
            boundsBehavior: Flickable.StopAtBounds

            ColumnLayout {
                id: col
                x: Theme.page.margin(sheet.width)
                y: Theme.space.xs
                width: body.width - 2 * Theme.page.margin(sheet.width)
                spacing: Theme.space.md

                // hero: the badge, the headline in one line, the lead
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    TribePremiumBadge { }
                    Text {
                        Layout.fillWidth: true
                        text: sheet.ended ? qsTr("Доступ закончился") : qsTr("Tribe VPN — быстрый и надёжный")
                        textFormat: Text.PlainText
                        elide: Text.ElideRight
                        fontSizeMode: Text.HorizontalFit   // owner 02.12: the headline in one line
                        minimumPixelSize: Theme.font.h3
                        color: Theme.color.text1
                        font.family: Theme.font.display
                        font.pixelSize: Theme.font.h2
                        font.weight: Theme.font.wBold
                        font.letterSpacing: Theme.font.trackTight * Theme.font.h2
                    }
                    Text {
                        Layout.fillWidth: true
                        text: sheet.ended
                              ? qsTr("Верните доступ ко всем серверам Tribe — он включится на этом устройстве сразу после оплаты.")
                              : qsTr("Более 20 стран и быстрые Premium серверы")
                        textFormat: Text.PlainText
                        wrapMode: Text.WordWrap
                        color: Theme.color.text2
                        font.family: Theme.font.body
                        font.pixelSize: Theme.font.bodyS
                        lineHeight: 20
                        lineHeightMode: Text.FixedHeight
                    }
                }

                // three tiles: servers, countries, UNLIM
                GridLayout {
                    visible: sheet.hasStats
                    Layout.fillWidth: true
                    columns: 3
                    columnSpacing: Theme.space.sm
                    Repeater {
                        model: [
                            { v: String(sheet.servers), l: sheet.plural(sheet.servers, qsTr("сервер"), qsTr("сервера"), qsTr("серверов")) },
                            { v: String(sheet.countries), l: sheet.plural(sheet.countries, qsTr("страна"), qsTr("страны"), qsTr("стран")) },
                            { v: "UNLIM", l: qsTr("трафик") }
                        ]
                        delegate: Rectangle {
                            required property var modelData
                            Layout.fillWidth: true
                            Layout.preferredWidth: 1
                            implicitHeight: tileCol.implicitHeight + 2 * 12
                            radius: Theme.radius.lg
                            color: Theme.color.surface1
                            border.width: 1
                            border.color: Theme.color.border
                            Column {
                                id: tileCol
                                anchors.centerIn: parent
                                spacing: 4
                                Text {
                                    anchors.horizontalCenter: parent.horizontalCenter
                                    text: modelData.v
                                    textFormat: Text.PlainText
                                    color: Theme.color.text1
                                    font.family: Theme.font.display
                                    font.pixelSize: Theme.font.h2
                                    font.weight: Theme.font.wBold
                                }
                                Text {
                                    anchors.horizontalCenter: parent.horizontalCenter
                                    text: modelData.l
                                    textFormat: Text.PlainText
                                    color: Theme.color.text3
                                    font.family: Theme.font.body
                                    font.pixelSize: Theme.font.caption
                                }
                            }
                        }
                    }
                }

                // what Premium gives (section 18.4 + 18.12)
                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: perks.implicitHeight + 2 * Theme.space.lg
                    radius: Theme.radius.lg
                    color: Theme.color.surface1
                    border.width: 1
                    border.color: Theme.color.border
                    Column {
                        id: perks
                        x: Theme.space.lg
                        y: Theme.space.lg
                        width: parent.width - 2 * Theme.space.lg
                        spacing: 4
                        Repeater {
                            model: [
                                qsTr("Быстрые серверы Tribe на AmneziaWG 3.1 и Xray Reality"),
                                qsTr("Два протокола: заблокируют один — приложение перейдёт на другой"),
                                qsTr("Работает, когда мобильный интернет пускает только по белым спискам"),
                                qsTr("Сайты РФ открываются без выключения VPN"),
                                qsTr("Сканер сам найдёт рабочий сервер в вашей сети")
                            ]
                            delegate: Item {
                                required property string modelData
                                width: perks.width
                                implicitHeight: perkText.implicitHeight + 6
                                TribeStrokeIcon {
                                    x: 0
                                    y: 3 + 3
                                    width: 14; height: 14
                                    icon: "check"
                                    tint: Theme.color.connected
                                    weight: 2.4
                                }
                                Text {
                                    id: perkText
                                    x: 14 + Theme.space.sm
                                    y: 3
                                    width: parent.width - x
                                    text: modelData
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WordWrap
                                    color: Theme.color.text1
                                    font.family: Theme.font.body
                                    font.pixelSize: Theme.font.bodyS
                                    lineHeight: 20
                                    lineHeightMode: Text.FixedHeight
                                }
                            }
                        }
                    }
                }
            }
        }

        // the foot: the one gold button, its line, «Не сейчас»
        Column {
            id: foot
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.leftMargin: Theme.page.margin(sheet.width)
            anchors.rightMargin: Theme.page.margin(sheet.width)
            anchors.bottomMargin: Theme.space.lg
            topPadding: Theme.space.sm
            spacing: Theme.space.sm
            TribeGoldCta {
                width: parent.width
                text: (sheet.cta.present === true && String(sheet.cta.label || "") !== "")
                      ? String(sheet.cta.label) : qsTr("Как продлить доступ")
                note: (sheet.cta.present === true && String(sheet.cta.note || "") !== "")
                      ? String(sheet.cta.note) : qsTr("Тарифы и оплата — на сайте tribevpn.com")
                interactive: sheet.ctaActive
                onClicked: { Haptic.play("medium"); sheet.ctaRequested() }
            }
            TribeButton {
                width: parent.width
                variant: "ghost"
                text: qsTr("Не сейчас")
                onClicked: sheet.close()
            }
        }
    }
}

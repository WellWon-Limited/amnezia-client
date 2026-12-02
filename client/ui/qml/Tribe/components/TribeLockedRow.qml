import QtQuick
import QtQuick.Layouts

import ".."   // Theme, Haptic

// AVPN two tiers (lab card premium-kit «locked-server-row»; plan 18.11, 18.13): a server the device's tier does not
// open - Basic sees our servers in place with [Premium] (and the protocol where the list shows it) and a lock in a
// 34 circle instead of the signal. No ping and no figure: the device has no key there and a ping would reveal the
// address (the row has no address at all - TribeEngine.tierAccess.lockedNodes). A tap opens the Premium sheet.
// The geometry is the server-list row's (66, radius lg, flag 38, name Manrope 15/700): it stands among them.
Rectangle {
    id: row

    property string label: ""
    property string countryCode: ""
    property string transport: ""          // "awg" | "xray"; empty = no protocol badge (the server panel)
    property string version: ""
    property bool whitelist: false
    signal tapped()

    implicitHeight: Theme.scan.rowHeight
    radius: Theme.radius.lg
    color: tapArea.pressed ? Theme.color.surface2 : Theme.color.surface1
    border.width: 1
    border.color: tapArea.pressed ? Theme.color.border2 : Theme.color.border
    Behavior on color { ColorAnimation { duration: Theme.motion.fast } }

    Accessible.role: Accessible.Button
    Accessible.name: qsTr("%1, доступно в тарифе Premium").arg(row.label)
    Accessible.onPressAction: row.tapped()

    RowLayout {
        anchors.fill: parent
        anchors.leftMargin: Theme.space.md
        anchors.rightMargin: Theme.space.lg
        spacing: Theme.space.md

        TribeFlag {
            Layout.preferredWidth: Theme.scan.flag
            Layout.preferredHeight: Theme.scan.flag
            code: row.countryCode
            whitelist: row.whitelist
        }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: Theme.badge.stackGap
            Text {
                Layout.fillWidth: true
                text: row.label
                textFormat: Text.PlainText
                elide: Text.ElideRight
                color: Theme.color.text1
                font.family: Theme.font.display
                font.pixelSize: Theme.font.bodyS + 1
                font.weight: Theme.font.wBold
            }
            RowLayout {
                spacing: Theme.space.xs
                TribePremiumBadge { small: true }
                TribeTransportBadge {
                    visible: row.transport !== ""
                    transport: row.transport
                    version: row.version
                }
                Item { Layout.fillWidth: true }
            }
        }

        // the lock instead of the signal: a 34 circle (glass, hairline) with the kit's lock in text2
        Rectangle {
            Layout.preferredWidth: 34
            Layout.preferredHeight: 34
            radius: Theme.radius.pill
            color: Theme.color.glass
            border.width: 1
            border.color: Theme.color.border
            TribeStrokeIcon {
                anchors.centerIn: parent
                width: 16; height: 16
                icon: "lock"
                tint: Theme.color.text2
                weight: 2
            }
        }
    }

    MouseArea {
        id: tapArea
        anchors.fill: parent
        cursorShape: Qt.PointingHandCursor
        onClicked: { Haptic.play("selection"); row.tapped() }
    }
}

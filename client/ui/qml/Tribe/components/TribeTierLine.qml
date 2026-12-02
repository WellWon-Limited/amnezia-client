import QtQuick

import ".."   // Theme

// AVPN two tiers (lab card premium-kit «tier-line»; plan 1.2, 18): the device's tier under the orb's caption - the
// compact TribePill (24 high, padding 10, gap 6): a 7 px dot (gold for Premium and the Premium trial, accent for Basic),
// the tier's name in text1 600, then «· до 14.01.2027» in text2 500. Shown only when the server sends the tier.
Rectangle {
    id: pill

    property string kind: "premium"        // premium | trial | basic
    property string name: ""               // «Premium» | «Пробный Premium» | «Basic»
    property string detail: ""             // «до 14.01.2027» | «обещанный день до 04.12 в 14:05»

    implicitHeight: 24
    implicitWidth: row.implicitWidth + 2 * 10
    radius: Theme.radius.pill
    color: Theme.color.glass
    border.width: 1
    border.color: Theme.color.border

    Accessible.role: Accessible.StaticText
    Accessible.name: pill.detail !== "" ? pill.name + ", " + pill.detail : pill.name

    Row {
        id: row
        anchors.centerIn: parent
        spacing: 6
        Rectangle {
            width: 7; height: 7; radius: 3.5
            anchors.verticalCenter: parent.verticalCenter
            color: pill.kind === "basic" ? Theme.color.accent : Theme.color.cta
        }
        Text {
            anchors.verticalCenter: parent.verticalCenter
            text: pill.name
            textFormat: Text.PlainText
            color: Theme.color.text1
            font.family: Theme.font.body
            font.pixelSize: Theme.font.caption
            font.weight: Theme.font.wSemibold
        }
        Text {
            visible: pill.detail !== ""
            anchors.verticalCenter: parent.verticalCenter
            text: "\u00b7 " + pill.detail
            textFormat: Text.PlainText
            color: Theme.color.text2
            font.family: Theme.font.body
            font.pixelSize: Theme.font.caption
            font.weight: Theme.font.wMedium
        }
    }
}

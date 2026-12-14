import QtQuick
import QtQuick.Shapes

import ".."   // Theme, Haptic

// AVPN: the gold renewal button (PageConnectTribe ctaBtn: 52 high, radius lg, cta -> ctaDeep, bg900 text 16 bold, the
// lucide key-round 20) with an optional line under it (plan 18.3, owner 02.12: «Как продлить доступ» and «Тарифы и
// оплата — на сайте tribevpn.com», the same on every platform). The caller decides what a press does.
Column {
    id: root

    property string text: ""
    property string note: ""
    property bool interactive: true        // access.cta.kind "info": the same words, no action
    signal clicked()

    spacing: 6

    Rectangle {
        id: btn
        width: root.width
        height: 52
        radius: Theme.radius.lg
        gradient: Gradient {
            GradientStop { position: 0.0; color: ma.pressed ? Theme.color.ctaDeep : Theme.color.cta }
            GradientStop { position: 1.0; color: Theme.color.ctaDeep }
        }
        scale: ma.pressed ? 0.985 : 1.0
        Behavior on scale { NumberAnimation { duration: Theme.motion.fast; easing.type: Easing.OutCubic } }
        Accessible.role: Accessible.Button
        Accessible.name: root.text
        Accessible.onPressAction: if (root.interactive) root.clicked()
        Row {
            anchors.centerIn: parent
            spacing: 10
            Shape {
                width: 20; height: 20; anchors.verticalCenter: parent.verticalCenter
                transform: Scale { xScale: 20 / 24; yScale: 20 / 24 }
                preferredRendererType: Shape.CurveRenderer
                ShapePath {
                    strokeColor: Theme.color.bg900; fillColor: "transparent"; strokeWidth: 2
                    capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                    PathSvg { path: "M2.586 17.414 A2 2 0 0 0 2 18.828 V21 a1 1 0 0 0 1 1 h3 a1 1 0 0 0 1 -1 v-1 a1 1 0 0 1 1 -1 h1 a1 1 0 0 0 1 -1 v-1 a1 1 0 0 1 1 -1 h.172 a2 2 0 0 0 1.414 -.586 l.814 -.814 a6.5 6.5 0 1 0 -4 -4z M15.5 7.5 a.5 .5 0 1 0 .01 0z" }
                }
            }
            Text {
                anchors.verticalCenter: parent.verticalCenter
                text: root.text
                textFormat: Text.PlainText
                color: Theme.color.bg900
                font.family: Theme.font.body; font.pixelSize: Theme.font.bodyM; font.weight: Theme.font.wBold
            }
        }
        MouseArea {
            id: ma
            anchors.fill: parent
            anchors.topMargin: Theme.tap.margin(parent.height)
            anchors.bottomMargin: anchors.topMargin
            enabled: root.interactive
            hoverEnabled: true
            cursorShape: root.interactive ? Qt.PointingHandCursor : Qt.ArrowCursor
            onClicked: root.clicked()
        }
    }

    Text {
        visible: root.note !== ""
        width: root.width
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        text: root.note
        textFormat: Text.PlainText
        color: Theme.color.text3
        font.family: Theme.font.body
        font.pixelSize: Theme.badge.text
        lineHeight: 14
        lineHeightMode: Text.FixedHeight
    }
}

import QtQuick
import QtQuick.Shapes

import ".."   // Theme, Haptic

// AVPN two tiers (lab card premium-kit «promised-day-cta»; plan 3, 18.7, owner 02.12: «это должна быть кнопка»): the
// promised day as a button in the frame of the home scene buttons (sceneButtonBorder, radius lg, glass), two centred
// lines - the clock icon and «Обещанный платёж — ещё 1 день» (the same words on every platform), the condition under it.
// mode: ready | run | off (off: dimmed, not pressable, the reason under the title).
Rectangle {
    id: btn

    property string mode: "ready"
    property string reason: ""
    property string title: ""              // access.promised_day.label (the server's words), else the compiled ones
    property string note: ""               // access.promised_day.note
    signal clicked()

    readonly property bool pressable: mode === "ready"

    implicitHeight: 56
    radius: Theme.radius.lg
    color: ma.containsMouse && pressable ? Theme.color.sceneButtonHover : Theme.color.glass
    border.width: 1
    border.color: ma.containsMouse && pressable ? Theme.color.sceneButtonBorderHover : Theme.color.sceneButtonBorder
    opacity: mode === "off" ? 0.55 : 1.0
    scale: ma.pressed && pressable ? 0.985 : 1.0
    Behavior on scale { NumberAnimation { duration: Theme.motion.fast; easing.type: Easing.OutCubic } }
    Behavior on color { ColorAnimation { duration: Theme.motion.fast } }

    Accessible.role: Accessible.Button
    Accessible.name: title.text + ". " + sub.text
    Accessible.onPressAction: if (btn.pressable) btn.clicked()

    Column {
        anchors.centerIn: parent
        spacing: 3
        Row {
            anchors.horizontalCenter: parent.horizontalCenter
            spacing: Theme.space.sm
            Item {
                width: 18; height: 18
                anchors.verticalCenter: parent.verticalCenter
                TribeStrokeIcon {
                    visible: btn.mode !== "run"
                    anchors.fill: parent
                    icon: "clock"
                    tint: Theme.color.accent
                    weight: 2
                }
                // the progress while the day is being switched on: the kit's small spinner (a quarter of a 14 ring)
                Shape {
                    visible: btn.mode === "run"
                    anchors.centerIn: parent
                    width: 14; height: 14
                    preferredRendererType: Shape.CurveRenderer
                    ShapePath {
                        strokeColor: Theme.color.border3; fillColor: "transparent"; strokeWidth: 2
                        PathAngleArc { centerX: 7; centerY: 7; radiusX: 6; radiusY: 6; startAngle: 0; sweepAngle: 360 }
                    }
                    ShapePath {
                        strokeColor: Theme.color.text1; fillColor: "transparent"; strokeWidth: 2
                        capStyle: ShapePath.RoundCap
                        PathAngleArc { centerX: 7; centerY: 7; radiusX: 6; radiusY: 6; startAngle: -90; sweepAngle: 90 }
                    }
                    RotationAnimation on rotation {
                        running: btn.mode === "run" && !Theme.motion.reduceMotion
                        from: 0; to: 360; duration: 900; loops: Animation.Infinite
                    }
                }
            }
            Text {
                id: title
                anchors.verticalCenter: parent.verticalCenter
                text: btn.title !== "" ? btn.title : qsTr("Обещанный платёж — ещё 1 день")
                textFormat: Text.PlainText
                color: Theme.color.sceneButtonText
                font.family: Theme.font.body
                font.pixelSize: Theme.font.bodyS
                font.weight: Theme.font.wSemibold
            }
        }
        Text {
            id: sub
            anchors.horizontalCenter: parent.horizontalCenter
            text: btn.mode === "run" ? qsTr("Включаем день доступа…")
                  : btn.mode === "off" ? btn.reason
                  : btn.note !== "" ? btn.note : qsTr("Следующая оплата будет на 1 день короче")
            textFormat: Text.PlainText
            color: Theme.color.text3
            font.family: Theme.font.body
            font.pixelSize: Theme.font.caption - 1
            lineHeight: 14
            lineHeightMode: Text.FixedHeight
        }
    }

    MouseArea {
        id: ma
        anchors.fill: parent
        hoverEnabled: true
        enabled: btn.pressable
        cursorShape: btn.pressable ? Qt.PointingHandCursor : Qt.ArrowCursor
        onClicked: { Haptic.play("medium"); btn.clicked() }
    }
}

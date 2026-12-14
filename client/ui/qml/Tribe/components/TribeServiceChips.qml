pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Shapes

import ".."   // Theme

// AVPN: чипы «работает ли сервис через эту ноду» — узнаваемый лого + цветной статус-дот.
// Модель — TribeEngine.serviceStatus: [{key,label,state,rttMs,stale}], state: -1 неизв / 0 заблок / 1 медленно / 2 работает;
// stale=true — вердикт прошлой ноды/до транзиента (чип приглушается до свежего результата).
// Замер идёт С УСТРОЙСТВА через туннель (ServiceProbe.cpp). Тап по чипу → повторная проба.
// Статус-цвета — ТОКЕНЫ Theme (connected/warning/danger/text3). Цвета ЛОГО — фирменные (бренд-исключение
// из правила «только токены», как сценические детали Connect: иначе лого нераспознаваемо). UI-DESIGN.md §3.
Row {
    id: chips
    property var model: []           // TribeEngine.serviceStatus
    signal recheck()                 // тап по чипу → перепроверить
    // AVPN (Scanner, card «Ваше подключение», artboard vpn-scanner.css .chips.mini / .qs): opt-in variants,
    // the defaults draw today's chips. dense = 26 high, logo 14, dot 6, gaps 4 / 5; askMarks = the services did
    // not run in this connection: chips hug a 12 px logo at 55 % and a grey «?» instead of the dot.
    property bool dense: false
    property bool askMarks: false
    readonly property int chipH: dense ? 26 : 32
    readonly property int logoSize: askMarks ? 12 : (dense ? 14 : 18)
    readonly property int dotSize: dense ? 6 : 8
    spacing: askMarks ? 3 : (dense ? Theme.space.xs : Theme.space.sm)
    // AVPN: ВСЕ чипы в ОДНУ строку — делим ширину поровну (не Flow с переносом), чтобы три сервиса
    // всегда влезали в один ряд на любом экране; лейбл с эллипсисом, если узко.
    readonly property real chipW: (model && model.length > 0)
                                  ? (width - (model.length - 1) * spacing) / model.length : 0

    function stateColor(s) {
        if (s === 2) return Theme.color.connected   // работает — зелёный (ТОЛЬКО когда проба позеленела)
        if (s === 1) return Theme.color.warning      // медленно (троттлинг) — янтарь
        if (s === 0) return Theme.color.danger       // заблокировано — красный
        return Theme.color.accent                     // неизвестно / ещё не проверено — синий (дефолт) // AVPN
    }
    function stateLabel(s) {
        if (s === 2) return qsTr("работает")
        if (s === 1) return qsTr("медленно")
        if (s === 0) return qsTr("заблок.")
        return qsTr("…")
    }

    Repeater {
        model: chips.model
        delegate: Rectangle {
            id: chip
            required property var modelData
            readonly property string key: modelData ? (modelData.key || "") : ""
            readonly property int st: modelData && modelData.state !== undefined ? modelData.state : -1
            // v2 (анти-мигание): на транзиенте туннеля движок НЕ гасит вердикт в серый, а помечает
            // его stale — держим последний известный цвет приглушённым до свежего результата новой ноды.
            readonly property bool stale: modelData && modelData.stale === true
            opacity: stale ? 0.45 : 1
            Behavior on opacity { NumberAnimation { duration: Theme.motion.fast } }
            height: chips.chipH
            width: chips.askMarks ? row.implicitWidth + 10 : chips.chipW   // равная доля ширины — одна строка // AVPN
            radius: Theme.radius.pill
            color: Theme.color.surface1
            border.width: 1
            border.color: chips.askMarks ? Theme.color.border
                          : Qt.rgba(chips.stateColor(st).r, chips.stateColor(st).g, chips.stateColor(st).b, 0.45)

            // AVPN (2026-07-17): подписи Telegram/YouTube/… УБРАНЫ — не влезали в чип (обрезались
            // «Telegr…»), тем более с 4-м сервисом (WhatsApp). Теперь только лого + статус-дот.
            Row {
                id: row
                anchors.centerIn: parent
                spacing: chips.askMarks ? 3 : (chips.dense ? 5 : Theme.space.sm)

                // лого сервиса (фирменный цвет — бренд-исключение); 18-px логотипы масштабируются под logoSize
                Item {
                    anchors.verticalCenter: parent.verticalCenter
                    // default = the logo's own size (today's geometry, also for the generic tile)
                    width: (chips.dense || chips.askMarks) ? chips.logoSize : logoLoader.width
                    height: (chips.dense || chips.askMarks) ? chips.logoSize : logoLoader.height
                    opacity: chips.askMarks ? 0.55 : 1
                    Loader {
                        id: logoLoader
                        anchors.centerIn: parent
                        scale: chips.logoSize / 18
                        sourceComponent: chip.key === "telegram" ? logoTelegram
                                       : chip.key === "youtube"  ? logoYoutube
                                       : chip.key === "instagram" ? logoInstagram
                                       : chip.key === "whatsapp" ? logoWhatsapp
                                       : logoGeneric
                    }
                }
                Text {
                    visible: chips.askMarks
                    anchors.verticalCenter: parent.verticalCenter
                    text: "?"
                    color: Theme.color.text3
                    font.family: Theme.font.body
                    font.pixelSize: Theme.font.micro
                    font.weight: Theme.font.wBold
                }
                // статус-дот (цвет = статус)
                Rectangle {
                    visible: !chips.askMarks
                    anchors.verticalCenter: parent.verticalCenter
                    width: chips.dotSize; height: chips.dotSize; radius: chips.dotSize / 2
                    color: chips.stateColor(chip.st)
                    Behavior on color { ColorAnimation { duration: Theme.motion.fast } }
                }
            }

            MouseArea {
                anchors.fill: parent
                anchors.topMargin: Theme.tap.margin(parent.height)
                anchors.bottomMargin: anchors.topMargin
                onClicked: chips.recheck()
            }
        }
    }

    // --- логотипы (18×18, viewBox 24) ---
    Component {
        // AVPN (Доктор v1): WhatsApp — пузырь с хвостиком + трубка, бренд-зелёный (искл. как у TG/YT/IG)
        id: logoWhatsapp
        Shape {
            width: 18; height: 18; preferredRendererType: Shape.CurveRenderer
            transform: Scale { xScale: 18/24; yScale: 18/24 }
            ShapePath {
                fillColor: "#25D366"   // бренд WhatsApp
                strokeColor: "transparent"
                fillRule: ShapePath.OddEvenFill
                // круг-пузырь с хвостиком слева-внизу; вырез трубки (odd-even)
                PathSvg { path: "M12 2 a10 10 0 1 0 0 20 a10 10 0 0 0 5.2-1.5 L21.5 21.8 20.6 17.4 a10 10 0 0 0-8.6-15.4 Z M8.6 7.2 c0.3-0.7 0.8-0.7 1.1-0.1 l0.9 1.7 c0.2 0.4 0 0.8-0.3 1.1 l-0.5 0.5 c0.6 1.3 1.7 2.4 3 3 l0.5-0.5 c0.3-0.3 0.7-0.5 1.1-0.3 l1.7 0.9 c0.6 0.3 0.6 0.8-0.1 1.1 -0.9 0.5-1.9 0.7-2.8 0.3 -2-0.8-3.8-2.6-4.6-4.6 -0.4-0.9-0.2-1.9 0.3-2.8 Z" }
            }
        }
    }
    Component {
        id: logoTelegram
        Shape {
            width: 18; height: 18; preferredRendererType: Shape.CurveRenderer
            transform: Scale { xScale: 18/24; yScale: 18/24 }   // 24-grid path → 18px (transform на Shape, не ShapePath)
            ShapePath {
                fillColor: "#29A9EB"   // бренд Telegram
                strokeColor: "transparent"
                PathSvg { path: "M2.3 8.6 L20 1.8 c0.8-0.3 1.5 0.2 1.3 1.4 L19.3 18.5 c-0.2 1-0.8 1.2-1.6 0.7 l-4.4-3.2 -2.1 2 c-0.2 0.2-0.4 0.4-0.9 0.4 l0.3-4.6 8.4-7.6 c0.4-0.3-0.1-0.5-0.6-0.2 L7.9 11.7 3.6 10.3 c-0.9-0.3-0.9-0.9 0.2-1.3 z" }
            }
        }
    }
    Component {
        id: logoYoutube
        Item {
            width: 18; height: 18
            Rectangle {   // скруглённый прямоугольник — бренд YouTube
                anchors.centerIn: parent
                width: 18; height: 13; radius: 4
                color: "#FF0000"
                Shape {   // белый «play»-треугольник (оптический сдвиг вправо для центровки)
                    anchors.centerIn: parent
                    anchors.horizontalCenterOffset: 1
                    width: 7; height: 8
                    ShapePath {
                        fillColor: "white"; strokeColor: "transparent"
                        PathSvg { path: "M0 0 L7 4 L0 8 Z" }
                    }
                }
            }
        }
    }
    Component {
        id: logoInstagram
        Shape {
            width: 18; height: 18
            preferredRendererType: Shape.CurveRenderer
            // скруглённый квадрат + объектив (контур) + видоискатель (залитый кружок) — бренд-розовый
            transform: Scale { xScale: 18/24; yScale: 18/24 }
            ShapePath {
                strokeColor: "#E1306C"; fillColor: "transparent"; strokeWidth: 2
                capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                PathSvg { path: "M6 2 h12 a4 4 0 0 1 4 4 v12 a4 4 0 0 1 -4 4 h-12 a4 4 0 0 1 -4 -4 v-12 a4 4 0 0 1 4 -4 z M12 8 a4 4 0 1 0 0.01 0 z" }
            }
            ShapePath {   // точка-видоискатель залитым кружком (надёжнее вырожденной микро-дуги)
                strokeColor: "transparent"; fillColor: "#E1306C"
                PathSvg { path: "M16.6 6.5 a0.9 0.9 0 1 0 1.8 0 a0.9 0.9 0 1 0 -1.8 0 z" }
            }
        }
    }
    Component {
        id: logoGeneric
        Rectangle { width: 14; height: 14; radius: 4; color: Theme.color.surface2 }
    }
}

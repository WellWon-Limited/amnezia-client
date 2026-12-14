import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Shapes

import ".."              // Theme
import "../components"   // TribeButton
import "../../Controls2" // PageType

// AVPN (#37 рефералы): вкладка «Рефералка». Делимся реальной реф-ссылкой (в ней зашит код → бонус
// начислится). Данные — из движка (TribeEngine.referral {code, link, invited, days_earned, gb_earned,
// days_per_friend, gb_per_friend}). Apple-safe:
// только ссылка + статус, без цен/покупок-по-ссылке (§10). Перенесено из баннера Профиля.
PageType {
    id: root

    // iOS: PageController.safeArea* только для Android → max с SafeArea (Qt 6.9+, реактивный инсет).
    readonly property real safeTop: Math.max(PageController.safeAreaTopMargin, SafeArea.margins.top)

    readonly property bool hasEngine: (typeof TribeEngine !== "undefined")
    readonly property var referralData: hasEngine ? TribeEngine.referral : ({})
    readonly property string referralLink: referralData && referralData.link ? ("" + referralData.link) : ""
    readonly property int invited: referralData && referralData.invited ? Number(referralData.invited) : 0
    readonly property int daysEarned: referralData && referralData.days_earned ? Number(referralData.days_earned) : 0
    readonly property int gbEarned: referralData && referralData.gb_earned ? Number(referralData.gb_earned) : 0
    // Оффер server-driven (/v1/referral: days_per_friend/gb_per_friend); литералы = фолбэк
    // до первого ответа бэка (и для старых бэков без полей).
    readonly property int daysPerFriend: referralData && referralData.days_per_friend !== undefined
                                         ? Number(referralData.days_per_friend) : 7
    readonly property int gbPerFriend: referralData && referralData.gb_per_friend !== undefined
                                       ? Number(referralData.gb_per_friend) : 3
    // The offer in one place (device test of 142: the card said «7 дней + 10 ГБ» while the text below said
    // «добавим 7 дней»): the pill and the share text both show it; no gigabytes when the server gives none.
    readonly property string offerText: gbPerFriend > 0
                                        ? qsTr("%1 дней + %2 ГБ").arg(daysPerFriend).arg(gbPerFriend)
                                        : qsTr("%1 дней").arg(daysPerFriend)

    function refreshReferral() {
        if (hasEngine && typeof TribeEngine.refreshReferral === "function")
            TribeEngine.refreshReferral()
    }
    // копирование в буфер (паттерн форка: скрытый TextEdit → selectAll()+copy()). Apple-safe.
    function copyLink() {
        if (root.referralLink.length > 0) {
            refLinkEdit.text = root.referralLink
            refLinkEdit.selectAll(); refLinkEdit.copy(); refLinkEdit.deselect()
            PageController.showNotificationMessage(qsTr("Ссылка скопирована — отправь другу"))
        } else {
            PageController.showNotificationMessage(qsTr("Ссылка ещё загружается…"))
        }
    }
    // Нативный системный share sheet (TribeEngine.shareText: iOS UIActivityViewController /
    // Android ACTION_SEND). Desktop и нет движка → fallback: копирование + тост. // AVPN
    function shareLink() {
        if (root.referralLink.length === 0) {
            PageController.showNotificationMessage(qsTr("Ссылка ещё загружается…"))
            return
        }
        var shared = root.hasEngine && typeof TribeEngine.shareText === "function"
                     && TribeEngine.shareText(root.referralLink)
        if (!shared) {
            refLinkEdit.text = root.referralLink
            refLinkEdit.selectAll(); refLinkEdit.copy(); refLinkEdit.deselect()
            PageController.showNotificationMessage(qsTr("Ссылка скопирована — вставь в мессенджер"))
        }
    }

    Component.onCompleted: root.refreshReferral()

    // «Загрузка ссылки…» не должна висеть вечно: единственный fetch при открытии мог упасть
    // (стейл-токен на старте / сетевой хикап) — и ссылка не появлялась никогда. Пока ссылки
    // нет — мягкий ретрай каждые 6с; страница живёт только пока вкладка открыта. // AVPN
    Timer {
        running: root.hasEngine && root.referralLink.length === 0
        // AVPN backend-first (Task 9): server-tunable numbers.referral_retry_ms, фолбэк 6000мс.
        interval: root.hasEngine ? TribeEngine.referralRetryMs : 6000
        repeat: true
        onTriggered: root.refreshReferral()
    }

    Rectangle { anchors.fill: parent; color: Theme.color.bg800 }
    // скрытый носитель ссылки для копирования
    TextEdit { id: refLinkEdit; width: 0; height: 0; opacity: 0; readOnly: true }

    // карточка-статистика (значение + подпись)
    component StatCard: Rectangle {
        property string value: ""
        property string caption: ""
        radius: Theme.radius.md
        color: Theme.color.surface1
        border.width: 1; border.color: Theme.color.border
        implicitHeight: Math.max(76, statCol.implicitHeight + 2 * Theme.space.md)
        Layout.fillHeight: true   // the row's cards keep one height when a caption wraps
        Column {
            id: statCol
            anchors.centerIn: parent; spacing: 3
            width: parent.width - 2 * Theme.space.sm
            Text {
                anchors.horizontalCenter: parent.horizontalCenter
                text: parent.parent.value
                color: Theme.color.accent
                font.family: Theme.font.display; font.pixelSize: Theme.font.h3; font.weight: Theme.font.wBold
            }
            Text {
                width: parent.width
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.WordWrap
                text: parent.parent.caption
                color: Theme.color.text3
                font.family: Theme.font.body; font.pixelSize: Theme.font.caption
            }
        }
    }

    ColumnLayout {
        anchors.fill: parent
        // единый верх вкладок: 16+safeTop, как на главной // AVPN
        anchors.topMargin: Theme.space.lg + root.safeTop
        anchors.leftMargin: Theme.page.margin(root.width)
        anchors.rightMargin: Theme.page.margin(root.width)
        anchors.bottomMargin: Theme.space.lg
        // зазор заголовок↔скролл — ВНУТРИ Flickable (content.y), не в рамке: иначе прокрутка
        // обрезала контент на 24px ниже заголовка (мёртвая полоса — единый паттерн 2026-07-10) // AVPN
        spacing: 0

        // заголовок
        Text {
            Layout.fillWidth: true
            text: qsTr("Пригласи друзей")
            color: Theme.color.text1
            font.family: Theme.font.display; font.pixelSize: Theme.font.h2; font.weight: Theme.font.wBold
        }

        Flickable {
            Layout.fillWidth: true; Layout.fillHeight: true
            contentHeight: content.y + content.height + Theme.space.xl
            clip: true
            boundsBehavior: Flickable.StopAtBounds

            Column {
                id: content
                y: Theme.space.lg   // воздух под заголовком — скроллится с контентом
                width: parent.width
                spacing: Theme.space.lg

                // ── БАННЕР «ПОДЕЛИТЬСЯ» с подарком (возвращён из Профиля, где жил до вкладки;
                //    дизайн v2 f313fa9c: тёмная плашка + золотой хайрлайн + анимированный подарок).
                //    Тап — системный share sheet (fallback: копирование). // AVPN
                Rectangle {
                    id: shareBanner
                    width: parent.width
                    implicitHeight: bannerCol.implicitHeight + 2 * Theme.space.lg
                    radius: Theme.radius.lg
                    gradient: Gradient {
                        orientation: Gradient.Vertical
                        GradientStop { position: 0.0; color: Theme.color.surface2 }
                        GradientStop { position: 1.0; color: Theme.color.bg700 }
                    }
                    border.width: 0.5                     // золотая рамка — тонкий хайрлайн (Retina ~1px)
                    border.color: Theme.color.cta
                    scale: shareMa.pressed ? 0.99 : 1.0
                    Behavior on scale { NumberAnimation { duration: Theme.motion.fast; easing.type: Easing.OutCubic } }

                    ColumnLayout {
                        id: bannerCol
                        anchors.fill: parent
                        anchors.margins: Theme.space.lg
                        spacing: Theme.space.md

                        // верхний ряд: подарок + заголовок (2 строки)
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: Theme.space.md

                            // ── бейдж «подарок»: светящийся круг + объёмный подарок + золотой «+» + блёстки;
                            // подарок периодически «вздрагивает» (наклон у основания). // AVPN
                            Item {
                                id: giftBadge
                                Layout.alignment: Qt.AlignVCenter
                                Layout.preferredWidth: 56; Layout.preferredHeight: 56

                                Rectangle {
                                    anchors.centerIn: parent
                                    width: 52; height: 52; radius: 26
                                    color: Qt.rgba(1, 1, 1, 0.20)
                                    border.width: 1; border.color: Qt.rgba(1, 1, 1, 0.28)
                                }
                                Shape {
                                    anchors.right: parent.right; anchors.top: parent.top
                                    anchors.rightMargin: 2; anchors.topMargin: 4
                                    width: 9; height: 9
                                    preferredRendererType: Shape.CurveRenderer
                                    ShapePath {
                                        fillColor: Qt.rgba(1, 1, 1, 0.85); strokeColor: "transparent"
                                        PathSvg { path: "M4.5 0 L5.6 3.4 L9 4.5 L5.6 5.6 L4.5 9 L3.4 5.6 L0 4.5 L3.4 3.4 Z" }
                                    }
                                }
                                Shape {
                                    anchors.left: parent.left; anchors.bottom: parent.bottom
                                    anchors.leftMargin: 1; anchors.bottomMargin: 8
                                    width: 6; height: 6
                                    preferredRendererType: Shape.CurveRenderer
                                    ShapePath {
                                        fillColor: Qt.rgba(1, 1, 1, 0.6); strokeColor: "transparent"
                                        PathSvg { path: "M3 0 L3.7 2.3 L6 3 L3.7 3.7 L3 6 L2.3 3.7 L0 3 L2.3 2.3 Z" }
                                    }
                                }
                                Shape {
                                    id: giftShape
                                    anchors.centerIn: parent
                                    width: 30; height: 30
                                    transformOrigin: Item.Bottom
                                    preferredRendererType: Shape.CurveRenderer
                                    ShapePath {
                                        fillColor: "#DCE8F7"; strokeColor: "transparent"
                                        PathSvg { path: "M6 14 H24 V25 a2 2 0 0 1 -2 2 H8 a2 2 0 0 1 -2 -2 Z" }
                                    }
                                    ShapePath {
                                        fillColor: "#FFFFFF"; strokeColor: "transparent"
                                        PathSvg { path: "M4 10 H26 V14 H4 Z" }
                                    }
                                    ShapePath {
                                        fillColor: Theme.color.cta; strokeColor: "transparent"
                                        PathSvg { path: "M13.4 10 H16.6 V27 H13.4 Z" }
                                    }
                                    ShapePath {
                                        fillColor: Theme.color.cta; strokeColor: "transparent"
                                        PathSvg { path: "M15 10 C12 5 8 5.5 9 8.6 C9.7 10.4 13 10.8 15 10 Z" }
                                    }
                                    ShapePath {
                                        fillColor: Theme.color.cta; strokeColor: "transparent"
                                        PathSvg { path: "M15 10 C18 5 22 5.5 21 8.6 C20.3 10.4 17 10.8 15 10 Z" }
                                    }
                                }
                                Rectangle {
                                    anchors.right: parent.right; anchors.bottom: parent.bottom
                                    anchors.rightMargin: 1; anchors.bottomMargin: 1
                                    width: 19; height: 19; radius: width / 2
                                    color: Theme.color.cta
                                    border.width: 2; border.color: Qt.darker(Theme.color.gradBottom, 1.6)
                                    Shape {
                                        anchors.centerIn: parent; width: 11; height: 11
                                        preferredRendererType: Shape.CurveRenderer
                                        ShapePath {
                                            strokeColor: "white"; fillColor: "transparent"; strokeWidth: 2
                                            capStyle: ShapePath.RoundCap
                                            PathSvg { path: "M5.5 1.6 V9.4 M1.6 5.5 H9.4" }
                                        }
                                    }
                                }
                                SequentialAnimation {
                                    running: !Theme.motion.reduceMotion
                                    loops: Animation.Infinite
                                    PauseAnimation { duration: 2600 }
                                    NumberAnimation { target: giftShape; property: "rotation"; to: -9; duration: 90 }
                                    NumberAnimation { target: giftShape; property: "rotation"; to: 9;  duration: 150; easing.type: Easing.InOutSine }
                                    NumberAnimation { target: giftShape; property: "rotation"; to: -6; duration: 120; easing.type: Easing.InOutSine }
                                    NumberAnimation { target: giftShape; property: "rotation"; to: 0;  duration: 130; easing.type: Easing.OutBack }
                                }
                            }

                            // заголовок (2 строки)
                            Text {
                                Layout.fillWidth: true
                                Layout.alignment: Qt.AlignVCenter
                                Layout.leftMargin: Theme.space.xs
                                text: qsTr("Поделиться с друзьями\nЗа каждого друга — подарок!")
                                color: "white"
                                font.family: Theme.font.display
                                font.pixelSize: Theme.font.bodyS
                                font.weight: Theme.font.wSemibold
                                lineHeight: 1.15
                                wrapMode: Text.NoWrap
                            }
                        }

                        // пилюля во всю ширину: оффер (offerText) золотом / статистика, если уже приглашал
                        Rectangle {
                            Layout.fillWidth: true
                            implicitHeight: pillText.implicitHeight + 2 * Theme.space.sm
                            radius: Theme.radius.pill
                            color: Qt.rgba(0, 0, 0, 0.24)
                            border.width: 0.5
                            border.color: Theme.color.border3
                            Text {
                                id: pillText
                                anchors.centerIn: parent
                                textFormat: Text.StyledText
                                text: root.invited > 0
                                      ? (root.gbEarned > 0
                                         ? qsTr("<font color='%1'>Приглашено %2</font> · +%3 дней · +%4 ГБ").arg(Theme.color.cta).arg(root.invited).arg(root.daysEarned).arg(root.gbEarned)
                                         : qsTr("<font color='%1'>Приглашено %2</font> · +%3 дней").arg(Theme.color.cta).arg(root.invited).arg(root.daysEarned))
                                      : qsTr("<font color='%1'>%2</font> бесплатно").arg(Theme.color.cta).arg(root.offerText)
                                color: "white"
                                font.family: Theme.font.body; font.pixelSize: Theme.font.bodyS
                                font.weight: Theme.font.wMedium
                            }
                        }
                    }
                    MouseArea {
                        id: shareMa
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: root.shareLink()
                    }
                }

                // ── карточка «Поделиться ссылкой» ──
                Rectangle {
                    width: parent.width
                    radius: Theme.radius.lg
                    color: Theme.color.surface1
                    border.width: 1; border.color: Theme.color.border
                    implicitHeight: shareCol.implicitHeight + 2 * Theme.space.lg
                    Column {
                        id: shareCol
                        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                        anchors.margins: Theme.space.lg
                        spacing: Theme.space.md

                        Text {
                            width: parent.width
                            text: qsTr("Поделитесь ссылкой — за каждого друга добавим %1 бесплатно!").arg(root.offerText)
                            color: Theme.color.text1; wrapMode: Text.WordWrap
                            font.family: Theme.font.body; font.pixelSize: Theme.font.bodyM
                        }

                        // ссылка (mono, в тёмном боксе) + иконка копирования — тап по строке копирует. // AVPN
                        Rectangle {
                            id: linkBox
                            width: parent.width
                            implicitHeight: linkText.implicitHeight + 2 * Theme.space.md
                            radius: Theme.radius.md
                            color: Theme.color.bg800
                            border.width: 1
                            border.color: linkMa.pressed ? Theme.color.accent : Theme.color.border
                            Behavior on border.color { ColorAnimation { duration: Theme.motion.fast } }

                            Text {
                                id: linkText
                                anchors.left: parent.left; anchors.right: copyIcon.left
                                anchors.leftMargin: Theme.space.md; anchors.rightMargin: Theme.space.sm
                                anchors.verticalCenter: parent.verticalCenter
                                text: root.referralLink.length > 0 ? root.referralLink : qsTr("Загрузка ссылки…")
                                color: Theme.color.text2; elide: Text.ElideMiddle
                                font.family: Theme.font.mono; font.pixelSize: Theme.font.monoData
                            }
                            // иконка «копировать» (Tabler copy, сетка 24): два наложенных квадрата
                            Shape {
                                id: copyIcon
                                anchors.right: parent.right; anchors.rightMargin: Theme.space.md
                                anchors.verticalCenter: parent.verticalCenter
                                width: 24; height: 24
                                scale: 18 / 24; transformOrigin: Item.Center
                                preferredRendererType: Shape.CurveRenderer
                                ShapePath {
                                    strokeColor: linkMa.pressed ? Theme.color.accent : Theme.color.text3
                                    fillColor: "transparent"; strokeWidth: 2
                                    capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                                    PathSvg { path: "M8 8 m2 0 h8 a2 2 0 0 1 2 2 v8 a2 2 0 0 1 -2 2 h-8 a2 2 0 0 1 -2 -2 v-8 a2 2 0 0 1 2 -2 M16 8 V6 a2 2 0 0 0 -2 -2 H6 a2 2 0 0 0 -2 2 v8 a2 2 0 0 0 2 2 h2" }
                                }
                            }
                            MouseArea {
                                id: linkMa
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyLink()
                            }
                        }

                        TribeButton {
                            width: parent.width
                            variant: "primary"
                            text: qsTr("Поделиться")
                            onClicked: root.shareLink()
                        }
                    }
                }

                // ── статы (карточка «Бонус-ГБ» появляется, когда реф-ГиБ реально начислены) ──
                RowLayout {
                    width: parent.width
                    spacing: Theme.space.md
                    StatCard { Layout.fillWidth: true; value: "" + root.invited;      caption: qsTr("Приглашено") }
                    StatCard { Layout.fillWidth: true; value: "+" + root.daysEarned;  caption: qsTr("Бонус-дней") }
                    StatCard { Layout.fillWidth: true; visible: root.gbEarned > 0; value: "+" + root.gbEarned; caption: qsTr("Бонус-ГБ") }
                    StatCard { Layout.fillWidth: true; value: "+" + root.daysPerFriend
                               // the whole offer, as the pill and the share text (device round 3: the GB were missing)
                               caption: root.gbPerFriend > 0 ? qsTr("дней и %1 ГБ за друга").arg(root.gbPerFriend)
                                                             : qsTr("Дней за друга") }
                }

                // ── футер-подсказка ──
                Text {
                    width: parent.width
                    text: qsTr("Друг засчитывается, когда активирует код по вашей ссылке.")
                    color: Theme.color.text3; wrapMode: Text.WordWrap
                    horizontalAlignment: Text.AlignHCenter
                    font.family: Theme.font.body; font.pixelSize: Theme.font.caption
                }
            }
        }
    }
}

import QtQuick
import QtQuick.Shapes
import QtQuick.Effects   // MultiEffect: скругление превью маской (clip режет прямоугольно)

import ".."   // Theme

// AVPN: пузырь сообщения чата поддержки. mine=true → справа (accent), иначе слева (surface1).
// Ширина пузыря = по контенту, но не шире 78% доступной ширины (перенос внутри).
// Медиа: вложение (фото/видео) рендерится карточкой над текстом — превью приходит
// data:-URL из TribeSupport (thumbUrl), у неотправленного эха — file:// (localUrl).
// pending/failed — статусы оптимистичного эха (отправка… / повторить / убрать).
Item {
    id: bubble
    property string text: ""
    property bool mine: false
    property string time: ""
    property string operatorName: ""
    property bool isAuto: false
    property bool pending: false
    property bool failed: false
    // [{id, kind: "image"|"video"|"log", mime, name, bytes, width, height, thumbUrl, localUrl}]
    property var attachments: []
    // AVPN (store-flow D): server-driven карточка {title, body, buttons:[{label, action, url, send}]}.
    // Есть card → рендерим её ВМЕСТО текстового пузыря (text = фолбэк старых клиентов).
    // Генерик-рендерер: весь контент (тексты/кнопки/URL) приходит с сервера, обработка
    // действий — у страницы (cardButtonClicked).
    property var card: undefined
    readonly property bool hasCard: !!card && ((card.title || "") !== "" || (card.body || "") !== "")
    // AVPN (cards v2): card.tone info|warning|success — неизвестный tone = info, карточку не прятать
    readonly property string cardTone: {
        const t = (hasCard && card.tone) || ""
        return (t === "warning" || t === "success") ? t : "info"
    }
    signal attachmentClicked(int attachmentId, string kind)
    signal cardButtonClicked(var button)
    signal retryClicked()
    signal discardClicked()

    readonly property real pad: Theme.space.md
    readonly property real mediaWidth: Math.min(bubble.width * 0.66, 280)
    implicitHeight: col.implicitHeight

    Column {
        id: col
        spacing: 3
        anchors.left: bubble.mine ? undefined : parent.left
        anchors.right: bubble.mine ? parent.right : undefined

        // имя оператора над входящим пузырём — как прислал бэк (локализованное «Поддержка»);
        // суффикс «· авто» убран по STOREFLOW-CARDS-V2 (isAuto остаётся флагом логики)
        Text {
            visible: !bubble.mine && bubble.operatorName !== ""
            anchors.left: parent.left
            text: bubble.operatorName
            color: Theme.color.text3
            font.family: Theme.font.body
            font.pixelSize: Theme.badge.text
        }

        // медиа-карточки (у сообщения-вложения body пустой)
        Repeater {
            model: bubble.attachments
            delegate: Rectangle {
                id: mediaCard
                required property var modelData
                required property int index
                // AVPN (diag, Task 5 bff-3): kind="log" (диагностика) — компактная строка
                // «иконка + имя + размер» БЕЗ превью (has_thumb=false у бэка by design).
                readonly property bool isLog: modelData.kind === "log"
                // localUrl — ВСЕГДА картинка (фото или локальный постер-кадр видео из
                // TribeMediaPicker; сам видеофайл сюда не попадает — движок кладёт в
                // localUrl только <видео>.poster.jpg). Локальное превью непрерывно с
                // момента отправки; серверный WebP-thumb — тихий апгрейд следом.
                readonly property string previewUrl: modelData.localUrl !== ""
                                                     ? modelData.localUrl : modelData.thumbUrl
                // серверные width/height превью → честный aspect-ratio без прыжков;
                // нет данных (эхо/постер ещё не готов) → 4:3.
                readonly property real ratio: (modelData.width > 0 && modelData.height > 0)
                                              ? modelData.height / modelData.width : 0.75
                anchors.left: bubble.mine ? undefined : parent.left
                anchors.right: bubble.mine ? parent.right : undefined
                width: bubble.mediaWidth
                height: isLog ? logRow.implicitHeight + 2 * Theme.space.md
                              : Math.round(width * ratio)
                radius: Theme.radius.lg
                color: Theme.color.surface1
                border.width: bubble.mine ? 0 : 1
                border.color: Theme.color.border
                clip: true
                opacity: bubble.pending ? 0.55 : 1.0

                // превью через OpacityMask: clip:true у Rectangle режет ПРЯМОУГОЛЬНО (radius
                // не учитывается) — углы картинки торчали из скруглённой карточки. // AVPN
                Image {
                    id: mediaImg
                    anchors.fill: parent
                    source: mediaCard.previewUrl
                    fillMode: Image.PreserveAspectCrop
                    asynchronous: true
                    sourceSize.width: 560
                    // localUrl эха = оригинал с EXIF-ориентацией: без autoTransform фото
                    // камеры показывалось лёжа всю сессию (жалоба 2026-07-11 «переворачивается»;
                    // на сервер уходит уже развёрнутым — setAutoTransform в sendAttachmentFile).
                    autoTransform: true
                    visible: false   // источник для маски
                }
                Rectangle {
                    id: mediaMask
                    anchors.fill: parent
                    radius: mediaCard.radius
                    visible: false
                    layer.enabled: true   // MultiEffect берёт maskSource текстурой
                    layer.smooth: true
                }
                // MultiEffect (QtQuick.Effects) вместо Qt5Compat OpacityMask: однопроходный
                // оптимизированный шейдер — старая маска на флике с несколькими медиа
                // заметно грузила GPU (жалоба 2026-07-12 «скролл дёрганый»). // AVPN
                MultiEffect {
                    anchors.fill: parent
                    source: mediaImg
                    maskEnabled: true
                    maskSource: mediaMask
                    visible: mediaCard.previewUrl !== ""
                }

                // AVPN (diag, Task 5 bff-3): компактная строка диагностики — file-text
                // иконка + имя + размер; превью нет и не будет (kind="log").
                Row {
                    id: logRow
                    visible: mediaCard.isLog
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.left: parent.left
                    anchors.leftMargin: bubble.pad
                    spacing: Theme.space.sm

                    Shape {
                        anchors.verticalCenter: parent.verticalCenter
                        width: 24; height: 24
                        preferredRendererType: Shape.CurveRenderer
                        ShapePath {
                            strokeColor: Theme.color.text2; fillColor: "transparent"; strokeWidth: 1.7
                            capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                            // lucide file-text (24-сетка)
                            PathSvg { path: "M14 2 L6 2 a2 2 0 0 0 -2 2 L4 20 a2 2 0 0 0 2 2 L18 22 a2 2 0 0 0 2 -2 L20 8 Z M14 2 L14 8 L20 8 M16 13 L8 13 M16 17 L8 17" }
                        }
                    }
                    Column {
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: 1
                        Text {
                            text: (mediaCard.modelData.name || "") !== ""
                                  ? mediaCard.modelData.name : qsTr("Диагностика")
                            color: Theme.color.text1
                            font.family: Theme.font.body
                            font.pixelSize: Theme.font.bodyS
                            font.weight: Theme.font.wMedium
                        }
                        Text {
                            visible: mediaCard.modelData.bytes > 0
                            // размер по-человечески: до 1 МБ — КБ, дальше МБ c десятой
                            text: mediaCard.modelData.bytes >= 1024 * 1024
                                  ? qsTr("%1 МБ").arg((mediaCard.modelData.bytes / (1024 * 1024)).toFixed(1))
                                  : qsTr("%1 КБ").arg(Math.max(1, Math.round(mediaCard.modelData.bytes / 1024)))
                            color: Theme.color.text3
                            font.family: Theme.font.body
                            font.pixelSize: Theme.font.caption
                        }
                    }
                }

                // плейсхолдер, пока превью не приехало (или постер видео в постпроцессе)
                Shape {
                    visible: mediaCard.previewUrl === "" && !mediaCard.isLog
                    anchors.centerIn: parent
                    width: 24; height: 24
                    preferredRendererType: Shape.CurveRenderer
                    ShapePath {
                        strokeColor: Theme.color.text3; fillColor: "transparent"; strokeWidth: 1.7
                        capStyle: ShapePath.RoundCap; joinStyle: ShapePath.RoundJoin
                        PathSvg { path: modelData.kind === "video"
                                        ? "M4 6 a2 2 0 0 1 2 -2 h8 a2 2 0 0 1 2 2 v12 a2 2 0 0 1 -2 2 h-8 a2 2 0 0 1 -2 -2z M16 10 l5 -3 v10 l-5 -3"
                                        : "M4 6 a2 2 0 0 1 2 -2 h12 a2 2 0 0 1 2 2 v12 a2 2 0 0 1 -2 2 h-12 a2 2 0 0 1 -2 -2z M4 16 l5 -5 4 4 3 -3 4 4 M9 9 a1 1 0 1 0 0 -.01" }
                    }
                }

                // видео: затемнение + треугольник play поверх постера
                Rectangle {
                    visible: modelData.kind === "video"
                    anchors.centerIn: parent
                    width: 44; height: 44; radius: 22
                    color: Qt.rgba(0, 0, 0, 0.45)
                    Shape {
                        anchors.centerIn: parent
                        width: 18; height: 18
                        preferredRendererType: Shape.CurveRenderer
                        ShapePath {
                            strokeColor: "transparent"
                            fillColor: Theme.color.text1
                            PathSvg { path: "M6 4 L15 9 L6 14 Z" }
                        }
                    }
                }

                // время поверх превью (тёмная пилюля, как в Telegram) — только у сообщения-
                // вложения без текста и на последней карточке. // AVPN
                Rectangle {
                    visible: index === (bubble.attachments ? bubble.attachments.length - 1 : 0)
                             && bubble.text === "" && !bubble.hasCard
                             && (bubble.time !== "" || bubble.pending)
                    anchors.right: parent.right; anchors.bottom: parent.bottom
                    anchors.margins: 6
                    width: mediaTime.implicitWidth + 12
                    height: mediaTime.implicitHeight + 6
                    radius: height / 2
                    color: Qt.rgba(0, 0, 0, 0.45)
                    Text {
                        id: mediaTime
                        anchors.centerIn: parent
                        text: bubble.pending ? qsTr("отправка…") : bubble.time
                        color: "#FFFFFF"
                        font.family: Theme.font.mono
                        font.pixelSize: Theme.font.micro
                    }
                }

                MouseArea {
                    anchors.fill: parent
                    enabled: modelData.id > 0 && !bubble.pending  // эхо (id<0) ещё не открыть
                    cursorShape: Qt.PointingHandCursor
                    onClicked: bubble.attachmentClicked(modelData.id, modelData.kind)
                }
            }
        }

        // AVPN (store-flow D + cards v2): server-driven карточка — заголовок/текст/кнопки.
        // tone красит подложку: warning = янтарь (финалы/истечение), success = зелёный
        // (оплата прошла), info = нейтральная surface1 (идиома тона — TribeResultSheet).
        Rectangle {
            id: cardBox
            visible: bubble.hasCard
            anchors.left: bubble.mine ? undefined : parent.left
            anchors.right: bubble.mine ? parent.right : undefined
            width: Math.min(bubble.width * 0.78, 320)
            implicitHeight: cardCol.implicitHeight + 2 * bubble.pad
            radius: Theme.radius.lg
            color: bubble.cardTone === "warning" ? Qt.alpha(Theme.color.warning, 0.14)
                 : bubble.cardTone === "success" ? Qt.alpha(Theme.color.connected, 0.14)
                 : Theme.color.surface1
            border.width: 1
            border.color: bubble.cardTone === "warning" ? Qt.alpha(Theme.color.warning, 0.45)
                        : bubble.cardTone === "success" ? Qt.alpha(Theme.color.connected, 0.45)
                        : Theme.color.border

            Column {
                id: cardCol
                x: bubble.pad
                y: bubble.pad
                width: cardBox.width - 2 * bubble.pad
                spacing: Theme.space.sm

                Text {
                    visible: bubble.hasCard && (bubble.card.title || "") !== ""
                    width: parent.width
                    text: bubble.hasCard ? (bubble.card.title || "") : ""
                    wrapMode: Text.Wrap
                    color: Theme.color.text1
                    font.family: Theme.font.body
                    font.pixelSize: Theme.font.bodyM
                    font.weight: Theme.font.wMedium
                }
                Text {
                    visible: bubble.hasCard && (bubble.card.body || "") !== ""
                    width: parent.width
                    text: bubble.hasCard ? (bubble.card.body || "") : ""
                    wrapMode: Text.Wrap
                    color: Theme.color.text2
                    font.family: Theme.font.body
                    font.pixelSize: Theme.font.bodyS
                }
                Repeater {
                    model: bubble.hasCard ? (bubble.card.buttons || []) : []
                    delegate: TribeButton {
                        required property var modelData
                        required property int index
                        // AVPN (Доктор v1): защита от version-skew — кнопка с action, которого
                        // клиент не знает, рисуется ЗАДИЗЕЙБЛЕННОЙ с подсказкой (урок мёртвой
                        // кнопки на mac build 74: молчаливый no-op выглядел как поломка).
                        readonly property bool knownAction:
                            ["open_url", "compose_send", "send_diag", "run_diag"]
                                .indexOf((modelData && modelData.action) || "") !== -1
                        enabled: knownAction
                        width: cardCol.width
                        // AVPN (cards v2): buttons[].variant primary|secondary с бэка;
                        // secondary → наш "glass". Нет поля (старые карточки) — прежний
                        // фолбэк «первая primary, остальные glass». Неизвестное значение = primary.
                        variant: {
                            const v = (modelData && modelData.variant) || ""
                            if (v === "secondary") return "glass"
                            if (v === "primary") return "primary"
                            return index === 0 ? "primary" : "glass"
                        }
                        text: knownAction ? (modelData.label || "")
                                          : qsTr("%1 — обновите приложение").arg(modelData.label || "")
                        onClicked: bubble.cardButtonClicked(modelData)
                    }
                }
                // время внутри карточки справа внизу (как у обычных пузырей) // AVPN
                Text {
                    anchors.right: parent.right
                    visible: bubble.time !== "" || bubble.pending
                    text: bubble.pending ? qsTr("отправка…") : bubble.time
                    color: Theme.color.text3
                    font.family: Theme.font.mono
                    font.pixelSize: Theme.font.micro
                }
            }
        }

        Rectangle {
            id: box
            visible: bubble.text !== "" && !bubble.hasCard
            anchors.left: bubble.mine ? undefined : parent.left
            anchors.right: bubble.mine ? parent.right : undefined
            // implicitWidth текста — натуральная (без переноса) ширина → нет binding-loop с msg.width;
            // время внутри пузыря (Telegram) — короткое сообщение не у́же своего времени. // AVPN
            width: Math.min(Math.max(msg.implicitWidth, boxTime.implicitWidth) + 2 * bubble.pad,
                            bubble.width * 0.78)
            implicitHeight: boxCol.implicitHeight + 2 * Theme.space.sm
            radius: Theme.radius.lg
            color: bubble.mine ? Theme.color.accent : Theme.color.surface1
            border.width: bubble.mine ? 0 : 1
            border.color: Theme.color.border
            opacity: bubble.pending ? 0.55 : 1.0

            // текст + время справа внизу ВНУТРИ пузыря (как в Telegram) — отдельной
            // строки статуса под сообщением больше нет. // AVPN
            Column {
                id: boxCol
                x: bubble.pad
                y: Theme.space.sm
                width: box.width - 2 * bubble.pad
                spacing: 1
                Text {
                    id: msg
                    width: parent.width
                    text: bubble.text
                    wrapMode: Text.Wrap
                    color: bubble.mine ? Theme.color.bg900 : Theme.color.text1
                    font.family: Theme.font.body
                    font.pixelSize: Theme.font.bodyS
                }
                Text {
                    id: boxTime
                    anchors.right: parent.right
                    visible: bubble.time !== "" || bubble.pending
                    text: bubble.pending ? qsTr("отправка…") : bubble.time
                    color: bubble.mine ? Qt.alpha(Theme.color.bg900, 0.55) : Theme.color.text3
                    font.family: Theme.font.mono
                    font.pixelSize: Theme.font.micro
                }
            }
        }

        // строка статуса под пузырём — ТОЛЬКО для неотправленных (время живёт в пузыре)
        Row {
            anchors.left: bubble.mine ? undefined : parent.left
            anchors.right: bubble.mine ? parent.right : undefined
            spacing: Theme.space.sm
            visible: bubble.failed
            // Reserve the touch row so it cannot cover an attachment or the next message.
            height: Theme.tap.min

            Text {
                visible: bubble.failed
                height: parent.height
                verticalAlignment: Text.AlignVCenter
                text: qsTr("Не отправлено")
                color: Theme.color.danger
                font.family: Theme.font.body
                font.pixelSize: Theme.font.micro
            }
            Text {
                visible: bubble.failed
                height: parent.height
                verticalAlignment: Text.AlignVCenter
                width: Math.max(implicitWidth, Theme.tap.min)
                horizontalAlignment: Text.AlignHCenter
                text: qsTr("Повторить")
                color: Theme.color.accent
                font.family: Theme.font.body
                font.pixelSize: Theme.font.micro
                font.weight: Theme.font.wMedium
                MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: bubble.retryClicked()
                }
            }
            Text {
                visible: bubble.failed
                height: parent.height
                verticalAlignment: Text.AlignVCenter
                width: Math.max(implicitWidth, Theme.tap.min)
                horizontalAlignment: Text.AlignHCenter
                text: qsTr("Убрать")
                color: Theme.color.text3
                font.family: Theme.font.body
                font.pixelSize: Theme.font.micro
                MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: bubble.discardClicked()
                }
            }
        }
    }
}

import QtQuick
import QtQuick.Layouts

import ".."   // Theme, ScanTexts, Haptic

// AVPN: one row of the Scanner (artboard vpn-scanner-kit.js scanRow, kit spec «Строка Сканера»): the server-list
// row of PageServersTribe (66, radius 16, flag 38, name Manrope 15/700); under the name ONE badge line
// [Premium] [transport] [state] (plan 18.5: the Premium badge first, our Premium servers only) + the live check's
// line + the crowd mark, and the speed class as LoadBars (5 / 3 / 2 / 0) over the ms. Values come from the ScanView
// row JSON (ScanMachine.h scanRowViewToJson): state, speed, bars, ms, flags cache / dimmed / verifying / current / unverified /
// live_unverified / crowd / not_tappable. The row never reorders itself: the list owns the order.
Rectangle {
    id: row

    property string label: ""
    property string countryCode: ""
    property string transport: "xray"     // "awg" | "xray"
    property string version: ""           // AWG major ("3.1"); empty -> «Amnezia»
    property string rowState: "works"     // works | slow | not_verified | connecting | connected | failed
    property string speed: "none"         // fast | medium | slow | none
    property int bars: 0
    property int ms: -1
    property int viaMs: -1                // no ms to the server itself: the measured round trip through it
    property bool cached: false           // the last result shown while no scan can run (drawn at 55 %)
    property bool dimmed: false           // «Не удалось» (50 %)
    property bool tappable: true
    property bool verifying: false
    property bool liveUnverified: false   // «Подключено» before its own tunnel probe: «проверяем загрузку…»
    property bool unverified: false       // «Не проверено»
    property bool crowd: false            // «работает у других в вашей сети»
    property bool whitelist: false        // a row without a country = the white-list scope: its own flag (white disc, black globe)
    property bool premium: false          // our own Premium server (TribeEngine.nodePremium); provider rows never
    property real workedAtMs: -1          // «Не проверено» AmneziaWG: its real tunnel's last data ok here (owner 12.12)
    property real nowMs: 0                // the view's clock (now_ms) for «работал N мин назад»
    signal tapped()

    readonly property bool live: rowState === "connecting" || rowState === "connected"
    readonly property bool failed: rowState === "failed"
    readonly property bool notVerified: unverified && rowState !== "connected"
    readonly property bool hideFigures: notVerified || liveUnverified

    // A slow row works: it reads «Доступно» like every working row (device round air-C, D1: the amber «Медленно» read as
    // another category and the eye left it out of the rings' «N доступно»); its speed is in its bars and ms.
    readonly property bool available: rowState === "works" || rowState === "slow"
    readonly property string badgeText: available ? ScanTexts.rowWorks
        : rowState === "not_verified" ? ScanTexts.rowNotVerified
        : rowState === "connecting" ? ScanTexts.rowConnecting
        : rowState === "connected" ? ScanTexts.rowOnline
        : ScanTexts.rowFailed
    // Owner, device test of 142: «Доступно» in the accent blue (outline); the one connected row is the only
    // highlighted row. Owner 02.12 (plan 18.5): it reads ONLINE like the home card and the server list - the outlined
    // green badge (Theme.color.connected on badgeOn), never the filled «Подключено».
    readonly property bool connectedNow: rowState === "connected"
    readonly property color badgeFg: available ? Theme.color.accent
        : connectedNow ? Theme.color.connected
        : rowState === "connecting" ? Theme.color.warning
        : rowState === "failed" ? Theme.color.danger
        : Theme.color.text3
    readonly property color badgeFill: available ? Theme.color.badgeAccent
        : connectedNow ? Theme.color.badgeOn
        : rowState === "connecting" ? Theme.color.badgeWarn
        : rowState === "failed" ? Theme.color.badgeOff
        : Theme.color.glass
    // the speed word is gone (the bars and ms say it); the «Не проверено» badge says what its reason said (device round 3:
    // «Проверим при под…» was cut off), so only the live row's own check follows the badges - never on a cached row
    // owner 12.12: an AmneziaWG server the probes cannot check says when it last carried data here; the connected row's
    // ms is measured through that connection (the others: from the device to the server) - it says so
    readonly property string subText: (liveUnverified && rowState === "connected" && !cached) ? ScanTexts.liveChecking
        : (notVerified && workedAtMs > 0) ? ScanTexts.workedAgo.arg(ScanTexts.ago(Math.max(0, Math.floor(((nowMs > 0 ? nowMs : Date.now()) - workedAtMs) / 60000)), nowMs > 0 ? nowMs : Date.now()))
        : ""
    readonly property bool subIsReason: subText !== ""

    implicitHeight: Theme.scan.rowHeight
    radius: Theme.radius.lg
    // exactly one highlighted row: the one connected now (a connecting row keeps the plain surface)
    color: connectedNow ? Theme.color.chipSelected : Theme.color.surface1
    border.width: 1
    border.color: connectedNow ? Theme.color.accent : Theme.color.border
    opacity: (failed || dimmed) ? 0.5 : (cached ? 0.55 : 1.0)
    Behavior on color { ColorAnimation { duration: Theme.motion.fast } }
    Behavior on border.color { ColorAnimation { duration: Theme.motion.fast } }
    Behavior on opacity { NumberAnimation { duration: Theme.motion.fast } }

    Accessible.role: Accessible.Button
    readonly property bool viaOnly: ms < 0 && viaMs >= 0 && !hideFigures && !failed
    readonly property bool msViaVpn: viaOnly || (connectedNow && ms >= 0 && !cached && !liveUnverified)
    Accessible.name: label + (premium ? ", Premium" : "") + ", " + badgeText + (viaOnly ? ", " + ScanTexts.ms.arg(viaMs) + " " + ScanTexts.liveMsShort
                                                                                       : msViaVpn ? ", " + ScanTexts.liveMsNote : "")

    // owner 02.12: the row the person tapped shows a light running along its border while it connects (until
    // «Подключено» or «Не удалось»); reduced motion - a steady accent border
    TribeBorderRunner {
        objectName: "scanRowConnectingLight"
        anchors.fill: parent
        z: 3
        radius: row.radius
        running: row.rowState === "connecting"
    }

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

            RowLayout {
                id: nameLine
                Layout.fillWidth: true
                spacing: 6
                Text {
                    // shrink-to-fit next to the badge: fills up to its own width, elides below it
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.maximumWidth: Math.ceil(implicitWidth)   // layouts snap to whole pixels
                    text: row.label
                    textFormat: Text.PlainText
                    elide: Text.ElideRight
                    color: Theme.color.text1
                    font.family: Theme.font.display
                    font.pixelSize: Theme.fontSize(15)
                    font.weight: Theme.font.wBold
                }
                Item { Layout.fillWidth: true }
            }

            RowLayout {
                id: subLine
                Layout.fillWidth: true
                spacing: Theme.space.xs
                // plan 18.5: [Premium] opens the line, before the transport and the state
                TribePremiumBadge {
                    id: premiumBadge
                    visible: row.premium
                    small: true
                }
                TribeTransportBadge {
                    id: transportBadge
                    transport: row.transport
                    version: row.version
                    active: row.live
                    verifying: row.rowState === "connecting" || (row.live && row.verifying)
                }
                // the state badge on the bottom line, next to the transport (one badge line for every state)
                TribeLabelBadge {
                    id: stateBadge
                    small: true
                    label: row.badgeText
                    fg: row.badgeFg
                    fill: row.badgeFill
                }
                Text {
                    visible: row.subText !== ""
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.maximumWidth: Math.ceil(implicitWidth)   // layouts snap to whole pixels
                    text: row.subText
                    textFormat: Text.PlainText
                    elide: Text.ElideRight
                    color: Theme.color.text3
                    font.family: row.subIsReason ? Theme.font.body : Theme.font.mono
                    font.pixelSize: row.subIsReason ? Theme.badge.text : Theme.font.micro
                }
                TribeStrokeIcon {
                    id: crowdIcon
                    visible: row.crowd
                    Layout.preferredWidth: 12
                    Layout.preferredHeight: 12
                    icon: "users"
                    tint: Theme.color.accent
                    Accessible.role: Accessible.Graphic
                    Accessible.name: ScanTexts.crowdName
                }
                Item { Layout.fillWidth: true }
            }
        }

        ColumnLayout {
            Layout.alignment: Qt.AlignVCenter
            Layout.preferredWidth: Theme.scan.figure
            spacing: Theme.badge.stackGap
            LoadBars {
                Layout.alignment: Qt.AlignHCenter
                scale: 0.9
                transformOrigin: Item.Bottom
                level: row.hideFigures ? 0 : row.bars
                failed: row.failed
            }
            Text {
                Layout.alignment: Qt.AlignHCenter
                text: row.viaOnly ? ScanTexts.ms.arg(row.viaMs)
                      : (row.liveUnverified || row.ms < 0) ? "—"
                      : (row.notVerified ? ScanTexts.msApprox.arg(row.ms) : ScanTexts.ms.arg(row.ms))
                textFormat: Text.PlainText
                color: Theme.color.text3
                font.family: Theme.font.mono
                font.pixelSize: Theme.font.caption
            }
            Text {
                Layout.alignment: Qt.AlignHCenter
                visible: row.msViaVpn
                text: ScanTexts.liveMsShort
                textFormat: Text.PlainText
                color: Theme.color.text3
                font.family: Theme.font.body
                font.pixelSize: Theme.badge.textSmall
            }
        }
    }

    MouseArea {
        anchors.fill: parent
        enabled: row.tappable
        cursorShape: row.tappable ? Qt.PointingHandCursor : Qt.ArrowCursor
        onClicked: { Haptic.play("selection"); Haptic.arm(); row.tapped() }
    }
}

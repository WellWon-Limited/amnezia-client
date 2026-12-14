#!/bin/bash
# Static checks for the window transform and Tribe layout.
set -eu
cd "$(dirname "$0")/../../../ui/qml"
check() {
    grep -Fq "$2" "$1" || { echo "Missing $2 in $1" >&2; exit 1; }
}
check main2.qml 'root.width / Theme.ui.designWidth'
check main2.qml 'scale: root.fitScale * root.uiScale'
check main2.qml 'target: PageController; property: "contentScale"; value: appContent.scale'
check main2.qml 'target: Theme; property: "uiScale"; value: root.uiScale'
check main2.qml 'target: Theme; property: "fitScale"; value: root.fitScale'
check Tribe/Theme.qml 'return Math.max(Math.ceil(10 / (uiScale * fitScale)), Math.round(px * fontScale))'
check Tribe/Theme.qml 'return Math.max(Math.ceil(10 / (uiScale * fitScale)), px)'
check Tribe/Theme.qml 'const wWindow = w * theme.fitScale'
check Tribe/Theme.qml 'const inset = wWindow < compactMax ? theme.space.lg : Math.max(theme.space.xl, (wWindow - contentMax) / 2)'
check Tribe/Theme.qml 'return inset / theme.fitScale'
check Tribe/Theme.qml 'orbFloor: 0.25'
check Tribe/Pages/PageConnectTribe.qml 'readonly property bool homeScrolls: minFitH > root.height'
check Tribe/Pages/PageConnectTribe.qml 'interactive: root.homeScrolls'
check Tribe/Pages/PageConnectTribe.qml 'orbCompact: (sceneBottom - sceneTop) / (Theme.scene.ringR + Theme.scene.sphereR) < Math.max(0.4, root.orbMin)'
check Tribe/Pages/PageConnectTribe.qml 'orbSpan: orbCompact ? 2 * Theme.scene.sphereR : Theme.scene.ringR + Theme.scene.sphereR'
check Tribe/Pages/PageConnectTribe.qml 'visible: !root.orbCompact'
check Tribe/Pages/PageConnectTribe.qml 'orbFit: (sceneBottom - sceneTop) / orbSpan'
sed -n '/id: orbLabelMetrics/,/}/p' Tribe/Pages/PageConnectTribe.qml | grep -Fq 'text: "Disconnecting…"' || {
    echo "Missing widest orb label in orbLabelMetrics" >&2
    exit 1
}
check Tribe/Pages/PageConnectTribe.qml 'readonly property real orbMin: orbLabelMetrics.advanceWidth > 0'
check Tribe/Pages/PageConnectTribe.qml 'minOrbH: 2 * Theme.scene.sphereR * root.orbMin'
check Tribe/Pages/PageConnectTribe.qml 'orbScale: Math.min(1, Math.max(root.orbMin, orbFit))'
check Tribe/Pages/PageConnectTribe.qml 'minimumPixelSize: Math.ceil(10 / (Theme.uiScale * Theme.fitScale * root.orbScale))'
check Tribe/Pages/PageConnectTribe.qml 'font.pixelSize: Math.max(Theme.fontSize(26), minimumPixelSize)'
check Tribe/Pages/PageConnectTribe.qml 'width: sphere.width * 0.88'
check Tribe/Pages/PageAccountTribe.qml 'Layout.minimumWidth: Layout.preferredWidth'
check Tribe/Pages/PageAccountTribe.qml 'width: Math.max(34, Theme.tap.min); height: 24'
check Tribe/Theme.qml 'Math.ceil((Qt.platform.os === "android" ? 48 : 44) / theme.uiScale)'
check Tribe/components/TribeButton.qml 'function contains(point: point): bool'
check Tribe/components/TribeToggle.qml 'implicitHeight: Math.max(26, Theme.tap.min)'
check Tribe/components/TribeTransportSelector.qml 'function contains(point: point): bool'
for page in Connect Scanner Servers Account Support Referral Locations Notifications NotificationDetail Legal Admin Onboarding; do
    check "Tribe/Pages/Page${page}Tribe.qml" 'Theme.page.margin(root.width)'
done
for part in Header ScanBar LockSheet WhitelistSheet ResultSheet AnnouncementSheet; do
    check "Tribe/components/Tribe${part}.qml" 'Theme.page.margin('
done
echo "UI scale wiring OK"

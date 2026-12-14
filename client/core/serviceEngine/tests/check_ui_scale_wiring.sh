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
check main2.qml 'target: Theme; property: "uiScale"; value: appContent.scale'
check Tribe/Theme.qml 'Math.ceil((Qt.platform.os === "android" ? 48 : 44) / theme.uiScale)'
for page in Connect Scanner Servers Account Support Referral Locations Notifications NotificationDetail Legal Admin Onboarding; do
    check "Tribe/Pages/Page${page}Tribe.qml" 'Theme.page.margin(root.width)'
done
for part in Header ScanBar LockSheet WhitelistSheet ResultSheet AnnouncementSheet; do
    check "Tribe/components/Tribe${part}.qml" 'Theme.page.margin('
done
echo "UI scale wiring OK"

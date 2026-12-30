pragma Singleton

import QtQuick

// AVPN (emulator round 26.11.2026, D4): the update switches as QML reads them, in one place.
// «Обновлять автоматически» exists where the app installs a new version itself: desktop macOS (avpn::SelfUpdate) and,
// since release 157 (owner 30.12.2026), the Android site APK (TribeAutoUpdate.kt; the Play build has canSelfUpdate
// false) and Windows 10/11 while the server's switch is on. On Windows canSelfUpdate is true only at the moment a new
// version is offered, so the switch asks silentUpdateAvailable (elsewhere the same value as canSelfUpdate). What the
// switch promises differs: macOS replaces the app under a live tunnel, Android and Windows wait for the VPN off.
QtObject {
    readonly property bool hasEngine: typeof TribeEngine !== "undefined"
    readonly property bool autoUpdateShown: hasEngine && TribeEngine.silentUpdateAvailable === true
    // Android and the switch is on: the version comes by itself, at another moment than a tap on «Обновить».
    readonly property bool androidAuto: autoUpdateShown && Qt.platform.os === "android" && TribeEngine.autoUpdate === true
}

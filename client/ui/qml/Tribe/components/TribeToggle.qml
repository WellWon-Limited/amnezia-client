import QtQuick
import QtQuick.Controls

import ".."   // Theme

// AVPN: switch. 46×26, off surface3 → on accent, knob 20.
// ready-гард: первичная установка позиции/цвета индикатора (включая дефолт-checked при появлении
// на экране / смене вкладки) НЕ анимируется — Behaviors включаются только после первого кадра.
// Так «анимация включения» играет ИСКЛЮЧИТЕЛЬНО на пользовательское переключение, а не при заходе
// на вкладку Анти-VPN (баг: тумблер «сам включался» визуально). // AVPN
Switch {
    id: control
    // Let Switch handle drag and focus across the full touch target while the track stays 46x26.
    implicitWidth: Math.max(46, Theme.tap.min)
    implicitHeight: Math.max(26, Theme.tap.min)

    // взводится через короткий таймер после построения + первой раскладки (ширина уже известна) →
    // гасит анимацию при первом показе. Timer надёжнее onCompleted (тот срабатывает до layout,
    // и settling ширины/checked в первом кадре всё равно дёрнул бы Behavior). // AVPN
    property bool animReady: false
    Component.onCompleted: readyTimer.start()

    // AVPN (haptics): toggled() эмитится ТОЛЬКО на пользовательское переключение
    // (программный checked его не дёргает) — программный сев при заходе на вкладку беззвучен.
    onToggled: Haptic.play("light")
    Timer { id: readyTimer; interval: 60; onTriggered: control.animReady = true }

    indicator: Rectangle {
        width: 46; height: 26
        x: control.width - width
        y: (control.height - height) / 2
        radius: height / 2
        color: control.checked ? Theme.color.accent : Theme.color.surface3
        Behavior on color { enabled: control.animReady; ColorAnimation { duration: 180 } }

        Rectangle {
            width: 20; height: 20; radius: 10
            color: "white"
            y: 3
            x: control.checked ? parent.width - width - 3 : 3
            Behavior on x { enabled: control.animReady; NumberAnimation { duration: 180; easing.type: Easing.OutCubic } }
        }
    }
    contentItem: Item {}   // label handled externally (in list rows)
}

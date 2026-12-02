import QtQuick
import QtQuick.Shapes

import ".."   // Theme

// AVPN: a light running along a rounded rectangle's border («огонёк по периметру», owner 02.12) - the «Подключение…» of a
// Scanner row the person tapped, until it is connected or failed. A reusable overlay: anchor it over the item
// (anchors.fill) with the item's radius; it draws nothing but the light, the item keeps its own 1 px border.
// Kit tokens only: Theme.color.accent (the light), Theme.color.accentGlow (its soft halo), Theme.motion.reduceMotion
// (no movement: a steady accent border instead). Not in the design-system catalogue yet - a card for it is proposed
// (UI-DESIGN §6.8).
Item {
    id: runner

    property bool running: false
    property real radius: Theme.radius.lg
    property real lineWidth: 2
    property real lightLength: 72          // the light's length along the border, px
    property int lapMs: 1400               // one lap of the border
    property color color: Theme.color.accent
    property color haloColor: Theme.color.accentGlow
    readonly property bool still: Theme.motion.reduceMotion

    visible: running
    // the border's length: the straight sides and the four quarter arcs of the corners
    readonly property real r: Math.max(0, Math.min(radius, width / 2, height / 2))
    readonly property real perimeter: Math.max(1, 2 * (width + height) - 8 * r + 2 * Math.PI * r)
    property real offset: 0                // px along the border, 0..perimeter
    // the border as an SVG path, clockwise from the top-left corner's end, inset by i (half the line)
    function outline(i) {
        const w = width, h = height, rr = Math.max(0, r - i)
        return "M " + (r) + " " + i
            + " L " + (w - r) + " " + i + " A " + rr + " " + rr + " 0 0 1 " + (w - i) + " " + r
            + " L " + (w - i) + " " + (h - r) + " A " + rr + " " + rr + " 0 0 1 " + (w - r) + " " + (h - i)
            + " L " + r + " " + (h - i) + " A " + rr + " " + rr + " 0 0 1 " + i + " " + (h - r)
            + " L " + i + " " + r + " A " + rr + " " + rr + " 0 0 1 " + r + " " + i + " Z"
    }

    NumberAnimation on offset {
        running: runner.running && !runner.still && runner.visible
        from: runner.perimeter
        to: 0
        duration: runner.lapMs
        loops: Animation.Infinite
    }

    // reduced motion: a steady accent border, nothing moves
    Rectangle {
        anchors.fill: parent
        visible: runner.still
        radius: runner.r
        color: "transparent"
        border.width: runner.lineWidth
        border.color: runner.color
    }

    Shape {
        anchors.fill: parent
        visible: !runner.still
        // dashes are supported by the geometry renderer (the curve renderer draws no dash pattern)
        preferredRendererType: Shape.GeometryRenderer
        // the halo under the light, then the light (dash units are stroke widths: one light, then the rest dark)
        ShapePath {
            readonly property real w: runner.lineWidth * 4
            fillColor: "transparent"
            strokeColor: runner.haloColor
            strokeWidth: w
            capStyle: ShapePath.RoundCap
            strokeStyle: ShapePath.DashLine
            dashPattern: [runner.lightLength / w, Math.max(0.1, (runner.perimeter - runner.lightLength) / w)]
            dashOffset: runner.offset / w
            PathSvg { path: runner.outline(runner.lineWidth / 2) }
        }
        ShapePath {
            readonly property real w: runner.lineWidth
            fillColor: "transparent"
            strokeColor: runner.color
            strokeWidth: w
            capStyle: ShapePath.RoundCap
            strokeStyle: ShapePath.DashLine
            dashPattern: [runner.lightLength / w, Math.max(0.1, (runner.perimeter - runner.lightLength) / w)]
            dashOffset: runner.offset / w
            PathSvg { path: runner.outline(runner.lineWidth / 2) }
        }
    }
}

// ui click <x> <y> | ui key <code>... : the mouse and the keyboard of the hosted Mac (release check).
import CoreGraphics
import Foundation
let a = CommandLine.arguments, src = CGEventSource(stateID: .hidSystemState)
func post(_ e: CGEvent?) { e?.post(tap: .cghidEventTap); usleep(120_000) }
if a[1] == "click" {
    let p = CGPoint(x: Double(a[2])!, y: Double(a[3])!)
    for t in [CGEventType.mouseMoved, .leftMouseDown, .leftMouseUp] { post(CGEvent(mouseEventSource: src, mouseType: t, mouseCursorPosition: p, mouseButton: .left)) }
} else {
    for k in a.dropFirst(2) { for d in [true, false] { post(CGEvent(keyboardEventSource: src, virtualKey: CGKeyCode(k)!, keyDown: d)) } }
}

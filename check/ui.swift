// ui windows | ui click <x> <y> | ui key <code>... : the mouse and the keyboard of the hosted Mac (release check).
import CoreGraphics
import Foundation
let a = CommandLine.arguments, src = CGEventSource(stateID: .hidSystemState)
func post(_ e: CGEvent?) { e?.post(tap: .cghidEventTap); usleep(120_000) }
if a[1] == "windows" { // owner, layer, bounds of what is on the screen; our own small window is the app's question
    let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
    for w in list {
        let o = w[kCGWindowOwnerName as String] as? String ?? "?", l = w[kCGWindowLayer as String] as? Int ?? 0
        let r = w[kCGWindowBounds as String] as? [String: Double] ?? [:], x = r["X"] ?? 0, y = r["Y"] ?? 0, ww = r["Width"] ?? 0, h = r["Height"] ?? 0
        let ours = o.contains("Tribe") && h > 90 && h < 420 && ww > 200 && ww < 700
        print("\(ours ? "dialog" : "window") \(o) layer=\(l) \(Int(x)),\(Int(y)) \(Int(ww))x\(Int(h))")
    }
} else if a[1] == "click" {
    let p = CGPoint(x: Double(a[2])!, y: Double(a[3])!)
    for t in [CGEventType.mouseMoved, .leftMouseDown, .leftMouseUp] { post(CGEvent(mouseEventSource: src, mouseType: t, mouseCursorPosition: p, mouseButton: .left)) }
} else {
    for k in a.dropFirst(2) { for d in [true, false] { post(CGEvent(keyboardEventSource: src, virtualKey: CGKeyCode(k)!, keyDown: d)) } }
}

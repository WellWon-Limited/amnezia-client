pragma Singleton

import QtQuick

// AVPN: Tribe VPN design tokens (UI-DESIGN.md §2). Single source of truth for our overlay UI.
// Night-sky + azure + glass. NO hardcoded hex anywhere else in Tribe/* — read this singleton.
QtObject {
    id: theme

    // ─── Color (night-sky #0A111D + blue #7CA2D0 — финальная палитра; #3e80ed — история) ───
    readonly property QtObject color: QtObject {
        // backgrounds (deepest → page)
        readonly property color bg900: "#050B14"   // самый глубокий (рамка)
        readonly property color bg800: "#0A111D"   // база экрана
        readonly property color bg700: "#0E1728"
        // surfaces (slate)
        readonly property color surface1: "#16202F"  // card / field / list row
        readonly property color surface2: "#1E293B"  // hover / elevated (slate-800)
        readonly property color surface3: "#28344A"  // toggle-off / flag tile
        // glass overlays
        readonly property color glass: Qt.rgba(1, 1, 1, 0.04)
        readonly property color glassStrong: Qt.rgba(1, 1, 1, 0.07)
        // borders
        readonly property color border: Qt.rgba(1, 1, 1, 0.08)
        readonly property color border2: Qt.rgba(1, 1, 1, 0.14)
        readonly property color border3: Qt.rgba(1, 1, 1, 0.22)
        // accent (blue #7ca2d0, из утверждённой палитры night-sky)
        readonly property color accent: "#7CA2D0"
        readonly property color accentBright: "#A5C1E2"   // hover
        readonly property color accentDeep: "#5E84B3"
        readonly property color accentGlow: Qt.rgba(0x7C / 255, 0xA2 / 255, 0xD0 / 255, 0.35)
        // primary-button gradient stops — наш accent (night-sky azure), НЕ роял-блю апстрима
        readonly property color gradTop: "#7CA2D0"
        readonly property color gradBottom: "#5E84B3"
        // text
        readonly property color text1: "#F1F5F9"   // headings
        readonly property color text2: "#94A3B8"   // body (slate-400)
        readonly property color text3: "#64748B"   // captions (slate-500)
        readonly property color textDisabled: "#3A4352"
        // connection states (ONLY for connection status)
        readonly property color connected: "#41C28C"
        readonly property color warning: "#E2A53C"   // connecting / expiring
        readonly property color danger: "#E2625C"    // disconnected / error
        // CTA-gold — НАМЕРЕННОЕ исключение из night-sky (как warning): монетизационный
        // призыв «Получить ключ» при исчерпании триала. Контраст ради конверсии. // AVPN
        readonly property color cta: "#E8B23A"        // CTA gradient top
        readonly property color ctaDeep: "#C8922A"    // CTA gradient bottom
        // badge alpha fills
        readonly property color badgeOn: Qt.rgba(0x41 / 255, 0xC2 / 255, 0x8C / 255, 0.16)
        readonly property color badgeWarn: Qt.rgba(0xE2 / 255, 0xA5 / 255, 0x3C / 255, 0.16)
        readonly property color badgeOff: Qt.rgba(0xE2 / 255, 0x62 / 255, 0x5C / 255, 0.16)
        // transport identity on the Connect card (owner, 2026-11-05): Amnezia = accent; Xray Reality =
        // pink-violet at the accent's lightness/saturation (#7CA2D0 = HSL 213°/47%/65% → 295°/47%/65%)
        readonly property color xray: "#C97CD0"
        readonly property color badgeAccent: Qt.rgba(0x7C / 255, 0xA2 / 255, 0xD0 / 255, 0.16)
        readonly property color badgeXray: Qt.rgba(0xC9 / 255, 0x7C / 255, 0xD0 / 255, 0.16)
        readonly property color chipSelected: Qt.rgba(0x3E / 255, 0x80 / 255, 0xED / 255, 0.12)
        readonly property color focusRing: Qt.rgba(0x3E / 255, 0x80 / 255, 0xED / 255, 0.18)
        // nav bar (translucent + blur)
        readonly property color nav: Qt.rgba(0x0A / 255, 0x11 / 255, 0x1D / 255, 0.95)
        // Top shade (TribeShade): one solid fill per tone, darker than the tone itself so white text and the white iOS
        // status bar stay readable (white on each: 6.2 - 9.6 : 1). No gradient, no shadow (owner, 2026-11-19).
        readonly property color shadeSuccess: "#1A6B4B"
        readonly property color shadeWarning: "#85590F"
        readonly property color shadeError: "#9E302B"
        readonly property color shadeInfo: "#2F4E78"
        readonly property color shadeText: "#FFFFFF"
        // White-list flag (TribeFlag.whitelist): a white circle with a black globe (owner, 2026-11-19)
        readonly property color flagWhitelist: "#FFFFFF"
        readonly property color flagWhitelistGlyph: "#000000"
        // Home scene row buttons («Заменить сервер» | «Сканер» / «Доктор»): the scenic values PageConnectTribe used as
        // literals (artboard --scene-btn-border / --scene-btn-text); new code reads these tokens
        readonly property color sceneButtonText: "#DBEAFE"
        readonly property color sceneButtonBorder: Qt.rgba(0x33 / 255, 0x41 / 255, 0x55 / 255, 0.8)
        readonly property color sceneButtonBorderHover: Qt.rgba(0x3E / 255, 0x80 / 255, 0xED / 255, 0.5)
        readonly property color sceneButtonHover: Qt.rgba(0x1E / 255, 0x29 / 255, 0x3B / 255, 0.5)
        // SignalRing core when off / scanning (was a literal pair in SignalRing.qml)
        readonly property color ringCoreTop: "#26314A"
        readonly property color ringCoreBottom: "#172033"
    }

    // ─── Shade («шторка», TribeShade): full width from the top edge, bottom corners radius.xl ───
    readonly property QtObject shade: QtObject {
        readonly property int body: 56          // min height below the safe top (one line: 18.5 above and below)
        readonly property int padX: 20
        readonly property int padY: 12          // = space.md: above / below a text block taller than body - 24
        readonly property int icon: 20
        readonly property int text: 15
        readonly property int textLine: 19
        readonly property int holdMs: 2500      // how long a shade stays before it slides up (owner, 2026-11-19)
    }

    // ─── Typography ───────────────────────────────────────────────────────────
    // Families resolved from bundled fonts (see fontLoaders). Fallbacks keep preview alive
    // before fonts are bundled.
    readonly property FontLoader _manrope: FontLoader { source: "qrc:/fonts/Manrope-VariableFont_wght.ttf" }
    readonly property FontLoader _inter: FontLoader { source: "qrc:/fonts/Inter-VariableFont.ttf" }
    readonly property FontLoader _mono: FontLoader { source: "qrc:/fonts/JetBrainsMono-VariableFont_wght.ttf" }

    // Window fit and platform text preferences, supplied by main2.
    readonly property QtObject ui: QtObject {
        readonly property int designWidth: 393   // reference phone width
        readonly property real minScale: 0.9     // narrowest phone
        readonly property real maxScale: 1       // no enlargement on wide windows
        readonly property real maxFontScale: 1.2 // keep Home on one screen
    }
    property real uiScale: 1   // width scale
    property real fitScale: 1  // Windows height fit
    property real fontScale: 1 // system text multiplier
    function fontSize(px) {
        // Keep text at least 10 px after both width scaling and Windows height fitting.
        return Math.max(Math.ceil(10 / (uiScale * fitScale)), Math.round(px * fontScale))
    }
    // Header chrome that must stay on one line: the 10 px floor without the system text multiplier.
    function floorSize(px) {
        return Math.max(Math.ceil(10 / (uiScale * fitScale)), px)
    }

    readonly property QtObject font: QtObject {
        readonly property string display: theme._manrope.status === FontLoader.Ready ? theme._manrope.name : "Manrope"
        readonly property string body: theme._inter.status === FontLoader.Ready ? theme._inter.name : "Inter"
        readonly property string mono: theme._mono.status === FontLoader.Ready ? theme._mono.name : "JetBrains Mono"

        // sizes (px)
        readonly property int displayXl: theme.fontSize(56)
        readonly property int displayL: theme.fontSize(36)
        readonly property int h1: theme.fontSize(28)
        readonly property int h2: theme.fontSize(22)
        readonly property int h3: theme.fontSize(18)
        readonly property int bodyL: theme.fontSize(18)
        readonly property int bodyM: theme.fontSize(16)
        readonly property int bodyS: theme.fontSize(14)
        readonly property int caption: theme.fontSize(12)
        readonly property int monoData: theme.fontSize(13)
        readonly property int micro: theme.fontSize(10)
        // weights
        readonly property int wRegular: Font.Normal      // 400
        readonly property int wMedium: Font.Medium       // 500
        readonly property int wSemibold: Font.DemiBold   // 600
        readonly property int wBold: Font.Bold           // 700
        readonly property int wExtra: Font.ExtraBold      // 800
        // tracking
        readonly property real trackTight: -0.02   // display (relative; apply as letterSpacing * pixelSize)
        readonly property real trackCaption: 0.14
    }

    // ─── Spacing (base-4 scale) ───────────────────────────────────────────────
    readonly property QtObject space: QtObject {
        readonly property int xs: 4
        readonly property int sm: 8
        readonly property int md: 12
        readonly property int lg: 16
        readonly property int xl: 24
        readonly property int xxl: 32
        readonly property int x3: 48
        readonly property int x4: 64
    }

    // Side margins for phone pages and centred wide columns.
    readonly property QtObject page: QtObject {
        readonly property int compactMax: 600 // switch to a centred column
        readonly property int contentMax: 560 // maximum column width
        function margin(w) {
            const wWindow = w * theme.fitScale
            const inset = wWindow < compactMax ? theme.space.lg : Math.max(theme.space.xl, (wWindow - contentMax) / 2)
            return inset / theme.fitScale
        }
    }

    // Home geometry at the original orb size.
    readonly property QtObject scene: QtObject {
        readonly property int gap: 12            // space between blocks
        readonly property int captionGap: 12     // sphere to status line
        readonly property int ringR: 160         // outer ring radius
        readonly property int sphereR: 120       // sphere radius
        readonly property real orbFloor: 0.25
        readonly property int mountainOffset: -40 // from orb centre
        readonly property int hintSize: 44       // visible Scanner shortcut
    }

    // ─── Touch targets ────────────────────────────────────────────────────────
    readonly property QtObject tap: QtObject {
        // Touch targets compensate for width scaling only.
        readonly property int min: Math.ceil((Qt.platform.os === "android" ? 48 : 44) / theme.uiScale)
        function margin(size) { return Math.min(0, (size - min) / 2) }
    }

    // ─── Label badge (TribeLabelBadge: ONLINE, Amnezia / Xray Reality) ───────────
    readonly property QtObject badge: QtObject {
        readonly property int height: Math.max(17, text + 6)
        readonly property int heightSmall: Math.max(15, textSmall + 5)     // dense variant (server-list rows)
        readonly property int padX: 8             // = space.sm
        readonly property int padXSmall: 6
        readonly property int text: theme.fontSize(11)
        readonly property int textSmall: theme.fontSize(10)
        readonly property int stackGap: 3         // vertical gap between stacked badges / text lines on a card
    }

    // ─── Scanner screen (artboard vpn-scanner.card.html kit specs) ─────────────────
    readonly property QtObject scan: QtObject {
        readonly property int hero: 248           // rings band under the header: the choice, a scan, its result (owner 25.11: one size)
        readonly property int rowHeight: 66       // TribeScanRow (= server-list row)
        readonly property int figure: 56          // common width of signal, latency and caption
        readonly property int flag: 38
        readonly property int barHeight: 46       // country button and «Повторить» (TribeButton height)
        readonly property int menuWidth: 244
        readonly property int menuRow: 44
        readonly property int menuMaxHeight: 372
        readonly property int menuButtonMax: 172  // room for the 18 flag + «Белые списки» (was 150, before the white-list flag)
        readonly property int cardLabel: 66       // vpn-scanner.css .cc-r .l (the kit caption says 72)
        readonly property int chip: 30            // the badges row under the header: servers left, network right (TribePill)
    }

    // ─── Radii ────────────────────────────────────────────────────────────────
    readonly property QtObject radius: QtObject {
        readonly property int sm: 8     // fields / chips
        readonly property int md: 12    // buttons / rows / ipbox
        readonly property int lg: 16    // cards
        readonly property int xl: 20
        readonly property int pill: 999
    }

    // ─── Depth / glow (one shadow philosophy — blur+glass for the rest) ────────
    readonly property QtObject glow: QtObject {
        readonly property real radius: 24
        readonly property real spread: -8
        readonly property color color: theme.color.accentGlow
        // SignalRing core: 0 0 50px -6px
        readonly property real coreRadius: 50
        readonly property real coreSpread: -6
    }
    readonly property QtObject blur: QtObject {
        readonly property int card: 10
        readonly property int button: 8
        readonly property int nav: 18
    }

    // ─── Motion ───────────────────────────────────────────────────────────────
    readonly property QtObject motion: QtObject {
        readonly property int fast: 160     // buttons, toggles
        readonly property int normal: 220
        readonly property int slow: 360
        // honored by SignalRing breathing etc.; UI sets to 0 when reduceMotion
        property bool reduceMotion: false
    }
}

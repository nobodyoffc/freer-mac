import SwiftUI
import AppKit
import FCDomain

/// A chat flavour's icon — the same one the iOS app draws on its home
/// tiles, so Talk, Square, Room and Team look the same on both.
///
/// Talk is an SF Symbol on iOS too (`bubble.left.and.bubble.right`).
/// Square, Room and Team are iOS assets (`tile.group`, `tile.room`,
/// `tile.team` in `Assets.xcassets/HomeTiles`): single-path Material
/// Symbols on a 960×960 grid. This target has no asset catalog, so their
/// path data is carried here and drawn into a template `NSImage`, which
/// SwiftUI tints exactly as it tints a symbol — sidebar accent,
/// selection white, `foregroundStyle` everywhere else.
///
/// **Sized by the font, like a symbol.** An invisible SF Symbol in the
/// caller's font sets the frame and the drawing fills it, so the icon is
/// `.caption` in a list row and `.title3` on an Overview tile with no
/// size passed in.
struct ChatModeIcon: View {
    let mode: ImType

    var body: some View {
        if let template = Self.templates[mode] {
            Image(systemName: "square")
                .hidden()
                .overlay(Image(nsImage: template).resizable().scaledToFit())
                .accessibilityElement()
                .accessibilityLabel(ChatModeStyle.of(mode).noun)
        } else {
            Image(systemName: ChatModeStyle.of(mode).systemImage)
        }
    }

    /// Copied verbatim from the iOS app's SVGs.
    private static let pathData: [ImType: String] = [
        // tile.group
        .square: "M240,800q-33,0 -56.5,-23.5T160,720q0,-33 23.5,-56.5T240,640q33,0 56.5,23.5T320,720q0,33 -23.5,56.5T240,800ZM560,800q-33,0 -56.5,-23.5T480,720q0,-33 23.5,-56.5T560,640q33,0 56.5,23.5T640,720q0,33 -23.5,56.5T560,800ZM400,640q-33,0 -56.5,-23.5T320,560q0,-33 23.5,-56.5T400,480q33,0 56.5,23.5T480,560q0,33 -23.5,56.5T400,640ZM720,640q-33,0 -56.5,-23.5T640,560q0,-33 23.5,-56.5T720,480q33,0 56.5,23.5T800,560q0,33 -23.5,56.5T720,640ZM240,480q-33,0 -56.5,-23.5T160,400q0,-33 23.5,-56.5T240,320q33,0 56.5,23.5T320,400q0,33 -23.5,56.5T240,480ZM560,480q-33,0 -56.5,-23.5T480,400q0,-33 23.5,-56.5T560,320q33,0 56.5,23.5T640,400q0,33 -23.5,56.5T560,480ZM400,320q-33,0 -56.5,-23.5T320,240q0,-33 23.5,-56.5T400,160q33,0 56.5,23.5T480,240q0,33 -23.5,56.5T400,320ZM720,320q-33,0 -56.5,-23.5T640,240q0,-33 23.5,-56.5T720,160q33,0 56.5,23.5T800,240q0,33 -23.5,56.5T720,320Z",
        // tile.team
        .team: "M200,880q-50,0 -85,-35t-35,-85q0,-39 22.5,-70t57.5,-43v-87q0,-50 35,-85t85,-35h160v-127q-35,-12 -57.5,-43T360,200q0,-50 35,-85t85,-35q50,0 85,35t35,85q0,39 -22.5,70T520,313v127h160q50,0 85,35t35,85v87q35,12 57.5,43t22.5,70q0,50 -35,85t-85,35q-50,0 -85,-35t-35,-85q0,-39 22.5,-70t57.5,-43v-87q0,-17 -11.5,-28.5T680,520L520,520v127q35,12 57.5,43t22.5,70q0,50 -35,85t-85,35q-50,0 -85,-35t-35,-85q0,-39 22.5,-70t57.5,-43v-127L280,520q-17,0 -28.5,11.5T240,560v87q35,12 57.5,43t22.5,70q0,50 -35,85t-85,35ZM200,800q17,0 28.5,-11.5T240,760q0,-17 -11.5,-28.5T200,720q-17,0 -28.5,11.5T160,760q0,17 11.5,28.5T200,800ZM480,800q17,0 28.5,-11.5T520,760q0,-17 -11.5,-28.5T480,720q-17,0 -28.5,11.5T440,760q0,17 11.5,28.5T480,800ZM760,800q17,0 28.5,-11.5T800,760q0,-17 -11.5,-28.5T760,720q-17,0 -28.5,11.5T720,760q0,17 11.5,28.5T760,800ZM480,240q17,0 28.5,-11.5T520,200q0,-17 -11.5,-28.5T480,160q-17,0 -28.5,11.5T440,200q0,17 11.5,28.5T480,240Z",
        // tile.room
        .room: "M360,640q33,0 56.5,-23.5T440,560q0,-33 -23.5,-56.5T360,480q-33,0 -56.5,23.5T280,560q0,33 23.5,56.5T360,640ZM600,640q33,0 56.5,-23.5T680,560q0,-33 -23.5,-56.5T600,480q-33,0 -56.5,23.5T520,560q0,33 23.5,56.5T600,640ZM480,440q33,0 56.5,-23.5T560,360q0,-33 -23.5,-56.5T480,280q-33,0 -56.5,23.5T400,360q0,33 23.5,56.5T480,440ZM480,880q-83,0 -156,-31.5T197,763q-54,-54 -85.5,-127T80,480q0,-83 31.5,-156T197,197q54,-54 127,-85.5T480,80q83,0 156,31.5T763,197q54,54 85.5,127T880,480q0,83 -31.5,156T763,763q-54,54 -127,85.5T480,880ZM480,800q134,0 227,-93t93,-227q0,-134 -93,-227t-227,-93q-134,0 -227,93t-93,227q0,134 93,227t227,93ZM480,480Z",
    ]

    /// The SVGs' viewBox edge.
    private static let grid: CGFloat = 960

    @MainActor private static let templates: [ImType: NSImage] = pathData.mapValues { data in
        let path = SVGPath.parse(data)
        let image = NSImage(size: NSSize(width: 24, height: 24), flipped: true) { rect in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            context.scaleBy(x: rect.width / grid, y: rect.height / grid)
            context.addPath(path)
            context.setFillColor(NSColor.black.cgColor)
            context.fillPath(using: .winding)
            return true
        }
        image.isTemplate = true
        return image
    }
}

/// Just enough of SVG path syntax for icon data: M L H V C S Q T Z in
/// both cases. Arcs (`A`) are not used by these icons and are skipped.
enum SVGPath {
    static func parse(_ d: String) -> CGPath {
        let path = CGMutablePath()
        var tokens = Tokens(d)
        var current = CGPoint.zero
        var start = CGPoint.zero
        // The previous segment's last control point, for S and T. Strict
        // SVG reflects only a C/S control into S and a Q/T one into T;
        // icon data never mixes the two, so one slot serves both.
        var lastControl: CGPoint?
        var command: Character = "M"

        func point(_ relative: Bool) -> CGPoint? {
            guard let x = tokens.number(), let y = tokens.number() else { return nil }
            return relative ? CGPoint(x: current.x + x, y: current.y + y) : CGPoint(x: x, y: y)
        }
        func reflected() -> CGPoint {
            guard let c = lastControl else { return current }
            return CGPoint(x: 2 * current.x - c.x, y: 2 * current.y - c.y)
        }

        while let next = tokens.peekCommand() ?? (tokens.hasNumber ? command : nil) {
            if tokens.peekCommand() != nil { tokens.skipCommand() }
            command = next
            let rel = command.isLowercase
            var control: CGPoint?
            switch command.uppercased() {
            case "M":
                guard let p = point(rel) else { return path }
                path.move(to: p); current = p; start = p
                // Further pairs after a move are lines.
                command = rel ? "l" : "L"
            case "L":
                guard let p = point(rel) else { return path }
                path.addLine(to: p); current = p
            case "H":
                guard let x = tokens.number() else { return path }
                current.x = rel ? current.x + x : x
                path.addLine(to: current)
            case "V":
                guard let y = tokens.number() else { return path }
                current.y = rel ? current.y + y : y
                path.addLine(to: current)
            case "C":
                guard let c1 = point(rel), let c2 = point(rel), let p = point(rel) else { return path }
                path.addCurve(to: p, control1: c1, control2: c2); current = p; control = c2
            case "S":
                let c1 = reflected()
                guard let c2 = point(rel), let p = point(rel) else { return path }
                path.addCurve(to: p, control1: c1, control2: c2); current = p; control = c2
            case "Q":
                guard let c = point(rel), let p = point(rel) else { return path }
                path.addQuadCurve(to: p, control: c); current = p; control = c
            case "T":
                let c = reflected()
                guard let p = point(rel) else { return path }
                path.addQuadCurve(to: p, control: c); current = p; control = c
            case "Z":
                path.closeSubpath(); current = start
            case "A":
                for _ in 0..<7 { _ = tokens.number() }
            default:
                return path
            }
            lastControl = control
        }
        return path
    }

    private struct Tokens {
        private let chars: [Character]
        private var i = 0

        init(_ s: String) { chars = Array(s) }

        private mutating func skipSeparators() {
            while i < chars.count, chars[i] == " " || chars[i] == "," || chars[i].isNewline || chars[i] == "\t" {
                i += 1
            }
        }

        mutating func peekCommand() -> Character? {
            skipSeparators()
            guard i < chars.count, chars[i].isLetter, chars[i] != "e", chars[i] != "E" else { return nil }
            return chars[i]
        }

        mutating func skipCommand() { i += 1 }

        var hasNumber: Bool {
            mutating get {
                skipSeparators()
                guard i < chars.count else { return false }
                return chars[i].isNumber || chars[i] == "-" || chars[i] == "+" || chars[i] == "."
            }
        }

        mutating func number() -> CGFloat? {
            skipSeparators()
            var s = ""
            if i < chars.count, chars[i] == "-" || chars[i] == "+" { s.append(chars[i]); i += 1 }
            var seenDot = false
            var seenExp = false
            while i < chars.count {
                let c = chars[i]
                if c.isNumber {
                    s.append(c)
                } else if c == ".", !seenDot, !seenExp {
                    seenDot = true; s.append(c)
                } else if c == "e" || c == "E", !seenExp {
                    seenExp = true; s.append(c)
                    if i + 1 < chars.count, chars[i + 1] == "-" || chars[i + 1] == "+" {
                        i += 1; s.append(chars[i])
                    }
                } else {
                    break
                }
                i += 1
            }
            return Double(s).map { CGFloat($0) }
        }
    }
}

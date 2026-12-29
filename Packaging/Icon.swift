import AppKit

let out = URL(fileURLWithPath: CommandLine.arguments[1])
for size in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let n = size * scale
        let image = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: n, pixelsHigh: n, bitsPerSample: 8,
                                     samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                     colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: image)!
        let context = NSGraphicsContext.current!.cgContext
        context.scaleBy(x: CGFloat(n) / 100, y: CGFloat(n) / 100)
        let outline = NSBezierPath(roundedRect: NSRect(x: 8, y: 8, width: 84, height: 84), xRadius: 19, yRadius: 19)
        let top = NSColor(srgbRed: 0.13, green: 0.22, blue: 0.36, alpha: 1)
        let bottom = NSColor(srgbRed: 0.05, green: 0.07, blue: 0.17, alpha: 1)
        NSGradient(starting: top, ending: bottom)!.draw(in: outline, angle: -70)
        for mirrored in [false, true] {
            if mirrored {
                context.translateBy(x: 100, y: 100)
                context.rotate(by: .pi)
            }
            let color = mirrored ? NSColor(srgbRed: 0.58, green: 0.57, blue: 1, alpha: 1)
                                 : NSColor(srgbRed: 0.24, green: 0.9, blue: 0.83, alpha: 1)
            color.setStroke()
            let line = NSBezierPath()
            line.lineWidth = 6.8
            line.lineCapStyle = .round
            line.lineJoinStyle = .round
            line.move(to: NSPoint(x: 35, y: 69))
            line.line(to: NSPoint(x: 35, y: 31))
            line.move(to: NSPoint(x: 23, y: 43))
            line.line(to: NSPoint(x: 35, y: 31))
            line.line(to: NSPoint(x: 47, y: 43))
            line.stroke()
        }
        NSGraphicsContext.restoreGraphicsState()
        let suffix = scale == 2 ? "@2x" : ""
        try image.representation(using: .png, properties: [:])!.write(to: out.appendingPathComponent("icon_\(size)x\(size)\(suffix).png"))
    }
}

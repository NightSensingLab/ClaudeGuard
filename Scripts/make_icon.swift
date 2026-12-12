#!/usr/bin/env swift
import AppKit
import Foundation

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: make_icon.swift <output.iconset>\n", stderr)
    exit(1)
}

let iconsetPath = CommandLine.arguments[1]
let fm = FileManager.default
try? fm.removeItem(atPath: iconsetPath)
try fm.createDirectory(atPath: iconsetPath, withIntermediateDirectories: true)

func renderIcon(size: Int) -> Data {
    let s = CGFloat(size)
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: size,
        pixelsHigh: size,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    guard let ctx = NSGraphicsContext.current?.cgContext else {
        fatalError("No CGContext")
    }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    let inset = s * 0.08
    let rect = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
    let radius = rect.width * 0.23
    let bgPath = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)

    // Deep slate-emerald-cyan gradient background
    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()

    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bgColors = [
        CGColor(red: 0.06, green: 0.14, blue: 0.25, alpha: 1.0),
        CGColor(red: 0.06, green: 0.38, blue: 0.45, alpha: 1.0),
        CGColor(red: 0.08, green: 0.64, blue: 0.48, alpha: 1.0)
    ] as CFArray
    if let grad = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 0.55, 1.0]) {
        ctx.drawLinearGradient(
            grad,
            start: CGPoint(x: rect.minX, y: rect.maxY),
            end: CGPoint(x: rect.maxX, y: rect.minY),
            options: []
        )
    }

    // Subtle top sheen
    let sheenRect = CGRect(x: rect.minX, y: rect.midY, width: rect.width, height: rect.height * 0.55)
    let sheenColors = [
        CGColor(red: 1, green: 1, blue: 1, alpha: 0.20),
        CGColor(red: 1, green: 1, blue: 1, alpha: 0.0)
    ] as CFArray
    if let sheenGrad = CGGradient(colorsSpace: colorSpace, colors: sheenColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            sheenGrad,
            start: CGPoint(x: sheenRect.midX, y: sheenRect.maxY),
            end: CGPoint(x: sheenRect.midX, y: sheenRect.minY),
            options: []
        )
    }
    ctx.restoreGState()

    // Crisp inner border
    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.24))
    ctx.setLineWidth(max(1.0, s * 0.014))
    ctx.strokePath()
    ctx.restoreGState()

    // Shield silhouette in center
    let cx = s * 0.5
    let shieldTop = s * 0.78
    let shieldShoulderY = s * 0.69
    let shieldHalfW = s * 0.255
    let shieldBottom = s * 0.20

    let shieldPath = CGMutablePath()
    shieldPath.move(to: CGPoint(x: cx, y: shieldTop))
    shieldPath.addLine(to: CGPoint(x: cx + shieldHalfW, y: shieldShoulderY))
    shieldPath.addCurve(
        to: CGPoint(x: cx, y: shieldBottom),
        control1: CGPoint(x: cx + shieldHalfW * 1.02, y: s * 0.44),
        control2: CGPoint(x: cx + shieldHalfW * 0.45, y: s * 0.27)
    )
    shieldPath.addCurve(
        to: CGPoint(x: cx - shieldHalfW, y: shieldShoulderY),
        control1: CGPoint(x: cx - shieldHalfW * 0.45, y: s * 0.27),
        control2: CGPoint(x: cx - shieldHalfW * 1.02, y: s * 0.44)
    )
    shieldPath.closeSubpath()

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -s * 0.025), blur: s * 0.06, color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.35))
    ctx.addPath(shieldPath)
    ctx.setFillColor(CGColor(red: 0.97, green: 0.99, blue: 1.0, alpha: 0.96))
    ctx.fillPath()
    ctx.restoreGState()

    // Inner colored shield badge
    ctx.saveGState()
    let scale: CGFloat = 0.78
    ctx.translateBy(x: cx * (1 - scale), y: s * 0.49 * (1 - scale))
    ctx.scaleBy(x: scale, y: scale)
    ctx.addPath(shieldPath)
    ctx.clip()
    let innerColors = [
        CGColor(red: 0.08, green: 0.56, blue: 0.86, alpha: 1.0),
        CGColor(red: 0.09, green: 0.74, blue: 0.48, alpha: 1.0)
    ] as CFArray
    if let innerGrad = CGGradient(colorsSpace: colorSpace, colors: innerColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            innerGrad,
            start: CGPoint(x: cx, y: shieldTop),
            end: CGPoint(x: cx, y: shieldBottom),
            options: []
        )
    }
    ctx.restoreGState()

    // Bold white checkmark inside shield
    ctx.saveGState()
    ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
    ctx.setLineWidth(max(2.0, s * 0.055))
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.beginPath()
    ctx.move(to: CGPoint(x: s * 0.39, y: s * 0.50))
    ctx.addLine(to: CGPoint(x: s * 0.47, y: s * 0.42))
    ctx.addLine(to: CGPoint(x: s * 0.62, y: s * 0.58))
    ctx.strokePath()
    ctx.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

let entries: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024)
]

for (name, px) in entries {
    let data = renderIcon(size: px)
    try data.write(to: URL(fileURLWithPath: iconsetPath).appendingPathComponent(name))
}
print("Generated iconset at \(iconsetPath)")

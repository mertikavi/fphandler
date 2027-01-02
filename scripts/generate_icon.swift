#!/usr/bin/env swift
// SPDX-License-Identifier: LGPL-2.1-or-later
// Generates a native macOS squircle Touch ID iconset for FphandlerUI.app.

import AppKit
import Foundation

guard CommandLine.arguments.count == 2 else {
    fputs("Usage: generate_icon.swift <output.iconset>\n", stderr)
    exit(1)
}

let outDir = URL(fileURLWithPath: CommandLine.arguments[1])
try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

func renderIcon(px: Int) -> Data? {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: px,
        pixelsHigh: px,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    rep.size = NSSize(width: px, height: px)

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

    let s = CGFloat(px)
    let inset = s * 0.098
    let box = NSRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
    let radius = box.width * 0.225

    // Subtle macOS icon drop shadow
    let shadow = NSShadow()
    shadow.shadowColor = NSColor.black.withAlphaComponent(0.32)
    shadow.shadowOffset = NSSize(width: 0, height: -s * 0.018)
    shadow.shadowBlurRadius = s * 0.032

    let squircle = NSBezierPath(roundedRect: box, xRadius: radius, yRadius: radius)

    NSGraphicsContext.saveGraphicsState()
    shadow.set()
    NSColor(calibratedRed: 0.08, green: 0.14, blue: 0.28, alpha: 1.0).setFill()
    squircle.fill()
    NSGraphicsContext.restoreGraphicsState()

    // Gradient fill clipped to squircle
    NSGraphicsContext.saveGraphicsState()
    squircle.addClip()

    let bgGrad = NSGradient(colors: [
        NSColor(calibratedRed: 0.07, green: 0.11, blue: 0.22, alpha: 1.0),
        NSColor(calibratedRed: 0.08, green: 0.27, blue: 0.58, alpha: 1.0),
        NSColor(calibratedRed: 0.05, green: 0.50, blue: 0.96, alpha: 1.0),
    ])!
    bgGrad.draw(in: box, angle: 90)

    // Soft radial highlight behind fingerprint
    let glow = NSGradient(colors: [
        NSColor(calibratedRed: 0.35, green: 0.78, blue: 1.0, alpha: 0.36),
        NSColor(calibratedRed: 0.10, green: 0.45, blue: 0.95, alpha: 0.0),
    ])!
    glow.draw(
        fromCenter: NSPoint(x: box.midX, y: box.midY + box.height * 0.04),
        radius: 0,
        toCenter: NSPoint(x: box.midX, y: box.midY),
        radius: box.width * 0.48,
        options: []
    )

    // Crisp white SF Symbol touchid centered
    let symCfg = NSImage.SymbolConfiguration(pointSize: box.width * 0.52, weight: .light)
    if let base = NSImage(systemSymbolName: "touchid", accessibilityDescription: "Touch ID")?
        .withSymbolConfiguration(symCfg) {
        let tinted = NSImage(size: base.size)
        tinted.lockFocus()
        base.draw(at: .zero, from: NSRect(origin: .zero, size: base.size), operation: .sourceOver, fraction: 1.0)
        NSColor.white.withAlphaComponent(0.96).set()
        NSRect(origin: .zero, size: base.size).fill(using: .sourceAtop)
        tinted.unlockFocus()

        let drawRect = NSRect(
            x: box.midX - base.size.width / 2,
            y: box.midY - base.size.height / 2,
            width: base.size.width,
            height: base.size.height
        )
        tinted.draw(in: drawRect, from: .zero, operation: .sourceOver, fraction: 1.0)
    }

    // Crisp inner glass rim
    NSColor.white.withAlphaComponent(0.22).setStroke()
    squircle.lineWidth = max(1.0, s * 0.008)
    squircle.stroke()

    NSGraphicsContext.restoreGraphicsState()
    NSGraphicsContext.restoreGraphicsState()

    return rep.representation(using: .png, properties: [:])
}

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for (name, px) in specs {
    guard let png = renderIcon(px: px) else {
        fputs("Failed to render \(name)\n", stderr)
        exit(1)
    }
    try png.write(to: outDir.appendingPathComponent(name))
}

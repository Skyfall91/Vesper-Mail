import AppKit
import Foundation
import ImageIO

guard CommandLine.arguments.count == 3 else {
    fatalError("Usage: make-icon.swift <opaque-output.png> <rounded-output.png>")
}

func render(rounded: Bool) -> CGImage {
    let side = 1024
    let alphaInfo = rounded ? CGImageAlphaInfo.premultipliedLast : CGImageAlphaInfo.noneSkipLast
    let context = CGContext(
        data: nil,
        width: side,
        height: side,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: alphaInfo.rawValue
    )!
    context.clear(CGRect(x: 0, y: 0, width: side, height: side))
    let paper = NSColor(red: 0.933, green: 0.949, blue: 0.957, alpha: 1).cgColor
    if rounded {
        context.addPath(CGPath(roundedRect: CGRect(x: 0, y: 0, width: side, height: side), cornerWidth: 200, cornerHeight: 200, transform: nil))
        context.setFillColor(paper)
        context.fillPath()
    } else {
        context.setFillColor(paper)
        context.fill(CGRect(x: 0, y: 0, width: side, height: side))
    }

    let ink = NSColor(red: 0.110, green: 0.165, blue: 0.200, alpha: 1).cgColor
    let blue = NSColor(red: 0.094, green: 0.357, blue: 0.471, alpha: 1).cgColor
    let slate = NSColor(red: 0.349, green: 0.443, blue: 0.494, alpha: 1).cgColor

    let body = CGPath(roundedRect: CGRect(x: 176, y: 148, width: 672, height: 626), cornerWidth: 74, cornerHeight: 74, transform: nil)
    context.addPath(body)
    context.setFillColor(NSColor(red: 0.978, green: 0.985, blue: 0.989, alpha: 1).cgColor)
    context.fillPath()
    context.addPath(body)
    context.setStrokeColor(ink)
    context.setLineWidth(28)
    context.strokePath()

    context.setLineCap(.round)
    context.setLineJoin(.round)
    context.setStrokeColor(ink)
    context.setLineWidth(34)
    context.move(to: CGPoint(x: 145, y: 786))
    context.addLine(to: CGPoint(x: 877, y: 956))
    context.strokePath()

    let bars: [(CGFloat, CGFloat, CGFloat, CGColor)] = [
        (334, 250, 210, blue),
        (474, 250, 328, ink),
        (614, 250, 170, slate)
    ]
    for (x, y, height, color) in bars {
        let bar = CGPath(roundedRect: CGRect(x: x, y: y, width: 76, height: height), cornerWidth: 22, cornerHeight: 22, transform: nil)
        context.addPath(bar)
        context.setFillColor(color)
        context.fillPath()
    }
    return context.makeImage()!
}

func writePNG(_ image: CGImage, to path: String) throws {
    let destinationURL = URL(fileURLWithPath: path) as CFURL
    guard let destination = CGImageDestinationCreateWithURL(destinationURL, "public.png" as CFString, 1, nil) else {
        throw CocoaError(.fileWriteUnknown)
    }
    CGImageDestinationAddImage(destination, image, nil)
    guard CGImageDestinationFinalize(destination) else { throw CocoaError(.fileWriteUnknown) }
}

try writePNG(render(rounded: false), to: CommandLine.arguments[1])
try writePNG(render(rounded: true), to: CommandLine.arguments[2])

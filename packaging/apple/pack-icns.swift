import Foundation

guard CommandLine.arguments.count == 3 else {
    fatalError("Usage: pack-icns.swift <iconset-directory> <output.icns>")
}

let iconset = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let output = URL(fileURLWithPath: CommandLine.arguments[2])
let images: [(String, String)] = [
    ("icp4", "icon_16x16.png"),
    ("icp5", "icon_32x32.png"),
    ("icp6", "icon_32x32@2x.png"),
    ("ic07", "icon_128x128.png"),
    ("ic08", "icon_256x256.png"),
    ("ic09", "icon_512x512.png"),
    ("ic10", "icon_512x512@2x.png")
]

func be32(_ value: UInt32) -> [UInt8] {
    [UInt8((value >> 24) & 0xff), UInt8((value >> 16) & 0xff), UInt8((value >> 8) & 0xff), UInt8(value & 0xff)]
}

var chunks = Data()
for (type, name) in images {
    let payload = try Data(contentsOf: iconset.appendingPathComponent(name))
    chunks.append(contentsOf: type.utf8)
    chunks.append(contentsOf: be32(UInt32(payload.count + 8)))
    chunks.append(payload)
}
var icns = Data("icns".utf8)
icns.append(contentsOf: be32(UInt32(chunks.count + 8)))
icns.append(chunks)
try icns.write(to: output)

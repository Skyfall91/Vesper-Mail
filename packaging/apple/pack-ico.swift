import Foundation

guard CommandLine.arguments.count == 3 else {
    fatalError("Usage: pack-ico.swift <png-directory> <output.ico>")
}

let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let output = URL(fileURLWithPath: CommandLine.arguments[2])
let sizes = [16, 32, 48, 64, 128, 256]

func le16(_ value: UInt16) -> [UInt8] {
    [UInt8(value & 0xff), UInt8((value >> 8) & 0xff)]
}
func le32(_ value: UInt32) -> [UInt8] {
    [UInt8(value & 0xff), UInt8((value >> 8) & 0xff), UInt8((value >> 16) & 0xff), UInt8((value >> 24) & 0xff)]
}

let payloads = try sizes.map { size in
    try Data(contentsOf: directory.appendingPathComponent("icon_\(size).png"))
}
var icon = Data([0, 0, 1, 0])
icon.append(contentsOf: le16(UInt16(sizes.count)))
let firstOffset = 6 + sizes.count * 16
var offset = firstOffset
for (size, payload) in zip(sizes, payloads) {
    icon.append(UInt8(size == 256 ? 0 : size))
    icon.append(UInt8(size == 256 ? 0 : size))
    icon.append(contentsOf: [0, 0])
    icon.append(contentsOf: le16(1))
    icon.append(contentsOf: le16(32))
    icon.append(contentsOf: le32(UInt32(payload.count)))
    icon.append(contentsOf: le32(UInt32(offset)))
    offset += payload.count
}
for payload in payloads { icon.append(payload) }
try icon.write(to: output)

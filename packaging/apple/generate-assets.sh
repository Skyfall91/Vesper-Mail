#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
APPLE="$ROOT/packaging/apple"
mkdir -p "$ROOT/work/swift-module-cache/arm64"
swiftc -module-cache-path "$ROOT/work/swift-module-cache/arm64" \
  "$APPLE/make-icon.swift" -o "$ROOT/work/make-vesper-icon"
"$ROOT/work/make-vesper-icon" "$APPLE/AppIcon.png" "$APPLE/AppIcon-mac.png"

ICONSET="$ROOT/work/AppIcon.iconset"
rm -rf "$ICONSET"
mkdir -p "$ICONSET"
make_size() { sips -z "$1" "$1" "$APPLE/AppIcon-mac.png" --out "$ICONSET/$2" >/dev/null; }
make_size 16 icon_16x16.png
make_size 32 icon_16x16@2x.png
make_size 32 icon_32x32.png
make_size 64 icon_32x32@2x.png
make_size 128 icon_128x128.png
make_size 256 icon_128x128@2x.png
make_size 256 icon_256x256.png
make_size 512 icon_256x256@2x.png
make_size 512 icon_512x512.png
cp "$APPLE/AppIcon.png" "$ICONSET/icon_512x512@2x.png"
swiftc -module-cache-path "$ROOT/work/swift-module-cache/arm64" \
  "$APPLE/pack-icns.swift" -o "$ROOT/work/pack-vesper-icns"
"$ROOT/work/pack-vesper-icns" "$ICONSET" "$APPLE/AppIcon.icns"

WIN_ICON_DIR="$ROOT/work/windows-icon"
mkdir -p "$WIN_ICON_DIR"
for size in 16 32 48 64 128 256; do
  sips -z "$size" "$size" "$APPLE/AppIcon.png" --out "$WIN_ICON_DIR/icon_$size.png" >/dev/null
done
swiftc -module-cache-path "$ROOT/work/swift-module-cache/arm64" \
  "$APPLE/pack-ico.swift" -o "$ROOT/work/pack-vesper-ico"
"$ROOT/work/pack-vesper-ico" "$WIN_ICON_DIR" "$ROOT/packaging/windows/VesperMail.ico"

IOS_ICONSET="$APPLE/Assets.xcassets/AppIcon.appiconset"
cp "$APPLE/AppIcon.png" "$IOS_ICONSET/AppIcon.png"
for spec in 'mdpi 48' 'hdpi 72' 'xhdpi 96' 'xxhdpi 144' 'xxxhdpi 192'; do
  set -- $spec
  folder="$ROOT/packaging/android/app/src/main/res/mipmap-$1"
  mkdir -p "$folder"
  sips -z "$2" "$2" "$APPLE/AppIcon.png" --out "$folder/ic_launcher.png" >/dev/null
done
mkdir -p "$ROOT/packaging/linux"
sips -z 256 256 "$APPLE/AppIcon.png" --out "$ROOT/packaging/linux/vesper-mail.png" >/dev/null
printf 'Generated Apple, Android, and Linux app icons.\n'

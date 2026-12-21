#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT="$ROOT/dist/ios"
CARGO_HOME="$ROOT/work/cargo-home"
RUSTUP_HOME="$ROOT/work/rustup-home"
if [ -x "$CARGO_HOME/bin/cargo" ]; then
  export CARGO_HOME RUSTUP_HOME
  export PATH="$CARGO_HOME/bin:$PATH"
fi
rustup target add aarch64-apple-ios
"$ROOT/packaging/apple/generate-assets.sh"
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
mkdir -p "$OUT/Vesper Mail.app" "$ROOT/work/swift-module-cache/ios"
rm -f "$OUT/Vesper Mail.app/Vesper Mail"
cargo build --release --lib -p vesper-mail --target aarch64-apple-ios
xcrun --sdk iphoneos swiftc -parse-as-library \
  -target arm64-apple-ios17.0 -sdk "$SDK" \
  -module-cache-path "$ROOT/work/swift-module-cache/ios" \
  -I "$ROOT/packaging/shared" \
  "$ROOT/packaging/apple/NativeFFI.swift" "$ROOT/packaging/ios/Main.swift" \
  "$ROOT/target/aarch64-apple-ios/release/libvesper_mail.a" \
  -framework Foundation -framework UIKit -framework SwiftUI -framework WebKit \
  -o "$OUT/Vesper Mail.app/VesperMail"
cp "$ROOT/packaging/ios/Info.plist" "$OUT/Vesper Mail.app/Info.plist"
mkdir -p "$ROOT/work/ios-assets"
xcrun --sdk iphoneos actool --platform iphoneos --minimum-deployment-target 17.0 \
  --app-icon AppIcon --compile "$OUT/Vesper Mail.app" \
  --output-partial-info-plist "$ROOT/work/ios-icon-info.plist" \
  "$ROOT/packaging/apple/Assets.xcassets"
mkdir -p "$OUT/Vesper Mail.app/en.lproj" "$OUT/Vesper Mail.app/de.lproj"
cp "$ROOT/packaging/apple/en.lproj/Localizable.strings" "$OUT/Vesper Mail.app/en.lproj/"
cp "$ROOT/packaging/apple/de.lproj/Localizable.strings" "$OUT/Vesper Mail.app/de.lproj/"
mkdir -p "$OUT/Payload"
rm -rf "$OUT/Payload/Vesper Mail.app"
cp -R "$OUT/Vesper Mail.app" "$OUT/Payload/"
(cd "$OUT" && /usr/bin/zip -qr Vesper-Mail-iOS-unsigned.ipa Payload)
printf 'Built unsigned iOS app: %s\n' "$OUT/Vesper Mail.app"
printf 'Built unsigned package: %s\n' "$OUT/Vesper-Mail-iOS-unsigned.ipa"

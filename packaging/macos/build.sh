#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT="$ROOT/dist/macos"
CARGO_HOME="$ROOT/work/cargo-home"
RUSTUP_HOME="$ROOT/work/rustup-home"
if [ -x "$CARGO_HOME/bin/cargo" ]; then
  export CARGO_HOME RUSTUP_HOME
  export PATH="$CARGO_HOME/bin:$PATH"
fi
rustup target add aarch64-apple-darwin x86_64-apple-darwin
"$ROOT/packaging/apple/generate-assets.sh"

mkdir -p "$OUT/Vesper Mail.app/Contents/MacOS" "$OUT/Vesper Mail.app/Contents/Resources" \
  "$ROOT/work/swift-module-cache/arm64" "$ROOT/work/swift-module-cache/x86_64"
cargo build --release --lib -p vesper-mail --target aarch64-apple-darwin
cargo build --release --lib -p vesper-mail --target x86_64-apple-darwin
swiftc -parse-as-library -target arm64-apple-macosx13.0 \
  -module-cache-path "$ROOT/work/swift-module-cache/arm64" \
  -I "$ROOT/packaging/shared" \
  "$ROOT/packaging/apple/NativeFFI.swift" "$ROOT/packaging/macos/Main.swift" \
  "$ROOT/target/aarch64-apple-darwin/release/libvesper_mail.a" \
  -framework AppKit -framework SwiftUI -framework WebKit \
  -o "$ROOT/work/Vesper-Mail-arm64"
swiftc -parse-as-library -target x86_64-apple-macosx13.0 \
  -module-cache-path "$ROOT/work/swift-module-cache/x86_64" \
  -I "$ROOT/packaging/shared" \
  "$ROOT/packaging/apple/NativeFFI.swift" "$ROOT/packaging/macos/Main.swift" \
  "$ROOT/target/x86_64-apple-darwin/release/libvesper_mail.a" \
  -framework AppKit -framework SwiftUI -framework WebKit \
  -o "$ROOT/work/Vesper-Mail-x86_64"
lipo -create "$ROOT/work/Vesper-Mail-arm64" "$ROOT/work/Vesper-Mail-x86_64" \
  -output "$OUT/Vesper Mail.app/Contents/MacOS/VesperMail"
rm -f "$OUT/Vesper Mail.app/Contents/MacOS/Vesper Mail"
cp "$ROOT/packaging/macos/Info.plist" "$OUT/Vesper Mail.app/Contents/Info.plist"
cp "$ROOT/packaging/apple/AppIcon.icns" "$OUT/Vesper Mail.app/Contents/Resources/AppIcon.icns"
mkdir -p "$OUT/Vesper Mail.app/Contents/Resources/en.lproj" "$OUT/Vesper Mail.app/Contents/Resources/de.lproj"
cp "$ROOT/packaging/apple/en.lproj/Localizable.strings" "$OUT/Vesper Mail.app/Contents/Resources/en.lproj/"
cp "$ROOT/packaging/apple/de.lproj/Localizable.strings" "$OUT/Vesper Mail.app/Contents/Resources/de.lproj/"
codesign --force --deep --sign - "$OUT/Vesper Mail.app"
printf 'Built %s\n' "$OUT/Vesper Mail.app"

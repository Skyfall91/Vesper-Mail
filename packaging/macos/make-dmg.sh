#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
APP="$ROOT/dist/macos/Vesper Mail.app"
STAGING="$ROOT/work/dmg-staging"
OUT="$ROOT/dist/macos/Vesper-Mail-macOS.dmg"
test -d "$APP" || "$ROOT/packaging/macos/build.sh"
rm -rf "$STAGING" "$OUT"
mkdir -p "$STAGING"
cp -R "$APP" "$STAGING/"
ln -s /Applications "$STAGING/Applications"
hdiutil create -volname "Vesper Mail" -srcfolder "$STAGING" -ov -format UDZO "$OUT"
printf 'Built %s\n' "$OUT"

#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
"$ROOT/packaging/macos/build.sh"
OUT="$ROOT/dist/macos"
/usr/bin/ditto -c -k --sequesterRsrc --keepParent \
  "$OUT/Vesper Mail.app" "$OUT/Vesper-Mail-macOS-universal.zip"
pkgbuild --component "$OUT/Vesper Mail.app" --install-location /Applications \
  --identifier net.vespermail.desktop --version 0.1.2 \
  "$OUT/Vesper-Mail-macOS-universal.pkg"
printf 'Built %s and %s\n' "$OUT/Vesper-Mail-macOS-universal.zip" "$OUT/Vesper-Mail-macOS-universal.pkg"

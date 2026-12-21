#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
"$ROOT/packaging/linux/build.sh"
OUT="$ROOT/dist/linux"
STAGE="$ROOT/work/linux-package"
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) printf 'Unsupported Debian architecture: %s\n' "$(uname -m)" >&2; exit 2 ;;
esac
rm -rf "$STAGE"
mkdir -p "$STAGE/root/usr/bin" "$STAGE/root/usr/share/applications" "$STAGE/root/usr/share/icons/hicolor/256x256/apps" "$STAGE/control"
cp "$OUT/vesper-mail" "$STAGE/root/usr/bin/vesper-mail"
cp "$ROOT/packaging/linux/vesper-mail.desktop" "$STAGE/root/usr/share/applications/vesper-mail.desktop"
cp "$ROOT/packaging/linux/vesper-mail.png" "$STAGE/root/usr/share/icons/hicolor/256x256/apps/vesper-mail.png"
cat > "$STAGE/control/control" <<EOF
Package: vesper-mail
Version: 0.1.0
Section: mail
Priority: optional
Architecture: $ARCH
Depends: libgtk-4-1, libwebkit2gtk-4.1-0
Maintainer: Vesper Mail contributors
Description: Private local mail workspace
 A first-party Rust mail service with a native Linux desktop shell.
EOF
printf '2.0\n' > "$STAGE/control/debian-binary"
tar -czf "$STAGE/control.tar.gz" -C "$STAGE/control" control
tar -czf "$STAGE/data.tar.gz" -C "$STAGE/root" .
mkdir -p "$OUT/deb-root"
rm -f "$OUT/Vesper-Mail-Linux-$ARCH.deb" "$OUT/Vesper-Mail-Linux-$ARCH.tar.gz"
ar cr "$OUT/Vesper-Mail-Linux-$ARCH.deb" "$STAGE/control/debian-binary" "$STAGE/control.tar.gz" "$STAGE/data.tar.gz"
tar -czf "$OUT/Vesper-Mail-Linux-$ARCH.tar.gz" -C "$STAGE/root" .
printf 'Built %s and %s\n' "$OUT/Vesper-Mail-Linux-$ARCH.deb" "$OUT/Vesper-Mail-Linux-$ARCH.tar.gz"

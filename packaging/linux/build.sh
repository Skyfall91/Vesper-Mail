#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT="$ROOT/dist/linux"
CARGO_HOME="$ROOT/work/cargo-home"
RUSTUP_HOME="$ROOT/work/rustup-home"
if [ -x "$CARGO_HOME/bin/cargo" ]; then
  export CARGO_HOME RUSTUP_HOME
  export PATH="$CARGO_HOME/bin:$PATH"
fi
mkdir -p "$OUT"
cargo build --release --lib -p vesper-mail
cc -std=c17 -O2 -Wall -Wextra -Werror \
  $(pkg-config --cflags gtk4 webkit2gtk-4.1) \
  "$ROOT/packaging/linux/main.c" "$ROOT/target/release/libvesper_mail.a" \
  $(pkg-config --libs gtk4 webkit2gtk-4.1) -ldl -lpthread -lm -lrt \
  -o "$OUT/vesper-mail"
printf 'Built %s\n' "$OUT/vesper-mail"

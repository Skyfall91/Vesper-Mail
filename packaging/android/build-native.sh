#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CARGO_HOME="$ROOT/work/cargo-home"
RUSTUP_HOME="$ROOT/work/rustup-home"
if [ -x "$CARGO_HOME/bin/cargo" ]; then
  export CARGO_HOME RUSTUP_HOME
  export PATH="$CARGO_HOME/bin:$PATH"
fi
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to the installed Android NDK}"
HOST_TAG=$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)
TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$HOST_TAG/bin"
OUT="$ROOT/packaging/android/app/src/main/jniLibs"

build_abi() {
  ABI=$1
  TARGET=$2
  LINKER=$3
  mkdir -p "$OUT/$ABI"
  rustup target add "$TARGET"
  CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/$LINKER" \
  CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$TOOLCHAIN/$LINKER" \
  CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$TOOLCHAIN/$LINKER" \
  cargo build --release --lib --target "$TARGET"
  cp "$ROOT/target/$TARGET/release/libvesper_mail.a" "$OUT/$ABI/libvesper_mail.a"
}

build_abi arm64-v8a aarch64-linux-android aarch64-linux-android24-clang
build_abi armeabi-v7a armv7-linux-androideabi armv7a-linux-androideabi24-clang
build_abi x86_64 x86_64-linux-android x86_64-linux-android24-clang

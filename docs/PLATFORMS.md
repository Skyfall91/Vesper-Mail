# Vesper Mail platform apps

## App design

The mail service and cryptographic code remain in the first-party Rust library. Each platform app starts that library inside the app process, stores data under the platform's private application-data directory, and stops its local listeners when the app exits or backgrounds. Both listeners bind to `127.0.0.1` only.

The outer app window and first-mailbox setup screen use the platform's native UI toolkit: SwiftUI on Apple platforms, Win32 on Windows, GTK 4 on Linux, and Android Views on Android. The mailbox surface is the existing first-party web UI in the operating system's WebKit/WebView engine, so the primary mail screen remains a shared web surface rather than a fully native control tree. Apple, Windows, Android, and Linux setup screens include English and German copy. This keeps startup, lifecycle, setup, storage, and window behavior native while reusing the existing localized mail surface. No mail server or Rust crate was added; Linux requires system GTK/WebKit libraries and Windows uses the WebView2 SDK/runtime.

The local browser adapter uses plain HTTP on loopback. It is not safe to expose this listener to a network, proxy, tunnel, or public host. The product goal is interoperability with existing mail services, but the current local preview does not implement external delivery or a bridge to those services.

## Build and installation status

| Platform | Native app source | Build/package status here | Install requirements |
| --- | --- | --- | --- |
| macOS Intel + Apple Silicon | SwiftUI + embedded Rust | Universal `.app`, `.zip`, and `.pkg` built; app ad-hoc signature verified; installer package unsigned | Gatekeeper may require a local approval; public distribution needs Developer ID signing and notarization |
| iOS device | SwiftUI + embedded Rust | Device `.app` and unsigned `.ipa` built for arm64 | Install/TestFlight/App Store needs an Apple team, provisioning profile, and signature |
| Windows 10/11 x64 | Win32 + WebView2 + Rust DLL | Source, native build script, PowerShell installer/uninstaller | Windows, Visual Studio C++ tools, Rust MSVC target, WebView2 SDK and Runtime |
| Linux desktop x64/arm64 | GTK 4 + WebKitGTK + embedded Rust | Source, `.deb` and `.tar.gz` build scripts | Linux host with Rust, GTK 4, WebKitGTK 4.1, `pkg-config`, `cc`, `tar`, and `ar` |
| Android arm64/armv7/x86_64 | Android Activity + Views/WebView + JNI + Rust | Gradle project and multi-ABI Rust build script | Android Studio/Gradle, Android SDK, CMake, NDK, and Rust target downloads |

The intended audience is the general public, with interoperability with existing mail services as the first exchange goal. The current artifacts are still local-only prototypes and do not meet that product goal.

Only macOS and iOS targets were built on this Mac. The iOS package is deliberately unsigned and the simulator service is unavailable, so device install and simulator smoke tests were not performed. No macOS disk image was produced: `hdiutil` requires a macOS disk-image helper that this sandbox blocks. The build produces a universal `.app`, `.zip`, and unsigned direct-install `.pkg`; the package needs a local Gatekeeper decision. `make-dmg.sh` is provided for a macOS environment that can run DiskImages.framework helpers.

Three cyber-technical Finder window concepts—Nightwire, Relay, and Phase—are in [the installer mockups](../design/macos-dmg-mockups.svg). The release page groups each available package under one version; these concepts are still design proposals, not a finished DMG background.

The Windows, Linux, and Android build scripts cannot produce verified packages until run with their platform SDKs. Their native projects are source/build inputs, not finished release binaries. No Windows, Linux, or Android binary is included here.

## Build commands

### macOS

```sh
packaging/macos/package.sh
```

The app, universal archive, and unsigned installer package are written to `dist/macos/`. The optional disk image command is `packaging/macos/make-dmg.sh`.

### iOS

```sh
packaging/ios/build.sh
```

This writes `dist/ios/Vesper Mail.app` and `dist/ios/Vesper-Mail-iOS-unsigned.ipa`. An unsigned IPA is only a build artifact and cannot be installed on a device.

### Windows

Open a Visual Studio Developer PowerShell, install Rust for the MSVC target and the Microsoft WebView2 SDK, set `WEBVIEW2_SDK_DIR`, then run:

```powershell
packaging/windows/build.ps1
```

The generated archive includes `install.cmd`; run it from the extracted folder to install into the current user's Programs directory. `uninstall.ps1` keeps mailbox data.

### Linux

Install GTK 4, WebKitGTK 4.1 development files, Rust, `pkg-config`, and a C compiler, then run:

```sh
packaging/linux/package.sh
```

The package script builds a `.deb` and portable `.tar.gz` for the current x64 or arm64 host.

### Android

Install Android Studio, Android SDK Platform 36, CMake, and NDK; set `ANDROID_NDK_HOME`; then open `packaging/android/` in Android Studio and build `app` / `assembleDebug`. The Gradle pre-build task compiles the Rust service for arm64-v8a, armeabi-v7a, and x86_64.

## Data locations

- macOS: `~/Library/Application Support/Vesper Mail`
- iOS: app-private `Application Support/Vesper Mail`
- Windows: `%LOCALAPPDATA%\Vesper Mail`
- Linux: `$XDG_DATA_HOME/vesper-mail` (normally `~/.local/share/vesper-mail`)
- Android: app-private `files/vesper-mail`

Uninstallers do not delete mailbox stores. Remove the app's data folder separately only when you intend to erase the local account and messages.

## Release status

These are local-preview apps. A native window does not change the service's network boundary: PULSE's custom secure session is experimental, the browser adapter is plain loopback HTTP, and handwritten cryptography has no independent expert audit. Do not configure port forwarding or use this preview for public mail.

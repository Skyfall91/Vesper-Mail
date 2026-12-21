# Native platform apps and packages

## Goal

Package Vesper Mail as native launchable apps for macOS, Windows, Linux, iOS, and Android. Reuse the Rust service and existing responsive mail UI. Platform wrappers use native OS APIs and system web engines; Windows uses WebView2 and Linux requires GTK 4/WebKitGTK. No mail-server product or Rust crate is added. Each app stores service data in its platform-private application data directory and keeps both listeners on loopback.

## Delivery order

1. Expose the service as an embeddable Rust library with an explicit data-directory API and bounded start/stop handle.
2. Build a native SwiftUI macOS app that embeds the Rust service and hosts the local UI in WKWebView. Produce a universal `.app` and `.dmg` with an ad-hoc signature; document that notarization requires a Developer ID.
3. Build a SwiftUI iOS host that starts the embedded Rust service, hosts WKWebView, and can be compiled as an unsigned device `.app`/`.ipa`. Document that device installation requires an Apple provisioning profile and signing identity.
4. Add a Win32 launcher and PowerShell installer/uninstaller source. Build the Windows executable and installer only on Windows with its native toolchain; do not claim a finished Windows binary from a Mac cross-check.
5. Add a Linux-native launcher/project plus `.deb` and portable archive build scripts that use the local Rust toolchain and system browser.
6. Add an Android native Activity that embeds the Rust service through JNI and presents the local UI in Android WebView. Add Gradle project and APK build instructions; build only when Android SDK/NDK are available.
7. Add platform-specific setup, lifecycle, data paths, localization, and security notes. Run every available build and package check; record unavailable SDKs/signing inputs precisely.

## Progress

- [x] Rust embedding API with a stoppable loopback service and local mailbox setup entry point.
- [x] Universal macOS SwiftUI app, ZIP archive, and unsigned installer package; app ad-hoc signature verified. DMG creation is blocked by the sandbox's DiskImages helper restriction.
- [x] iOS SwiftUI device app and unsigned IPA compiled for arm64; no provisioning profile or available simulator runtime was present for install/smoke testing.
- [x] Windows Win32/WebView2 source and user-scoped PowerShell install/uninstall scripts.
- [x] Linux GTK/WebKitGTK source plus `.deb` and `.tar.gz` build scripts.
- [x] Android Activity/WebView, JNI bridge, Gradle project, and multi-ABI Rust build script.
- [ ] Windows, Linux, and Android packages still need their native SDK builds and smoke tests. iOS still needs signing. The shipped mailbox surface remains a shared web UI inside native app shells.

## App boundary

The system WebView is the native shell for the existing localized mail surface. SwiftUI, Win32, Linux desktop entry points, and Android Activity provide native startup, lifecycle, storage location, and window/app integration. All service and cryptographic behavior stays in the first-party Rust code. The local browser adapter remains HTTP and loopback-only.

## Release limits

- macOS packages made without a Developer ID are locally runnable after the user's Gatekeeper decision but are not notarized for public distribution.
- iOS device packages need a signing certificate and provisioning profile. An unsigned build is a compile artifact, not an installable App Store or device release.
- Windows, Linux, and Android packages must be built and smoke-tested with their native toolchains before release claims.
- Public hosting, account federation, and remote browser access are outside the installer packaging task and remain unimplemented.

# Architecture

## Product names

- **Vesper Mail** is the complete mail service and browser application.
- **PULSE** (Private User Link and Secure Exchange) is the native framed client/server protocol.
- **Vesper Veil** is the signed, encrypted message envelope.
- **Vesper Vault** is the encrypted local container for a user's private keys.

## Process layout

One Rust executable runs two loopback listeners:

1. PULSE TCP, default 127.0.0.1:17443.
2. Browser HTTP adapter, default http://127.0.0.1:8080.

The browser adapter is needed because ordinary browsers cannot open raw TCP sockets. It is a small implementation in src/web.rs, not a framework. It serves the static app and translates same-origin browser requests into the same Rust handler functions used by PULSE. PULSE TCP requires the experimental pinned ML-KEM/ML-DSA session layer; the browser adapter does not use it and remains plain HTTP on loopback. Both listeners bind to IPv4 loopback directly.

The static interface is in web/index.html, web/app.css, web/app.js, and web/crypto-worker.js. English and German copy are selected from a small first-party dictionary and saved as a browser preference. The worker loads web/vesper.wasm, which is built from the same Rust sources used by the native binary. It keeps key generation, signing, verification, vault encryption, and message decryption off the UI thread.

## Message path

1. The user writes a private subject and message and may attach files in the browser.
2. The browser loads the recipient's confirmed public contact bundle from IndexedDB.
3. The worker uses Rust/WebAssembly to build a Vesper Veil envelope. It gets fresh randomness from the browser CSPRNG.
4. The HTTP adapter authenticates the session and calls the shared PULSE send handler.
5. The handler requires the fixed outer subject, decodes the envelope, verifies its signature, checks the signed sender against the authenticated account, checks the local recipient, and stores the message.
6. MailStore encrypts the stored outer message with a local AES-256-GCM key.
7. At read time, the browser fetches the stored bytes. The worker verifies the sender fingerprint against the imported contact before it decrypts locally.

The service never receives an unsealed message body through the send handler. It does receive routing addresses, message length, local timing, and the signed Veil envelope.

## Source map

| Path | Responsibility |
| --- | --- |
| src/main.rs | CLI dispatch and listener startup |
| src/auth.rs | Account lookup and password verification |
| src/config.rs, src/setup.rs | Local account setup and configuration |
| src/pulse.rs, src/protocol.rs | PULSE listener, commands, and frame codec |
| src/pulse_session.rs | Pinned server handshake, directional session keys, and authenticated PULSE records |
| src/web.rs | First-party browser HTTP parser, sessions, API, and static assets |
| src/storage.rs | Mailbox folders, flags, local authenticated encryption |
| src/veil.rs | Vesper Veil envelope, signatures, recipient wrapping, MIME helper |
| src/vault.rs | Native key vault and public contact format |
| src/crypto.rs, src/crypto/aes_gcm.rs | Hashes, KDFs, random-source wrapper, AES-GCM |
| src/pqc/mlkem.rs, src/pqc/mldsa.rs | ML-KEM and ML-DSA implementations |
| src/platform.rs | OS CSPRNG, console echo, and filesystem permission boundary |
| web/crypto-wasm/src/lib.rs | Small C ABI over the shared Rust cryptography |

The workspace has no Rust crate dependencies. Browser APIs, the browser WebAssembly runtime, the Rust standard library, and operating-system primitives are the only runtime foundations.

## Cross-platform model

The Rust service is intended to compile and run on macOS, Linux, and Windows. Native shells are under `packaging/`: SwiftUI on Apple platforms, Win32/WebView2 on Windows, GTK/WebKitGTK on Linux, and Android Views/WebView with a JNI bridge. The shells embed the first-party Rust service and show the existing responsive mail UI in the system WebView. macOS and iOS builds were produced here; Windows, Linux, and Android still require builds and smoke tests on their platform SDKs before release support can be claimed.

# Vesper Mail

[Versioned preview downloads](https://github.com/Skyfall91/Vesper-Mail/releases) · [Cyber DMG design mockups](design/macos-dmg-mockups.svg)

Vesper Mail is a from-scratch mail service written in Rust, with a small responsive browser app and an original framed protocol named **PULSE** (Private User Link and Secure Exchange). Its encrypted message container is **Vesper Veil**; the local private-key store is the **Vesper Vault**.

The workspace has no Rust crate dependencies. SMTP and IMAP are not used. Message framing, account authentication, mailbox storage, the HTTP browser adapter, the interface, key vault, hashes, symmetric cryptography, and post-quantum operations are implemented in this project. The browser relies on its built-in WebAssembly runtime, IndexedDB, and operating-system-backed `crypto.getRandomValues` for randomness.

Deutsche Schritt-für-Schritt-Anleitung: [docs/ERSTE_SCHRITTE.md](docs/ERSTE_SCHRITTE.md).

## Current capability

- Cross-platform browser interface served by the Rust process on loopback, with English and German UI copy and locale-aware dates.
- Account setup and local mailbox authentication.
- Inbox and Sent folders, message reading, deletion, and local delivery.
- End-to-end sealed subjects, message text, and up to 10 attachments (3 MiB total per message).
- Local ML-KEM-1024 and ML-DSA-87 key generation, encrypted vault storage, and contact-bundle exchange.
- Every send operation seals and signs the message body on the client. PULSE rejects unsealed messages and verifies the sender signature before storing them. There is no plaintext send option.
- Encrypted-at-rest mailbox files, in addition to the end-to-end envelope.
- Password-encrypted service backups with restore into a new data directory.
- Standalone CLI tools for key/contact management, backups, and offline Veil sealing and inspection.
- No external assets, frontend frameworks, server products, or Rust packages.

The current service only delivers between accounts on the same local instance. It binds to `127.0.0.1`; there is no public-network mode. PULSE login and the browser HTTP adapter are not protected by transport encryption, so they must remain loopback-only. SMTP/IMAP compatibility, external delivery between servers, TLS, multi-device key management, search, scheduled backups, abuse controls, and administration are not implemented.

## First steps in the app

1. On first launch, choose a mailbox name in the setup screen. Later, choose **Create mailbox** on the sign-in screen if you need another one. The app shows the full address, such as `name@vesper.test`.
2. Choose a password with at least 12 characters. Numbers are allowed, and a longer phrase is harder to guess. The same password opens the mailbox and protects its encryption keys.
3. Vesper Mail opens the new mailbox automatically. Existing addresses are prefilled when you return to the sign-in screen.
4. Passwords cannot be reset. If you forget one, create another mailbox with a different name; the old mailbox remains locked.
5. Open **People** and choose **Share my contact**. Send the downloaded contact file to the person. Ask them to send you their file.
6. In **People**, choose **Add someone** and select their file. Compare the safety code by phone or in person, then confirm it in Vesper Mail.
7. Choose **Compose**, select the contact, write the subject and message, and choose **Send**. The message is encrypted automatically.

This local preview only delivers to Vesper Mail accounts on the same device. Public email services are not connected yet.

## Run locally

Install Rust 1.85 or newer. From this directory:

```sh
cargo run -- setup
cargo run --release
```

Setup asks for a mailbox name and password, then adds `@vesper.test` automatically. No domain or DNS setup is needed; these mailboxes stay on this installation and cannot receive public email. Setup creates the first account and local data under `data/`. Open [http://127.0.0.1:8080](http://127.0.0.1:8080) in a browser. Create more local accounts with:

```sh
cargo run -- add-user
```

Default listeners are `127.0.0.1:8080` for the browser adapter and `127.0.0.1:17443` for PULSE. Optional environment settings are `WEB_PORT`, `PULSE_PORT`, and `MAIL_DATA_DIR`.

PULSE uses an experimental, custom post-quantum secure session with manually pinned server identity. The browser adapter is plain HTTP and bypasses that session layer. Keep both listeners on loopback; do not expose them. See [PULSE session details and limitations](docs/PULSE_SESSION.md).

The native CLI can also list folders, fetch verified envelopes, send a previously sealed message to a confirmed contact, and mark or delete messages through PULSE. Run `cargo run -- help` for command syntax.

On first sign-in, Vesper Mail creates and encrypts your keys automatically with your mailbox password. Keys stay in that browser. To message someone, share your contact file, add theirs, and compare the safety code over another trusted channel. The full fingerprint is available for advanced checks. Keys do not sync between browsers or devices yet.

## Backup and restore

Stop Vesper Mail before making a backup so files do not change during the copy. Create an encrypted archive outside the live data directory:

```sh
cargo run -- backup /safe/location/vesper.vspbak
```

Enter a new passphrase twice. It must contain 16 to 128 bytes. The decrypted archive payload is limited to 512 MiB. The encrypted file adds 66 bytes for its header and tag. Backup and restore use up to about 1 GiB of working memory near that limit. The archive contains the service configuration, account database, PULSE server identity, mailbox storage key, and mailboxes. It does not contain browser key vaults; export and protect those separately.

Restore only to a new directory:

```sh
cargo run -- restore /safe/location/vesper.vspbak /path/to/new-data
MAIL_DATA_DIR=/path/to/new-data cargo run --release
```

Restore never replaces an existing directory. Losing the backup passphrase makes the archive unrecoverable. See [backup format and limits](docs/BACKUP_FORMAT.md).

## Rebuild the browser cryptography

The checked-in `web/vesper.wasm` is the optimized Rust cryptography module used by the app. To rebuild it:

```sh
rustup target add wasm32-unknown-unknown
cargo build --release -p vesper-browser-crypto --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/vesper_browser_crypto.wasm web/vesper.wasm
cargo build --release -p vesper-mail
```

The browser worker passes fresh entropy from the platform CSPRNG into the deterministic Rust key-generation and sealing routines. The worker clears its WebAssembly buffers after each operation.

## Verify the implementation

```sh
cargo test
cargo build --release
cargo build --release -p vesper-browser-crypto --target wasm32-unknown-unknown
```

Tests include selected NIST ACVP ML-KEM-1024 and ML-DSA-87 vectors, AES-GCM and hash vectors, vault and storage checks, Veil signing/decryption, and PULSE frame parsing. Passing vectors are not a formal NIST validation, an independent implementation comparison, or a security audit.

## Documentation

- [Architecture and data flow](docs/ARCHITECTURE.md)
- [PULSE v1 protocol](docs/PULSE_PROTOCOL.md)
- [PULSE secure sessions v1](docs/PULSE_SESSION.md)
- [Vesper Veil binary format](docs/VESPER_VEIL_FORMAT.md)
- [Cryptography and security limits](docs/ENCRYPTION.md)
- [Encrypted backup format](docs/BACKUP_FORMAT.md)
- [Security review and verification](docs/SECURITY_REVIEW.md)
- [Local operation and recovery](docs/OPERATIONS.md)
- [macOS disk image design mockups](design/macos-dmg-mockups.svg)

Vesper Mail is an experimental learning project. Its cryptographic code has not had an independent audit or constant-time review and must not be used for sensitive production communication.

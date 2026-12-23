# Security review

## Scope and status

This review covers the local Vesper Mail source, its browser adapter, PULSE frame handling, and the Rust WebAssembly boundary. The checks were run against a disposable local service on loopback. Strix did not run, so this document is not a Strix report or an external security audit.

The open-source [Strix quickstart](https://github.com/usestrix/strix/blob/main/docs/quickstart.mdx) requires a running Docker service and an LLM provider key. Neither a Docker socket nor Strix credentials were available in this environment. No project source was uploaded to a hosted scanner.

## Changes made

- The HTTP parser rejects duplicate headers, folded headers, and `Transfer-Encoding`; it limits header and body sizes, checks the `Host` and `Origin`, and requires the expected form content type for POST requests.
- The browser form decoder now processes percent escapes byte by byte. A malformed escape followed by multibyte UTF-8 previously caused an HTTP worker panic; the regression is covered by a test and the live query probe now returns normally.
- Authentication failures are limited to five per account per minute. Login tracking is capped at 4,096 accounts. Account passwords are capped at 128 bytes before PBKDF2 runs.
- The HTTP and PULSE listeners each cap active connections at 8. PULSE frames and HTTP request bodies are limited to 8 MiB; encrypted sends are limited to 5 MiB of base64 envelope content. Browser sessions are capped at 4,096.
- Browser responses use a restrictive content security policy, disable browser caching, prevent framing, and set content type and cross-origin protections. The service worker caches only versioned static JavaScript, CSS, and manifest assets; it bypasses HTML navigations, WebAssembly, its own script, and API responses.
- The WebAssembly allocator now uses matching allocation layouts, rejects oversized buffers, limits vault inputs and passphrases, and clears memory before freeing it. The worker clears temporary key, entropy, password, contact-bundle, and plaintext buffers after use. Browser vaults and public contacts are scoped to the signed-in account; legacy vault migration checks the embedded identity. Unscoped legacy contacts are not silently trusted for any account.
- Contact import uses an in-app fingerprint confirmation form instead of a browser prompt. The sender identity and full fingerprint remain visible while the user confirms the key binding.
- Message text, private subject, and up to 10 attachments (3 MiB total) are serialized into a bounded big-endian note and sealed together in Vesper Veil. The HTTP adapter accepts the envelope as hex so URL form encoding cannot expand base64 characters past its request cap; it converts back to standard base64 before using PULSE SEND_LARGE.
- Plaintext delivery remains rejected: PULSE accepts only a signature-verified Vesper Veil envelope whose signed sender matches the authenticated account.
- Service backups use the first-party `VSPBAK01` format. A passphrase-derived key protects the complete configuration, account database, mailbox key, and mailbox tree with AES-256-GCM authentication. Restore validates the archive before writing, rejects unsafe paths, and refuses an existing destination.
- PULSE now requires a custom handshake using a pinned persistent ML-DSA-87 server identity and ephemeral ML-KEM-1024, then encrypts complete PULSE frames with directional AES-256-GCM record keys. The new server identity is stored privately and covered by service backups. The browser adapter does not use this session layer.
- Live testing on macOS found that accepted sockets inherited nonblocking mode and could reject the PULSE handshake before reading it. Both PULSE and HTTP handlers now explicitly switch accepted streams to blocking mode before applying read/write timeouts; the server also records PULSE connection errors for diagnosis.
- A separate implementation review found no Critical or Important backup issues. It identified a misleading total-size description and high memory use near the archive limit. The limit now distinguishes the 512 MiB decrypted payload from the 66-byte container overhead, and output writing avoids a full extra archive copy. Backup and restore can still use around 1 GiB of working memory at the maximum size.

## Verification

- `cargo test --workspace --all-targets`: 77 tests passed, including NIST ACVP reference vectors for ML-KEM-1024 and ML-DSA-87, PULSE handshake/record and identity tests, malformed UTF-8 form decoding, native CLI field encoding, and backup tamper, wrong-passphrase, traversal, symlink, size-limit, and restore cases.
- Live HTTP probes against a disposable loopback instance verified host/origin rejection, security headers, anonymous mailbox denial, duplicate-header and transfer-encoding rejection, malformed percent/UTF-8 query handling, registration, session-cookie flags, valid login, and authenticated mailbox access. The malformed query reproduced a worker panic before the fix and returned normally after it.
- Earlier local PULSE probes verified login throttling, rejection of plaintext sends, authenticated mailbox access, and a pinned handshake; see the protocol and end-to-end checks below.
- Browser UI checks verified English/German labels and date formats, local vault unlock, public-contact fingerprint confirmation, and end-to-end send/open of a message with an attached file. The downloaded attachment matched its source bytes. No browser console errors were observed.
- The Impeccable detector reported 23 findings on the original screen and zero findings on the revised `web/index.html`.
- Backup tests verified round-trip byte preservation, rejection of a wrong passphrase and tampered archive, omission of temporary files, symlink refusal, output-path restrictions, and non-overwriting restore behavior.
- Native PULSE CLI end-to-end checks completed a pinned handshake, sent an encrypted Vesper Veil envelope to the local test mailbox, listed and fetched it, checked its signed routing fields, opened it with the local vault, compared the plaintext byte-for-byte, marked it read, and deleted the test copy. The server process was stopped afterward.
- Release builds completed for the macOS host binary and the browser WebAssembly module; the updated WebAssembly artifact is checked in at `web/vesper.wasm`.
- `cargo check --all-targets` completed for `x86_64-pc-windows-gnu` and `x86_64-unknown-linux-gnu`.
- `node --check` passed for the app, crypto worker, and service worker scripts.
- Native packaging: the universal macOS app passed strict ad-hoc code-signature verification and its first-run setup window opened. That test exposed missing standard app-bundle metadata; adding `CFBundleInfoDictionaryVersion` and `NSPrincipalClass` made LaunchServices open the app. The iOS app property list passed lint and its unsigned IPA passed archive integrity checks. Windows, Linux, and Android shells were not built or run here because their platform SDKs/toolchains are unavailable. The iOS simulator service is unavailable, so no simulator or device UI test was possible.
- Live smoke test: a disposable local account successfully completed setup, HTTP page load, unauthenticated access rejection, login, protected inbox listing, logout, and a pinned PULSE handshake/authenticated inbox list. Test data was removed.

These checks do not establish cryptographic security or NIST validation. The cryptographic implementation is handwritten and has not received an independent expert audit.

## Known limits

- PULSE and the browser adapter bind to loopback. PULSE has an experimental custom secure session; the browser adapter remains plain HTTP. Neither listener is ready for public exposure or proxying.
- Backups are manual. The handwritten PBKDF2, HKDF, AES-GCM, ML-KEM, and ML-DSA code has not received an independent cryptographic audit; test results do not certify its security. Browser Vesper Vaults are protected by the mailbox password and remain local to each browser. Private-key export and multi-device sync are not implemented.
- This preview delivers only between accounts on the same local service. It is not compatible with SMTP or IMAP.
- Custom protocol and cryptography implementations need independent review before handling real-world mail or secrets. Passing reference vectors only checks selected cases.
- Windows files inherit the account's parent-directory ACL; the app does not set or verify a Windows-specific ACL itself.
- Native shells embed the local preview and reuse its WebView-based mailbox screen; they have not been independently reviewed for platform-specific security behavior.
- A full Strix assessment remains pending until Docker and a supported model/provider configuration are available.

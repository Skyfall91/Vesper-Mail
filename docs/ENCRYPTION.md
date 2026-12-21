# Cryptography and security model

## Automatic message protection

The browser compose flow always creates a Vesper Veil envelope before sending. The PULSE service decodes that envelope, verifies its ML-DSA signature, and checks that the signed sender identity matches the authenticated account. Invalid or unsigned content is rejected. There is no plaintext fallback.

The private subject, message text, attachment names, media types, and file bytes are placed inside the encrypted body. The outer subject is the fixed text “Encrypted message”. The service still sees sender and recipient addresses, envelope size, local delivery time, and connection metadata. The sender identity and recipient-key fingerprint are also present in the signed envelope. Attachments are limited to 10 files and 3 MiB total and are only offered as downloads after verification; the app does not preview their contents.

## Algorithms implemented in this project

No Rust cryptography crate is used. The project implements the following algorithms in Rust:

| Purpose | Implementation |
| --- | --- |
| Key encapsulation | ML-KEM-1024, based on NIST FIPS 203 |
| Digital signatures | ML-DSA-87, based on NIST FIPS 204 |
| Message encryption | AES-256-GCM |
| Key derivation for recipient wrapping | HKDF-SHA-256 |
| Vault key derivation | PBKDF2-HMAC-SHA-256, 600,000 rounds |
| Hashes and XOFs | SHA-256, SHA3-256, SHA3-512, SHAKE128, SHAKE256 |

Vesper Veil uses a random 256-bit message key. Each recipient gets an ML-KEM-1024 key encapsulation; HKDF derives an AES-GCM wrapping key. ML-DSA-87 signs the complete canonical envelope. The browser obtains randomness from the platform CSPRNG with crypto.getRandomValues; native Windows builds use BCryptGenRandom, while Unix builds read /dev/urandom.

These are original implementations of standardized algorithms. The formats and code are not certified, FIPS validated, or equivalent to independently audited libraries. Selected official NIST ACVP vectors and known AES/hash vectors pass, but coverage is incomplete. There has been no independent implementation comparison, side-channel review, fuzzing campaign, or external audit. The AES substitution step is calculated arithmetically, and constant-time behavior has not been verified at machine-code level.

## Identity and contact trust

Each Vesper Vault contains an ML-KEM-1024 private key and ML-DSA-87 signing key. A .vcontact file carries public keys and an integrity checksum. A checksum detects accidental damage; it does not authenticate the publisher. Users exchange contact files through another trusted channel and compare the displayed safety code before adding a contact. The code is the first 128 bits of the full 256-bit contact fingerprint; the complete fingerprint remains available in contact details.

The client verifies the signature before attempting decryption and requires the stored sender fingerprint to match. A public key embedded in a message cannot establish its own identity. There is no directory, revocation system, key rotation workflow, recovery process, or multi-device synchronization yet.

The private key vault uses 600,000 PBKDF2-HMAC-SHA-256 rounds and AES-256-GCM. Vesper Mail creates the vault automatically and protects it with the mailbox password. The encrypted vault is stored in browser IndexedDB. Each browser has its own keys; key export and multi-device sync are not implemented. Unlocking the vault places key material in the page and worker memory. Logout clears the application’s key buffer on a best-effort basis; JavaScript and browser memory management cannot guarantee secure erasure of every copy.

Mailbox files are separately encrypted with a local random AES-256-GCM key. That key is stored beside the mailbox data, so at-rest encryption does not protect against theft of the complete data directory or compromise of the running server. End-to-end Veil ciphertext remains encrypted independently of the server’s storage layer.

Long-lived recipient keys do not provide forward secrecy. If a private key is compromised later, previously recorded Veil messages addressed to it may be decrypted.

## Transport boundary

PULSE and the browser HTTP adapter currently bind only to 127.0.0.1. Neither has transport encryption. Account passwords and sessions must not be sent over a public or shared network. The code rejects non-loopback hosting by binding the listeners directly to loopback; do not tunnel or proxy them publicly.

The current service does not deliver to external domains. SMTP, IMAP, MX routing, TLS, domain certificates, spam controls, abuse reporting, quotas, scheduled backup service, and administrator workflows are not implemented. Manual encrypted backup and restore commands are described in the operations guide. A future gateway would need a carefully scoped standards adapter; it is not part of this release.

## Use limits

Vesper Mail is an experimental software project. Do not rely on it for confidential or safety-critical communications. Passing the listed tests is not a security certification.

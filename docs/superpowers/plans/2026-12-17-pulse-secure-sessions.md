# PULSE authenticated session layer

## Goal

Add a versioned, post-quantum authenticated session for native PULSE clients. The server proves a persistent ML-DSA-87 identity; a client verifies an out-of-band 32-byte fingerprint pin. Ephemeral ML-KEM-1024 establishes the session secret. Requests and responses travel as monotonic, AES-256-GCM-authenticated records with direction-separated keys.

This remains a custom protocol and handwritten cryptography. It is an experimental first implementation, not a TLS replacement claim or a production security certification. The browser adapter uses ordinary HTTP and is not protected by this PULSE session. Listeners remain bound to loopback.

## First-party protocol shape

The handshake uses the existing bounded PULSE frame envelope and new reserved handshake opcodes. A client hello carries a fresh nonce and ephemeral ML-KEM-1024 public key. The server hello carries a fresh nonce, KEM ciphertext, ML-DSA-87 public key, and a signature over the domain-separated transcript. The client must compare the SHA3-256 server-key fingerprint with a pin supplied by a trusted local configuration or verified out of band before accepting the signature.

The shared secret and transcript hash feed the project's HKDF-SHA-256 implementation with fixed protocol and direction labels. Records encrypt a complete inner PULSE frame. The outer record sequence is per direction, starts at zero, must be exactly the next expected value, and is authenticated with the transcript hash and record header as GCM associated data. Any malformed handshake, wrong pin, signature error, duplicate/gap sequence, or tag failure closes the connection.

## Tasks

1. [x] Add unit tests for exact handshake shapes, signature and pin verification, transcript/key agreement, replay rejection, record tampering, direction separation, and session limits. Confirmed the behavior tests fail to compile before implementing the module.
2. [x] Add persistent server identity loading/creation with private-file permissions and corruption rejection. Include it in encrypted backups, while preserving compatibility with previously-created local data that has no identity file.
3. [x] Implement a focused session module with handshake transcript encoding, HKDF schedule, and encrypted frame records. Record state is private and non-cloneable.
4. [x] Require the new handshake on PULSE connections before authentication and encrypt all subsequent request/response frames. Keep the listener loopback-only.
5. [x] Add local `server-fingerprint`, native list/fetch/send/seen/delete commands, and document out-of-band fingerprint verification.
6. [x] Document exact fields, limits, failure behavior, local-only browser adapter behavior, key rotation/re-pinning, and known cryptographic review gaps.
7. [x] Run formatting, the full test suite, release build, Windows/Linux compile checks, and a real local client-to-listener test. External security review remains a release requirement; no review is claimed here.

## External reference points

Use FIPS 203 and FIPS 204 for ML-KEM-1024 and ML-DSA-87 operations, RFC 5869 for HKDF extract/expand structure, and RFC 8446 as a comparison point for transcript binding, directional traffic secrets, and authenticated records. PULSE must not be described as interoperable with TLS.

## Limits

- No unpinned or trust-on-first-use mode is accepted by the client API.
- No public listener or browser use is enabled by this layer.
- Session key erasure in the current Rust process remains best-effort, and handwritten cryptography needs external expert review.
- The first implementation does not add persistence/reconnect or 0-RTT data.

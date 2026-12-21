# PULSE secure sessions v1

## Status

PULSE secure sessions are a first-party experimental protocol written in Rust. They are not TLS and are not compatible with TLS clients. The listener remains bound to `127.0.0.1`; the browser adapter still uses plain HTTP on loopback. Do not expose either port. The handshake and cryptography have not received an independent security audit.

PULSE uses the project’s handwritten ML-KEM-1024, ML-DSA-87, SHA3-256, HKDF-SHA-256, and AES-256-GCM implementations. FIPS 203 and FIPS 204 define the standardized KEM and signature algorithms. Their NIST publication pages currently list potential updates/errata; this code has not been validated against future revisions and is not NIST validated. The suite also has no hybrid classical key agreement.

## Server identity and pinning

The service creates `server.identity` on first startup. It is a 12-byte header (`VSPID001` plus u32 secret-key length) followed by the 4,896-byte ML-DSA-87 secret key. The file is created with mode `0600` on Unix. A malformed, symlinked, or non-private identity file is rejected rather than regenerated. The encrypted service backup contains this identity so restored servers keep the same fingerprint.

On the server, run:

    vesper-mail server-fingerprint

The command prints `SHA3-256(server-signing-public-key)` as 64 hexadecimal characters. Verify this value through a separate trusted channel before entering it in a client. A fingerprint fetched from a remote host without an existing pin is not trustworthy.

## Handshake frames

Frames use the existing 20-byte PULSE outer frame header (`PLS1`, frame version 1, flags, opcode, request id, u32 payload length). Handshake request ids are zero and handshake flags are zero. ML-KEM public keys and ciphertexts must have the exact ML-KEM-1024 lengths. ML-DSA public keys and signatures must have the exact ML-DSA-87 lengths. Unknown values, wrong lengths, trailing data, invalid pins, and invalid signatures close the connection.

Client hello opcode `0xff01`; payload is exactly 1,612 bytes:

| Field | Bytes | Value |
| --- | ---: | --- |
| Magic | 8 | `VPLCL001` |
| Version | 2 | u16 `1` |
| Client nonce | 32 | Fresh OS random bytes |
| KEM public-key length | 2 | u16 `1568` |
| Ephemeral ML-KEM-1024 public key | 1,568 | Encapsulation key |

Server hello opcode `0xff02`; payload is exactly 8,835 bytes:

| Field | Bytes | Value |
| --- | ---: | --- |
| Magic | 8 | `VPLSV001` |
| Version | 2 | u16 `1` |
| Server nonce | 32 | Fresh OS random bytes |
| KEM ciphertext length | 2 | u16 `1568` |
| ML-KEM-1024 ciphertext | 1,568 | Encapsulated shared secret |
| Signing-key length | 2 | u16 `2592` |
| ML-DSA-87 public key | 2,592 | Persistent server identity |
| Signature length | 2 | u16 `4627` |
| ML-DSA-87 signature | 4,627 | Proof over the signed transcript |

The server signature uses ML-DSA context `pulse-session-v1` and signs:

    "Vesper PULSE server proof v1\0" || client_hello_payload || server_hello_payload_without_signature_length_and_signature

The client checks the public-key fingerprint pin before accepting the signature. The transcript hash is:

    SHA3-256("Vesper PULSE transcript v1\0" || client_hello_payload || complete_server_hello_payload)

Both sides derive 64 traffic-key bytes from the ML-KEM shared secret with HKDF-SHA-256, the transcript hash as salt, and info `Vesper PULSE traffic keys v1\0`. The first half is client-to-server; the second half is server-to-client. There is no unpinned mode.

## Encrypted records

After the plaintext server hello, every application request and response is a secure-record frame with opcode `0xff03`, flags `0x40`, a strictly increasing per-direction u64 sequence in the request-id field, and AES-GCM ciphertext followed by its 16-byte tag. The encrypted plaintext is a complete inner PULSE frame. The first sequence value is zero. Gaps, duplicates, replay, tag failures, malformed inner frames, and sequence exhaustion close the connection.

The 12-byte GCM nonce is four zero bytes followed by the big-endian sequence. Each direction has a different key. Associated data is the 20-byte outer PULSE header, a one-byte direction marker, and the 32-byte transcript hash. The frame reader enforces the 8 MiB outer-frame limit; record plaintext must fit after its inner frame header and tag. Each direction is limited to 1,048,576 records and 256 MiB total protected frame bytes. The connection closes at either limit; this version has no traffic-key update.

## Native client example

List a folder using the server pin printed locally and independently verified:

    vesper-mail pulse-list 127.0.0.1:17443 <64-hex-character-pin> you@vesper.test INBOX

The account password is read from the terminal without echo. The CLI completes the pinned handshake, encrypts authentication and mailbox requests, and prints message ids and read state. `pulse-fetch` saves the verified signed envelope with its routing headers so it can be opened with the existing `open` command. It compares the signed sender with the stored `From` field, checks the destination mailbox, and creates a new private file without overwriting an existing one. The user must still compare the sender key with a previously confirmed contact before opening.

To send, first seal an inner message for a confirmed recipient contact, then use:

    vesper-mail seal sender.vault recipient.vcontact inner-message.eml sealed-message.eml
    vesper-mail pulse-send 127.0.0.1:17443 <pin> you@vesper.test recipient.vcontact sealed-message.eml

Before sending, the native CLI verifies the Vesper Veil signature, checks that the signed sender matches the authenticated account, and checks that the envelope contains the selected contact's recipient key. The server independently verifies the signature and local recipient. `pulse-seen` and `pulse-delete` update or remove a selected inbox item over the same encrypted session.

## Explicit limits

- The web UI does not use this custom transport. Its browser adapter is plain HTTP and must stay local.
- The server key is long-lived and has no rotation command; rotation requires clients to verify and update pins out of band.
- No client identity is established during the handshake. Account authentication follows inside the encrypted channel.
- The server signs every new handshake. Public deployment would need denial-of-service controls and a complete operations design.
- No traffic-key update, session resumption, or early data exists.
- The handwritten implementation is experimental. Test vectors and local tests are not a security certification or FIPS validation.

## Design references

PULSE’s transcript, directional key, and authenticated-record design was checked against the public descriptions in [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html) as a design reference only. HKDF extract/expand is specified by [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html). The post-quantum primitives are specified by [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). PULSE does not implement or claim compatibility with TLS or those application protocols.

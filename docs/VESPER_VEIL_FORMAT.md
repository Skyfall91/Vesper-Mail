# Vesper Veil v1 format

This document specifies the implemented Vesper Veil v1 binary envelope. All unsigned integers are big-endian unless stated otherwise. There are no optional fields, compression, or silent fallbacks.

## MIME representation

The offline CLI helper represents a Veil envelope as a base64 MIME part:

    Content-Type: application/vnd.vesper.veil; version=1
    Content-Transfer-Encoding: base64

    Base64 of the binary envelope, lines up to 76 characters

The PULSE service stores the same content as a base64 body with those content headers. It adds a From address, To address, fixed outer subject “Encrypted message”, and random X-Vesper-ID. Outer routing metadata is not encrypted. The signed sender identity and private subject are inside the Veil envelope.

## Binary envelope

| Order | Field | Length / encoding |
| ---: | --- | --- |
| 1 | Magic VSPVEIL followed by NUL | 8 bytes |
| 2 | Version | 1 byte, value 1 |
| 3 | Suite | 1 byte, value 1: ML-KEM-1024, ML-DSA-87, AES-256-GCM |
| 4 | Sender fingerprint | 32 bytes |
| 5 | Sender identity length | u16 |
| 6 | Sender identity | UTF-8, 1–320 bytes, no control characters |
| 7 | Sender ML-DSA key length | u16, exactly 2592 |
| 8 | Sender ML-DSA-87 public key | 2592 bytes |
| 9 | Recipient count | u16, 1–64 |
| 10 | Recipient rows | See below, sorted strictly by fingerprint |
| 11 | Message nonce | 12 bytes |
| 12 | Plaintext length | u64, at most 14 MiB |
| 13 | Message ciphertext | Exactly the plaintext length |
| 14 | Message tag | 16 bytes |
| 15 | Signature length | u16, exactly 4627 |
| 16 | ML-DSA-87 signature | 4627 bytes |

Each recipient row contains: recipient fingerprint (32 bytes), KEM ciphertext length (u16, exactly 1568), ML-KEM-1024 ciphertext (1568 bytes), wrapping nonce (12 bytes), wrapped-key length (u16, exactly 48), wrapped-key ciphertext (32 bytes), and tag (16 bytes). Fingerprints must be strictly increasing; duplicates are invalid.

The sender fingerprint is SHA3-256 over the domain string “Vesper Veil/signer/ML-DSA-87/v1” followed by a NUL byte and the sender public key. The recipient fingerprint is SHA3-256 over “Vesper Veil/recipient/ML-KEM-1024/v1”, a NUL byte, and the recipient public key. A fingerprint does not prove a real identity or address unless its key binding was confirmed independently.

## Recipient wrapping and message encryption

For each recipient row, ML-KEM-1024 encapsulates a 32-byte shared secret. HKDF-SHA-256 derives the wrapping key:

- Salt: sender fingerprint followed by recipient fingerprint, 64 bytes.
- Info: ASCII “Vesper Veil content key wrap AES-256-GCM v1”.
- Output: 32 bytes.

Wrapping AAD is the bytes “Vesper Veil/wrap/v1”, a NUL byte, sender fingerprint, recipient fingerprint, and KEM ciphertext. AES-256-GCM wraps a random 32-byte message key; its output is 32 ciphertext bytes followed by a 16-byte tag.

The message key encrypts the inner message with AES-256-GCM. Its AAD is exactly the envelope bytes from the magic through the u64 plaintext length. The 16-byte message tag follows the ciphertext.

## Sender signature

The signature uses ML-DSA-87 according to FIPS 204 with context “Vesper Veil v1”. The signed input is the ASCII bytes “Vesper Veil/signature/v1”, a NUL byte, followed by every envelope byte up to and including the message tag.

The signature length field and signature itself are not included in the signed input. The signature binds the version, suite, sender identity and key, all recipient rows, nonces, lengths, and ciphertext. Receivers verify the signature before decrypting and require the sender fingerprint to match a separately confirmed contact.

## Browser note plaintext

The browser serializes new messages before sealing them in the Veil ciphertext. This inner format is not a MIME message and is never exposed to the storage service:

| Order | Field | Length / encoding |
| ---: | --- | --- |
| 1 | Magic `VSPNOTE1` | 8 bytes |
| 2 | Private subject length | u16 |
| 3 | Message body length | u32 |
| 4 | Attachment count | u16 |
| 5 | Private subject | UTF-8 |
| 6 | Message body | UTF-8 |
| 7 | Attachment entries | Repeated `count` times |

All integers are unsigned big-endian. Each attachment entry contains filename length (u16), media-type length (u16), content length (u32), then filename UTF-8, media-type UTF-8, and raw file bytes. Limits are 1,024 subject bytes, 1 MiB body, 10 attachments, 255 filename bytes, 127 media-type bytes, and 3 MiB total serialized note size. A note with invalid UTF-8, truncated fields, excess data, or limits exceeded is rejected. Attachments are offered as downloads and are not rendered inline.

Older plaintext Veil messages from the initial preview can still be displayed by the browser's legacy reader path. New sends always use `VSPNOTE1`.

## Public contact bundle

The .vcontact file contains:

1. Magic VSPPUB1 followed by NUL (8 bytes).
2. Identity length (u16) and UTF-8 identity.
3. ML-KEM public-key length (u16, 1568) and key.
4. ML-DSA public-key length (u16, 2592) and key.
5. SHA3-256 over every preceding file byte (32 bytes).

The contact fingerprint is SHA3-256 over the domain string “Vesper Mail public contact bundle v1”, a NUL byte, the UTF-8 identity, ML-KEM public key, and ML-DSA public key. The checksum detects damage but does not authenticate the publisher. Exchange contact files independently and confirm fingerprints out of band.

## Local encrypted formats

- Vesper Vault: VSPVLT1 plus NUL, salt[16], nonce[12], ciphertext_length[u32], ciphertext, and tag[16]. The first 40 bytes are AAD. PBKDF2-HMAC-SHA-256 with 600,000 rounds derives the AES-256-GCM key from the password bytes.
- Mailbox file: VSPMSG1 plus NUL, nonce[12], ciphertext, and tag[16]. Inbox AAD is “Vesper Mail mailbox message v1” plus NUL, address_length[u32], UTF-8 address, and UID[u64]. Sent-folder AAD also binds the folder name. The random storage key is held in mailboxes/.store-key.

These private storage formats do not protect against a compromised running service or theft of the complete data directory. They are Vesper-specific formats, not standardized interchange formats.

# PULSE v1

PULSE means **Private User Link and Secure Exchange**. It is the native client/server protocol for Vesper Mail. The Rust implementation is in src/protocol.rs and src/pulse.rs. PULSE is a custom application protocol and is not compatible with SMTP or IMAP.

## Transport and security boundary

The PULSE TCP listener binds to 127.0.0.1 by design. Before an application request, every PULSE connection must complete the custom encrypted session described in [PULSE secure sessions v1](PULSE_SESSION.md). Authentication travels inside an authenticated record. The session layer has not received an independent security audit, so the service must not be exposed or forwarded over a network. The browser does not open raw TCP connections; its small, first-party HTTP adapter translates browser actions to the same Rust handlers. That adapter uses plain HTTP and also binds only to loopback.

PULSE authenticates a connection once inside the encrypted session, then applies the authenticated account identity to each request. The server accepts only local recipients and stores only signature-verified Vesper Veil envelopes. The server does not decrypt the envelope.

## Frame layout

Every frame begins with a 20-byte header followed by its payload:

| Offset | Size | Meaning |
| --- | ---: | --- |
| 0 | 4 | ASCII magic PLS1 |
| 4 | 1 | Protocol version, 1 |
| 5 | 1 | Flags: 0 for request, 0x80 for response |
| 6 | 2 | Opcode, unsigned big-endian |
| 8 | 8 | Request identifier, unsigned big-endian |
| 16 | 4 | Payload byte count, unsigned big-endian |
| 20 | variable | Payload; maximum 8 MiB |

A response repeats the request opcode and identifier. Its payload starts with a two-byte unsigned big-endian status code, followed by response data. Status codes follow familiar HTTP meanings: 200 success, 201 stored, 400 malformed or rejected, 401 authentication required, 403 identity mismatch, 404 unknown item or recipient, 413 too large, and 500 internal storage or random-source error.

The frame version and length are checked before payload processing. A connection is closed when a frame is truncated or malformed. Handshake frames are plaintext but contain no account credentials. After the handshake, all request and response frames are encoded as encrypted records.

## Opcodes

| Opcode | Name | Request payload | Success payload |
| ---: | --- | --- | --- |
| 1 | AUTH | account and password as two u16-length-prefixed UTF-8 strings | UTF-8 confirmation |
| 10 | LIST | UTF-8 folder name: INBOX or Sent | u32 count, then count entries of u64 UID and one byte seen flag |
| 11 | FETCH | one folder byte (0 Inbox, 1 Sent), then u64 UID | raw stored RFC-style message bytes |
| 12 | SEND | recipient, fixed outer subject, and base64 Veil envelope as three u16-length-prefixed UTF-8 strings | storage confirmation |
| 13 | SEEN | one folder byte, then u64 UID | empty |
| 14 | DELETE | one folder byte, then u64 UID | empty |
| 15 | SEND_LARGE | recipient, fixed outer subject, and base64 Veil envelope as three u32-length-prefixed UTF-8 strings; maximum encoded envelope 5 MiB | storage confirmation |
| 0 | CLOSE | empty | empty, then close |

Opcodes `0xff01`, `0xff02`, and `0xff03` are reserved for the secure-session client hello, server hello, and encrypted records. Their complete encoding, transcript, key schedule, pin setup, and failure rules are documented in [PULSE_SESSION.md](PULSE_SESSION.md).

All lengths and UIDs are unsigned big-endian. String lengths count UTF-8 bytes, not characters. SEND keeps its original u16 fields; SEND_LARGE supports larger encrypted messages without changing existing SEND clients. Requests are serialized per connection; one connection may have only one authenticated account.

## SEND checks

The receiver account must exist on this same service. The outer subject must be exactly Encrypted message. The body must decode as a valid Vesper Veil envelope whose ML-DSA-87 signature verifies. Its signed sender identity must match the authenticated account. Invalid signatures, plaintext bodies, remote recipients, and mismatched sender identities are rejected.

The saved message has a From address, To address, fixed privacy subject, random delivery identifier, and base64 envelope body. The Sent copy is stored separately.

## Browser adapter

The web app is served over HTTP/1.1 at loopback because browser APIs require HTTP or HTTPS. The server implements request parsing and routing itself, without a web framework. Its routes are login/logout, message list/read, send, seen, and delete. HTTP bodies are limited to 8 MiB, and the adapter accepts a browser envelope as lowercase or uppercase hex in the form body before converting it to the standard base64 representation used by PULSE. This avoids URL-form expansion of base64 punctuation. The adapter does not provide CORS and sets a restrictive Content Security Policy. It issues an HttpOnly, SameSite=Strict cookie for local sessions.

HTTP is an interoperability boundary imposed by browser runtimes; PULSE remains the native service protocol. The adapter calls the same command handlers and storage paths as a PULSE client, but it does not wrap them in the PULSE session layer. Keep it on loopback.

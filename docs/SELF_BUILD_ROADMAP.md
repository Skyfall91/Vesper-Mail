# Vesper Mail self-build roadmap

## Product constraints

- The service, PULSE protocol, browser adapter, cryptography, and interface are implemented in Rust or first-party web code.
- No mail stack, web framework, TLS package, or Rust crate is added.
- PULSE is Vesper Mail's own mail protocol. SMTP and IMAP are not the delivery protocol.
- macOS and iOS have native SwiftUI shells; Windows, Linux, and Android have platform-native shell projects. Each shell embeds the Rust service and uses the platform WebView for the existing localized mail surface.
- The current listener stays on loopback until transport security is designed, implemented, tested, and independently reviewed.

## Existing local capabilities

- Local accounts, Inbox and Sent, encrypted-at-rest mailbox files, PULSE framing, and a Rust-served browser interface.
- Vesper Veil encrypts and signs message subjects, text, and attachments with handwritten ML-KEM-1024, ML-DSA-87, AES-GCM, and hash implementations.
- English and German interface copy, responsive layout, local key vault, confirmed contacts, and same-instance delivery.
- NIST ACVP reference-vector tests and local browser end-to-end checks.

## Remaining work in build order

1. **Existing-mail interoperability:** define the bridge and protocol boundary needed to send to and receive from existing mail services. This is the first exchange priority; PULSE remains Vesper's first-party protocol, and the bridge design is open.
2. **PULSE secure sessions:** first version implemented with ML-KEM key agreement, a pinned ML-DSA server identity, directional AES-GCM records, and native list/fetch/send/seen/delete commands. Independent interoperability/security review, identity rotation, and public-service denial-of-service controls remain.
3. **Operations and recovery:** encrypted backup and non-overwriting restore are implemented. Account administration, quotas, service health, and recovery drills remain. A maximum-sized backup can still use around 1 GiB of working memory.
4. **Vesper federation:** define peer discovery, domain binding, sender authentication, delivery retries, duplicate suppression, rejection receipts, and queue recovery for PULSE remote delivery.
5. **Browser transport:** provide secure browser access without a third-party TLS package, while preserving compatibility with standard browsers. This includes certificate enrollment, renewal, trust, and protocol review.
6. **Client distribution:** macOS universal `.app` and ZIP plus an unsigned iOS `.app`/`.ipa` build; Windows/Linux/Android native source/build projects are present. Windows/Linux/Android packages still need their platform SDK builds and smoke tests; iOS still needs Apple signing for installation, and macOS DMG creation is blocked in this sandbox.
7. **Release hardening:** independent cryptographic and protocol review, abuse testing, restore drills, and a Strix run when Docker and a model-provider key are available.

## Release boundary

The current build is a local preview. It must not be exposed through port forwarding, a public tunnel, or a reverse proxy. A public release requires every item above plus a real domain, public DNS configuration, hosting, operational monitoring, and an external review of the handwritten cryptography.

Each remaining subsystem gets its own implementation plan and tests before its code is written. Finishing the current local preview does not mark the public-release milestones complete.

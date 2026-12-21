# Product

<!-- impeccable:product-schema 1 -->

## Platform

adaptive

## Stack

Rust service and cryptographic core with native app shells for macOS, Windows, Linux, iOS, and Android. The user asked for first-party protocol and cryptography implementations; native platform APIs and system WebViews may be used for platform integration.

## Users

The intended audience is the general public. The product should feel straightforward to people who are not mail-server operators.

## Product Purpose

Vesper Mail is intended to provide a complete email service and client across major operating systems, with automatic message encryption and interoperability with existing mail services as the first exchange goal.

## Positioning

The product is intended to use its own mail protocol and first-party implementations where practical, while connecting with existing mail systems. The interoperability bridge and its protocol boundaries are still undecided.

## Operating Context

Users should be able to set up a mailbox and use it through a lightweight app that follows each platform's conventions. The current build is a local-only preview; it does not yet deliver mail to external services.

## Capabilities and Constraints

- The Rust preview has a custom PULSE protocol, Vesper Veil encrypted message envelopes, an encrypted local store, and a localized responsive mail interface.
- The user wants automatic encryption and as much first-party implementation as possible, including protocol and cryptographic code.
- Native shells exist for the main desktop and mobile platforms. The current mailbox surface still uses the shared web UI in a system WebView.
- Interoperability with established mail services is a product priority, but there is no SMTP/IMAP bridge or external delivery in the current preview.
- The handwritten cryptography is experimental, not independently audited, and must not be presented as proven secure.
- Public hosting, account federation, and a public domain have not been set up.

## Brand Commitments

- Product name: Vesper Mail.
- Product and protocol names remain in English; interface copy may be localized.
- The app should be easy to use, light to run, and should avoid a generic AI-generated appearance.

## Evidence on Hand

- First-party Rust service, protocol, and mail UI source in this project.
- Local cryptographic reference-vector tests and local-only service checks are documented in `docs/SECURITY_REVIEW.md`.
- No external delivery demonstration, public-domain setup, independent cryptographic audit, or signed mobile distribution is available.

## Product Principles

- Make everyday mailbox use understandable without requiring server administration.
- Prioritize interoperability with existing mail services.
- Keep the requested first-party protocol, service, and cryptographic work visible and reviewable.
- Do not claim security or compatibility that has not been independently reviewed and demonstrated.

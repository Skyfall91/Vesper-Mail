# Local operation

## First start

From the project directory, install Rust 1.85 or newer and run:

    cargo run -- setup

The setup command asks for a mailbox name and account password. Vesper Mail adds the local-only suffix `@vesper.test` automatically, so no domain or DNS setup is needed. This `.test` address is for mailboxes on this installation; it cannot receive mail from public email services. Setup creates server.conf, users.db, and mailbox storage beneath data/ unless MAIL_DATA_DIR is set. Run the server with:

    cargo run --release

Open http://127.0.0.1:8080. The process prints its local browser URL and PULSE listener port. Stop it with Ctrl+C.

Create more local accounts while the server is stopped:

    cargo run -- add-user

Enter only the mailbox name when adding an account; Vesper Mail adds the configured local suffix. Use a password with at least 12 characters.

## Open or create a mailbox

Choose English or German on the sign-in page. Vesper Mail fills the first local mailbox address for you. Enter the password chosen during setup. It must contain at least 12 characters; a number sequence is accepted, but predictable sequences are easy to guess. The same password opens the mailbox and protects its encryption keys. There is no password reset.

To create another local mailbox, choose **Create mailbox**, enter a name, and choose a password twice. The page shows the address before it is created. The default local address ends in `@vesper.test`. This is not a public domain and cannot receive email from the internet. A new mailbox is opened automatically after setup.

Keys stay in the browser on this device; they do not sync to another browser or device. If a password is lost, its mailbox and private keys cannot be recovered. A different local mailbox can be created, while the old mailbox stays locked.

To add someone and send your first message:

1. Open **People** and choose **Share my contact**. Send the downloaded file to the person.
2. Ask the person to send their contact file to you. Choose **Add someone** and select the file.
3. Compare the safety code with them in person or by phone. If it matches, select the confirmation box and choose **Add contact**.
4. Choose **Compose**, select the contact, write a subject and message, then choose **Send**. Vesper Mail encrypts the subject, message, and attachments automatically.

Messages can only be delivered to Vesper Mail accounts on the same instance. Public email services are not connected yet.

## Ports and data

Default listeners are fixed to IPv4 loopback:

- Browser adapter: 127.0.0.1:8080.
- PULSE: 127.0.0.1:17443.

Override the ports with WEB_PORT and PULSE_PORT. Set MAIL_DATA_DIR to move account and mailbox data. Do not expose either port with a router, reverse proxy, public tunnel, or firewall rule. PULSE now has an experimental custom encrypted session with pinned server identity; it is not independently reviewed. The browser adapter still uses HTTP and is not protected by PULSE session encryption.

The data directory contains the account database, service configuration, PULSE server identity, encrypted mailboxes, and the mailbox storage key. The encrypted backup includes these keys so the service can be restored without changing its server fingerprint. Protect the backup passphrase separately from the archive; anyone who obtains both can recover the local at-rest copy.

Create a password-encrypted backup while the service is stopped:

    cargo run -- backup /safe/location/vesper.vspbak

The command asks for a 16 to 128 byte passphrase twice. The output must be outside the live data directory and must not already exist. The plaintext archive payload is limited to 512 MiB; the encrypted file adds a 50-byte header and 16-byte tag. Backup and restore use up to about 1 GiB of working memory near that limit. Unfinished `.tmp` files are left out. The encrypted archive includes `server.conf`, `users.db`, the PULSE server identity, the mailbox storage key, and mailbox files. Protect its passphrase separately from the archive.

Restore into a new directory. The destination must not exist:

    cargo run -- restore /safe/location/vesper.vspbak /path/to/new-data

Then point Vesper Mail at that directory:

    MAIL_DATA_DIR=/path/to/new-data cargo run --release

The backup file format, bounds, and path validation rules are described in [BACKUP_FORMAT.md](BACKUP_FORMAT.md). The backup uses the project's handwritten PBKDF2-HMAC-SHA256 and AES-256-GCM code; passing its tests is not a security certification.

The encrypted personal key vault lives in browser IndexedDB, not in the service data directory. Export and securely back up each user's .vcontact file and vault separately. There is no recovery or multi-device sync feature. If the private vault and its passphrase are lost, messages addressed to that key cannot be opened.

## Maintenance

Run cargo test after source changes. Rebuild the optimized browser module after changing Rust cryptography:

    rustup target add wasm32-unknown-unknown
    cargo build --release -p vesper-browser-crypto --target wasm32-unknown-unknown
    cp target/wasm32-unknown-unknown/release/vesper_browser_crypto.wasm web/vesper.wasm
    cargo build --release -p vesper-mail

The runtime is local-only and is an experimental preview. It has no production monitoring, scheduled backup service, spam defense, quotas, administrative web panel, or external delivery.

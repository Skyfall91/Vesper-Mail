# Vesper Backup Format v1

Vesper Mail backups use a first-party binary container. The entire service archive is encrypted and authenticated before it is written. The reader rejects unknown versions, oversized data, invalid lengths, invalid paths, duplicate paths, missing required service files, trailing bytes, a wrong passphrase, and a bad authentication tag.

## Outer encrypted container

All integers are unsigned big-endian. The fixed 50-byte header is authenticated as AES-GCM associated data.

| Offset | Size | Meaning |
| --- | ---: | --- |
| 0 | 8 | ASCII magic `VSPBAK01` |
| 8 | 2 | Format version, `1` |
| 10 | 4 | PBKDF2-HMAC-SHA256 iteration count, `600000` |
| 14 | 16 | Fresh salt from the operating-system random source |
| 30 | 12 | Fresh AES-GCM nonce |
| 42 | 8 | Ciphertext byte count |
| 50 | variable | AES-256-GCM ciphertext |
| 50 + length | 16 | AES-256-GCM authentication tag |

The 32-byte encryption key is derived from the entered passphrase and salt with the stored PBKDF2 iteration count. The encrypted payload uses AES-256-GCM with the full header as associated data. These algorithms are handwritten in this project; their use here does not amount to an independent security review. AES-GCM is specified in [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), and PBKDF2 is specified in [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018.html).

Passphrases must contain 16 to 128 bytes. The decrypted archive payload is limited to 512 MiB; the complete encrypted file may be up to 512 MiB + 66 bytes for its 50-byte header and 16-byte tag. Keep a strong passphrase separate from the backup file; there is no recovery path for a lost passphrase.

Backup and restore currently hold the archive in memory while the handwritten AES-GCM implementation encrypts or decrypts it. Near the 512 MiB limit, this can require around 1 GiB of working memory. Use smaller data sets on machines with limited memory. Streaming encryption is a later optimization; reducing the limit would make mail recovery unreliable for normal mailbox growth.

## Inner archive

The plaintext payload begins with ASCII `VSPARC01`, followed by a u32 file count. Every entry contains a u16 UTF-8 path length, the relative path bytes, a u64 content length, and the file bytes.

The archive contains `server.conf`, `users.db`, an optional `server.identity`, and files under `mailboxes/`. Mailbox folder paths are constrained to the layout used by Vesper Mail. Symbolic links are rejected. Incomplete files ending in `.tmp` are omitted. An archive cannot contain `.` or `..` path components, duplicate paths, drive syntax, backslashes, or trailing data. The reader requires the configuration, account database, and mailbox storage key. New installs create `server.identity`, containing the persistent PULSE server signing key; older local stores without it receive a new identity on next service start.

The archive stores the mailbox encryption key and PULSE server identity along with the encrypted mailbox files. This is necessary to restore the service without changing its server pin and means the backup passphrase protects both private keys. Browser Vesper Vaults and user private keys are not in the service data directory and are not included.

## Restore behavior

Restore decrypts and validates the whole archive before writing. It builds a private staging directory beside the requested destination, creates files with owner-only permissions where supported, and renames the completed directory into place. It refuses to overwrite an existing destination. Run the server stopped during backup and restore, and test recovery against a separate destination before relying on an archive.

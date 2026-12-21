# Encrypted Mailbox Backup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a self-built, password-encrypted backup and non-overwriting restore flow for a Vesper Mail data directory.

**Architecture:** Add a small Rust backup module that serializes only the service configuration, account database, and mailbox tree into a bounded archive. Encrypt the complete archive with the project's own PBKDF2-HMAC-SHA256 and AES-256-GCM code, then expose `backup` and `restore` CLI commands. Restore stages into a new sibling directory and renames it into place only after all files have been validated and written.

**Tech Stack:** Rust standard library, existing handwritten PBKDF2-HMAC-SHA256, AES-256-GCM, and OS random source. No Rust package dependencies.

**Spec:** User instructions in this conversation; existing storage/config formats in `src/storage.rs`, `src/config.rs`, `src/setup.rs`; local operation in `docs/OPERATIONS.md`.

## Global Constraints

- The service and feature code must be self-built and Rust-first, without external Rust crates or mail/web server products.
- Every account message remains end-to-end sealed by Vesper Veil; this backup feature protects the local service files as one archive.
- No restore may overwrite an existing data directory.
- Reject malformed, oversized, truncated, unauthenticated, or path-traversing archives before writing restored files.
- Keep network listeners loopback-only; this task does not enable public service.
- Keep product names in English and use the existing CLI's English copy. Browser localization remains English and German.

## Review Focus

- Wrong passphrase or a modified authentication tag must create no restore files: test `wrong_passphrase_leaves_no_restore_directory` and `tampered_backup_leaves_no_restore_directory`.
- A crafted archive must not escape the destination tree: test `archive_rejects_parent_path`.
- Restore must not replace an existing account store: test `restore_refuses_existing_destination`.
- Backup must not include transient or symbolic-link files: test `backup_skips_temporary_files` and `backup_rejects_symlink_source` on Unix.
- Oversized input must stop before allocation or expensive derivation: test `backup_rejects_oversized_input`.

---

### Task 1: Encrypted backup archive and CLI

**Files:**
- Create: `src/backup.rs`
- Modify: `src/main.rs`
- Modify: `src/client.rs`
- Modify: `README.md`
- Modify: `docs/OPERATIONS.md`
- Create: `docs/BACKUP_FORMAT.md`
- Modify: `docs/SECURITY_REVIEW.md`
- Modify: `docs/SELF_BUILD_ROADMAP.md`
- Test: unit tests in `src/backup.rs` plus the complete Cargo workspace suite

**Interfaces:**
- Consumes: `crypto::{pbkdf2, random_bytes, Secret32, SecretVec}`, `crypto::aes_gcm::{encrypt,decrypt}`, `platform::{set_private_dir,OpenOptionsMode}`, and `vault::read_passphrase`.
- Produces: `backup::create(data_dir: &Path, archive_path: &Path, passphrase: &[u8]) -> io::Result<()>` and `backup::restore(archive_path: &Path, destination: &Path, passphrase: &[u8]) -> io::Result<()>`.

- [x] **Step 1: Add failing archive behavior tests**

  Add the named test cases in `src/backup.rs` for round-trip preservation, incorrect passphrase, archive tampering, traversal rejection, existing destination refusal, oversize rejection, temporary-file exclusion, and symlink rejection.

- [x] **Step 2: Run the tests and verify the feature is missing**

  Run: `CARGO_HOME="$PWD/work/cargo-home" RUSTUP_HOME="$PWD/work/rustup-home" PATH="$PWD/work/cargo-home/bin:$PATH" cargo test --workspace --all-targets backup::tests`

  Expected: compile failure because `backup` is not yet a module; then add only the test module skeleton and run again. Expected: the behavioral tests fail because archive creation/restoration is unimplemented.

- [x] **Step 3: Implement bounded archive serialization and parsing**

  Use the `VSPARC01` inner magic, a u32 file count, u16 UTF-8 relative-path length, u64 file length, and file bytes. Accept only `server.conf`, `users.db`, and regular files below `mailboxes/`. Reject symlinks, paths containing empty/`.`/`..` components, Windows drive/alternate-stream syntax, transient `.tmp` entries in archives, more than 100,000 files, paths longer than 512 bytes, and payloads above 512 MiB. Omit source `.tmp` files so interrupted writes do not block recovery backups.

- [x] **Step 4: Implement authenticated backup encryption and safe restore**

  Use outer magic `VSPBAK01`, version 1, fixed PBKDF2-HMAC-SHA256 work factor 600,000, a fresh 16-byte salt, a fresh 12-byte GCM nonce, ciphertext length, ciphertext, and 16-byte GCM tag. Authenticate the full fixed header as AES-GCM associated data. Require a 16–128 byte passphrase. Restore only into a new destination, staging sibling files before the final rename. Refuse an archive output path inside the source data directory.

- [x] **Step 5: Add first-party CLI commands**

  Implement `vesper-mail backup <archive-file>` with hidden passphrase entry and confirmation; implement `vesper-mail restore <archive-file> <new-data-directory>` with hidden passphrase entry. Refuse existing archive outputs and restore destinations. Clear passphrase and decrypted archive buffers when finished.

- [x] **Step 6: Document the file format and recovery flow**

  Update `README.md` and `docs/OPERATIONS.md` with exact commands, size limits, destination behavior, and the warning that losing the backup passphrase makes the archive unrecoverable.

- [x] **Step 7: Verify the full implementation**

  Run: `cargo fmt --all -- --check && cargo test --workspace --all-targets && cargo build --release -p vesper-mail`

  Expected: formatter succeeds, all tests pass, and the release binary builds with no new dependencies.

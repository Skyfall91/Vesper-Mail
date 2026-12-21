use crate::{
    crypto::{Secret32, SecretVec, aes_gcm, hex, pbkdf2, random_bytes, wipe},
    platform::{self, OpenOptionsMode},
};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const OUTER_MAGIC: &[u8; 8] = b"VSPBAK01";
const ARCHIVE_MAGIC: &[u8; 8] = b"VSPARC01";
const FORMAT_VERSION: u16 = 1;
const PBKDF2_ROUNDS: u32 = 600_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const OUTER_HEADER_LEN: usize = 8 + 2 + 4 + SALT_LEN + NONCE_LEN + 8;
const MAX_FILES: usize = 100_000;
const MAX_PATH_BYTES: usize = 512;
const MAX_ARCHIVE_BYTES: usize = 512 * 1024 * 1024;
// VSPBAK01's 50-byte header and 16-byte GCM tag surround the bounded archive.
pub const MAX_BACKUP_BYTES: usize = MAX_ARCHIVE_BYTES + OUTER_HEADER_LEN + TAG_LEN;
const MIN_PASSPHRASE_BYTES: usize = 16;
const MAX_PASSPHRASE_BYTES: usize = 128;
const MAX_DIRECTORY_DEPTH: usize = 4;

struct SourceFile {
    path: String,
    contents: SecretVec,
}

struct ArchiveEntry<'a> {
    path: String,
    contents: &'a [u8],
}

/// Writes an authenticated, password-encrypted copy of the service data.
/// The service should be stopped first so mailbox files cannot change mid-copy.
pub fn create(data_dir: &Path, archive_path: &Path, passphrase: &[u8]) -> io::Result<()> {
    validate_passphrase(passphrase)?;
    let archive_path = canonical_backup_path(data_dir, archive_path)?;
    let files = collect_files(data_dir)?;
    let plaintext = serialize_archive(files)?;
    if plaintext.0.len() > MAX_ARCHIVE_BYTES {
        return Err(invalid_input("mail data exceeds the 512 MiB backup limit"));
    }
    let salt = random_bytes::<SALT_LEN>()?;
    let nonce = random_bytes::<NONCE_LEN>()?;
    let key = Secret32(pbkdf2(passphrase, &salt, PBKDF2_ROUNDS));
    let cipher_len =
        u64::try_from(plaintext.0.len()).map_err(|_| invalid_input("backup is too large"))?;

    let mut header = Vec::with_capacity(OUTER_HEADER_LEN);
    header.extend_from_slice(OUTER_MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    header.extend_from_slice(&PBKDF2_ROUNDS.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&cipher_len.to_be_bytes());

    let sealed = aes_gcm::encrypt(&key.0, &nonce, &header, &plaintext.0);
    write_new_backup(&archive_path, &header, &sealed.ciphertext, &sealed.tag)
}

/// Restores a backup into a new data directory without replacing existing files.
pub fn restore(archive_path: &Path, destination: &Path, passphrase: &[u8]) -> io::Result<()> {
    validate_passphrase(passphrase)?;
    let destination = canonical_new_destination(destination)?;
    let plaintext = decrypt_archive(archive_path, passphrase)?;
    let files = parse_archive(&plaintext.0)?;
    let parent = destination
        .parent()
        .ok_or_else(|| invalid_input("restore destination needs a parent directory"))?;
    let stage = create_stage_directory(parent, &destination)?;

    let restore_result = (|| {
        for file in &files {
            write_archive_file(&stage, &file.path, file.contents)?;
        }
        if fs::symlink_metadata(&destination).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "restore destination already exists",
            ));
        }
        fs::rename(&stage, &destination)
    })();

    match restore_result {
        Ok(()) => Ok(()),
        Err(error) => match fs::remove_dir_all(&stage) {
            Ok(()) => Err(error),
            Err(cleanup_error) => Err(io::Error::other(format!(
                "restore failed ({error}); incomplete private staging directory could not be removed at {} ({cleanup_error})",
                stage.display()
            ))),
        },
    }
}

fn validate_passphrase(passphrase: &[u8]) -> io::Result<()> {
    if !(MIN_PASSPHRASE_BYTES..=MAX_PASSPHRASE_BYTES).contains(&passphrase.len()) {
        return Err(invalid_input(
            "backup passphrase must contain 16 to 128 bytes",
        ));
    }
    Ok(())
}

fn collect_files(data_dir: &Path) -> io::Result<Vec<SourceFile>> {
    let root_meta = fs::symlink_metadata(data_dir)?;
    if !root_meta.is_dir() || root_meta.file_type().is_symlink() {
        return Err(invalid_input("mail data path must be a real directory"));
    }

    let mut files = Vec::new();
    let mut total_bytes = 0usize;
    for name in ["server.conf", "users.db"] {
        read_source_file(&data_dir.join(name), name, &mut total_bytes, &mut files)?;
    }
    let identity_path = data_dir.join("server.identity");
    match fs::symlink_metadata(&identity_path) {
        Ok(_) => read_source_file(
            &identity_path,
            "server.identity",
            &mut total_bytes,
            &mut files,
        )?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }

    let mailbox_root = data_dir.join("mailboxes");
    let mailbox_meta = fs::symlink_metadata(&mailbox_root)?;
    if !mailbox_meta.is_dir() || mailbox_meta.file_type().is_symlink() {
        return Err(invalid_input("mailboxes path must be a real directory"));
    }
    collect_mailbox_directory(&mailbox_root, "mailboxes", 0, &mut total_bytes, &mut files)?;

    files.sort_by(|left, right| left.path.cmp(&right.path));
    if files.len() > MAX_FILES
        || !files.iter().any(|file| file.path == "server.conf")
        || !files.iter().any(|file| file.path == "users.db")
        || !files.iter().any(|file| file.path == "mailboxes/.store-key")
    {
        return Err(invalid_input(
            "mail data is incomplete or has too many files",
        ));
    }
    Ok(files)
}

fn collect_mailbox_directory(
    directory: &Path,
    relative: &str,
    depth: usize,
    total_bytes: &mut usize,
    files: &mut Vec<SourceFile>,
) -> io::Result<()> {
    if depth > MAX_DIRECTORY_DEPTH || !valid_mailbox_directory(relative) {
        return Err(invalid_input("mailbox directory layout is invalid"));
    }
    for item in fs::read_dir(directory)? {
        let item = item?;
        let path = item.path();
        let component = item
            .file_name()
            .into_string()
            .map_err(|_| invalid_input("mailbox path is not valid UTF-8"))?;
        let child_relative = format!("{relative}/{component}");
        let metadata = fs::symlink_metadata(&path)?;
        let kind = metadata.file_type();
        if kind.is_symlink() {
            return Err(invalid_input("mail data cannot contain symbolic links"));
        }
        if kind.is_dir() {
            collect_mailbox_directory(&path, &child_relative, depth + 1, total_bytes, files)?;
        } else if kind.is_file() {
            if is_temporary_path(&child_relative) {
                continue;
            }
            if !valid_archive_path(&child_relative) {
                return Err(invalid_input("mailbox file layout is invalid"));
            }
            read_source_file(&path, &child_relative, total_bytes, files)?;
        } else {
            return Err(invalid_input("mail data contains a non-regular file"));
        }
        if files.len() > MAX_FILES {
            return Err(invalid_input("mail data has too many files"));
        }
    }
    Ok(())
}

fn read_source_file(
    source: &Path,
    relative: &str,
    total_bytes: &mut usize,
    files: &mut Vec<SourceFile>,
) -> io::Result<()> {
    if !valid_archive_path(relative) || is_temporary_path(relative) {
        return Err(invalid_input("mail data file path is invalid"));
    }
    let metadata = fs::symlink_metadata(source)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(invalid_input("mail data must contain only regular files"));
    }
    let size =
        usize::try_from(metadata.len()).map_err(|_| invalid_input("mail data is too large"))?;
    let next_total = total_bytes
        .checked_add(size)
        .filter(|value| *value <= MAX_ARCHIVE_BYTES)
        .ok_or_else(|| invalid_input("mail data exceeds the 512 MiB backup limit"))?;
    let mut contents = fs::read(source)?;
    if contents.len() != size {
        wipe(&mut contents);
        return Err(invalid_data("mail data changed during backup"));
    }
    *total_bytes = next_total;
    files.push(SourceFile {
        path: relative.to_owned(),
        contents: SecretVec(contents),
    });
    Ok(())
}

fn serialize_archive(files: Vec<SourceFile>) -> io::Result<SecretVec> {
    if files.len() > MAX_FILES {
        return Err(invalid_input("mail data has too many files"));
    }
    let mut output = SecretVec(Vec::new());
    output.0.extend_from_slice(ARCHIVE_MAGIC);
    output.0.extend_from_slice(
        &u32::try_from(files.len())
            .map_err(|_| invalid_input("mail data has too many files"))?
            .to_be_bytes(),
    );
    for file in files {
        if !valid_archive_path(&file.path) || is_temporary_path(&file.path) {
            return Err(invalid_input("mail data file path is invalid"));
        }
        let path = file.path.as_bytes();
        let path_len = u16::try_from(path.len()).map_err(|_| invalid_input("path is too long"))?;
        let data_len = u64::try_from(file.contents.0.len())
            .map_err(|_| invalid_input("mail data is too large"))?;
        let next_len = output
            .0
            .len()
            .checked_add(2 + path.len() + 8)
            .and_then(|value| value.checked_add(file.contents.0.len()))
            .filter(|value| *value <= MAX_ARCHIVE_BYTES)
            .ok_or_else(|| invalid_input("mail data exceeds the 512 MiB backup limit"))?;
        output
            .0
            .try_reserve(next_len.saturating_sub(output.0.len()))
            .map_err(|_| io::Error::other("not enough memory for backup archive"))?;
        output.0.extend_from_slice(&path_len.to_be_bytes());
        output.0.extend_from_slice(path);
        output.0.extend_from_slice(&data_len.to_be_bytes());
        output.0.extend_from_slice(&file.contents.0);
    }
    Ok(output)
}

fn parse_archive(input: &[u8]) -> io::Result<Vec<ArchiveEntry<'_>>> {
    if input.len() > MAX_ARCHIVE_BYTES || input.len() < ARCHIVE_MAGIC.len() + 4 {
        return Err(invalid_data("backup archive size is invalid"));
    }
    if input.get(..ARCHIVE_MAGIC.len()) != Some(ARCHIVE_MAGIC.as_slice()) {
        return Err(invalid_data("backup archive header is invalid"));
    }
    let mut cursor = ARCHIVE_MAGIC.len();
    let count = read_u32(input, &mut cursor)? as usize;
    if count < 3 || count > MAX_FILES {
        return Err(invalid_data("backup archive file count is invalid"));
    }
    let mut entries = Vec::new();
    entries
        .try_reserve(count)
        .map_err(|_| invalid_data("backup archive has too many files"))?;
    let mut seen = HashSet::with_capacity(count);
    let mut has_config = false;
    let mut has_users = false;
    let mut has_store_key = false;

    for _ in 0..count {
        let path_len = read_u16(input, &mut cursor)? as usize;
        if path_len == 0 || path_len > MAX_PATH_BYTES {
            return Err(invalid_data("backup archive path length is invalid"));
        }
        let path_bytes = read_slice(input, &mut cursor, path_len)?;
        let path = std::str::from_utf8(path_bytes)
            .map_err(|_| invalid_data("backup archive path is not UTF-8"))?
            .to_owned();
        if !valid_archive_path(&path) || is_temporary_path(&path) || !seen.insert(path.clone()) {
            return Err(invalid_data("backup archive path is invalid or duplicated"));
        }
        has_config |= path == "server.conf";
        has_users |= path == "users.db";
        has_store_key |= path == "mailboxes/.store-key";
        let data_len = usize::try_from(read_u64(input, &mut cursor)?)
            .map_err(|_| invalid_data("backup archive file is too large"))?;
        if data_len > MAX_ARCHIVE_BYTES {
            return Err(invalid_data("backup archive file is too large"));
        }
        let contents = read_slice(input, &mut cursor, data_len)?;
        entries.push(ArchiveEntry { path, contents });
    }
    if cursor != input.len() || !has_config || !has_users || !has_store_key {
        return Err(invalid_data(
            "backup archive is incomplete or has trailing data",
        ));
    }
    Ok(entries)
}

fn decrypt_archive(path: &Path, passphrase: &[u8]) -> io::Result<SecretVec> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(invalid_input("backup path must be a regular file"));
    }
    if metadata.len() > MAX_BACKUP_BYTES as u64 {
        return Err(invalid_data(
            "backup file exceeds the 512 MiB payload limit plus container overhead",
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take((MAX_BACKUP_BYTES as u64) + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BACKUP_BYTES || bytes.len() < OUTER_HEADER_LEN + TAG_LEN {
        return Err(invalid_data("backup file size is invalid"));
    }
    if bytes.get(..OUTER_MAGIC.len()) != Some(OUTER_MAGIC.as_slice()) {
        return Err(invalid_data("backup file header is invalid"));
    }
    let version = u16::from_be_bytes(bytes[8..10].try_into().unwrap());
    let rounds = u32::from_be_bytes(bytes[10..14].try_into().unwrap());
    if version != FORMAT_VERSION || rounds != PBKDF2_ROUNDS {
        return Err(invalid_data(
            "backup file version or key derivation settings are unsupported",
        ));
    }
    let salt: [u8; SALT_LEN] = bytes[14..30].try_into().unwrap();
    let nonce: [u8; NONCE_LEN] = bytes[30..42].try_into().unwrap();
    let cipher_len = usize::try_from(u64::from_be_bytes(bytes[42..50].try_into().unwrap()))
        .map_err(|_| invalid_data("backup file is too large"))?;
    let expected_len = OUTER_HEADER_LEN
        .checked_add(cipher_len)
        .and_then(|value| value.checked_add(TAG_LEN))
        .ok_or_else(|| invalid_data("backup file size is invalid"))?;
    if expected_len != bytes.len() || cipher_len > MAX_ARCHIVE_BYTES {
        return Err(invalid_data("backup file length is invalid"));
    }
    let tag: [u8; TAG_LEN] = bytes[bytes.len() - TAG_LEN..].try_into().unwrap();
    let key = Secret32(pbkdf2(passphrase, &salt, rounds));
    let plaintext = aes_gcm::decrypt(
        &key.0,
        &nonce,
        &bytes[..OUTER_HEADER_LEN],
        &bytes[OUTER_HEADER_LEN..bytes.len() - TAG_LEN],
        &tag,
    )
    .ok_or_else(|| invalid_data("backup passphrase is incorrect or the archive is damaged"))?;
    Ok(SecretVec(plaintext))
}

fn canonical_new_destination(destination: &Path) -> io::Result<PathBuf> {
    let name = destination
        .file_name()
        .filter(|name| *name != "." && *name != "..")
        .ok_or_else(|| invalid_input("restore destination must name a new directory"))?;
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = fs::canonicalize(parent)?;
    let destination = parent.join(name);
    match fs::symlink_metadata(&destination) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "restore destination already exists",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(destination),
        Err(error) => Err(error),
    }
}

fn create_stage_directory(parent: &Path, destination: &Path) -> io::Result<PathBuf> {
    let name = destination
        .file_name()
        .ok_or_else(|| invalid_input("restore destination name is invalid"))?
        .to_string_lossy();
    for _ in 0..8 {
        let suffix = hex(&random_bytes::<8>()?);
        let stage = parent.join(format!(".{name}.restore-{suffix}"));
        match fs::create_dir(&stage) {
            Ok(()) => {
                if let Err(error) = platform::set_private_dir(&stage) {
                    let _ = fs::remove_dir(&stage);
                    return Err(error);
                }
                return Ok(stage);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not reserve a restore staging directory",
    ))
}

fn write_archive_file(root: &Path, relative: &str, contents: &[u8]) -> io::Result<()> {
    if !valid_archive_path(relative) {
        return Err(invalid_data("backup archive contains an unsafe path"));
    }
    let relative_path = Path::new(relative);
    let mut directory = root.to_path_buf();
    for component in relative_path
        .parent()
        .into_iter()
        .flat_map(Path::components)
    {
        let std::path::Component::Normal(name) = component else {
            return Err(invalid_data("backup archive contains an unsafe path"));
        };
        directory.push(name);
        match fs::create_dir(&directory) {
            Ok(()) => platform::set_private_dir(&directory)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(&directory)?;
                if !metadata.is_dir() || metadata.file_type().is_symlink() {
                    return Err(invalid_data("restore path contains a non-directory"));
                }
            }
            Err(error) => return Err(error),
        }
    }
    let output_path = root.join(relative_path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output_path)?;
    file.write_all(contents)?;
    file.sync_all()
}

fn valid_archive_path(path: &str) -> bool {
    if path.len() > MAX_PATH_BYTES
        || path.is_empty()
        || path.starts_with('/')
        || path
            .chars()
            .any(|character| matches!(character, '\\' | ':' | '\0'))
    {
        return false;
    }
    let components: Vec<&str> = path.split('/').collect();
    if components
        .iter()
        .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        return false;
    }
    match components.as_slice() {
        ["server.conf"] | ["users.db"] | ["server.identity"] | ["mailboxes", ".store-key"] => true,
        ["mailboxes", mailbox, file] => valid_mailbox_name(mailbox) && valid_mailbox_file(file),
        ["mailboxes", mailbox, "Sent", file] => {
            valid_mailbox_name(mailbox) && valid_mailbox_file(file)
        }
        _ => false,
    }
}

fn valid_mailbox_directory(path: &str) -> bool {
    match path.split('/').collect::<Vec<_>>().as_slice() {
        ["mailboxes"] => true,
        ["mailboxes", mailbox] => valid_mailbox_name(mailbox),
        ["mailboxes", mailbox, "Sent"] => valid_mailbox_name(mailbox),
        _ => false,
    }
}

fn valid_mailbox_name(value: &str) -> bool {
    value.len() >= 2 && value.len() % 2 == 0 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_mailbox_file(value: &str) -> bool {
    if value == "next_uid" {
        return true;
    }
    let Some((uid, extension)) = value.rsplit_once('.') else {
        return false;
    };
    if !matches!(extension, "eml" | "flags")
        || uid.is_empty()
        || !uid.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    uid.parse::<u64>()
        .is_ok_and(|number| number > 0 && number.to_string() == uid)
}

fn is_temporary_path(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|name| name.ends_with(".tmp"))
}

fn read_u16(input: &[u8], cursor: &mut usize) -> io::Result<u16> {
    Ok(u16::from_be_bytes(
        read_slice(input, cursor, 2)?.try_into().unwrap(),
    ))
}
fn read_u32(input: &[u8], cursor: &mut usize) -> io::Result<u32> {
    Ok(u32::from_be_bytes(
        read_slice(input, cursor, 4)?.try_into().unwrap(),
    ))
}
fn read_u64(input: &[u8], cursor: &mut usize) -> io::Result<u64> {
    Ok(u64::from_be_bytes(
        read_slice(input, cursor, 8)?.try_into().unwrap(),
    ))
}
fn read_slice<'a>(input: &'a [u8], cursor: &mut usize, length: usize) -> io::Result<&'a [u8]> {
    let end = cursor
        .checked_add(length)
        .filter(|end| *end <= input.len())
        .ok_or_else(|| invalid_data("backup archive is truncated"))?;
    let bytes = &input[*cursor..end];
    *cursor = end;
    Ok(bytes)
}

fn write_new_backup(
    path: &Path,
    header: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if let Err(error) = file
        .write_all(header)
        .and_then(|()| file.write_all(ciphertext))
        .and_then(|()| file.write_all(tag))
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

fn canonical_backup_path(data_dir: &Path, archive_path: &Path) -> io::Result<PathBuf> {
    let source = fs::canonicalize(data_dir)?;
    let name = archive_path
        .file_name()
        .filter(|name| *name != "." && *name != "..")
        .ok_or_else(|| invalid_input("backup output must name a file"))?;
    let parent = archive_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = fs::canonicalize(parent)?;
    if !parent.is_dir() {
        return Err(invalid_input("backup output parent must be a directory"));
    }
    let destination = parent.join(name);
    if destination.starts_with(source) {
        return Err(invalid_input(
            "backup output must be outside the live mail data directory",
        ));
    }
    Ok(destination)
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::{MAX_BACKUP_BYTES, create, parse_archive, restore};
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    #[cfg(unix)]
    use std::path::Path;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);
    const PASSPHRASE: &[u8] = b"test backup passphrase 2026";

    struct TestTree(PathBuf);

    impl TestTree {
        fn new() -> Self {
            let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("vesper-backup-test-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.0.join(relative)
        }
    }

    impl Drop for TestTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_data(root: &TestTree) -> PathBuf {
        let data = root.path("source");
        fs::create_dir_all(data.join("mailboxes/74657374406578616d706c652e74657374/Sent")).unwrap();
        fs::write(data.join("server.conf"), b"domain=example.test\n").unwrap();
        fs::write(data.join("users.db"), b"test@example.test:abcd:ef01\n").unwrap();
        fs::write(data.join("mailboxes/.store-key"), [7_u8; 32]).unwrap();
        fs::write(
            data.join("mailboxes/74657374406578616d706c652e74657374/1.eml"),
            b"encrypted inbox message",
        )
        .unwrap();
        fs::write(
            data.join("mailboxes/74657374406578616d706c652e74657374/Sent/next_uid"),
            b"2",
        )
        .unwrap();
        data
    }

    fn create_archive(root: &TestTree) -> (PathBuf, PathBuf) {
        let data = sample_data(root);
        let archive = root.path("backup.vspbak");
        create(&data, &archive, PASSPHRASE).unwrap();
        (data, archive)
    }

    #[test]
    fn backup_round_trip_preserves_service_files() {
        let root = TestTree::new();
        let (source, archive) = create_archive(&root);
        let destination = root.path("restored");

        restore(&archive, &destination, PASSPHRASE).unwrap();

        for relative in [
            "server.conf",
            "users.db",
            "mailboxes/.store-key",
            "mailboxes/74657374406578616d706c652e74657374/1.eml",
            "mailboxes/74657374406578616d706c652e74657374/Sent/next_uid",
        ] {
            assert_eq!(
                fs::read(source.join(relative)).unwrap(),
                fs::read(destination.join(relative)).unwrap(),
                "restored file differs: {relative}"
            );
        }
    }

    #[test]
    fn backup_restore_keeps_the_pinned_pulse_server_identity() {
        let root = TestTree::new();
        let source = sample_data(&root);
        let source_identity =
            crate::pulse_session::ServerIdentity::load_or_create(&source).unwrap();
        let expected = source_identity.fingerprint();
        drop(source_identity);
        let archive = root.path("identity.vspbak");
        let destination = root.path("identity-restored");

        create(&source, &archive, PASSPHRASE).unwrap();
        restore(&archive, &destination, PASSPHRASE).unwrap();

        let restored = crate::pulse_session::ServerIdentity::load_or_create(&destination).unwrap();
        assert_eq!(restored.fingerprint(), expected);
    }

    #[test]
    fn wrong_passphrase_leaves_no_restore_directory() {
        let root = TestTree::new();
        let (_, archive) = create_archive(&root);
        let destination = root.path("wrong-password-restore");

        assert!(restore(&archive, &destination, b"a different passphrase").is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn tampered_backup_leaves_no_restore_directory() {
        let root = TestTree::new();
        let (_, archive) = create_archive(&root);
        let mut bytes = fs::read(&archive).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0x80;
        fs::write(&archive, bytes).unwrap();
        let destination = root.path("tampered-restore");

        assert!(restore(&archive, &destination, PASSPHRASE).is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn archive_rejects_parent_path() {
        let mut archive = b"VSPARC01".to_vec();
        archive.extend_from_slice(&3_u32.to_be_bytes());
        for (path, data) in [
            ("../evil", b"x".as_slice()),
            ("server.conf", b"domain=example.test\n".as_slice()),
            ("users.db", b"user:hash\n".as_slice()),
        ] {
            archive.extend_from_slice(&(path.len() as u16).to_be_bytes());
            archive.extend_from_slice(path.as_bytes());
            archive.extend_from_slice(&(data.len() as u64).to_be_bytes());
            archive.extend_from_slice(data);
        }

        assert!(parse_archive(&archive).is_err());
    }

    #[test]
    fn restore_refuses_existing_destination() {
        let root = TestTree::new();
        let (_, archive) = create_archive(&root);
        let destination = root.path("existing");
        fs::create_dir(&destination).unwrap();
        fs::write(destination.join("keep.txt"), b"keep").unwrap();

        assert!(restore(&archive, &destination, PASSPHRASE).is_err());
        assert_eq!(fs::read(destination.join("keep.txt")).unwrap(), b"keep");
    }

    #[test]
    fn backup_rejects_oversized_input() {
        let root = TestTree::new();
        let archive = root.path("oversized.vspbak");
        let file = fs::File::create(&archive).unwrap();
        file.set_len((MAX_BACKUP_BYTES as u64) + 1).unwrap();
        let destination = root.path("oversized-restore");

        assert!(restore(&archive, &destination, PASSPHRASE).is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn backup_skips_temporary_files() {
        let root = TestTree::new();
        let data = sample_data(&root);
        let temporary = data.join("mailboxes/transfer.eml.tmp");
        fs::write(&temporary, b"unfinished").unwrap();
        let archive = root.path("temporary.vspbak");
        let destination = root.path("temporary-restored");

        create(&data, &archive, PASSPHRASE).unwrap();
        restore(&archive, &destination, PASSPHRASE).unwrap();
        assert!(!destination.join("mailboxes/transfer.eml.tmp").exists());
        assert!(temporary.exists());
    }

    #[test]
    fn backup_refuses_output_inside_live_data_directory() {
        let root = TestTree::new();
        let data = sample_data(&root);
        let archive = data.join("mail-backup.vspbak");

        assert!(create(&data, &archive, PASSPHRASE).is_err());
        assert!(!archive.exists());
    }

    #[cfg(unix)]
    #[test]
    fn backup_rejects_symlink_source() {
        use std::os::unix::fs::symlink;

        let root = TestTree::new();
        let data = sample_data(&root);
        symlink(Path::new("../users.db"), data.join("mailboxes/users-link")).unwrap();
        let archive = root.path("symlink.vspbak");

        assert!(create(&data, &archive, PASSPHRASE).is_err());
        assert!(!archive.exists());
    }
}

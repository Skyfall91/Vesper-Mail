#[cfg(all(test, unix))]
use crate::platform::PermissionsMode;
use crate::platform::{self, OpenOptionsMode};
use std::{
    fs,
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

use crate::{
    crypto::aes_gcm,
    crypto::{Secret32, random_bytes},
};

const STORED_MESSAGE_MAGIC: &[u8; 8] = b"VSPMSG1\0";

#[derive(Clone, Debug)]
pub struct MessageMeta {
    pub uid: u64,
    pub flags: Vec<String>,
}

pub struct MailStore {
    root: PathBuf,
    key: Secret32,
    gate: Mutex<()>,
}

impl MailStore {
    pub fn new(data_dir: &Path) -> io::Result<Self> {
        let root = data_dir.join("mailboxes");
        fs::create_dir_all(&root)?;
        platform::set_private_dir(&root)?;
        let key = load_or_create_store_key(&root)?;
        Ok(Self {
            root,
            key: Secret32(key),
            gate: Mutex::new(()),
        })
    }

    fn mailbox(&self, address: &str) -> PathBuf {
        let key: String = address
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        self.root.join(key)
    }

    pub fn save(&self, recipients: &[String], raw: &[u8]) -> io::Result<()> {
        self.save_folder(recipients, "INBOX", raw)
    }

    pub fn save_folder(&self, recipients: &[String], folder: &str, raw: &[u8]) -> io::Result<()> {
        validate_folder(folder)?;
        let _guard = self
            .gate
            .lock()
            .map_err(|_| io::Error::other("mailbox lock poisoned"))?;
        for recipient in recipients {
            let dir = self.folder_dir(recipient, folder);
            fs::create_dir_all(&dir)?;
            platform::set_private_dir(&dir)?;
            let next_path = dir.join("next_uid");
            let uid = fs::read_to_string(&next_path)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(1);
            let temp = dir.join(format!("{uid}.eml.tmp"));
            let nonce = random_bytes::<12>()?;
            let aad = message_aad(recipient, folder, uid);
            let sealed = aes_gcm::encrypt(&self.key.0, &nonce, &aad, raw);
            let mut stored = Vec::with_capacity(
                STORED_MESSAGE_MAGIC.len()
                    + nonce.len()
                    + sealed.ciphertext.len()
                    + sealed.tag.len(),
            );
            stored.extend_from_slice(STORED_MESSAGE_MAGIC);
            stored.extend_from_slice(&nonce);
            stored.extend_from_slice(&sealed.ciphertext);
            stored.extend_from_slice(&sealed.tag);
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&temp)?;
            file.write_all(&stored)?;
            file.sync_all()?;
            fs::rename(&temp, dir.join(format!("{uid}.eml")))?;
            write_private(&dir.join(format!("{uid}.flags")), b"")?;
            let next_tmp = dir.join("next_uid.tmp");
            write_private(&next_tmp, (uid.saturating_add(1)).to_string().as_bytes())?;
            fs::rename(next_tmp, next_path)?;
        }
        Ok(())
    }

    pub fn list_folder(&self, address: &str, folder: &str) -> io::Result<Vec<MessageMeta>> {
        validate_folder(folder)?;
        let _guard = self
            .gate
            .lock()
            .map_err(|_| io::Error::other("mailbox lock poisoned"))?;
        let dir = self.folder_dir(address, folder);
        let mut ids: Vec<u64> = Vec::new();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        for item in fs::read_dir(dir)? {
            let item = item?;
            let name = item.file_name().to_string_lossy().into_owned();
            if let Some(id) = name
                .strip_suffix(".eml")
                .and_then(|v| v.parse::<u64>().ok())
            {
                ids.push(id);
            }
        }
        ids.sort_unstable();
        Ok(ids
            .into_iter()
            .map(|uid| {
                let flags = fs::read_to_string(
                    self.folder_dir(address, folder)
                        .join(format!("{uid}.flags")),
                )
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned)
                .collect();
                MessageMeta { uid, flags }
            })
            .collect())
    }

    pub fn read_folder(&self, address: &str, folder: &str, uid: u64) -> io::Result<Vec<u8>> {
        validate_folder(folder)?;
        let _guard = self
            .gate
            .lock()
            .map_err(|_| io::Error::other("mailbox lock poisoned"))?;
        let stored = fs::read(self.folder_dir(address, folder).join(format!("{uid}.eml")))?;
        if !stored.starts_with(STORED_MESSAGE_MAGIC) {
            return Ok(stored);
        }
        if stored.len() < 8 + 12 + 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stored message is truncated",
            ));
        }
        let nonce: [u8; 12] = stored[8..20].try_into().unwrap();
        let tag: [u8; 16] = stored[stored.len() - 16..].try_into().unwrap();
        let aad = message_aad(address, folder, uid);
        aes_gcm::decrypt(
            &self.key.0,
            &nonce,
            &aad,
            &stored[20..stored.len() - 16],
            &tag,
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "stored message authentication failed",
            )
        })
    }

    pub fn set_flags_folder(
        &self,
        address: &str,
        folder: &str,
        uid: u64,
        flags: &[String],
    ) -> io::Result<()> {
        validate_folder(folder)?;
        let _guard = self
            .gate
            .lock()
            .map_err(|_| io::Error::other("mailbox lock poisoned"))?;
        let dir = self.folder_dir(address, folder);
        if !dir.join(format!("{uid}.eml")).exists() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "message not found"));
        }
        let mut unique = flags.to_vec();
        unique.sort();
        unique.dedup();
        write_private(
            &dir.join(format!("{uid}.flags")),
            unique.join(" ").as_bytes(),
        )
    }

    pub fn expunge_folder(&self, address: &str, folder: &str, uids: &[u64]) -> io::Result<()> {
        validate_folder(folder)?;
        let _guard = self
            .gate
            .lock()
            .map_err(|_| io::Error::other("mailbox lock poisoned"))?;
        let dir = self.folder_dir(address, folder);
        for uid in uids {
            let _ = fs::remove_file(dir.join(format!("{uid}.eml")));
            let _ = fs::remove_file(dir.join(format!("{uid}.flags")));
        }
        Ok(())
    }

    fn folder_dir(&self, address: &str, folder: &str) -> PathBuf {
        let root = self.mailbox(address);
        if folder == "INBOX" {
            root
        } else {
            root.join(folder)
        }
    }
}

fn load_or_create_store_key(root: &Path) -> io::Result<[u8; 32]> {
    let path = root.join(".store-key");
    if path.exists() {
        platform::check_private_file(&path, "mailbox key permissions must be owner-only")?;
        let bytes = fs::read(path)?;
        return bytes.try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid mailbox encryption key length",
            )
        });
    }
    let key = random_bytes::<32>()?;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(mut file) => {
            file.write_all(&key)?;
            file.sync_all()?;
            Ok(key)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            load_or_create_store_key(root)
        }
        Err(error) => Err(error),
    }
}

fn validate_folder(folder: &str) -> io::Result<()> {
    if folder == "INBOX" || folder == "Sent" {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unknown mailbox folder",
        ))
    }
}

fn message_aad(address: &str, folder: &str, uid: u64) -> Vec<u8> {
    if folder == "INBOX" {
        let mut aad = Vec::with_capacity(24 + address.len());
        aad.extend_from_slice(b"Vesper Mail mailbox message v1\0");
        aad.extend_from_slice(&(address.len() as u32).to_be_bytes());
        aad.extend_from_slice(address.as_bytes());
        aad.extend_from_slice(&uid.to_be_bytes());
        aad
    } else {
        let mut aad = Vec::new();
        aad.extend_from_slice(b"Vesper Mail mailbox folder message v1\0");
        aad.extend_from_slice(&(folder.len() as u16).to_be_bytes());
        aad.extend_from_slice(folder.as_bytes());
        aad.extend_from_slice(&(address.len() as u32).to_be_bytes());
        aad.extend_from_slice(address.as_bytes());
        aad.extend_from_slice(&uid.to_be_bytes());
        aad
    }
}

fn write_private(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(content)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_messages_are_authenticated_and_encrypted_at_rest() {
        let root = std::env::temp_dir().join(format!(
            "vesper-mail-store-test-{}",
            crate::crypto::hex(&random_bytes::<8>().unwrap())
        ));
        fs::create_dir_all(&root).unwrap();
        let mailbox = MailStore::new(&root).unwrap();
        let recipients = vec!["alice@example.test".to_owned()];
        let message = b"From: bob@example.test\r\nSubject: hidden on disk\r\n\r\nmessage body";
        mailbox.save(&recipients, message).unwrap();
        let item = mailbox
            .list_folder(&recipients[0], "INBOX")
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(
            mailbox
                .read_folder(&recipients[0], "INBOX", item.uid)
                .unwrap(),
            message
        );
        let stored_path = mailbox
            .mailbox(&recipients[0])
            .join(format!("{}.eml", item.uid));
        let encrypted = fs::read(&stored_path).unwrap();
        assert!(encrypted.starts_with(STORED_MESSAGE_MAGIC));
        assert!(
            !encrypted
                .windows(message.len())
                .any(|window| window == message)
        );
        #[cfg(unix)]
        let key_path = mailbox.root.join(".store-key");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(mailbox);
        fs::remove_dir_all(root).unwrap();
    }
}

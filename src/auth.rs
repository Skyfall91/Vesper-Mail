use crate::crypto::{constant_time_eq, hex, pbkdf2, random_bytes, unhex};
use crate::platform::OpenOptionsMode;
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

const ROUNDS: u32 = 600_000;
const MAX_PASSWORD_BYTES: usize = 128;
const MAX_TRACKED_LOGINS: usize = 4096;
const LOCKOUT_WINDOW: Duration = Duration::from_secs(60);

pub struct Users {
    entries: HashMap<String, (Vec<u8>, Vec<u8>)>,
    first_address: Option<String>,
    data_dir: PathBuf,
}

#[derive(Default)]
pub struct LoginLimiter {
    failures: Mutex<HashMap<String, (u8, Instant)>>,
}
impl LoginLimiter {
    pub fn blocked(&self, account: &str) -> bool {
        let Ok(mut failures) = self.failures.lock() else {
            return true;
        };
        failures.retain(|_, (_, started)| started.elapsed() < LOCKOUT_WINDOW);
        let key = account.to_ascii_lowercase();
        match failures.get(&account.to_ascii_lowercase()) {
            Some((count, _)) if *count >= 5 => true,
            Some(_) => false,
            None => failures.len() >= MAX_TRACKED_LOGINS || key.is_empty(),
        }
    }
    pub fn failed(&self, account: &str) {
        if let Ok(mut failures) = self.failures.lock() {
            failures.retain(|_, (_, started)| started.elapsed() < LOCKOUT_WINDOW);
            let key = account.to_ascii_lowercase();
            if !failures.contains_key(&key) && failures.len() >= MAX_TRACKED_LOGINS {
                return;
            }
            let now = Instant::now();
            let entry = failures.entry(key).or_insert((0, now));
            entry.0 = entry.0.saturating_add(1);
        }
    }
    pub fn succeeded(&self, account: &str) {
        if let Ok(mut failures) = self.failures.lock() {
            failures.remove(&account.to_ascii_lowercase());
        }
    }
}

impl Users {
    pub fn load(data_dir: &Path) -> io::Result<Self> {
        let path = data_dir.join("users.db");
        let mut entries = HashMap::new();
        let mut first_address = None;
        for line in fs::read_to_string(path)?.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() != 3 {
                continue;
            }
            if let (Some(salt), Some(hash)) = (unhex(fields[1]), unhex(fields[2])) {
                first_address.get_or_insert_with(|| fields[0].to_owned());
                entries.insert(fields[0].to_ascii_lowercase(), (salt, hash));
            }
        }
        Ok(Self {
            entries,
            first_address,
            data_dir: data_dir.to_path_buf(),
        })
    }

    pub fn contains(&self, address: &str) -> bool {
        self.entries.contains_key(&address.to_ascii_lowercase())
    }

    pub fn first_address(&self) -> Option<&str> {
        self.first_address.as_deref()
    }

    pub fn verify(&self, address: &str, password: &str) -> bool {
        if password.len() > MAX_PASSWORD_BYTES {
            return false;
        }
        let Some((salt, expected)) = self.entries.get(&address.to_ascii_lowercase()) else {
            return false;
        };
        let actual = pbkdf2(password.as_bytes(), salt, ROUNDS);
        constant_time_eq(&actual, expected)
    }

    pub fn register(&mut self, address: &str, password: &str) -> io::Result<()> {
        if self.contains(address) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Mailbox already exists.",
            ));
        }
        if !(12..=MAX_PASSWORD_BYTES).contains(&password.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Use a password with at least 12 and no more than 128 bytes.",
            ));
        }
        let salt = random_bytes::<16>()?;
        let digest = pbkdf2(password.as_bytes(), &salt, ROUNDS);
        let mut file = OpenOptions::new()
            .append(true)
            .mode(0o600)
            .open(self.data_dir.join("users.db"))?;
        writeln!(file, "{}:{}:{}", address, hex(&salt), hex(&digest))?;
        file.sync_all()?;
        self.entries.insert(
            address.to_ascii_lowercase(),
            (salt.to_vec(), digest.to_vec()),
        );
        if self.first_address.is_none() {
            self.first_address = Some(address.to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{LoginLimiter, Users};
    use std::{fs, io, path::PathBuf, time::SystemTime};

    #[test]
    fn login_limiter_blocks_after_five_failures_and_clears_on_success() {
        let limiter = LoginLimiter::default();
        assert!(!limiter.blocked("alice@example.test"));
        for _ in 0..5 {
            limiter.failed("alice@example.test");
        }
        assert!(limiter.blocked("ALICE@example.test"));
        limiter.succeeded("alice@example.test");
        assert!(!limiter.blocked("alice@example.test"));
    }

    #[test]
    fn registration_persists_numeric_passwords_and_rejects_duplicate_mailboxes() {
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = PathBuf::from(std::env::temp_dir()).join(format!(
            "vesper-registration-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("users.db"), "").unwrap();
        let mut users = Users::load(&root).unwrap();
        let address = "morgan@vesper.test";
        let password = "123456789012";
        users.register(address, password).unwrap();
        assert!(users.verify(address, password));
        assert_eq!(
            users
                .register(address, "another-password-123")
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        let reloaded = Users::load(&root).unwrap();
        assert!(reloaded.verify(address, password));
        fs::remove_dir_all(root).unwrap();
    }
}

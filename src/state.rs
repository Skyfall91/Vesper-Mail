use crate::{auth::Users, config::Config, storage::MailStore};
use std::{io, path::Path, sync::Mutex};

pub struct AppState {
    pub users: Mutex<Users>,
    pub domain: String,
    pub login_limiter: crate::auth::LoginLimiter,
    pub store: MailStore,
    pub server_identity: crate::pulse_session::ServerIdentity,
}
impl AppState {
    pub fn load() -> io::Result<Self> {
        let config = Config::load()?;
        Self::load_from(&config.data_dir)
    }

    pub fn load_from(data_dir: &Path) -> io::Result<Self> {
        let config = Config::load_from(data_dir)?;
        let users = Users::load(&config.data_dir)?;
        let store = MailStore::new(&config.data_dir)?;
        let server_identity =
            crate::pulse_session::ServerIdentity::load_or_create(&config.data_dir)?;
        Ok(Self {
            users: Mutex::new(users),
            domain: config.domain,
            login_limiter: crate::auth::LoginLimiter::default(),
            store,
            server_identity,
        })
    }
}

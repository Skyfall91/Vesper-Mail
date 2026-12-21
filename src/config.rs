use std::{
    collections::HashMap,
    env, fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub domain: String,
}

impl Config {
    pub fn load() -> io::Result<Self> {
        let data_dir = env::var_os("MAIL_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("data"));
        Self::load_from(&data_dir)
    }

    pub fn load_from(data_dir: &Path) -> io::Result<Self> {
        let path = data_dir.join("server.conf");
        let mut values = HashMap::new();
        for line in fs::read_to_string(path)?.lines() {
            if let Some((key, value)) = line.split_once('=') {
                values.insert(key.trim().to_owned(), value.trim().to_owned());
            }
        }
        let domain = values.get("domain").cloned().unwrap_or_default();
        if domain.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "No service domain in data/server.conf; run `cargo run -- setup` first",
            ));
        }
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            domain,
        })
    }
}

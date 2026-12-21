use crate::crypto::{SecretVec, hex, pbkdf2, random_bytes, wipe};
use crate::platform::{self, OpenOptionsMode};
use std::{
    fs,
    fs::OpenOptions,
    io::{self, IsTerminal, Write},
    path::Path,
};

const MAX_ACCOUNT_PASSWORD_BYTES: usize = 128;
pub const LOCAL_DOMAIN: &str = "vesper.test";

pub fn run(data_dir: &Path) -> io::Result<()> {
    let mailbox_name = prompt("Mailbox name: ")?;
    let password = prompt_secret("Password (at least 12 characters): ")?;
    let address = create_local(data_dir, &mailbox_name, &password.0)?;
    println!("Vesper Mail is set up for {address}.");
    Ok(())
}

pub fn create_local(data_dir: &Path, mailbox_name: &str, password: &[u8]) -> io::Result<String> {
    let address = address_for_name(mailbox_name, LOCAL_DOMAIN)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid mailbox name"))?;
    create(data_dir, LOCAL_DOMAIN, &address, password)?;
    Ok(address)
}

pub fn address_for_name(mailbox_name: &str, domain: &str) -> Option<String> {
    let local = mailbox_name.trim().to_ascii_lowercase();
    if valid_local_part(&local) && valid_domain(domain) {
        Some(format!("{local}@{}", domain.to_ascii_lowercase()))
    } else {
        None
    }
}

pub fn create(data_dir: &Path, domain: &str, address: &str, password: &[u8]) -> io::Result<()> {
    let domain = domain.trim().trim_start_matches('@').to_ascii_lowercase();
    let address = address.trim().to_ascii_lowercase();
    fs::create_dir_all(data_dir)?;
    platform::set_private_dir(data_dir)?;
    if data_dir.join("server.conf").exists() || data_dir.join("users.db").exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "setup files already exist and will not be overwritten",
        ));
    }
    if !valid_domain(&domain)
        || !valid_address(&address, &domain)
        || !(12..=MAX_ACCOUNT_PASSWORD_BYTES).contains(&password.len())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "choose a valid mailbox name and use a password with at least 12 characters",
        ));
    }
    let salt = random_bytes::<16>()?;
    let digest = pbkdf2(password, &salt, 600_000);
    write_private(
        &data_dir.join("server.conf"),
        format!("domain={domain}\n").as_bytes(),
    )?;
    write_private(
        &data_dir.join("users.db"),
        format!("{}:{}:{}\n", address, hex(&salt), hex(&digest)).as_bytes(),
    )?;
    fs::create_dir_all(data_dir.join("mailboxes"))?;
    platform::set_private_dir(&data_dir.join("mailboxes"))?;
    Ok(())
}

pub fn add_user(data_dir: &Path) -> io::Result<()> {
    let config = crate::config::Config::load()?;
    let mailbox_name = prompt("New mailbox name: ")?;
    let address = address_for_name(&mailbox_name, &config.domain)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid mailbox name"))?;
    let password = prompt_secret("Password (at least 12 characters): ")?;
    if !valid_address(&address, &config.domain)
        || !(12..=MAX_ACCOUNT_PASSWORD_BYTES).contains(&password.0.len())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "choose a valid mailbox name and use a password with at least 12 characters",
        ));
    }
    let users_path = data_dir.join("users.db");
    let existing = fs::read_to_string(&users_path)?;
    if existing.lines().any(|line| {
        line.split(':')
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case(&address))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "mailbox already exists",
        ));
    }
    let salt = random_bytes::<16>()?;
    let digest = pbkdf2(&password.0, &salt, 600_000);
    let mut file = OpenOptions::new().append(true).open(users_path)?;
    file.write_all(format!("{}:{}:{}\n", address, hex(&salt), hex(&digest)).as_bytes())?;
    file.sync_all()?;
    println!("Created mailbox {address}.");
    Ok(())
}

fn prompt(label: &str) -> io::Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut value = String::new();
    io::stdin().read_line(&mut value)?;
    Ok(value.trim_end_matches(['\r', '\n']).to_owned())
}
fn prompt_secret(label: &str) -> io::Result<SecretVec> {
    print!("{label}");
    io::stdout().flush()?;
    let terminal = io::stdin().is_terminal();
    if terminal {
        platform::set_terminal_echo(false)?;
    }
    let mut value = String::new();
    let read = io::stdin().read_line(&mut value);
    if terminal {
        platform::set_terminal_echo(true)?;
        println!();
    }
    if let Err(error) = read {
        unsafe {
            wipe(value.as_mut_vec());
        }
        return Err(error);
    }
    let password = value.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
    unsafe {
        wipe(value.as_mut_vec());
    }
    Ok(SecretVec(password))
}
fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}
fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').count() >= 2
        && domain.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
pub fn valid_address(address: &str, domain: &str) -> bool {
    let Some((local, host)) = address.rsplit_once('@') else {
        return false;
    };
    valid_local_part(local)
        && host.eq_ignore_ascii_case(domain)
        && !address.contains(['<', '>', '\r', '\n'])
}

fn valid_local_part(local: &str) -> bool {
    (1..=64).contains(&local.len())
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        && local
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && local
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && !local.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_name_becomes_a_vesper_address() {
        assert_eq!(
            address_for_name(" Morgan_91 ", LOCAL_DOMAIN).as_deref(),
            Some("morgan_91@vesper.test")
        );
    }

    #[test]
    fn mailbox_name_rejects_invalid_parts() {
        for value in [
            "",
            ".morgan",
            "morgan.",
            "morgan..mail",
            "two words",
            "@bob",
            "a/b",
        ] {
            assert!(
                address_for_name(value, LOCAL_DOMAIN).is_none(),
                "accepted {value:?}"
            );
        }
    }

    #[test]
    fn address_validation_requires_valid_local_part_and_domain() {
        assert!(valid_address("sam+notes@vesper.test", LOCAL_DOMAIN));
        assert!(!valid_address("bad..name@vesper.test", LOCAL_DOMAIN));
        assert!(!valid_address("sam@outside.test", LOCAL_DOMAIN));
    }
}

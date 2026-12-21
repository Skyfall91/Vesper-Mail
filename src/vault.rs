//! Vesper Mail's encrypted local key vault and public contact bundle format.

#[cfg(all(test, unix))]
use crate::platform::PermissionsMode;
use crate::platform::{self, OpenOptionsMode};
use std::{
    fs::{self, OpenOptions},
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

use crate::{
    crypto::aes_gcm,
    crypto::{Secret32, SecretVec, constant_time_eq, hex, pbkdf2, random_bytes, sha3_256, wipe},
    pqc::{
        mldsa,
        mlkem::{self, ParameterSet},
    },
    veil,
};

const VAULT_MAGIC: &[u8; 8] = b"VSPVLT1\0";
const SECRET_MAGIC: &[u8; 8] = b"VSPKEYS1";
const CONTACT_MAGIC: &[u8; 8] = b"VSPPUB1\0";
const KDF_ROUNDS: u32 = 600_000;
const MAX_VAULT_BYTES: usize = 32_000;
const MAX_IDENTITY_BYTES: usize = 320;
const MAX_PASSPHRASE_BYTES: usize = 128;
const CONTACT_DOMAIN: &[u8] = b"Vesper Mail public contact bundle v1\0";

pub struct UserKeys {
    pub identity: String,
    pub kem: mlkem::KeyPair,
    pub signing: mldsa::KeyPair,
}

pub struct PublicContact {
    pub identity: String,
    pub kem_public_key: Vec<u8>,
    pub signing_public_key: Vec<u8>,
}

impl PublicContact {
    pub fn recipient_fingerprint(&self) -> [u8; 32] {
        veil::recipient_fingerprint(&self.kem_public_key).unwrap()
    }
    pub fn sender_fingerprint(&self) -> [u8; 32] {
        veil::sender_fingerprint(&self.signing_public_key).unwrap()
    }
    pub fn bundle_fingerprint(&self) -> [u8; 32] {
        contact_fingerprint(
            &self.identity,
            &self.kem_public_key,
            &self.signing_public_key,
        )
    }
    pub fn encode(&self) -> Vec<u8> {
        let identity = self.identity.as_bytes();
        let mut out = Vec::with_capacity(
            8 + 2
                + identity.len()
                + 2
                + self.kem_public_key.len()
                + 2
                + self.signing_public_key.len()
                + 32,
        );
        out.extend_from_slice(CONTACT_MAGIC);
        put_u16(&mut out, identity.len() as u16);
        out.extend_from_slice(identity);
        put_u16(&mut out, self.kem_public_key.len() as u16);
        out.extend_from_slice(&self.kem_public_key);
        put_u16(&mut out, self.signing_public_key.len() as u16);
        out.extend_from_slice(&self.signing_public_key);
        let checksum = sha3_256(&out);
        out.extend_from_slice(&checksum);
        out
    }
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut reader = Reader { bytes, offset: 0 };
        if reader.take(8)? != CONTACT_MAGIC {
            return Err(invalid("not a Vesper Mail public key bundle"));
        }
        let identity_len = reader.u16()? as usize;
        if identity_len == 0 || identity_len > MAX_IDENTITY_BYTES {
            return Err(invalid("invalid public key identity length"));
        }
        let identity = std::str::from_utf8(reader.take(identity_len)?)
            .map_err(|_| invalid("public key identity is not UTF-8"))?
            .to_owned();
        validate_identity(&identity)?;
        let kem_len = reader.u16()? as usize;
        if kem_len != 1_568 {
            return Err(invalid("invalid ML-KEM-1024 public key length"));
        }
        let kem_public_key = reader.take(kem_len)?.to_vec();
        let signing_len = reader.u16()? as usize;
        if signing_len != 2_592 {
            return Err(invalid("invalid ML-DSA-87 public key length"));
        }
        let signing_public_key = reader.take(signing_len)?.to_vec();
        let checksum_end = reader.offset;
        let checksum = reader.take(32)?;
        if reader.offset != bytes.len()
            || !constant_time_eq(checksum, &sha3_256(&bytes[..checksum_end]))
        {
            return Err(invalid("public key bundle checksum failed"));
        }
        veil::recipient_fingerprint(&kem_public_key)
            .map_err(|_| invalid("invalid ML-KEM-1024 public key"))?;
        veil::sender_fingerprint(&signing_public_key)
            .map_err(|_| invalid("invalid ML-DSA-87 public key"))?;
        Ok(Self {
            identity,
            kem_public_key,
            signing_public_key,
        })
    }
}

pub fn create_vault(data_dir: &Path, identity: &str, password: Vec<u8>) -> io::Result<PathBuf> {
    create_vault_with_rounds(data_dir, identity, password, KDF_ROUNDS)
}

fn create_vault_with_rounds(
    data_dir: &Path,
    identity: &str,
    password: Vec<u8>,
    rounds: u32,
) -> io::Result<PathBuf> {
    validate_identity(identity)?;
    let password = SecretVec(password);
    if !(16..=MAX_PASSPHRASE_BYTES).contains(&password.0.len()) {
        return Err(invalid("vault passphrase must contain 16 to 128 bytes"));
    }
    let kem = mlkem::keygen(ParameterSet::MlKem1024)
        .map_err(|_| invalid("ML-KEM key generation failed"))?;
    let signing = mldsa::keygen().map_err(|_| invalid("ML-DSA key generation failed"))?;
    let identity_bytes = identity.as_bytes();
    let mut secret_payload = SecretVec(Vec::with_capacity(
        8 + identity_bytes.len() + 8 + kem.secret_key().len() + signing.secret_key().len(),
    ));
    secret_payload.0.extend_from_slice(SECRET_MAGIC);
    put_u16(&mut secret_payload.0, identity_bytes.len() as u16);
    secret_payload.0.extend_from_slice(identity_bytes);
    put_u32(&mut secret_payload.0, kem.secret_key().len() as u32);
    secret_payload.0.extend_from_slice(kem.secret_key());
    put_u32(&mut secret_payload.0, signing.secret_key().len() as u32);
    secret_payload.0.extend_from_slice(signing.secret_key());
    let file_bytes = encrypt_vault_payload(&secret_payload.0, &password.0, rounds)?;
    let signer_id = veil::sender_fingerprint(signing.public_key())
        .map_err(|_| invalid("ML-DSA key fingerprint failed"))?;
    let keys_dir = data_dir.join("keys");
    fs::create_dir_all(&keys_dir)?;
    platform::set_private_dir(&keys_dir)?;
    let path = keys_dir.join(format!("{}.vault", hex(&signer_id)));
    write_new_private(&path, &file_bytes)?;
    Ok(path)
}

pub fn load_vault(path: &Path, password: Vec<u8>) -> io::Result<UserKeys> {
    load_vault_with_rounds(path, password, KDF_ROUNDS)
}

fn load_vault_with_rounds(path: &Path, password: Vec<u8>, rounds: u32) -> io::Result<UserKeys> {
    let password = SecretVec(password);
    if password.0.is_empty() || password.0.len() > MAX_PASSPHRASE_BYTES {
        return Err(invalid("vault passphrase must contain 1 to 128 bytes"));
    }
    let metadata = fs::metadata(path)?;
    if metadata.len() as usize > MAX_VAULT_BYTES {
        return Err(invalid("vault file exceeds size limit"));
    }
    platform::check_private_file(path, "vault permissions must be owner-only (0600)")?;
    let file = fs::read(path)?;
    let mut secret_payload = decrypt_vault_payload(&file, &password.0, rounds)?;
    let mut reader = Reader {
        bytes: &secret_payload.0,
        offset: 0,
    };
    if reader.take(8)? != SECRET_MAGIC {
        return Err(invalid("invalid vault payload"));
    }
    let identity_len = reader.u16()? as usize;
    if identity_len == 0 || identity_len > MAX_IDENTITY_BYTES {
        return Err(invalid("invalid vault identity length"));
    }
    let identity = std::str::from_utf8(reader.take(identity_len)?)
        .map_err(|_| invalid("vault identity is not UTF-8"))?
        .to_owned();
    validate_identity(&identity)?;
    let kem_len = reader.u32()? as usize;
    if kem_len != 3_168 {
        return Err(invalid("invalid ML-KEM secret key length"));
    }
    let kem_secret = SecretVec(reader.take(kem_len)?.to_vec());
    let signing_len = reader.u32()? as usize;
    if signing_len != 4_896 {
        return Err(invalid("invalid ML-DSA secret key length"));
    }
    let signing_secret = reader.take(signing_len)?.to_vec();
    if reader.offset != secret_payload.0.len() {
        return Err(invalid("trailing bytes in vault payload"));
    }
    wipe(&mut secret_payload.0);
    let kem = mlkem::KeyPair::from_secret_key(ParameterSet::MlKem1024, &kem_secret.0)
        .map_err(|_| invalid("invalid ML-KEM secret key"))?;
    let signing = mldsa::KeyPair::from_secret_key(signing_secret)
        .map_err(|_| invalid("invalid ML-DSA secret key"))?;
    Ok(UserKeys {
        identity,
        kem,
        signing,
    })
}

pub fn export_contact(path: &Path, keys: &UserKeys) -> io::Result<()> {
    let contact = PublicContact {
        identity: keys.identity.clone(),
        kem_public_key: keys.kem.public_key().to_vec(),
        signing_public_key: keys.signing.public_key().to_vec(),
    };
    write_new_public(path, &contact.encode())
}

pub fn read_contact(path: &Path) -> io::Result<PublicContact> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > 5_000 {
        return Err(invalid("public key bundle exceeds size limit"));
    }
    PublicContact::decode(&fs::read(path)?)
}

pub fn read_passphrase(prompt: &str) -> io::Result<Vec<u8>> {
    print!("{prompt}");
    io::stdout().flush()?;
    let terminal = io::stdin().is_terminal();
    if terminal {
        platform::set_terminal_echo(false)?;
    }
    let mut line = String::new();
    let read = io::stdin().read_line(&mut line);
    if terminal {
        platform::set_terminal_echo(true)?;
        println!();
    }
    if let Err(error) = read {
        unsafe {
            wipe(line.as_mut_vec());
        }
        return Err(error);
    }
    let passphrase = line.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
    unsafe {
        wipe(line.as_mut_vec());
    }
    Ok(passphrase)
}

pub fn write_new_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

pub fn write_new_public(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

fn encrypt_vault_payload(payload: &[u8], password: &[u8], rounds: u32) -> io::Result<Vec<u8>> {
    let salt = random_bytes::<16>()?;
    let nonce = random_bytes::<12>()?;
    let mut header = Vec::with_capacity(40);
    header.extend_from_slice(VAULT_MAGIC);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    put_u32(&mut header, payload.len() as u32);
    let key = Secret32(pbkdf2(password, &salt, rounds));
    let sealed = aes_gcm::encrypt(&key.0, &nonce, &header, payload);
    let mut out = header;
    out.extend_from_slice(&sealed.ciphertext);
    out.extend_from_slice(&sealed.tag);
    Ok(out)
}

fn decrypt_vault_payload(file: &[u8], password: &[u8], rounds: u32) -> io::Result<SecretVec> {
    if file.len() < 56 || file.len() > MAX_VAULT_BYTES {
        return Err(invalid("invalid vault file size"));
    }
    let mut reader = Reader {
        bytes: file,
        offset: 0,
    };
    if reader.take(8)? != VAULT_MAGIC {
        return Err(invalid("not a Vesper Mail key vault"));
    }
    let salt: [u8; 16] = reader.take(16)?.try_into().unwrap();
    let nonce: [u8; 12] = reader.take(12)?.try_into().unwrap();
    let payload_len = reader.u32()? as usize;
    if payload_len > MAX_VAULT_BYTES || file.len() != 40 + payload_len + 16 {
        return Err(invalid("invalid vault payload size"));
    }
    let ciphertext = reader.take(payload_len)?;
    let tag: [u8; 16] = reader.take(16)?.try_into().unwrap();
    let key = Secret32(pbkdf2(password, &salt, rounds));
    let plaintext =
        aes_gcm::decrypt(&key.0, &nonce, &file[..40], ciphertext, &tag).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vault passphrase is wrong or file was modified",
            )
        })?;
    Ok(SecretVec(plaintext))
}

fn contact_fingerprint(identity: &str, kem: &[u8], signing: &[u8]) -> [u8; 32] {
    let mut input =
        Vec::with_capacity(CONTACT_DOMAIN.len() + identity.len() + kem.len() + signing.len());
    input.extend_from_slice(CONTACT_DOMAIN);
    input.extend_from_slice(identity.as_bytes());
    input.extend_from_slice(kem);
    input.extend_from_slice(signing);
    sha3_256(&input)
}

fn validate_identity(identity: &str) -> io::Result<()> {
    if identity.is_empty()
        || identity.len() > MAX_IDENTITY_BYTES
        || identity.chars().any(char::is_control)
    {
        return Err(invalid(
            "identity is empty, too long, or contains control characters",
        ));
    }
    let Some((local, domain)) = identity.rsplit_once('@') else {
        return Err(invalid("identity must be an email address"));
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.split('.').count() < 2
        || identity.contains([' ', '<', '>'])
    {
        return Err(invalid("identity must be a complete email address"));
    }
    Ok(())
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}
fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| invalid("truncated key material"))?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| invalid("truncated key material"))?;
        self.offset = end;
        Ok(value)
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_payload_authenticates_and_roundtrips() {
        let payload = b"Vesper Mail private test key material";
        let mut encrypted =
            encrypt_vault_payload(payload, b"correct horse battery staple", 32).unwrap();
        assert_eq!(
            decrypt_vault_payload(&encrypted, b"correct horse battery staple", 32)
                .unwrap()
                .0,
            payload
        );
        assert!(decrypt_vault_payload(&encrypted, b"wrong passphrase", 32).is_err());
        encrypted[10] ^= 0x80;
        assert!(decrypt_vault_payload(&encrypted, b"correct horse battery staple", 32).is_err());
    }

    #[test]
    fn public_contact_bundle_checksum_and_fingerprints() {
        let kem = mlkem::keygen(ParameterSet::MlKem1024).unwrap();
        let signing = mldsa::keygen().unwrap();
        let contact = PublicContact {
            identity: "alice@example.test".to_owned(),
            kem_public_key: kem.public_key().to_vec(),
            signing_public_key: signing.public_key().to_vec(),
        };
        let bytes = contact.encode();
        let decoded = PublicContact::decode(&bytes).unwrap();
        assert_eq!(decoded.identity, contact.identity);
        assert_eq!(decoded.kem_public_key, contact.kem_public_key);
        assert_eq!(decoded.signing_public_key, contact.signing_public_key);
        assert_eq!(decoded.bundle_fingerprint(), contact.bundle_fingerprint());
        let mut corrupt = bytes;
        corrupt[15] ^= 1;
        assert!(PublicContact::decode(&corrupt).is_err());
    }

    #[test]
    fn encrypted_key_vault_reopens_both_post_quantum_keypairs() {
        let dir = std::env::temp_dir().join(format!(
            "vesper-mail-vault-test-{}",
            hex(&random_bytes::<8>().unwrap())
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = create_vault_with_rounds(
            &dir,
            "alice@example.test",
            b"strong test passphrase".to_vec(),
            32,
        )
        .unwrap();
        let restored =
            load_vault_with_rounds(&path, b"strong test passphrase".to_vec(), 32).unwrap();
        assert_eq!(restored.identity, "alice@example.test");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(load_vault_with_rounds(&path, b"wrong test passphrase".to_vec(), 32).is_err());
        let (ciphertext, shared) =
            mlkem::encapsulate(ParameterSet::MlKem1024, restored.kem.public_key()).unwrap();
        assert_eq!(restored.kem.decapsulate(&ciphertext).unwrap(), shared);
        let message = b"vault-reopened signature";
        let signature = mldsa::sign(restored.signing.secret_key(), message, b"vault-test").unwrap();
        assert!(mldsa::verify(
            restored.signing.public_key(),
            message,
            b"vault-test",
            &signature
        ));
        drop(restored);
        fs::remove_dir_all(dir).unwrap();
    }
}

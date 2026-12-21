//! Browser-facing ABI for the self-written Vesper Mail cryptography.
//! Entropy is supplied by the browser's operating-system-backed CSPRNG.

#[path = "../../../src/crypto.rs"]
pub mod crypto;
#[path = "../../../src/pqc/mldsa.rs"]
pub mod mldsa;
#[path = "../../../src/pqc/mlkem.rs"]
pub mod mlkem;
#[path = "../../../src/platform.rs"]
pub mod platform;
pub mod pqc {
    pub use crate::{mldsa, mlkem};
}
#[path = "../../../src/veil.rs"]
pub mod veil;

#[unsafe(no_mangle)]
pub extern "C" fn vesper_webcrypto_abi_version() -> u32 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn vesper_alloc(length: usize) -> *mut u8 {
    if length == 0 || length > MAX_ABI_BUFFER {
        return core::ptr::null_mut();
    }
    let Ok(layout) = Layout::array::<u8>(length) else {
        return core::ptr::null_mut();
    };
    unsafe { alloc(layout) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_dealloc(pointer: *mut u8, capacity: usize) {
    if !pointer.is_null() && capacity > 0 && capacity <= MAX_ABI_BUFFER {
        if let Ok(layout) = Layout::array::<u8>(capacity) {
            wipe(unsafe { slice::from_raw_parts_mut(pointer, capacity) });
            unsafe { dealloc(pointer, layout) };
        }
    }
}

use crate::{
    crypto::{Secret32, SecretVec, aes_gcm, pbkdf2, wipe},
    mlkem::ParameterSet,
};
use core::slice;
use std::alloc::{Layout, alloc, dealloc};

const KEY_MAGIC: &[u8; 8] = b"VSPWEBK1";
const VAULT_MAGIC: &[u8; 8] = b"VSPVLT1\0";
const SECRET_MAGIC: &[u8; 8] = b"VSPKEYS1";
const CONTACT_MAGIC: &[u8; 8] = b"VSPPUB1\0";
const KDF_ROUNDS: u32 = 600_000;
const MAX_ABI_BUFFER: usize = 24 * 1024 * 1024;
const MAX_PASSPHRASE_BYTES: usize = 128;
const MAX_VAULT_BYTES: usize = 32_000;

unsafe fn input<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len > MAX_ABI_BUFFER {
        None
    } else if len == 0 {
        Some(&[])
    } else if ptr.is_null() {
        None
    } else {
        Some(unsafe { slice::from_raw_parts(ptr, len) })
    }
}
unsafe fn output(ptr: *mut u8, cap: usize, bytes: &[u8]) -> isize {
    if cap > MAX_ABI_BUFFER || bytes.len() > cap || (ptr.is_null() && !bytes.is_empty()) {
        return -1;
    }
    if !bytes.is_empty() {
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len()) };
    }
    bytes.len() as isize
}
fn read_u16(bytes: &[u8], at: &mut usize) -> Option<usize> {
    let b = bytes.get(*at..*at + 2)?;
    *at += 2;
    Some(u16::from_be_bytes(b.try_into().ok()?) as usize)
}
fn read_u32(bytes: &[u8], at: &mut usize) -> Option<usize> {
    let b = bytes.get(*at..*at + 4)?;
    *at += 4;
    Some(u32::from_be_bytes(b.try_into().ok()?) as usize)
}
fn push_u16(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u16).to_be_bytes());
}
fn push_u32(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u32).to_be_bytes());
}
fn decode_keys(bytes: &[u8]) -> Option<(String, SecretVec, SecretVec)> {
    if bytes.get(..8)? != KEY_MAGIC {
        return None;
    }
    let mut at = 8;
    let id_len = read_u16(bytes, &mut at)?;
    let identity = core::str::from_utf8(bytes.get(at..at.checked_add(id_len)?)?)
        .ok()?
        .to_owned();
    at += id_len;
    let kem_len = read_u32(bytes, &mut at)?;
    if kem_len != 3168 {
        return None;
    }
    let kem = SecretVec(bytes.get(at..at.checked_add(kem_len)?)?.to_vec());
    at += kem_len;
    let sig_len = read_u32(bytes, &mut at)?;
    if sig_len != 4896 {
        return None;
    }
    let signing = SecretVec(bytes.get(at..at.checked_add(sig_len)?)?.to_vec());
    at += sig_len;
    if at != bytes.len() || identity.is_empty() || !identity.contains('@') {
        return None;
    }
    Some((identity, kem, signing))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_key_identity(
    keys: *const u8,
    keys_len: usize,
    out: *mut u8,
    cap: usize,
) -> isize {
    let Some(bytes) = (unsafe { input(keys, keys_len) }) else {
        return -1;
    };
    let Some((identity, _kem, _signing)) = decode_keys(bytes) else {
        return -2;
    };
    unsafe { output(out, cap, identity.as_bytes()) }
}
fn encode_keys(identity: &str, kem: &[u8], signing: &[u8]) -> SecretVec {
    let mut out = Vec::with_capacity(16 + identity.len() + kem.len() + signing.len());
    out.extend_from_slice(KEY_MAGIC);
    push_u16(&mut out, identity.len());
    out.extend_from_slice(identity.as_bytes());
    push_u32(&mut out, kem.len());
    out.extend_from_slice(kem);
    push_u32(&mut out, signing.len());
    out.extend_from_slice(signing);
    SecretVec(out)
}

/// Input entropy: 32-byte ML-KEM d, 32-byte ML-KEM z, 32-byte ML-DSA xi.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_keygen(
    identity: *const u8,
    identity_len: usize,
    entropy: *const u8,
    entropy_len: usize,
    out: *mut u8,
    cap: usize,
) -> isize {
    let Some(id) = (unsafe { input(identity, identity_len) }) else {
        return -1;
    };
    let Some(seed) = (unsafe { input(entropy, entropy_len) }) else {
        return -1;
    };
    if seed.len() != 96 || id.is_empty() || id.len() > 320 {
        return -2;
    }
    let Ok(identity) = core::str::from_utf8(id) else {
        return -3;
    };
    let (Ok(kem), Ok(sign)) = (
        crate::mlkem::keygen_from_seeds(
            ParameterSet::MlKem1024,
            seed[..32].try_into().unwrap(),
            seed[32..64].try_into().unwrap(),
        ),
        crate::mldsa::keygen_from_seed(seed[64..].try_into().unwrap()),
    ) else {
        return -4;
    };
    let signing_secret = SecretVec(sign.1);
    let result = encode_keys(identity, kem.secret_key(), &signing_secret.0);
    unsafe { output(out, cap, &result.0) }
}

/// Encrypt an existing browser key bundle into the desktop-compatible EVLT001 vault.
/// Entropy is 16-byte salt followed by a 12-byte nonce.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_vault_create(
    keys: *const u8,
    keys_len: usize,
    password: *const u8,
    password_len: usize,
    entropy: *const u8,
    entropy_len: usize,
    out: *mut u8,
    cap: usize,
) -> isize {
    let (Some(kb), Some(pass), Some(random)) = (
        unsafe { input(keys, keys_len) },
        unsafe { input(password, password_len) },
        unsafe { input(entropy, entropy_len) },
    ) else {
        return -1;
    };
    if random.len() != 28 || pass.is_empty() || pass.len() > MAX_PASSPHRASE_BYTES {
        return -2;
    }
    let Some((identity, kem_sk, sign_sk)) = decode_keys(kb) else {
        return -3;
    };
    let mut payload = SecretVec(Vec::new());
    payload.0.extend_from_slice(SECRET_MAGIC);
    push_u16(&mut payload.0, identity.len());
    payload.0.extend_from_slice(identity.as_bytes());
    push_u32(&mut payload.0, kem_sk.0.len());
    payload.0.extend_from_slice(&kem_sk.0);
    push_u32(&mut payload.0, sign_sk.0.len());
    payload.0.extend_from_slice(&sign_sk.0);
    let mut header = Vec::with_capacity(40);
    header.extend_from_slice(VAULT_MAGIC);
    header.extend_from_slice(&random[..28]);
    push_u32(&mut header, payload.0.len());
    let key = Secret32(pbkdf2(pass, &random[..16], KDF_ROUNDS));
    let nonce: [u8; 12] = random[16..].try_into().unwrap();
    let sealed = aes_gcm::encrypt(&key.0, &nonce, &header, &payload.0);
    let mut result = header;
    result.extend_from_slice(&sealed.ciphertext);
    result.extend_from_slice(&sealed.tag);
    unsafe { output(out, cap, &result) }
}

/// Decrypt a desktop-compatible key vault; returns VSPWEBK1 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_vault_open(
    vault: *const u8,
    vault_len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut u8,
    cap: usize,
) -> isize {
    let (Some(file), Some(pass)) = (unsafe { input(vault, vault_len) }, unsafe {
        input(password, password_len)
    }) else {
        return -1;
    };
    if file.len() < 56
        || file.len() > MAX_VAULT_BYTES
        || pass.is_empty()
        || pass.len() > MAX_PASSPHRASE_BYTES
        || file.get(..8) != Some(VAULT_MAGIC)
    {
        return -2;
    }
    let payload_len = u32::from_be_bytes(file[36..40].try_into().unwrap()) as usize;
    if payload_len > MAX_VAULT_BYTES || file.len() != 40 + payload_len + 16 {
        return -3;
    }
    let salt = &file[8..24];
    let nonce: [u8; 12] = file[24..36].try_into().unwrap();
    let key = Secret32(pbkdf2(pass, salt, KDF_ROUNDS));
    let tag: [u8; 16] = file[file.len() - 16..].try_into().unwrap();
    let Some(mut payload) = aes_gcm::decrypt(
        &key.0,
        &nonce,
        &file[..40],
        &file[40..file.len() - 16],
        &tag,
    )
    .map(SecretVec) else {
        return -4;
    };
    if payload.0.get(..8) != Some(SECRET_MAGIC) {
        return -5;
    }
    let mut at = 8;
    let Some(id_len) = read_u16(&payload.0, &mut at) else {
        return -5;
    };
    let Some(id_bytes) = payload.0.get(at..at + id_len) else {
        return -5;
    };
    at += id_len;
    let Ok(identity) = core::str::from_utf8(id_bytes) else {
        return -5;
    };
    let Some(kem_len) = read_u32(&payload.0, &mut at) else {
        return -5;
    };
    let Some(kem) = payload.0.get(at..at + kem_len) else {
        return -5;
    };
    at += kem_len;
    let Some(sign_len) = read_u32(&payload.0, &mut at) else {
        return -5;
    };
    let Some(sign) = payload.0.get(at..at + sign_len) else {
        return -5;
    };
    at += sign_len;
    if at != payload.0.len() {
        return -5;
    }
    let (Ok(_), Ok(_)) = (
        crate::mlkem::KeyPair::from_secret_key(ParameterSet::MlKem1024, kem),
        crate::mldsa::KeyPair::from_secret_key(sign.to_vec()),
    ) else {
        return -6;
    };
    let result = encode_keys(identity, kem, sign);
    wipe(&mut payload.0);
    unsafe { output(out, cap, &result.0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_contact_export(
    keys: *const u8,
    keys_len: usize,
    out: *mut u8,
    cap: usize,
) -> isize {
    let Some(kb) = (unsafe { input(keys, keys_len) }) else {
        return -1;
    };
    let Some((identity, kem, sign)) = decode_keys(kb) else {
        return -2;
    };
    let (Ok(kem), Ok(sign)) = (
        crate::mlkem::KeyPair::from_secret_key(ParameterSet::MlKem1024, &kem.0),
        crate::mldsa::KeyPair::from_secret_key(sign.0.clone()),
    ) else {
        return -3;
    };
    let mut bytes = Vec::new();
    bytes.extend_from_slice(CONTACT_MAGIC);
    push_u16(&mut bytes, identity.len());
    bytes.extend_from_slice(identity.as_bytes());
    push_u16(&mut bytes, kem.public_key().len());
    bytes.extend_from_slice(kem.public_key());
    push_u16(&mut bytes, sign.public_key().len());
    bytes.extend_from_slice(sign.public_key());
    let checksum = crate::crypto::sha3_256(&bytes);
    bytes.extend_from_slice(&checksum);
    unsafe { output(out, cap, &bytes) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_contact_inspect(
    contact: *const u8,
    contact_len: usize,
    out: *mut u8,
    cap: usize,
) -> isize {
    let Some(bytes) = (unsafe { input(contact, contact_len) }) else {
        return -1;
    };
    let Some((identity, kem, signing)) = decode_contact(bytes) else {
        return -2;
    };
    let Ok(_) = crate::mlkem::encapsulate_with_message(ParameterSet::MlKem1024, &kem, &[7; 32])
    else {
        return -3;
    };
    let Ok(fingerprint) = veil::sender_fingerprint(&signing) else {
        return -3;
    };
    let mut result = identity.into_bytes();
    result.push(0);
    result.extend_from_slice(&fingerprint);
    unsafe { output(out, cap, &result) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_inspect(
    envelope: *const u8,
    envelope_len: usize,
    out: *mut u8,
    cap: usize,
) -> isize {
    let Some(bytes) = (unsafe { input(envelope, envelope_len) }) else {
        return -1;
    };
    let Ok(sender) = veil::inspect(bytes) else {
        return -2;
    };
    let mut result = sender.identity.into_bytes();
    result.push(0);
    result.extend_from_slice(&sender.fingerprint);
    unsafe { output(out, cap, &result) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_open(
    envelope: *const u8,
    envelope_len: usize,
    keys: *const u8,
    keys_len: usize,
    fingerprint: *const u8,
    fingerprint_len: usize,
    out: *mut u8,
    cap: usize,
) -> isize {
    let (Some(bytes), Some(kb), Some(fp)) = (
        unsafe { input(envelope, envelope_len) },
        unsafe { input(keys, keys_len) },
        unsafe { input(fingerprint, fingerprint_len) },
    ) else {
        return -1;
    };
    if fp.len() != 32 {
        return -2;
    }
    let Some((_identity, kem, _sign)) = decode_keys(kb) else {
        return -3;
    };
    let Ok(key) = crate::mlkem::KeyPair::from_secret_key(ParameterSet::MlKem1024, &kem.0) else {
        return -3;
    };
    let fp: &[u8; 32] = fp.try_into().unwrap();
    let Ok(opened) = veil::open(bytes, fp, &key) else {
        return -4;
    };
    let plaintext = SecretVec(opened.plaintext);
    unsafe { output(out, cap, &plaintext.0) }
}

/// Seal to one public EIGPUB1 contact bundle. Entropy is 120 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_seal(
    keys: *const u8,
    keys_len: usize,
    contact: *const u8,
    contact_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    entropy: *const u8,
    entropy_len: usize,
    out: *mut u8,
    cap: usize,
) -> isize {
    let (Some(kb), Some(cb), Some(plain), Some(random)) = (
        unsafe { input(keys, keys_len) },
        unsafe { input(contact, contact_len) },
        unsafe { input(plaintext, plaintext_len) },
        unsafe { input(entropy, entropy_len) },
    ) else {
        return -1;
    };
    if random.len() != 120 {
        return -2;
    }
    let Some((identity, _kem, sign)) = decode_keys(kb) else {
        return -3;
    };
    let Some((_contact_id, recipient_kem, _)) = decode_contact(cb) else {
        return -4;
    };
    let Ok(signing) = crate::mldsa::KeyPair::from_secret_key(sign.0.clone()) else {
        return -3;
    };
    let recipient_keys: [&[u8]; 1] = [&recipient_kem];
    let Ok(result) = veil::seal_with_randomness(
        &identity,
        signing.public_key(),
        signing.secret_key(),
        &recipient_keys,
        plain,
        random,
    ) else {
        return -5;
    };
    unsafe { output(out, cap, &result) }
}
fn decode_contact(bytes: &[u8]) -> Option<(String, Vec<u8>, Vec<u8>)> {
    if bytes.get(..8)? != CONTACT_MAGIC {
        return None;
    }
    let mut at = 8;
    let id_len = read_u16(bytes, &mut at)?;
    let id = core::str::from_utf8(bytes.get(at..at + id_len)?)
        .ok()?
        .to_owned();
    at += id_len;
    let kem_len = read_u16(bytes, &mut at)?;
    if kem_len != 1568 {
        return None;
    }
    let kem = bytes.get(at..at + kem_len)?.to_vec();
    at += kem_len;
    let sign_len = read_u16(bytes, &mut at)?;
    if sign_len != 2592 {
        return None;
    }
    let sign = bytes.get(at..at + sign_len)?.to_vec();
    at += sign_len;
    let checksum = bytes.get(at..at + 32)?;
    if at + 32 != bytes.len() || checksum != crate::crypto::sha3_256(&bytes[..at]) {
        return None;
    }
    Some((id, kem, sign))
}

#[cfg(test)]
mod abi_tests {
    #[test]
    fn allocator_rejects_oversized_buffers_and_frees_exact_layouts() {
        let pointer = super::vesper_alloc(256);
        assert!(!pointer.is_null());
        unsafe {
            pointer.write_bytes(0x5a, 256);
            super::vesper_dealloc(pointer, 256);
        }
        assert!(super::vesper_alloc(super::MAX_ABI_BUFFER + 1).is_null());
    }

    #[test]
    fn key_identity_reader_returns_only_a_validated_bundle_identity() {
        let identity = b"alice@example.test";
        let mut keys = super::KEY_MAGIC.to_vec();
        keys.extend_from_slice(&(identity.len() as u16).to_be_bytes());
        keys.extend_from_slice(identity);
        keys.extend_from_slice(&3168u32.to_be_bytes());
        keys.extend_from_slice(&[0; 3168]);
        keys.extend_from_slice(&4896u32.to_be_bytes());
        keys.extend_from_slice(&[0; 4896]);
        let mut output = [0; 64];
        let written = unsafe {
            super::vesper_key_identity(keys.as_ptr(), keys.len(), output.as_mut_ptr(), output.len())
        };
        assert_eq!(written, identity.len() as isize);
        assert_eq!(&output[..identity.len()], identity);
        assert_eq!(
            unsafe {
                super::vesper_key_identity(keys.as_ptr(), 8, output.as_mut_ptr(), output.len())
            },
            -2
        );
    }
}

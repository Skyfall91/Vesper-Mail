//! Vesper Veil v1: Vesper Mail's signed, end-to-end encrypted MIME payload.
//! Vesper Veil is a proprietary binary envelope carried inside the Vesper Mail message format.

use std::fmt;

use crate::{
    crypto::aes_gcm,
    crypto::{Secret32, SecretVec, constant_time_eq, hkdf_sha256, random_vec, sha3_256, wipe},
    pqc::{
        mldsa,
        mlkem::{self, ParameterSet},
    },
};

const MAGIC: &[u8; 8] = b"VSPVEIL\0";
const VERSION: u8 = 1;
const SUITE_ML_KEM_1024_ML_DSA_87_AES_256_GCM: u8 = 1;
const KEM_PUBLIC_KEY_LEN: usize = 1_568;
const KEM_CIPHERTEXT_LEN: usize = 1_568;
const SIGNING_PUBLIC_KEY_LEN: usize = 2_592;
const SIGNATURE_LEN: usize = 4_627;
const CONTENT_KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const MAX_RECIPIENTS: usize = 64;
const MAX_IDENTITY_LEN: usize = 320;
// Keep the base64 envelope below the 24 MiB PULSE frame limit.
const MAX_PLAINTEXT_LEN: usize = 14 * 1024 * 1024;
const KEM_ID_DOMAIN: &[u8] = b"Vesper Veil/recipient/ML-KEM-1024/v1\0";
const SIGNER_ID_DOMAIN: &[u8] = b"Vesper Veil/signer/ML-DSA-87/v1\0";
const SIGNATURE_DOMAIN: &[u8] = b"Vesper Veil/signature/v1\0";
const SIGNATURE_CONTEXT: &[u8] = b"Vesper Veil v1";
const WRAP_INFO: &[u8] = b"Vesper Veil content key wrap AES-256-GCM v1";
const WRAP_AAD_DOMAIN: &[u8] = b"Vesper Veil/wrap/v1\0";
const MIME_TYPE: &str = "application/vnd.vesper.veil";

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct VeilError(&'static str);

impl fmt::Display for VeilError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for VeilError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SenderInfo {
    pub identity: String,
    pub fingerprint: [u8; 32],
}

#[derive(Debug, Eq, PartialEq)]
pub struct OpenedMessage {
    pub sender: SenderInfo,
    pub plaintext: Vec<u8>,
}

pub fn sender_fingerprint(public_key: &[u8]) -> Result<[u8; 32], VeilError> {
    if public_key.len() != SIGNING_PUBLIC_KEY_LEN {
        return Err(VeilError("invalid ML-DSA-87 public key length"));
    }
    Ok(fingerprint(SIGNER_ID_DOMAIN, public_key))
}

pub fn recipient_fingerprint(public_key: &[u8]) -> Result<[u8; 32], VeilError> {
    if public_key.len() != KEM_PUBLIC_KEY_LEN {
        return Err(VeilError("invalid ML-KEM-1024 public key length"));
    }
    Ok(fingerprint(KEM_ID_DOMAIN, public_key))
}

struct RecipientRow {
    fingerprint: [u8; 32],
    kem_ciphertext: Vec<u8>,
    wrap_nonce: [u8; 12],
    wrapped_key: Vec<u8>,
}

struct RecipientEntry<'a> {
    fingerprint: [u8; 32],
    kem_ciphertext: &'a [u8],
    wrap_nonce: [u8; 12],
    wrapped_key: &'a [u8],
}

struct Parsed<'a> {
    sender: SenderInfo,
    recipients: Vec<RecipientEntry<'a>>,
    body_nonce: [u8; 12],
    body_aad: &'a [u8],
    body_ciphertext: &'a [u8],
    body_tag: [u8; 16],
}

/// Encrypt an inner message for ML-KEM-1024 recipients and sign the complete envelope with ML-DSA-87.
/// Recipient keys are sorted by fingerprint to give every envelope a single canonical encoding.
pub fn seal(
    sender_identity: &str,
    sender_public_key: &[u8],
    sender_secret_key: &[u8],
    recipient_public_keys: &[&[u8]],
    plaintext: &[u8],
) -> Result<Vec<u8>, VeilError> {
    if recipient_public_keys.is_empty() || recipient_public_keys.len() > MAX_RECIPIENTS {
        return Err(VeilError("recipient count must be between 1 and 64"));
    }
    let needed = 76 + 44 * recipient_public_keys.len();
    let material =
        SecretVec(random_vec(needed).map_err(|_| VeilError("secure random source unavailable"))?);
    seal_with_randomness(
        sender_identity,
        sender_public_key,
        sender_secret_key,
        recipient_public_keys,
        plaintext,
        &material.0,
    )
}

/// Seal with CSPRNG material supplied by the caller. Browser clients fill it from the OS-backed
/// `crypto.getRandomValues` source; the required length is 76 + 44 bytes for each recipient.
pub fn seal_with_randomness(
    sender_identity: &str,
    sender_public_key: &[u8],
    sender_secret_key: &[u8],
    recipient_public_keys: &[&[u8]],
    plaintext: &[u8],
    random_material: &[u8],
) -> Result<Vec<u8>, VeilError> {
    if recipient_public_keys.is_empty() || recipient_public_keys.len() > MAX_RECIPIENTS {
        return Err(VeilError("recipient count must be between 1 and 64"));
    }
    if random_material.len() != 76 + 44 * recipient_public_keys.len() {
        return Err(VeilError("invalid Vesper Veil randomness length"));
    }
    let mut entropy = Entropy {
        bytes: random_material,
        offset: 0,
    };
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(VeilError("message exceeds Vesper Veil size limit"));
    }
    let identity = sender_identity.as_bytes();
    if identity.is_empty()
        || identity.len() > MAX_IDENTITY_LEN
        || sender_identity.chars().any(char::is_control)
    {
        return Err(VeilError(
            "sender identity is empty, too long, or contains control characters",
        ));
    }
    if sender_public_key.len() != SIGNING_PUBLIC_KEY_LEN
        || mldsa::public_key_from_secret(sender_secret_key)
            .map_err(|_| VeilError("invalid ML-DSA secret key"))?
            != sender_public_key
    {
        return Err(VeilError("sender public and private keys do not match"));
    }

    let sender_fingerprint = fingerprint(SIGNER_ID_DOMAIN, sender_public_key);
    let mut recipients = Vec::with_capacity(recipient_public_keys.len());
    for public_key in recipient_public_keys {
        if public_key.len() != KEM_PUBLIC_KEY_LEN {
            return Err(VeilError("invalid ML-KEM-1024 recipient key length"));
        }
        recipients.push((fingerprint(KEM_ID_DOMAIN, public_key), *public_key));
    }
    recipients.sort_by_key(|(id, _)| *id);
    if recipients.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(VeilError("duplicate Vesper Veil recipient key"));
    }

    let content_key = Secret32(entropy.take::<32>()?);
    let mut rows = Vec::with_capacity(recipients.len());
    for (recipient_id, public_key) in recipients {
        let kem_message = Secret32(entropy.take::<32>()?);
        let (kem_ciphertext, shared_secret) =
            mlkem::encapsulate_with_message(ParameterSet::MlKem1024, public_key, &kem_message.0)
                .map_err(|_| VeilError("ML-KEM recipient encapsulation failed"))?;
        let shared_secret = Secret32(shared_secret);
        let wrap_salt = wrap_salt(&sender_fingerprint, &recipient_id);
        let mut wrap_key_bytes = hkdf_sha256(&shared_secret.0, &wrap_salt, WRAP_INFO, 32)
            .ok_or(VeilError("content key derivation failed"))?;
        let mut wrap_key_array = [0; 32];
        wrap_key_array.copy_from_slice(&wrap_key_bytes);
        wipe(&mut wrap_key_bytes);
        let wrap_key = Secret32(wrap_key_array);
        let wrap_nonce = entropy.take::<12>()?;
        let aad = wrap_aad(&sender_fingerprint, &recipient_id, &kem_ciphertext);
        let sealed_key = aes_gcm::encrypt(&wrap_key.0, &wrap_nonce, &aad, &content_key.0);
        let mut wrapped_key = sealed_key.ciphertext;
        wrapped_key.extend_from_slice(&sealed_key.tag);
        rows.push(RecipientRow {
            fingerprint: recipient_id,
            kem_ciphertext,
            wrap_nonce,
            wrapped_key,
        });
    }

    let body_nonce = entropy.take::<12>()?;
    let mut envelope = Vec::with_capacity(8 + plaintext.len() + rows.len() * 1_700 + 8_000);
    envelope.extend_from_slice(MAGIC);
    envelope.push(VERSION);
    envelope.push(SUITE_ML_KEM_1024_ML_DSA_87_AES_256_GCM);
    envelope.extend_from_slice(&sender_fingerprint);
    put_u16(&mut envelope, identity.len() as u16);
    envelope.extend_from_slice(identity);
    put_u16(&mut envelope, sender_public_key.len() as u16);
    envelope.extend_from_slice(sender_public_key);
    put_u16(&mut envelope, rows.len() as u16);
    for row in &rows {
        envelope.extend_from_slice(&row.fingerprint);
        put_u16(&mut envelope, row.kem_ciphertext.len() as u16);
        envelope.extend_from_slice(&row.kem_ciphertext);
        envelope.extend_from_slice(&row.wrap_nonce);
        put_u16(&mut envelope, row.wrapped_key.len() as u16);
        envelope.extend_from_slice(&row.wrapped_key);
    }
    envelope.extend_from_slice(&body_nonce);
    put_u64(&mut envelope, plaintext.len() as u64);
    let sealed_body = aes_gcm::encrypt(&content_key.0, &body_nonce, &envelope, plaintext);
    envelope.extend_from_slice(&sealed_body.ciphertext);
    envelope.extend_from_slice(&sealed_body.tag);

    let mut signed_input = Vec::with_capacity(SIGNATURE_DOMAIN.len() + envelope.len());
    signed_input.extend_from_slice(SIGNATURE_DOMAIN);
    signed_input.extend_from_slice(&envelope);
    let signing_randomness = Secret32(entropy.take::<32>()?);
    let signature = mldsa::sign_with_randomness(
        sender_secret_key,
        &signed_input,
        SIGNATURE_CONTEXT,
        &signing_randomness.0,
    )
    .map_err(|_| VeilError("ML-DSA signing failed"))?;
    if entropy.offset != random_material.len() {
        return Err(VeilError("Vesper Veil randomness was not fully consumed"));
    }
    put_u16(&mut envelope, signature.len() as u16);
    envelope.extend_from_slice(&signature);
    Ok(envelope)
}

/// Verify structure and sender signature without decrypting. The returned fingerprint is untrusted
/// until the caller compares it with a previously confirmed contact key.
pub fn inspect(envelope: &[u8]) -> Result<SenderInfo, VeilError> {
    Ok(parse_and_verify(envelope)?.sender)
}

/// Verify an envelope and return its canonical recipient fingerprints.
pub fn recipient_fingerprints(envelope: &[u8]) -> Result<Vec<[u8; 32]>, VeilError> {
    Ok(parse_and_verify(envelope)?
        .recipients
        .iter()
        .map(|recipient| recipient.fingerprint)
        .collect())
}

/// Verify, require the caller's pinned sender fingerprint, then decrypt for this ML-KEM-1024 key.
pub fn open(
    envelope: &[u8],
    expected_sender_fingerprint: &[u8; 32],
    recipient_key: &mlkem::KeyPair,
) -> Result<OpenedMessage, VeilError> {
    let parsed = parse_and_verify(envelope)?;
    if !constant_time_eq(&parsed.sender.fingerprint, expected_sender_fingerprint) {
        return Err(VeilError(
            "sender key fingerprint does not match the confirmed contact key",
        ));
    }
    let recipient_id = fingerprint(KEM_ID_DOMAIN, recipient_key.public_key());
    let row = parsed
        .recipients
        .iter()
        .find(|row| constant_time_eq(&row.fingerprint, &recipient_id))
        .ok_or(VeilError(
            "this envelope has no key for the selected recipient",
        ))?;
    let shared_secret = Secret32(
        recipient_key
            .decapsulate(row.kem_ciphertext)
            .map_err(|_| VeilError("ML-KEM decapsulation failed"))?,
    );
    let wrap_salt = wrap_salt(&parsed.sender.fingerprint, &recipient_id);
    let mut wrap_key_bytes = hkdf_sha256(&shared_secret.0, &wrap_salt, WRAP_INFO, 32)
        .ok_or(VeilError("content key derivation failed"))?;
    let mut wrap_key_array = [0; 32];
    wrap_key_array.copy_from_slice(&wrap_key_bytes);
    wipe(&mut wrap_key_bytes);
    let wrap_key = Secret32(wrap_key_array);
    let wrap_aad = wrap_aad(
        &parsed.sender.fingerprint,
        &recipient_id,
        row.kem_ciphertext,
    );
    let mut wrapped_tag = [0; 16];
    wrapped_tag.copy_from_slice(&row.wrapped_key[32..]);
    let mut content_key_vec = aes_gcm::decrypt(
        &wrap_key.0,
        &row.wrap_nonce,
        &wrap_aad,
        &row.wrapped_key[..32],
        &wrapped_tag,
    )
    .ok_or(VeilError("recipient key wrapping authentication failed"))?;
    if content_key_vec.len() != CONTENT_KEY_LEN {
        content_key_vec.fill(0);
        return Err(VeilError("invalid wrapped content key"));
    }
    let content_key = Secret32(content_key_vec.as_slice().try_into().unwrap());
    content_key_vec.fill(0);

    let plaintext = aes_gcm::decrypt(
        &content_key.0,
        &parsed.body_nonce,
        parsed.body_aad,
        parsed.body_ciphertext,
        &parsed.body_tag,
    )
    .ok_or(VeilError("message authentication failed"))?;
    Ok(OpenedMessage {
        sender: parsed.sender,
        plaintext,
    })
}

/// Create a standard MIME part containing the Vesper Veil binary envelope as base64.
pub fn to_mime(envelope: &[u8]) -> String {
    let encoded = base64_encode(envelope);
    let mut out = format!(
        "Content-Type: {MIME_TYPE}; version=1\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    );
    for line in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push_str("\r\n");
    }
    out
}

/// Parse the MIME part emitted by `to_mime`, rejecting other media types and malformed base64.
pub fn from_mime(part: &str) -> Result<Vec<u8>, VeilError> {
    let (headers, body) = part
        .split_once("\r\n\r\n")
        .ok_or(VeilError("malformed Vesper Veil MIME part"))?;
    let mut content_type_count = 0;
    let mut transfer_encoding_count = 0;
    for line in headers.lines() {
        let line = line.trim_end_matches('\r');
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-type") {
                content_type_count += 1;
                if !value
                    .trim()
                    .eq_ignore_ascii_case("application/vnd.vesper.veil; version=1")
                {
                    return Err(VeilError("unsupported Vesper Veil MIME type"));
                }
            } else if name.eq_ignore_ascii_case("content-transfer-encoding") {
                transfer_encoding_count += 1;
                if !value.trim().eq_ignore_ascii_case("base64") {
                    return Err(VeilError("unsupported Vesper Veil transfer encoding"));
                }
            }
        }
    }
    if content_type_count != 1 || transfer_encoding_count != 1 {
        return Err(VeilError(
            "Vesper Veil MIME headers must occur exactly once",
        ));
    }
    base64_decode_strict(body)
}

fn parse_and_verify(envelope: &[u8]) -> Result<Parsed<'_>, VeilError> {
    if envelope.len() > MAX_PLAINTEXT_LEN + MAX_RECIPIENTS * 1_700 + 10_000 {
        return Err(VeilError("Vesper Veil envelope exceeds size limit"));
    }
    let mut reader = Reader {
        input: envelope,
        offset: 0,
    };
    if reader.take(8)? != MAGIC {
        return Err(VeilError("not an Vesper Veil envelope"));
    }
    if reader.byte()? != VERSION || reader.byte()? != SUITE_ML_KEM_1024_ML_DSA_87_AES_256_GCM {
        return Err(VeilError(
            "unsupported Vesper Veil version or cryptographic suite",
        ));
    }
    let sender_fingerprint: [u8; 32] = reader.take(32)?.try_into().unwrap();
    let identity_len = reader.u16()? as usize;
    if identity_len == 0 || identity_len > MAX_IDENTITY_LEN {
        return Err(VeilError("invalid Vesper Veil sender identity length"));
    }
    let identity = std::str::from_utf8(reader.take(identity_len)?)
        .map_err(|_| VeilError("sender identity is not UTF-8"))?
        .to_owned();
    if identity.chars().any(char::is_control) {
        return Err(VeilError("invalid Vesper Veil sender identity"));
    }
    let public_key_len = reader.u16()? as usize;
    if public_key_len != SIGNING_PUBLIC_KEY_LEN {
        return Err(VeilError("invalid Vesper Veil sender key length"));
    }
    let sender_public_key = reader.take(public_key_len)?;
    if !constant_time_eq(
        &fingerprint(SIGNER_ID_DOMAIN, sender_public_key),
        &sender_fingerprint,
    ) {
        return Err(VeilError("Vesper Veil sender key fingerprint mismatch"));
    }
    let recipient_count = reader.u16()? as usize;
    if recipient_count == 0 || recipient_count > MAX_RECIPIENTS {
        return Err(VeilError("invalid Vesper Veil recipient count"));
    }
    let mut recipients = Vec::with_capacity(recipient_count);
    let mut previous_id: Option<[u8; 32]> = None;
    for _ in 0..recipient_count {
        let fingerprint: [u8; 32] = reader.take(32)?.try_into().unwrap();
        if previous_id.is_some_and(|previous| previous >= fingerprint) {
            return Err(VeilError("Vesper Veil recipient list is not canonical"));
        }
        previous_id = Some(fingerprint);
        let kem_len = reader.u16()? as usize;
        if kem_len != KEM_CIPHERTEXT_LEN {
            return Err(VeilError("invalid Vesper Veil KEM ciphertext length"));
        }
        let kem_ciphertext = reader.take(kem_len)?;
        let wrap_nonce: [u8; 12] = reader.take(12)?.try_into().unwrap();
        let wrapped_len = reader.u16()? as usize;
        if wrapped_len != CONTENT_KEY_LEN + TAG_LEN {
            return Err(VeilError("invalid Vesper Veil wrapped key length"));
        }
        let wrapped_key = reader.take(wrapped_len)?;
        recipients.push(RecipientEntry {
            fingerprint,
            kem_ciphertext,
            wrap_nonce,
            wrapped_key,
        });
    }
    let body_nonce: [u8; 12] = reader.take(12)?.try_into().unwrap();
    let body_len = usize::try_from(reader.u64()?)
        .map_err(|_| VeilError("Vesper Veil body length overflow"))?;
    if body_len > MAX_PLAINTEXT_LEN {
        return Err(VeilError("Vesper Veil body exceeds size limit"));
    }
    let body_aad_end = reader.offset;
    let body_ciphertext = reader.take(body_len)?;
    let body_tag: [u8; 16] = reader.take(16)?.try_into().unwrap();
    let signed_end = reader.offset;
    let signature_len = reader.u16()? as usize;
    if signature_len != SIGNATURE_LEN {
        return Err(VeilError("invalid Vesper Veil signature length"));
    }
    let signature = reader.take(signature_len)?;
    if reader.offset != envelope.len() {
        return Err(VeilError("trailing bytes after Vesper Veil signature"));
    }

    let mut signed_message = Vec::with_capacity(SIGNATURE_DOMAIN.len() + signed_end);
    signed_message.extend_from_slice(SIGNATURE_DOMAIN);
    signed_message.extend_from_slice(&envelope[..signed_end]);
    if !mldsa::verify(
        sender_public_key,
        &signed_message,
        SIGNATURE_CONTEXT,
        signature,
    ) {
        return Err(VeilError("Vesper Veil sender signature is invalid"));
    }
    Ok(Parsed {
        sender: SenderInfo {
            identity,
            fingerprint: sender_fingerprint,
        },
        recipients,
        body_nonce,
        body_aad: &envelope[..body_aad_end],
        body_ciphertext,
        body_tag,
    })
}

fn fingerprint(domain: &[u8], public_key: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(domain.len() + public_key.len());
    input.extend_from_slice(domain);
    input.extend_from_slice(public_key);
    sha3_256(&input)
}

fn wrap_salt(sender: &[u8; 32], recipient: &[u8; 32]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(sender);
    salt.extend_from_slice(recipient);
    salt
}

fn wrap_aad(sender: &[u8; 32], recipient: &[u8; 32], kem_ciphertext: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WRAP_AAD_DOMAIN.len() + 64 + kem_ciphertext.len());
    aad.extend_from_slice(WRAP_AAD_DOMAIN);
    aad.extend_from_slice(sender);
    aad.extend_from_slice(recipient);
    aad.extend_from_slice(kem_ciphertext);
    aad
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(a >> 2) as usize] as char);
        out.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode_strict(input: &str) -> Result<Vec<u8>, VeilError> {
    let compact: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if compact.len() % 4 != 0 {
        return Err(VeilError("malformed Vesper Veil base64"));
    }
    if compact
        .iter()
        .any(|b| !b.is_ascii_alphanumeric() && !matches!(*b, b'+' | b'/' | b'='))
    {
        return Err(VeilError("malformed Vesper Veil base64"));
    }
    let mut out = Vec::with_capacity(compact.len() / 4 * 3);
    for (i, q) in compact.chunks_exact(4).enumerate() {
        let last = i + 1 == compact.len() / 4;
        let a = b64_value(q[0]).ok_or(VeilError("malformed Vesper Veil base64"))?;
        let b = b64_value(q[1]).ok_or(VeilError("malformed Vesper Veil base64"))?;
        let c = if q[2] == b'=' {
            0
        } else {
            b64_value(q[2]).ok_or(VeilError("malformed Vesper Veil base64"))?
        };
        let d = if q[3] == b'=' {
            0
        } else {
            b64_value(q[3]).ok_or(VeilError("malformed Vesper Veil base64"))?
        };
        if q[0] == b'='
            || q[1] == b'='
            || (!last && (q[2] == b'=' || q[3] == b'='))
            || (q[2] == b'=' && q[3] != b'=')
        {
            return Err(VeilError("malformed Vesper Veil base64 padding"));
        }
        if q[2] == b'=' && b & 0x0f != 0 || q[3] == b'=' && q[2] != b'=' && c & 0x03 != 0 {
            return Err(VeilError("noncanonical Vesper Veil base64 padding"));
        }
        out.push((a << 2) | (b >> 4));
        if q[2] != b'=' {
            out.push((b << 4) | (c >> 2));
        }
        if q[3] != b'=' {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

fn b64_value(b: u8) -> Option<u8> {
    Some(match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}
fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

struct Reader<'a> {
    input: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], VeilError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(VeilError("truncated Vesper Veil envelope"))?;
        let out = self
            .input
            .get(self.offset..end)
            .ok_or(VeilError("truncated Vesper Veil envelope"))?;
        self.offset = end;
        Ok(out)
    }
    fn byte(&mut self) -> Result<u8, VeilError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, VeilError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, VeilError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
}

struct Entropy<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl Entropy<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], VeilError> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or(VeilError("invalid Vesper Veil randomness"))?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or(VeilError("truncated Vesper Veil randomness"))?;
        self.offset = end;
        Ok(bytes.try_into().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn veil_roundtrip_signature_pinning_and_tamper_detection() {
        let sender = mldsa::keygen().unwrap();
        let recipient = mlkem::keygen(ParameterSet::MlKem1024).unwrap();
        let plaintext = b"From: alice@example.test\r\nSubject: Private\r\n\r\nVesper Veil keeps this message opaque.";
        let envelope = seal(
            "alice@example.test",
            sender.public_key(),
            sender.secret_key(),
            &[recipient.public_key()],
            plaintext,
        )
        .unwrap();
        let info = inspect(&envelope).unwrap();
        assert_eq!(info.identity, "alice@example.test");
        assert_eq!(
            recipient_fingerprints(&envelope).unwrap(),
            vec![recipient_fingerprint(recipient.public_key()).unwrap()]
        );
        let opened = open(&envelope, &info.fingerprint, &recipient).unwrap();
        assert_eq!(opened.plaintext, plaintext);
        assert!(open(&envelope, &[0; 32], &recipient).is_err());
        let mut changed = envelope.clone();
        let changed_at = changed.len() - 10;
        changed[changed_at] ^= 0x40;
        assert!(inspect(&changed).is_err());
    }

    #[test]
    fn veil_mime_roundtrip_and_strict_rejection() {
        let sample = b"Vesper Veil MIME test bytes";
        let mime = to_mime(sample);
        assert_eq!(from_mime(&mime).unwrap(), sample);
        assert!(from_mime("Content-Type: text/plain\r\n\r\nQQ==").is_err());
        assert!(base64_decode_strict("QR==").is_err());
    }
}

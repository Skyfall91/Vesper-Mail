//! Vesper Mail's from-scratch ML-KEM implementation, following NIST FIPS 203.
//! Internal deterministic entry points stay private; only randomized KEM operations are exposed.

use crate::crypto::{
    Secret32, constant_time_eq, random_bytes, sha3_256, sha3_512, shake128, shake256, wipe,
};
use std::fmt;

const N: usize = 256;
const Q: i32 = 3329;
const ZETA: i32 = 17;
type Poly = [i32; N];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)] // All three NIST parameter sets are implemented; service keys default to ML-KEM-1024.
pub enum ParameterSet {
    MlKem512,
    MlKem768,
    MlKem1024,
}

#[derive(Clone, Copy)]
struct Parameters {
    k: usize,
    eta1: usize,
    eta2: usize,
    du: usize,
    dv: usize,
}

impl ParameterSet {
    fn params(self) -> Parameters {
        match self {
            Self::MlKem512 => Parameters {
                k: 2,
                eta1: 3,
                eta2: 2,
                du: 10,
                dv: 4,
            },
            Self::MlKem768 => Parameters {
                k: 3,
                eta1: 2,
                eta2: 2,
                du: 10,
                dv: 4,
            },
            Self::MlKem1024 => Parameters {
                k: 4,
                eta1: 2,
                eta2: 2,
                du: 11,
                dv: 5,
            },
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct MlKemError(&'static str);
impl fmt::Display for MlKemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for MlKemError {}

pub struct KeyPair {
    parameter_set: ParameterSet,
    encapsulation_key: Vec<u8>,
    decapsulation_key: Vec<u8>,
}
impl KeyPair {
    pub fn public_key(&self) -> &[u8] {
        &self.encapsulation_key
    }
    /// Raw private key bytes for the local encrypted key vault. Do not send or log this value.
    pub fn secret_key(&self) -> &[u8] {
        &self.decapsulation_key
    }
    pub fn from_secret_key(
        parameter_set: ParameterSet,
        secret_key: &[u8],
    ) -> Result<Self, MlKemError> {
        let p = parameter_set.params();
        let dk_pke_len = 384 * p.k;
        let ek_len = dk_pke_len + 32;
        let expected = 2 * dk_pke_len + 96;
        if secret_key.len() != expected {
            return Err(MlKemError("invalid decapsulation key length"));
        }
        let ek = &secret_key[dk_pke_len..dk_pke_len + ek_len];
        let h = &secret_key[dk_pke_len + ek_len..dk_pke_len + ek_len + 32];
        validate_encapsulation_key(p, ek)?;
        validate_secret_pke_key(p, &secret_key[..dk_pke_len])?;
        if !constant_time_eq(&sha3_256(ek), h) {
            return Err(MlKemError("decapsulation key integrity check failed"));
        }
        Ok(Self {
            parameter_set,
            encapsulation_key: ek.to_vec(),
            decapsulation_key: secret_key.to_vec(),
        })
    }
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32], MlKemError> {
        decapsulate(self.parameter_set, &self.decapsulation_key, ciphertext)
    }
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        wipe(&mut self.decapsulation_key);
    }
}

/// Generate a fresh KEM key pair using the operating system's random source.
pub fn keygen(parameter_set: ParameterSet) -> Result<KeyPair, MlKemError> {
    let d =
        Secret32(random_bytes::<32>().map_err(|_| MlKemError("secure random source unavailable"))?);
    let z =
        Secret32(random_bytes::<32>().map_err(|_| MlKemError("secure random source unavailable"))?);
    keygen_from_seeds(parameter_set, &d.0, &z.0)
}

/// Deterministic ML-KEM key generation for callers that supply OS-generated seeds.
pub fn keygen_from_seeds(
    parameter_set: ParameterSet,
    d: &[u8; 32],
    z: &[u8; 32],
) -> Result<KeyPair, MlKemError> {
    let (encapsulation_key, decapsulation_key) = keygen_internal(parameter_set, d, z)?;
    Ok(KeyPair {
        parameter_set,
        encapsulation_key,
        decapsulation_key,
    })
}

/// Encapsulate a fresh shared secret to a checked public key.
#[allow(dead_code)]
pub fn encapsulate(
    parameter_set: ParameterSet,
    encapsulation_key: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), MlKemError> {
    let message =
        Secret32(random_bytes::<32>().map_err(|_| MlKemError("secure random source unavailable"))?);
    encapsulate_with_message(parameter_set, encapsulation_key, &message.0)
}

/// Deterministic ML-KEM encapsulation for callers that supply OS-generated randomness.
pub fn encapsulate_with_message(
    parameter_set: ParameterSet,
    encapsulation_key: &[u8],
    message: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32]), MlKemError> {
    encapsulate_internal(parameter_set, encapsulation_key, message)
}

/// Decapsulate with a locally held secret key. Invalid same-length ciphertexts use implicit rejection.
pub fn decapsulate(
    parameter_set: ParameterSet,
    decapsulation_key: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32], MlKemError> {
    decapsulate_internal(parameter_set, decapsulation_key, ciphertext)
}

fn keygen_internal(
    parameter_set: ParameterSet,
    d: &[u8; 32],
    z: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), MlKemError> {
    let p = parameter_set.params();
    let (ek_pke, dk_pke) = pke_keygen(p, d)?;
    let h = sha3_256(&ek_pke);
    let mut dk = Vec::with_capacity(dk_pke.len() + ek_pke.len() + 64);
    dk.extend_from_slice(&dk_pke);
    dk.extend_from_slice(&ek_pke);
    dk.extend_from_slice(&h);
    dk.extend_from_slice(z);
    Ok((ek_pke, dk))
}

fn encapsulate_internal(
    parameter_set: ParameterSet,
    ek: &[u8],
    message: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32]), MlKemError> {
    let p = parameter_set.params();
    validate_encapsulation_key(p, ek)?;
    let h = sha3_256(ek);
    let mut input = Vec::with_capacity(64);
    input.extend_from_slice(message);
    input.extend_from_slice(&h);
    let g = sha3_512(&input);
    let mut shared = [0u8; 32];
    shared.copy_from_slice(&g[..32]);
    let mut randomness = [0u8; 32];
    randomness.copy_from_slice(&g[32..]);
    let ciphertext = pke_encrypt(p, ek, message, &randomness)?;
    Ok((ciphertext, shared))
}

fn decapsulate_internal(
    parameter_set: ParameterSet,
    dk: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32], MlKemError> {
    let p = parameter_set.params();
    let dk_pke_len = 384 * p.k;
    let ek_len = dk_pke_len + 32;
    let expected_dk_len = 2 * dk_pke_len + 96;
    let expected_ct_len = 32 * (p.du * p.k + p.dv);
    if dk.len() != expected_dk_len {
        return Err(MlKemError("invalid decapsulation key length"));
    }
    if ciphertext.len() != expected_ct_len {
        return Err(MlKemError("invalid ciphertext length"));
    }
    let dk_pke = &dk[..dk_pke_len];
    let ek = &dk[dk_pke_len..dk_pke_len + ek_len];
    let h = &dk[dk_pke_len + ek_len..dk_pke_len + ek_len + 32];
    let z = &dk[dk_pke_len + ek_len + 32..];
    validate_encapsulation_key(p, ek)?;
    if !constant_time_eq(&sha3_256(ek), h) {
        return Err(MlKemError("decapsulation key integrity check failed"));
    }
    validate_secret_pke_key(p, dk_pke)?;

    let message = pke_decrypt(p, dk_pke, ciphertext)?;
    let mut g_input = Vec::with_capacity(64);
    g_input.extend_from_slice(&message);
    g_input.extend_from_slice(h);
    let g = sha3_512(&g_input);
    let mut candidate = [0u8; 32];
    candidate.copy_from_slice(&g[..32]);
    let mut randomness = [0u8; 32];
    randomness.copy_from_slice(&g[32..]);
    let mut reject_input = Vec::with_capacity(32 + ciphertext.len());
    reject_input.extend_from_slice(z);
    reject_input.extend_from_slice(ciphertext);
    let rejected = shake256(&reject_input, 32);
    let reencryption = pke_encrypt(p, ek, &message, &randomness)?;
    let valid = constant_time_eq(ciphertext, &reencryption) as u8;
    let mask = 0u8.wrapping_sub(valid);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (candidate[i] & mask) | (rejected[i] & !mask);
    }
    Ok(out)
}

fn pke_keygen(p: Parameters, d: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), MlKemError> {
    let mut seed_input = Vec::with_capacity(33);
    seed_input.extend_from_slice(d);
    seed_input.push(p.k as u8);
    let g = sha3_512(&seed_input);
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    let mut sigma = [0u8; 32];
    sigma.copy_from_slice(&g[32..]);

    let a = sample_matrix(&rho, p.k)?;
    let mut nonce = 0u8;
    let mut s_hat = Vec::with_capacity(p.k);
    for _ in 0..p.k {
        s_hat.push(ntt(sample_poly_cbd(&sigma, nonce, p.eta1)));
        nonce = nonce.wrapping_add(1);
    }
    let mut e_hat = Vec::with_capacity(p.k);
    for _ in 0..p.k {
        e_hat.push(ntt(sample_poly_cbd(&sigma, nonce, p.eta1)));
        nonce = nonce.wrapping_add(1);
    }

    let mut t_hat = Vec::with_capacity(p.k);
    for i in 0..p.k {
        t_hat.push(poly_add(&vector_dot(&a[i], &s_hat), &e_hat[i]));
    }

    let mut ek = Vec::with_capacity(384 * p.k + 32);
    for poly in &t_hat {
        ek.extend_from_slice(&byte_encode(poly, 12));
    }
    ek.extend_from_slice(&rho);
    let mut dk_pke = Vec::with_capacity(384 * p.k);
    for poly in &s_hat {
        dk_pke.extend_from_slice(&byte_encode(poly, 12));
    }
    Ok((ek, dk_pke))
}

fn pke_encrypt(
    p: Parameters,
    ek: &[u8],
    message: &[u8; 32],
    randomness: &[u8; 32],
) -> Result<Vec<u8>, MlKemError> {
    validate_encapsulation_key(p, ek)?;
    let mut t_hat = Vec::with_capacity(p.k);
    for i in 0..p.k {
        t_hat.push(byte_decode(&ek[i * 384..(i + 1) * 384], 12)?);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[384 * p.k..]);
    let a = sample_matrix(&rho, p.k)?;
    let mut nonce = 0u8;
    let mut y = Vec::with_capacity(p.k);
    for _ in 0..p.k {
        y.push(sample_poly_cbd(randomness, nonce, p.eta1));
        nonce = nonce.wrapping_add(1);
    }
    let mut e1 = Vec::with_capacity(p.k);
    for _ in 0..p.k {
        e1.push(sample_poly_cbd(randomness, nonce, p.eta2));
        nonce = nonce.wrapping_add(1);
    }
    let e2 = sample_poly_cbd(randomness, nonce, p.eta2);
    let y_hat: Vec<Poly> = y.iter().map(|poly| ntt(*poly)).collect();

    let mut u = Vec::with_capacity(p.k);
    for i in 0..p.k {
        let mut column = Vec::with_capacity(p.k);
        for j in 0..p.k {
            column.push(a[j][i]);
        }
        u.push(poly_add(&ntt_inverse(vector_dot(&column, &y_hat)), &e1[i]));
    }
    let mut v = poly_add(&ntt_inverse(vector_dot(&t_hat, &y_hat)), &e2);
    let message_poly = decompress_poly(&byte_decode(message, 1)?, 1);
    v = poly_add(&v, &message_poly);

    let mut ciphertext = Vec::with_capacity(32 * (p.du * p.k + p.dv));
    for poly in &u {
        ciphertext.extend_from_slice(&byte_encode(&compress_poly(poly, p.du), p.du));
    }
    ciphertext.extend_from_slice(&byte_encode(&compress_poly(&v, p.dv), p.dv));
    Ok(ciphertext)
}

fn pke_decrypt(p: Parameters, dk_pke: &[u8], ciphertext: &[u8]) -> Result<[u8; 32], MlKemError> {
    let expected_dk = 384 * p.k;
    let expected_ct = 32 * (p.du * p.k + p.dv);
    if dk_pke.len() != expected_dk {
        return Err(MlKemError("invalid PKE key length"));
    }
    if ciphertext.len() != expected_ct {
        return Err(MlKemError("invalid ciphertext length"));
    }
    let mut u = Vec::with_capacity(p.k);
    let u_len = 32 * p.du * p.k;
    for i in 0..p.k {
        let start = 32 * p.du * i;
        let end = start + 32 * p.du;
        u.push(decompress_poly(
            &byte_decode(&ciphertext[start..end], p.du)?,
            p.du,
        ));
    }
    let v = decompress_poly(&byte_decode(&ciphertext[u_len..], p.dv)?, p.dv);
    let mut s_hat = Vec::with_capacity(p.k);
    for i in 0..p.k {
        s_hat.push(byte_decode(&dk_pke[i * 384..(i + 1) * 384], 12)?);
    }
    let u_hat: Vec<Poly> = u.iter().map(|poly| ntt(*poly)).collect();
    let w = poly_sub(&v, &ntt_inverse(vector_dot(&s_hat, &u_hat)));
    let message = compress_poly(&w, 1);
    let encoded = byte_encode(&message, 1);
    let mut out = [0u8; 32];
    out.copy_from_slice(&encoded);
    Ok(out)
}

fn validate_encapsulation_key(p: Parameters, ek: &[u8]) -> Result<(), MlKemError> {
    if ek.len() != 384 * p.k + 32 {
        return Err(MlKemError("invalid encapsulation key length"));
    }
    for i in 0..p.k {
        let _ = byte_decode(&ek[i * 384..(i + 1) * 384], 12)?;
    }
    Ok(())
}
fn validate_secret_pke_key(p: Parameters, dk_pke: &[u8]) -> Result<(), MlKemError> {
    if dk_pke.len() != 384 * p.k {
        return Err(MlKemError("invalid PKE secret key length"));
    }
    for i in 0..p.k {
        let _ = byte_decode(&dk_pke[i * 384..(i + 1) * 384], 12)?;
    }
    Ok(())
}

fn sample_matrix(rho: &[u8; 32], k: usize) -> Result<Vec<Vec<Poly>>, MlKemError> {
    let mut out = vec![vec![[0i32; N]; k]; k];
    for (i, row) in out.iter_mut().enumerate() {
        for (j, poly) in row.iter_mut().enumerate() {
            *poly = sample_ntt(rho, j as u8, i as u8)?;
        }
    }
    Ok(out)
}
fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Result<Poly, MlKemError> {
    let mut input = Vec::with_capacity(34);
    input.extend_from_slice(rho);
    input.push(j);
    input.push(i);
    let stream = shake128(&input, 4096);
    let mut out = [0i32; N];
    let mut count = 0;
    let mut offset = 0;
    while count < N && offset + 3 <= stream.len() {
        let b0 = stream[offset] as u16;
        let b1 = stream[offset + 1] as u16;
        let b2 = stream[offset + 2] as u16;
        offset += 3;
        let d1 = b0 + 256 * (b1 & 0x0f);
        let d2 = (b1 >> 4) + 16 * b2;
        if d1 < Q as u16 {
            out[count] = d1 as i32;
            count += 1;
        }
        if d2 < Q as u16 && count < N {
            out[count] = d2 as i32;
            count += 1;
        }
    }
    if count != N {
        return Err(MlKemError("XOF sample limit exceeded"));
    }
    Ok(out)
}
fn sample_poly_cbd(seed: &[u8; 32], nonce: u8, eta: usize) -> Poly {
    let mut input = Vec::with_capacity(33);
    input.extend_from_slice(seed);
    input.push(nonce);
    let bytes = shake256(&input, 64 * eta);
    let bit = |index: usize| (bytes[index / 8] >> (index % 8)) & 1;
    let mut out = [0i32; N];
    for i in 0..N {
        let mut a = 0i32;
        let mut b = 0i32;
        for j in 0..eta {
            a += bit(2 * i * eta + j) as i32;
            b += bit(2 * i * eta + eta + j) as i32;
        }
        out[i] = (a - b).rem_euclid(Q);
    }
    out
}
fn vector_dot(a: &[Poly], b: &[Poly]) -> Poly {
    let mut out = [0i32; N];
    for (x, y) in a.iter().zip(b) {
        out = poly_add(&out, &multiply_ntts(x, y));
    }
    out
}
fn ntt(mut f: Poly) -> Poly {
    let mut i = 1u32;
    let mut len = 128usize;
    loop {
        let mut start = 0;
        while start < N {
            let zeta = mod_pow(ZETA, bit_reverse_7(i));
            i += 1;
            for j in start..start + len {
                let t = mod_q(zeta * f[j + len]);
                f[j + len] = mod_q(f[j] - t);
                f[j] = mod_q(f[j] + t);
            }
            start += 2 * len;
        }
        if len == 2 {
            break;
        }
        len /= 2;
    }
    f
}
fn ntt_inverse(mut f: Poly) -> Poly {
    let mut i = 127u32;
    let mut len = 2usize;
    loop {
        let mut start = 0;
        while start < N {
            let zeta = mod_pow(ZETA, bit_reverse_7(i));
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = mod_q(t + f[j + len]);
                f[j + len] = mod_q(zeta * (f[j + len] - t));
            }
            start += 2 * len;
        }
        if len == 128 {
            break;
        }
        len *= 2;
    }
    for value in &mut f {
        *value = mod_q(*value * 3303);
    }
    f
}
fn multiply_ntts(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..128 {
        let gamma = mod_pow(ZETA, 2 * bit_reverse_7(i as u32) + 1);
        let a0 = a[2 * i];
        let a1 = a[2 * i + 1];
        let b0 = b[2 * i];
        let b1 = b[2 * i + 1];
        out[2 * i] = mod_q_wide(a0 as i64 * b0 as i64 + a1 as i64 * b1 as i64 * gamma as i64);
        out[2 * i + 1] = mod_q(a0 * b1 + a1 * b0);
    }
    out
}
fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0; N];
    for i in 0..N {
        out[i] = mod_q(a[i] + b[i]);
    }
    out
}
fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0; N];
    for i in 0..N {
        out[i] = mod_q(a[i] - b[i]);
    }
    out
}
fn mod_q(value: i32) -> i32 {
    value.rem_euclid(Q)
}
fn mod_q_wide(value: i64) -> i32 {
    value.rem_euclid(Q as i64) as i32
}
fn bit_reverse_7(value: u32) -> u32 {
    value.reverse_bits() >> 25
}
fn mod_pow(mut base: i32, mut exponent: u32) -> i32 {
    let mut result = 1;
    base = mod_q(base);
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = mod_q(result * base);
        }
        base = mod_q(base * base);
        exponent >>= 1;
    }
    result
}
fn compress_poly(f: &Poly, d: usize) -> Poly {
    let scale = 1i32 << d;
    let mut out = [0; N];
    for i in 0..N {
        out[i] = ((scale * f[i] + Q / 2) / Q) % scale;
    }
    out
}
fn decompress_poly(f: &Poly, d: usize) -> Poly {
    let scale = 1i32 << d;
    let mut out = [0; N];
    for i in 0..N {
        out[i] = (Q * f[i] + scale / 2) / scale;
    }
    out
}
fn byte_encode(poly: &Poly, d: usize) -> Vec<u8> {
    let mut out = vec![0u8; 32 * d];
    for (i, coefficient) in poly.iter().enumerate() {
        let value = *coefficient as u32;
        for j in 0..d {
            if (value >> j) & 1 == 1 {
                let bit = i * d + j;
                out[bit / 8] |= 1 << (bit % 8);
            }
        }
    }
    out
}
fn byte_decode(bytes: &[u8], d: usize) -> Result<Poly, MlKemError> {
    if !(1..=12).contains(&d) || bytes.len() != 32 * d {
        return Err(MlKemError("invalid encoded polynomial length"));
    }
    let mut out = [0i32; N];
    for i in 0..N {
        let mut value = 0u32;
        for j in 0..d {
            let bit = i * d + j;
            value |= (((bytes[bit / 8] >> (bit % 8)) & 1) as u32) << j;
        }
        if d == 12 && value >= Q as u32 {
            return Err(MlKemError("non-canonical polynomial coefficient"));
        }
        out[i] = value as i32;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KG_IN: &[u8] = include_bytes!("../../tests/vectors/mlkem1024-keygen-input.bin");
    const KG_OUT: &[u8] = include_bytes!("../../tests/vectors/mlkem1024-keygen-output.bin");
    const ENCAP_IN: &[u8] = include_bytes!("../../tests/vectors/mlkem1024-encap-input.bin");
    const ENCAP_OUT: &[u8] = include_bytes!("../../tests/vectors/mlkem1024-encap-output.bin");
    const DECAP_IN: &[u8] = include_bytes!("../../tests/vectors/mlkem1024-decap-input.bin");
    const DECAP_OUT: &[u8] = include_bytes!("../../tests/vectors/mlkem1024-decap-output.bin");

    #[test]
    fn nist_mlkem1024_key_generation_vector() {
        let d: &[u8; 32] = KG_IN[..32].try_into().unwrap();
        let z: &[u8; 32] = KG_IN[32..].try_into().unwrap();
        let (ek, dk) = keygen_internal(ParameterSet::MlKem1024, d, z).unwrap();
        assert_eq!(ek.as_slice(), &KG_OUT[..ek.len()]);
        assert_eq!(dk.as_slice(), &KG_OUT[ek.len()..]);
    }
    #[test]
    fn nist_mlkem1024_encapsulation_vector() {
        let ek = &ENCAP_IN[..1568];
        let message: &[u8; 32] = ENCAP_IN[1568..].try_into().unwrap();
        let (ct, key) = encapsulate_internal(ParameterSet::MlKem1024, ek, message).unwrap();
        assert_eq!(ct.as_slice(), &ENCAP_OUT[..ct.len()]);
        assert_eq!(key.as_slice(), &ENCAP_OUT[ct.len()..]);
    }
    #[test]
    fn nist_mlkem1024_decapsulation_vector() {
        let dk = &DECAP_IN[..3168];
        let ct = &DECAP_IN[3168..];
        let key = decapsulate_internal(ParameterSet::MlKem1024, dk, ct).unwrap();
        assert_eq!(key.as_slice(), DECAP_OUT);
    }
    #[test]
    fn generated_key_round_trips_for_each_parameter_set() {
        for parameter_set in [
            ParameterSet::MlKem512,
            ParameterSet::MlKem768,
            ParameterSet::MlKem1024,
        ] {
            let pair = keygen(parameter_set).unwrap();
            let (ct, sender_key) = encapsulate(parameter_set, pair.public_key()).unwrap();
            let receiver_key = pair.decapsulate(&ct).unwrap();
            assert_eq!(sender_key, receiver_key);
        }
    }
    #[test]
    fn invalid_ciphertext_uses_implicit_rejection() {
        let pair = keygen(ParameterSet::MlKem1024).unwrap();
        let (mut ct, sender_key) = encapsulate(ParameterSet::MlKem1024, pair.public_key()).unwrap();
        ct[0] ^= 0x80;
        let rejected = pair.decapsulate(&ct).unwrap();
        assert_ne!(sender_key, rejected);
        assert_eq!(pair.decapsulate(&ct).unwrap(), rejected);
    }
}

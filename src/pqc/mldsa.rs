//! Vesper Mail's from-scratch ML-DSA-87 implementation, following NIST FIPS 204.
//! This is an experimental implementation and has not received a security audit.

use std::{fmt, ops::Deref};

use crate::crypto::{SecretVec, constant_time_eq, random_bytes, shake128, shake256, wipe};

const N: usize = 256;
const Q: i32 = 8_380_417;
const K: usize = 8;
const L: usize = 7;
const ETA: i32 = 2;
const TAU: usize = 60;
const BETA: i32 = 120;
const GAMMA1: i32 = 1 << 19;
const GAMMA2: i32 = (Q - 1) / 32;
const OMEGA: usize = 75;
const D: u32 = 13;
const PK_LEN: usize = 2_592;
const SK_LEN: usize = 4_896;
const SIG_LEN: usize = 4_627;

type Poly = [i32; N];

struct WipingPolys(Vec<Poly>);
impl Deref for WipingPolys {
    type Target = [Poly];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

struct WipingPoly(Poly);
impl Deref for WipingPoly {
    type Target = Poly;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for WipingPoly {
    fn drop(&mut self) {
        for coefficient in &mut self.0 {
            unsafe {
                std::ptr::write_volatile(coefficient, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}
impl Drop for WipingPolys {
    fn drop(&mut self) {
        for poly in &mut self.0 {
            for coefficient in poly {
                unsafe {
                    std::ptr::write_volatile(coefficient, 0);
                }
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct MlDsaError(&'static str);

impl fmt::Display for MlDsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for MlDsaError {}

pub struct KeyPair {
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

impl KeyPair {
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    pub fn secret_key(&self) -> &[u8] {
        &self.secret_key
    }
    pub fn from_secret_key(secret_key: Vec<u8>) -> Result<Self, MlDsaError> {
        let mut secret_key = SecretVec(secret_key);
        let public_key = public_key_from_secret(&secret_key.0)?;
        Ok(Self {
            public_key,
            secret_key: std::mem::take(&mut secret_key.0),
        })
    }
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        wipe(&mut self.secret_key);
    }
}

/// Generate a fresh ML-DSA-87 key pair using the operating system's random source.
pub fn keygen() -> Result<KeyPair, MlDsaError> {
    let seed = crate::crypto::Secret32(
        random_bytes::<32>().map_err(|_| MlDsaError("secure random source unavailable"))?,
    );
    let (public_key, secret_key) = keygen_from_seed(&seed.0)?;
    Ok(KeyPair {
        public_key,
        secret_key,
    })
}

/// Sign with fresh per-signature randomness (the hedged FIPS 204 variant).
#[allow(dead_code)]
pub fn sign(secret_key: &[u8], message: &[u8], context: &[u8]) -> Result<Vec<u8>, MlDsaError> {
    let rnd = crate::crypto::Secret32(
        random_bytes::<32>().map_err(|_| MlDsaError("secure random source unavailable"))?,
    );
    sign_with_randomness(secret_key, message, context, &rnd.0)
}

/// Verify an ML-DSA-87 signature using the FIPS 204 external-message interface.
pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    verify_inner(public_key, message, context, signature)
}

/// Reconstruct the public key from a secret key and reject inconsistent key material.
pub fn public_key_from_secret(secret_key: &[u8]) -> Result<Vec<u8>, MlDsaError> {
    let (rho, private_seed, tr, s1, s2, t0) = decode_secret_key(secret_key)?;
    let _private_seed = crate::crypto::Secret32(private_seed);
    let s1 = WipingPolys(s1);
    let s2 = WipingPolys(s2);
    let _t0 = WipingPolys(t0);
    let matrix = expand_a(&rho)?;
    let s1_hat = WipingPolys(s1.iter().map(ntt).collect());
    let mut t1 = Vec::with_capacity(K);
    for row in 0..K {
        let mut acc = [0; N];
        for col in 0..L {
            acc = add(&acc, &pointwise(&matrix[row][col], &s1_hat[col]));
        }
        let t = add(&inverse_ntt(&acc), &s2[row]);
        t1.push(map_poly(&t, |v| {
            let r = v.rem_euclid(Q);
            let r0 = centered_mod(r, 1 << D);
            (r - r0) >> D
        }));
    }
    let public_key = encode_public_key(&rho, &t1);
    if !constant_time_eq(&shake256(&public_key, 64), &tr) {
        return Err(MlDsaError("ML-DSA public and private keys do not match"));
    }
    Ok(public_key)
}

/// Deterministic ML-DSA-87 key generation for callers that supply OS-generated seed material.
pub fn keygen_from_seed(xi: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), MlDsaError> {
    let mut expanded_input = SecretVec(Vec::with_capacity(34));
    expanded_input.0.extend_from_slice(xi);
    expanded_input.0.extend_from_slice(&[K as u8, L as u8]);
    let expanded = SecretVec(shake256(&expanded_input.0, 128));
    let rho: [u8; 32] = expanded.0[..32].try_into().unwrap();
    let rho_prime = SecretVec(expanded.0[32..96].to_vec());
    let private_seed = crate::crypto::Secret32(expanded.0[96..128].try_into().unwrap());

    let matrix = expand_a(&rho)?;
    let (s1, s2) = expand_s(rho_prime.0.as_slice().try_into().unwrap())?;
    let s1 = WipingPolys(s1);
    let s2 = WipingPolys(s2);
    let s1_hat = WipingPolys(s1.iter().map(ntt).collect());

    let mut t1 = Vec::with_capacity(K);
    let mut t0 = WipingPolys(Vec::with_capacity(K));
    for row in 0..K {
        let mut acc = [0; N];
        for col in 0..L {
            acc = add(&acc, &pointwise(&matrix[row][col], &s1_hat[col]));
        }
        let t = add(&inverse_ntt(&acc), &s2[row]);
        let mut high = [0; N];
        let mut low = [0; N];
        for i in 0..N {
            let r = t[i].rem_euclid(Q);
            let r0 = centered_mod(r, 1 << D);
            high[i] = (r - r0) >> D;
            low[i] = r0;
        }
        t1.push(high);
        t0.0.push(low);
    }

    let public_key = encode_public_key(&rho, &t1);
    let tr = shake256(&public_key, 64);
    let secret_key = encode_secret_key(&rho, &private_seed.0, &tr, &s1, &s2, &t0);
    Ok((public_key, secret_key))
}

/// Hedged signing with caller-supplied 32-byte randomness. The caller must use a CSPRNG and clear it.
pub fn sign_with_randomness(
    secret_key: &[u8],
    message: &[u8],
    context: &[u8],
    rnd: &[u8; 32],
) -> Result<Vec<u8>, MlDsaError> {
    if context.len() > 255 {
        return Err(MlDsaError("ML-DSA context exceeds 255 bytes"));
    }
    let (rho, private_seed, tr, s1, s2, t0) = decode_secret_key(secret_key)?;
    let private_seed = crate::crypto::Secret32(private_seed);
    let s1 = WipingPolys(s1);
    let s2 = WipingPolys(s2);
    let t0 = WipingPolys(t0);
    let s1_hat = WipingPolys(s1.iter().map(ntt).collect());
    let s2_hat = WipingPolys(s2.iter().map(ntt).collect());
    let t0_hat = WipingPolys(t0.iter().map(ntt).collect());
    let matrix = expand_a(&rho)?;

    let formatted = format_message(message, context);
    let mut mu_input = Vec::with_capacity(tr.len() + formatted.len());
    mu_input.extend_from_slice(&tr);
    mu_input.extend_from_slice(&formatted);
    let mu = shake256(&mu_input, 64);
    let mut randomness_input = SecretVec(Vec::with_capacity(32 + 32 + 64));
    randomness_input.0.extend_from_slice(&private_seed.0);
    randomness_input.0.extend_from_slice(rnd);
    randomness_input.0.extend_from_slice(&mu);
    let rho_sign = SecretVec(shake256(&randomness_input.0, 64));

    let mut kappa = 0u32;
    for _ in 0..1_000 {
        let y = WipingPolys(expand_mask(&rho_sign.0, kappa)?);
        kappa = kappa
            .checked_add(L as u32)
            .ok_or(MlDsaError("signing counter overflow"))?;
        let y_hat = WipingPolys(y.iter().map(ntt).collect());
        let mut w = WipingPolys(Vec::with_capacity(K));
        for row in 0..K {
            let mut acc = [0; N];
            for col in 0..L {
                acc = add(&acc, &pointwise(&matrix[row][col], &y_hat[col]));
            }
            w.0.push(inverse_ntt(&acc));
        }
        let w1: Vec<Poly> = w.iter().map(|p| map_poly(p, high_bits)).collect();
        let packed_w1 = encode_w1(&w1);
        let mut challenge_input = Vec::with_capacity(mu.len() + packed_w1.len());
        challenge_input.extend_from_slice(&mu);
        challenge_input.extend_from_slice(&packed_w1);
        let c_tilde = shake256(&challenge_input, 64);
        let c = sample_in_ball(&c_tilde);
        let c_hat = ntt(&c);

        let mut z_vec = WipingPolys(Vec::with_capacity(L));
        for col in 0..L {
            let cs1 = WipingPoly(inverse_ntt(&pointwise(&c_hat, &s1_hat[col])));
            z_vec.0.push(add(&y[col], &cs1));
        }
        if z_vec.iter().any(|p| norm_at_least(p, GAMMA1 - BETA)) {
            continue;
        }

        let mut hint_vec = Vec::with_capacity(K);
        let mut rejected = false;
        for row in 0..K {
            let cs2 = WipingPoly(inverse_ntt(&pointwise(&c_hat, &s2_hat[row])));
            let r = WipingPoly(sub(&w[row], &cs2));
            if norm_at_least(&map_poly(&r, low_bits), GAMMA2 - BETA) {
                rejected = true;
                break;
            }
            let ct0 = WipingPoly(inverse_ntt(&pointwise(&c_hat, &t0_hat[row])));
            if norm_at_least(&ct0, GAMMA2) {
                rejected = true;
                break;
            }
            let hinted = WipingPoly(add(&r, &ct0));
            let negative_ct0 = WipingPoly(map_poly(&ct0, |v| -v));
            let hint = make_hint_poly(&negative_ct0, &hinted);
            hint_vec.push(hint);
        }
        if rejected || hint_vec.iter().flatten().filter(|&&b| b).count() > OMEGA {
            continue;
        }
        return encode_signature(&c_tilde, &z_vec, &hint_vec);
    }
    Err(MlDsaError("ML-DSA rejection sampling limit exceeded"))
}

fn verify_inner(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != PK_LEN || signature.len() != SIG_LEN || context.len() > 255 {
        return false;
    }
    let (rho, t1) = decode_public_key(public_key);
    let Some((c_tilde, z, hints)) = decode_signature(signature) else {
        return false;
    };
    if z.iter().any(|p| norm_at_least(p, GAMMA1 - BETA)) {
        return false;
    }

    let matrix = match expand_a(&rho) {
        Ok(m) => m,
        Err(_) => return false,
    };
    let mut formatted = Vec::with_capacity(message.len() + context.len() + 2);
    formatted.push(0);
    formatted.push(context.len() as u8);
    formatted.extend_from_slice(context);
    formatted.extend_from_slice(message);
    let tr = shake256(public_key, 64);
    let mut mu_input = Vec::with_capacity(tr.len() + formatted.len());
    mu_input.extend_from_slice(&tr);
    mu_input.extend_from_slice(&formatted);
    let mu = shake256(&mu_input, 64);
    let c = sample_in_ball(&c_tilde);
    let c_hat = ntt(&c);
    let z_hat: Vec<Poly> = z.iter().map(ntt).collect();
    let scaled_t1: Vec<Poly> = t1.iter().map(|p| map_poly(p, |v| v * (1 << D))).collect();
    let scaled_t1_hat: Vec<Poly> = scaled_t1.iter().map(ntt).collect();

    let mut w1 = Vec::with_capacity(K);
    for row in 0..K {
        let mut az = [0; N];
        for col in 0..L {
            az = add(&az, &pointwise(&matrix[row][col], &z_hat[col]));
        }
        let ct1 = pointwise(&c_hat, &scaled_t1_hat[row]);
        let approximate_w = inverse_ntt(&sub(&az, &ct1));
        w1.push(use_hint_poly(&hints[row], &approximate_w));
    }
    let packed_w1 = encode_w1(&w1);
    let mut challenge_input = Vec::with_capacity(mu.len() + packed_w1.len());
    challenge_input.extend_from_slice(&mu);
    challenge_input.extend_from_slice(&packed_w1);
    let expected = shake256(&challenge_input, 64);
    constant_time_eq(&expected, &c_tilde)
}

fn format_message(message: &[u8], context: &[u8]) -> Vec<u8> {
    let mut formatted = Vec::with_capacity(message.len() + context.len() + 2);
    formatted.push(0);
    formatted.push(context.len() as u8);
    formatted.extend_from_slice(context);
    formatted.extend_from_slice(message);
    formatted
}

fn expand_a(rho: &[u8; 32]) -> Result<Vec<Vec<Poly>>, MlDsaError> {
    let mut matrix = vec![vec![[0; N]; L]; K];
    for row in 0..K {
        for col in 0..L {
            let mut seed = Vec::with_capacity(34);
            seed.extend_from_slice(rho);
            seed.extend_from_slice(&[col as u8, row as u8]);
            let stream = shake128(&seed, 4_096);
            let mut coeffs = [0; N];
            let mut count = 0;
            for chunk in stream.chunks_exact(3) {
                let value =
                    ((chunk[2] as u32 & 0x7f) << 16) | ((chunk[1] as u32) << 8) | chunk[0] as u32;
                if value < Q as u32 {
                    coeffs[count] = value as i32;
                    count += 1;
                    if count == N {
                        break;
                    }
                }
            }
            if count != N {
                return Err(MlDsaError("ML-DSA matrix sampling limit exceeded"));
            }
            matrix[row][col] = coeffs;
        }
    }
    Ok(matrix)
}

fn expand_s(rho_prime: &[u8; 64]) -> Result<(Vec<Poly>, Vec<Poly>), MlDsaError> {
    let mut all = Vec::with_capacity(K + L);
    for nonce in 0..(K + L) {
        let mut seed = Vec::with_capacity(66);
        seed.extend_from_slice(rho_prime);
        seed.extend_from_slice(&(nonce as u16).to_le_bytes());
        let stream = shake256(&seed, 1_024);
        let mut coeffs = [0; N];
        let mut count = 0;
        for byte in stream {
            for nibble in [byte & 0x0f, byte >> 4] {
                if nibble < 15 {
                    coeffs[count] = ETA - (nibble as i32 % 5);
                    count += 1;
                    if count == N {
                        break;
                    }
                }
            }
            if count == N {
                break;
            }
        }
        if count != N {
            return Err(MlDsaError("ML-DSA secret sampling limit exceeded"));
        }
        all.push(coeffs);
    }
    let s1 = all[..L].to_vec();
    let s2 = all[L..].to_vec();
    Ok((s1, s2))
}

fn expand_mask(seed: &[u8], nonce: u32) -> Result<Vec<Poly>, MlDsaError> {
    let mut vector = Vec::with_capacity(L);
    for i in 0..L {
        let counter = nonce
            .checked_add(i as u32)
            .ok_or(MlDsaError("mask counter overflow"))?;
        if counter > u16::MAX as u32 {
            return Err(MlDsaError("mask counter overflow"));
        }
        let mut input = Vec::with_capacity(seed.len() + 2);
        input.extend_from_slice(seed);
        input.extend_from_slice(&(counter as u16).to_le_bytes());
        let bytes = shake256(&input, 32 * 20);
        vector.push(unpack_signed(&bytes, 20, GAMMA1)?);
    }
    Ok(vector)
}

fn sample_in_ball(seed: &[u8]) -> Poly {
    let stream = shake256(seed, 1_024);
    let mut c = [0; N];
    let mut signs = u64::from_le_bytes(stream[..8].try_into().unwrap());
    let mut offset = 8;
    for i in (N - TAU)..N {
        let mut j = stream[offset] as usize;
        offset += 1;
        while j > i {
            j = stream[offset] as usize;
            offset += 1;
        }
        c[i] = c[j];
        c[j] = if signs & 1 == 0 { 1 } else { -1 };
        signs >>= 1;
    }
    c
}

fn encode_public_key(rho: &[u8; 32], t1: &[Poly]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PK_LEN);
    out.extend_from_slice(rho);
    for p in t1 {
        out.extend_from_slice(&pack_unsigned(p, 10));
    }
    out
}

fn decode_public_key(public_key: &[u8]) -> ([u8; 32], Vec<Poly>) {
    let rho = public_key[..32].try_into().unwrap();
    let mut t1 = Vec::with_capacity(K);
    for i in 0..K {
        t1.push(unpack_unsigned(&public_key[32 + i * 320..32 + (i + 1) * 320], 10).unwrap());
    }
    (rho, t1)
}

fn encode_secret_key(
    rho: &[u8; 32],
    private_seed: &[u8; 32],
    tr: &[u8],
    s1: &[Poly],
    s2: &[Poly],
    t0: &[Poly],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SK_LEN);
    out.extend_from_slice(rho);
    out.extend_from_slice(private_seed);
    out.extend_from_slice(tr);
    for p in s1 {
        out.extend_from_slice(&pack_signed(p, 3, ETA));
    }
    for p in s2 {
        out.extend_from_slice(&pack_signed(p, 3, ETA));
    }
    for p in t0 {
        out.extend_from_slice(&pack_signed(p, 13, 1 << (D - 1)));
    }
    out
}

fn decode_secret_key(
    secret_key: &[u8],
) -> Result<([u8; 32], [u8; 32], Vec<u8>, Vec<Poly>, Vec<Poly>, Vec<Poly>), MlDsaError> {
    if secret_key.len() != SK_LEN {
        return Err(MlDsaError("invalid ML-DSA-87 secret key length"));
    }
    let rho = secret_key[..32].try_into().unwrap();
    let private_seed = secret_key[32..64].try_into().unwrap();
    let tr = secret_key[64..128].to_vec();
    let mut offset = 128;
    let mut read_vec = |count: usize, bits: usize, upper: i32| -> Result<Vec<Poly>, MlDsaError> {
        let size = 32 * bits;
        let mut polys = Vec::with_capacity(count);
        for _ in 0..count {
            polys.push(unpack_signed(
                &secret_key[offset..offset + size],
                bits,
                upper,
            )?);
            offset += size;
        }
        Ok(polys)
    };
    let s1 = read_vec(L, 3, ETA)?;
    let s2 = read_vec(K, 3, ETA)?;
    let t0 = read_vec(K, 13, 1 << (D - 1))?;
    if offset != secret_key.len() {
        return Err(MlDsaError("malformed ML-DSA-87 secret key"));
    }
    Ok((rho, private_seed, tr, s1, s2, t0))
}

fn encode_signature(
    c_tilde: &[u8],
    z: &[Poly],
    hints: &[Vec<bool>],
) -> Result<Vec<u8>, MlDsaError> {
    let mut out = Vec::with_capacity(SIG_LEN);
    out.extend_from_slice(c_tilde);
    for p in z {
        let centered = map_poly(p, |v| centered_mod(v, Q));
        out.extend_from_slice(&pack_signed(&centered, 20, GAMMA1));
    }
    out.extend_from_slice(&pack_hints(hints)?);
    if out.len() != SIG_LEN {
        return Err(MlDsaError("internal ML-DSA signature length error"));
    }
    Ok(out)
}

fn decode_signature(signature: &[u8]) -> Option<(Vec<u8>, Vec<Poly>, Vec<Vec<bool>>)> {
    if signature.len() != SIG_LEN {
        return None;
    }
    let c_tilde = signature[..64].to_vec();
    let mut z = Vec::with_capacity(L);
    let mut offset = 64;
    for _ in 0..L {
        z.push(unpack_signed(&signature[offset..offset + 640], 20, GAMMA1).ok()?);
        offset += 640;
    }
    let hints = unpack_hints(&signature[offset..])?;
    Some((c_tilde, z, hints))
}

fn encode_w1(w1: &[Poly]) -> Vec<u8> {
    let mut out = Vec::with_capacity(K * 128);
    for p in w1 {
        out.extend_from_slice(&pack_unsigned(p, 4));
    }
    out
}

fn pack_hints(hints: &[Vec<bool>]) -> Result<Vec<u8>, MlDsaError> {
    let mut out = vec![0u8; OMEGA + K];
    let mut index = 0;
    for (row, hint) in hints.iter().enumerate() {
        for (i, &set) in hint.iter().enumerate() {
            if set {
                if index >= OMEGA {
                    return Err(MlDsaError("ML-DSA hint weight exceeds limit"));
                }
                out[index] = i as u8;
                index += 1;
            }
        }
        out[OMEGA + row] = index as u8;
    }
    Ok(out)
}

fn unpack_hints(bytes: &[u8]) -> Option<Vec<Vec<bool>>> {
    if bytes.len() != OMEGA + K {
        return None;
    }
    let mut hints = vec![vec![false; N]; K];
    let mut index = 0usize;
    for row in 0..K {
        let end = bytes[OMEGA + row] as usize;
        if end < index || end > OMEGA {
            return None;
        }
        let mut previous = None;
        while index < end {
            let position = bytes[index] as usize;
            if previous.is_some_and(|p| p >= position) {
                return None;
            }
            hints[row][position] = true;
            previous = Some(position);
            index += 1;
        }
    }
    if bytes[index..OMEGA].iter().any(|&b| b != 0) {
        return None;
    }
    Some(hints)
}

fn pack_unsigned(poly: &Poly, bits: usize) -> Vec<u8> {
    pack_values(poly.iter().map(|&v| v as u32), bits)
}

fn pack_signed(poly: &Poly, bits: usize, upper: i32) -> Vec<u8> {
    pack_values(poly.iter().map(|&v| (upper - v) as u32), bits)
}

fn pack_values<I: Iterator<Item = u32>>(values: I, bits: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(N * bits / 8);
    let mut buffer = 0u64;
    let mut buffered = 0usize;
    for value in values {
        buffer |= (value as u64) << buffered;
        buffered += bits;
        while buffered >= 8 {
            out.push(buffer as u8);
            buffer >>= 8;
            buffered -= 8;
        }
    }
    if buffered != 0 {
        out.push(buffer as u8);
    }
    out
}

fn unpack_unsigned(bytes: &[u8], bits: usize) -> Option<Poly> {
    unpack_values(bytes, bits).map(|values| values.map(|v| v as i32))
}

fn unpack_signed(bytes: &[u8], bits: usize, upper: i32) -> Result<Poly, MlDsaError> {
    let values =
        unpack_values(bytes, bits).ok_or(MlDsaError("malformed packed ML-DSA polynomial"))?;
    Ok(values.map(|v| upper - v as i32))
}

fn unpack_values(bytes: &[u8], bits: usize) -> Option<[u32; N]> {
    if bytes.len() != N * bits / 8 {
        return None;
    }
    let mut out = [0u32; N];
    let mut buffer = 0u64;
    let mut buffered = 0usize;
    let mut offset = 0usize;
    for value in &mut out {
        while buffered < bits {
            buffer |= (*bytes.get(offset)? as u64) << buffered;
            buffered += 8;
            offset += 1;
        }
        *value = (buffer & ((1u64 << bits) - 1)) as u32;
        buffer >>= bits;
        buffered -= bits;
    }
    Some(out)
}

fn map_poly<F: Fn(i32) -> i32>(poly: &Poly, f: F) -> Poly {
    let mut out = [0; N];
    for i in 0..N {
        out[i] = f(poly[i]);
    }
    out
}

fn add(a: &Poly, b: &Poly) -> Poly {
    map_pair(a, b, |x, y| (x + y).rem_euclid(Q))
}
fn sub(a: &Poly, b: &Poly) -> Poly {
    map_pair(a, b, |x, y| (x - y).rem_euclid(Q))
}
fn map_pair<F: Fn(i32, i32) -> i32>(a: &Poly, b: &Poly, f: F) -> Poly {
    let mut out = [0; N];
    for i in 0..N {
        out[i] = f(a[i], b[i]);
    }
    out
}
fn pointwise(a: &Poly, b: &Poly) -> Poly {
    map_pair(a, b, |x, y| ((x as i64 * y as i64) % Q as i64) as i32)
}

fn mod_pow(mut base: i64, mut exponent: u32) -> i32 {
    let mut result = 1i64;
    base = base.rem_euclid(Q as i64);
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = (result * base) % Q as i64;
        }
        base = (base * base) % Q as i64;
        exponent >>= 1;
    }
    result as i32
}

fn bit_reverse_8(mut value: usize) -> usize {
    let mut reversed = 0;
    for _ in 0..8 {
        reversed = (reversed << 1) | (value & 1);
        value >>= 1;
    }
    reversed
}

fn ntt(poly: &Poly) -> Poly {
    let mut out = map_poly(poly, |v| v.rem_euclid(Q));
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0;
        while start < N {
            m += 1;
            let zeta = mod_pow(1753, bit_reverse_8(m) as u32);
            for j in start..start + len {
                let t = ((zeta as i64 * out[j + len] as i64) % Q as i64) as i32;
                out[j + len] = (out[j] - t).rem_euclid(Q);
                out[j] = (out[j] + t).rem_euclid(Q);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    out
}

fn inverse_ntt(poly: &Poly) -> Poly {
    let mut out = *poly;
    let mut m = 256usize;
    let mut len = 1usize;
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let zeta = -mod_pow(1753, bit_reverse_8(m) as u32);
            for j in start..start + len {
                let t = out[j];
                out[j] = (t + out[j + len]).rem_euclid(Q);
                let delta = (t - out[j + len]).rem_euclid(Q);
                out[j + len] = ((zeta as i64 * delta as i64).rem_euclid(Q as i64)) as i32;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    map_poly(&out, |v| ((v as i64 * 8_347_681) % Q as i64) as i32)
}

fn centered_mod(value: i32, modulus: i32) -> i32 {
    let reduced = value.rem_euclid(modulus);
    if reduced > modulus / 2 {
        reduced - modulus
    } else {
        reduced
    }
}

fn decompose(value: i32) -> (i32, i32) {
    let r = value.rem_euclid(Q);
    let mut low = centered_mod(r, 2 * GAMMA2);
    if r - low == Q - 1 {
        low -= 1;
        (0, low)
    } else {
        ((r - low) / (2 * GAMMA2), low)
    }
}
fn high_bits(value: i32) -> i32 {
    decompose(value).0
}
fn low_bits(value: i32) -> i32 {
    decompose(value).1
}
fn make_hint_poly(z: &Poly, r: &Poly) -> Vec<bool> {
    (0..N)
        .map(|i| high_bits(r[i]) != high_bits(r[i] + z[i]))
        .collect()
}
fn use_hint_poly(hint: &[bool], r: &Poly) -> Poly {
    let m = (Q - 1) / (2 * GAMMA2);
    let mut out = [0; N];
    for i in 0..N {
        let (high, low) = decompose(r[i]);
        out[i] = if hint[i] && low > 0 {
            (high + 1) % m
        } else if hint[i] {
            (high + m - 1) % m
        } else {
            high
        };
    }
    out
}

fn norm_at_least(poly: &Poly, bound: i32) -> bool {
    poly.iter().any(|&v| centered_mod(v, Q).abs() >= bound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hex;

    fn vector(name: &str) -> Vec<u8> {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let local = manifest.join("tests/vectors").join(format!("{name}.bin"));
        let workspace = manifest
            .join("../../tests/vectors")
            .join(format!("{name}.bin"));
        std::fs::read(if local.exists() { local } else { workspace }).unwrap()
    }

    #[test]
    fn fips204_acvp_ml_dsa_87_keygen_vector() {
        let seed: [u8; 32] = vector("mldsa87-keygen-seed").try_into().unwrap();
        let (pk, sk) = keygen_from_seed(&seed).unwrap();
        assert_eq!(pk, vector("mldsa87-keygen-pk"));
        assert_eq!(sk, vector("mldsa87-keygen-sk"));
    }

    #[test]
    fn fips204_acvp_ml_dsa_87_signature_vector_and_roundtrip() {
        let sk = vector("mldsa87-siggen-sk");
        let message = vector("mldsa87-siggen-message");
        let context = vector("mldsa87-siggen-context");
        let expected = vector("mldsa87-siggen-signature");
        let signature = sign_with_randomness(&sk, &message, &context, &[0; 32]).unwrap();
        assert_eq!(signature, expected);

        let (rho, _, tr, s1, s2, _) = decode_secret_key(&sk).unwrap();
        let matrix = expand_a(&rho).unwrap();
        let s1_hat: Vec<Poly> = s1.iter().map(ntt).collect();
        let mut t1 = Vec::with_capacity(K);
        for row in 0..K {
            let mut acc = [0; N];
            for col in 0..L {
                acc = add(&acc, &pointwise(&matrix[row][col], &s1_hat[col]));
            }
            let t = add(&inverse_ntt(&acc), &s2[row]);
            t1.push(map_poly(&t, |v| {
                let r = v.rem_euclid(Q);
                let r0 = centered_mod(r, 1 << D);
                (r - r0) >> D
            }));
        }
        let pk = encode_public_key(&rho, &t1);
        assert_eq!(tr, shake256(&pk, 64));
        assert!(verify(&pk, &message, &context, &signature));
        let mut altered = message.clone();
        altered[0] ^= 1;
        assert!(!verify(&pk, &altered, &context, &signature));
        assert!(!verify(
            &pk,
            &message,
            &context,
            &signature[..signature.len() - 1]
        ));
        assert_eq!(hex(&signature).len(), SIG_LEN * 2);
    }

    #[test]
    fn fips204_external_context_limit_is_enforced() {
        assert!(
            sign_with_randomness(&vec![0; SK_LEN], b"message", &vec![0; 256], &[0; 32]).is_err()
        );
        assert!(!verify(
            &vec![0; PK_LEN],
            b"message",
            &vec![0; 256],
            &vec![0; SIG_LEN]
        ));
    }
}

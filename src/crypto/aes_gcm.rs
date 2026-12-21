//! Vesper Mail's AES-256-GCM implementation based on FIPS 197 and NIST SP 800-38D.
//! This module deliberately exposes only a fixed 256-bit key, 96-bit nonce, and 128-bit tag.

use crate::crypto::{constant_time_eq, wipe};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sealed {
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
}

pub fn encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Sealed {
    let h = aes256_encrypt_block(key, &[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let ciphertext = gctr(key, j0, plaintext);
    let auth = ghash(&h, aad, &ciphertext);
    let mask = aes256_encrypt_block(key, &j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = auth[i] ^ mask[i];
    }
    Sealed { ciphertext, tag }
}

pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Option<Vec<u8>> {
    let h = aes256_encrypt_block(key, &[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let auth = ghash(&h, aad, ciphertext);
    let mask = aes256_encrypt_block(key, &j0);
    let mut expected = [0u8; 16];
    for i in 0..16 {
        expected[i] = auth[i] ^ mask[i];
    }
    if !constant_time_eq(&expected, tag) {
        return None;
    }
    Some(gctr(key, j0, ciphertext))
}

fn aes256_encrypt_block(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16] {
    let mut round_keys = expand_key(key);
    let mut state = *block;
    add_round_key(&mut state, &round_keys[0..16]);
    for round in 1..14 {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, &round_keys[round * 16..(round + 1) * 16]);
    }
    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &round_keys[224..240]);
    wipe(&mut round_keys);
    state
}

fn expand_key(key: &[u8; 32]) -> [u8; 240] {
    let mut expanded = [0u8; 240];
    expanded[..32].copy_from_slice(key);
    let mut generated = 32;
    let mut rcon = 1u8;
    let mut temp = [0u8; 4];
    while generated < expanded.len() {
        temp.copy_from_slice(&expanded[generated - 4..generated]);
        if generated % 32 == 0 {
            temp.rotate_left(1);
            for byte in &mut temp {
                *byte = aes_sbox(*byte);
            }
            temp[0] ^= rcon;
            rcon = xtime(rcon);
        } else if generated % 32 == 16 {
            for byte in &mut temp {
                *byte = aes_sbox(*byte);
            }
        }
        for byte in temp {
            expanded[generated] = expanded[generated - 32] ^ byte;
            generated += 1;
        }
    }
    expanded
}
fn add_round_key(state: &mut [u8; 16], key: &[u8]) {
    for i in 0..16 {
        state[i] ^= key[i];
    }
}
fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state {
        *byte = aes_sbox(*byte);
    }
}
fn aes_sbox(value: u8) -> u8 {
    let x2 = gf8_mul(value, value);
    let x4 = gf8_mul(x2, x2);
    let x8 = gf8_mul(x4, x4);
    let x16 = gf8_mul(x8, x8);
    let x32 = gf8_mul(x16, x16);
    let x64 = gf8_mul(x32, x32);
    let x128 = gf8_mul(x64, x64);
    let inverse = gf8_mul(
        gf8_mul(
            gf8_mul(gf8_mul(gf8_mul(gf8_mul(x2, x4), x8), x16), x32),
            x64,
        ),
        x128,
    );
    inverse
        ^ inverse.rotate_left(1)
        ^ inverse.rotate_left(2)
        ^ inverse.rotate_left(3)
        ^ inverse.rotate_left(4)
        ^ 0x63
}
fn gf8_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        a = xtime(a);
        b >>= 1;
    }
    product
}
fn shift_rows(s: &mut [u8; 16]) {
    let old = *s;
    for row in 0..4 {
        for col in 0..4 {
            s[row + 4 * col] = old[row + 4 * ((col + row) % 4)];
        }
    }
}
fn mix_columns(s: &mut [u8; 16]) {
    for col in 0..4 {
        let i = 4 * col;
        let a = [s[i], s[i + 1], s[i + 2], s[i + 3]];
        let all = a[0] ^ a[1] ^ a[2] ^ a[3];
        s[i] = a[0] ^ all ^ xtime(a[0] ^ a[1]);
        s[i + 1] = a[1] ^ all ^ xtime(a[1] ^ a[2]);
        s[i + 2] = a[2] ^ all ^ xtime(a[2] ^ a[3]);
        s[i + 3] = a[3] ^ all ^ xtime(a[3] ^ a[0]);
    }
}
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & (0u8.wrapping_sub(x >> 7)))
}

fn gctr(key: &[u8; 32], initial_counter: [u8; 16], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut counter = initial_counter;
    for chunk in input.chunks(16) {
        increment_counter(&mut counter);
        let stream = aes256_encrypt_block(key, &counter);
        out.extend(chunk.iter().zip(stream).map(|(a, b)| a ^ b));
    }
    out
}
fn increment_counter(counter: &mut [u8; 16]) {
    let value = u32::from_be_bytes(counter[12..16].try_into().unwrap()).wrapping_add(1);
    counter[12..16].copy_from_slice(&value.to_be_bytes());
}
fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u64; 2];
    let h = to_words(h);
    for chunk in aad.chunks(16) {
        let block = pad_block(chunk);
        y = gf_mul(xor_words(y, to_words(&block)), h);
    }
    for chunk in ciphertext.chunks(16) {
        let block = pad_block(chunk);
        y = gf_mul(xor_words(y, to_words(&block)), h);
    }
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&((aad.len() as u64).wrapping_mul(8)).to_be_bytes());
    lengths[8..].copy_from_slice(&((ciphertext.len() as u64).wrapping_mul(8)).to_be_bytes());
    y = gf_mul(xor_words(y, to_words(&lengths)), h);
    from_words(y)
}
fn pad_block(input: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..input.len()].copy_from_slice(input);
    out
}
fn to_words(bytes: &[u8; 16]) -> [u64; 2] {
    [
        u64::from_be_bytes(bytes[..8].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..].try_into().unwrap()),
    ]
}
fn from_words(words: [u64; 2]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&words[0].to_be_bytes());
    out[8..].copy_from_slice(&words[1].to_be_bytes());
    out
}
fn xor_words(a: [u64; 2], b: [u64; 2]) -> [u64; 2] {
    [a[0] ^ b[0], a[1] ^ b[1]]
}
fn gf_mul(x: [u64; 2], y: [u64; 2]) -> [u64; 2] {
    let mut z = [0u64; 2];
    let mut v = x;
    for i in 0..128 {
        let bit = if i < 64 {
            (y[0] >> (63 - i)) & 1
        } else {
            (y[1] >> (127 - i)) & 1
        };
        let mask = 0u64.wrapping_sub(bit);
        z[0] ^= v[0] & mask;
        z[1] ^= v[1] & mask;
        let lsb = v[1] & 1;
        v[1] = (v[1] >> 1) | (v[0] << 63);
        v[0] >>= 1;
        let reduction = 0u64.wrapping_sub(lsb) & 0xe100000000000000;
        v[0] ^= reduction;
    }
    z
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hex;

    #[test]
    fn nist_aes256_gcm_empty_vector() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let sealed = encrypt(&key, &nonce, &[], &[]);
        assert_eq!(hex(&sealed.ciphertext), "");
        assert_eq!(hex(&sealed.tag), "530f8afbc74536b9a963b4f1c4cb738b");
        assert_eq!(
            decrypt(&key, &nonce, &[], &sealed.ciphertext, &sealed.tag),
            Some(Vec::new())
        );
    }
    #[test]
    fn nist_aes256_gcm_single_block_vector() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = [0u8; 16];
        let sealed = encrypt(&key, &nonce, &[], &plaintext);
        assert_eq!(hex(&sealed.ciphertext), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(hex(&sealed.tag), "d0d1c8a799996bf0265b98b5d48ab919");
        assert_eq!(
            decrypt(&key, &nonce, &[], &sealed.ciphertext, &sealed.tag),
            Some(plaintext.to_vec())
        );
    }
    #[test]
    fn authenticated_data_and_tampering() {
        let key = [7u8; 32];
        let nonce = [8u8; 12];
        let aad = b"Vesper Mail header";
        let plaintext = b"sealed letter";
        let sealed = encrypt(&key, &nonce, aad, plaintext);
        assert_eq!(
            decrypt(&key, &nonce, aad, &sealed.ciphertext, &sealed.tag),
            Some(plaintext.to_vec())
        );
        assert_eq!(
            decrypt(&key, &nonce, b"changed", &sealed.ciphertext, &sealed.tag),
            None
        );
        let mut bad = sealed.tag;
        bad[0] ^= 1;
        assert_eq!(decrypt(&key, &nonce, aad, &sealed.ciphertext, &bad), None);
    }
}

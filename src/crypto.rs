#[path = "crypto/aes_gcm.rs"]
pub mod aes_gcm;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(input: &[u8]) -> [u8; 32] {
    let mut data = input.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    let mut h = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    for chunk in data.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, bytes) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(bytes.try_into().unwrap());
        }
        for i in 16..64 {
            let x = w[i - 15];
            let y = w[i - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    wipe(&mut data);
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    let mut outer = Vec::with_capacity(96);
    for byte in k {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(data);
    for byte in k {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&sha256(&inner));
    let output = sha256(&outer);
    wipe(&mut k);
    wipe(&mut inner);
    wipe(&mut outer);
    output
}

pub fn pbkdf2(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut block = Vec::from(salt);
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut out = u;
    for _ in 1..rounds {
        let next = hmac_sha256(password, &u);
        wipe(&mut u);
        u = next;
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    wipe(&mut u);
    wipe(&mut block);
    out
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], output_len: usize) -> Option<Vec<u8>> {
    if output_len > 255 * 32 {
        return None;
    }
    let zero_salt = [0u8; 32];
    let prk = Secret32(hmac_sha256(
        if salt.is_empty() { &zero_salt } else { salt },
        ikm,
    ));
    let mut output = Vec::with_capacity(output_len);
    let mut previous = Vec::new();
    for counter in 1..=((output_len + 31) / 32) {
        let mut block = Vec::with_capacity(previous.len() + info.len() + 1);
        block.extend_from_slice(&previous);
        block.extend_from_slice(info);
        block.push(counter as u8);
        let mut digest = hmac_sha256(&prk.0, &block);
        wipe(&mut previous);
        previous.extend_from_slice(&digest);
        output.extend_from_slice(&digest);
        wipe(&mut digest);
        wipe(&mut block);
    }
    output.truncate(output_len);
    wipe(&mut previous);
    Some(output)
}

pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for b in input.bytes().filter(|b| !b.is_ascii_whitespace()) {
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn unhex(input: &str) -> Option<Vec<u8>> {
    if input.len() % 2 != 0 {
        return None;
    }
    (0..input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&input[i..i + 2], 16).ok())
        .collect()
}
pub fn random_bytes<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut out = [0; N];
    crate::platform::fill_random(&mut out)?;
    Ok(out)
}
pub fn random_vec(len: usize) -> std::io::Result<Vec<u8>> {
    let mut out = vec![0; len];
    crate::platform::fill_random(&mut out)?;
    Ok(out)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Best-effort overwrite for secret buffers before they leave scope.
pub fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // Volatile writes prevent the compiler from removing the clearing loop.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub struct Secret32(pub [u8; 32]);
impl Drop for Secret32 {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

pub struct SecretVec(pub Vec<u8>);
impl Drop for SecretVec {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
const KECCAK_ROT: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn keccak_f1600(a: &mut [u64; 25]) {
    for rc in KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let dst_x = y;
                let dst_y = (2 * x + 3 * y) % 5;
                b[dst_x + 5 * dst_y] = a[x + 5 * y].rotate_left(KECCAK_ROT[x + 5 * y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

fn sponge(input: &[u8], rate: usize, suffix: u8, output_len: usize) -> Vec<u8> {
    let mut state = [0u64; 25];
    let mut chunks = input.chunks_exact(rate);
    for block in &mut chunks {
        for (i, byte) in block.iter().enumerate() {
            state[i / 8] ^= (*byte as u64) << (8 * (i % 8));
        }
        keccak_f1600(&mut state);
    }
    let rem = chunks.remainder();
    let mut last = vec![0u8; rate];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] ^= suffix;
    last[rate - 1] ^= 0x80;
    for (i, byte) in last.iter().enumerate() {
        state[i / 8] ^= (*byte as u64) << (8 * (i % 8));
    }
    keccak_f1600(&mut state);
    let mut out = Vec::with_capacity(output_len);
    while out.len() < output_len {
        for i in 0..rate {
            if out.len() == output_len {
                break;
            }
            out.push((state[i / 8] >> (8 * (i % 8))) as u8);
        }
        if out.len() < output_len {
            keccak_f1600(&mut state);
        }
    }
    out
}

pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    sponge(input, 136, 0x06, 32).try_into().unwrap()
}
pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    sponge(input, 72, 0x06, 64).try_into().unwrap()
}
pub fn shake128(input: &[u8], output_len: usize) -> Vec<u8> {
    sponge(input, 168, 0x1f, output_len)
}
pub fn shake256(input: &[u8], output_len: usize) -> Vec<u8> {
    sponge(input, 136, 0x1f, output_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_empty_vector() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
    #[test]
    fn sha3_256_empty_vector() {
        assert_eq!(
            hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }
    #[test]
    fn sha3_512_empty_vector() {
        assert_eq!(
            hex(&sha3_512(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
    }
    #[test]
    fn shake128_empty_vector() {
        assert_eq!(
            hex(&shake128(b"", 32)),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
    }
    #[test]
    fn shake256_empty_vector() {
        assert_eq!(
            hex(&shake256(b"", 32)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }
    #[test]
    fn pbkdf2_sha256_one_round_vector() {
        assert_eq!(
            hex(&pbkdf2(b"password", b"salt", 1)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }
    #[test]
    fn hkdf_sha256_rfc5869_case_one() {
        let ikm = vec![0x0b; 22];
        let salt = (0u8..=12).collect::<Vec<_>>();
        let info = (0xf0u8..=0xf9).collect::<Vec<_>>();
        let okm = hkdf_sha256(&ikm, &salt, &info, 42).unwrap();
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }
}

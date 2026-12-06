const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const U256_CONST: [u32; 16] = [
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
    0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C, 0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[inline]
#[allow(clippy::too_many_arguments)]
fn g_step(
    v: &mut [u32; 16],
    m: &[u32; 16],
    sigma: &[usize; 16],
    idx: usize,
    a: usize,
    b: usize,
    c: usize,
    d: usize,
) {
    let j0 = sigma[2 * idx];
    let j1 = sigma[2 * idx + 1];
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(m[j0] ^ U256_CONST[j1]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(m[j1] ^ U256_CONST[j0]);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

fn compress(h: &mut [u32; 8], block: &[u8; 64], counter_bits: u64, null_counter: bool) {
    let mut m = [0u32; 16];
    for (i, word) in m.iter_mut().enumerate() {
        let off = i * 4;
        *word = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }

    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8] = U256_CONST[0];
    v[9] = U256_CONST[1];
    v[10] = U256_CONST[2];
    v[11] = U256_CONST[3];

    if null_counter {
        v[12] = U256_CONST[4];
        v[13] = U256_CONST[5];
        v[14] = U256_CONST[6];
        v[15] = U256_CONST[7];
    } else {
        let t0 = counter_bits as u32;
        let t1 = (counter_bits >> 32) as u32;
        v[12] = t0 ^ U256_CONST[4];
        v[13] = t0 ^ U256_CONST[5];
        v[14] = t1 ^ U256_CONST[6];
        v[15] = t1 ^ U256_CONST[7];
    }

    for round in 0..14 {
        let sigma = &SIGMA[round % 10];
        g_step(&mut v, &m, sigma, 0, 0, 4, 8, 12);
        g_step(&mut v, &m, sigma, 1, 1, 5, 9, 13);
        g_step(&mut v, &m, sigma, 2, 2, 6, 10, 14);
        g_step(&mut v, &m, sigma, 3, 3, 7, 11, 15);
        g_step(&mut v, &m, sigma, 4, 0, 5, 10, 15);
        g_step(&mut v, &m, sigma, 5, 1, 6, 11, 12);
        g_step(&mut v, &m, sigma, 6, 2, 7, 8, 13);
        g_step(&mut v, &m, sigma, 7, 3, 4, 9, 14);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

pub fn blake256(data: &[u8]) -> [u8; 32] {
    let mut h = IV;
    let total_bits = (data.len() as u64) * 8;
    let full_blocks = data.len() / 64;

    for b in 0..full_blocks {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&data[b * 64..(b + 1) * 64]);
        let bits_so_far = ((b as u64) + 1) * 512;
        compress(&mut h, &blk, bits_so_far, false);
    }

    let rem = &data[full_blocks * 64..];
    if rem.len() <= 55 {
        let mut blk = [0u8; 64];
        blk[..rem.len()].copy_from_slice(rem);
        blk[rem.len()] = 0x80;
        blk[55] |= 0x01;
        blk[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let null_counter = rem.is_empty();
        compress(&mut h, &blk, total_bits, null_counter);
    } else {
        let mut blk1 = [0u8; 64];
        blk1[..rem.len()].copy_from_slice(rem);
        blk1[rem.len()] = 0x80;
        compress(&mut h, &blk1, total_bits, false);

        let mut blk2 = [0u8; 64];
        blk2[55] = 0x01;
        blk2[56..64].copy_from_slice(&total_bits.to_be_bytes());
        compress(&mut h, &blk2, 0, true);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake256_standard_vectors() {
        assert_eq!(
            hex::encode(blake256(b"")),
            "716f6e863f744b9ac22c97ec7b76ea5f5908bc5b2f67c61510bfc4751384ea7a"
        );
        assert_eq!(
            hex::encode(blake256(b"The quick brown fox jumps over the lazy dog")),
            "7576698ee9cad30173080678e5965916adbb11cb5245d386bf1ffda1cb26c9d7"
        );
    }
}

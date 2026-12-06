use crate::crypto::babyjubjub::{AffinePoint, A_COEFF, D_COEFF};
use crate::crypto::blake256::blake256;
use crate::crypto::{fr_to_bigint_unsigned, test_bit};
use ark_bn254::Fr;
use ark_ff::Field;
use num_bigint::{BigInt, Sign};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{LazyLock, RwLock};

const WINDOW_SIZE: usize = 4;
const WINDOWS_PER_SEGMENT: usize = 50;
const BITS_PER_SEGMENT: usize = WINDOW_SIZE * WINDOWS_PER_SEGMENT;

const FIELD_Q_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";
const SUBGROUP_ORDER_DEC: &str =
    "2736030358979909402780800718157159386076813972158567259200215660948447373041";

static FIELD_Q: LazyLock<BigInt> =
    LazyLock::new(|| BigInt::from_str(FIELD_Q_DEC).expect("valid field modulus"));
static SUBGROUP_ORDER: LazyLock<BigInt> =
    LazyLock::new(|| BigInt::from_str(SUBGROUP_ORDER_DEC).expect("valid subgroup order"));

pub fn pedersen_hash(data: &[u8]) -> Fr {
    let bits: Vec<bool> = (0..data.len() * 8).map(|i| test_bit(data, i)).collect();
    let n_segments = if bits.is_empty() {
        0
    } else {
        ((bits.len() - 1) / BITS_PER_SEGMENT) + 1
    };

    let mut acc = AffinePoint::identity().to_projective();
    for seg_idx in 0..n_segments {
        let start = seg_idx * BITS_PER_SEGMENT;
        let end = ((seg_idx + 1) * BITS_PER_SEGMENT).min(bits.len());
        let mut scalar = encode_segment_scalar(&bits[start..end]);
        if scalar.sign() == Sign::Minus {
            scalar += &*SUBGROUP_ORDER;
        }
        let point = generator_point(seg_idx).mul_scalar(&scalar);
        acc = acc.add(&point.to_projective());
    }
    acc.to_affine().x
}

fn encode_segment_scalar(bits: &[bool]) -> BigInt {
    let mut scalar = BigInt::ZERO;
    let mut exp = BigInt::from(1u8);
    let mut idx = 0usize;

    for _ in 0..WINDOWS_PER_SEGMENT {
        if idx >= bits.len() {
            break;
        }
        let mut window_val = BigInt::from(1u8);
        for bit_pos in 0..(WINDOW_SIZE - 1) {
            if idx < bits.len() && bits[idx] {
                window_val += BigInt::from(1u8) << bit_pos;
            }
            idx += 1;
        }
        if idx < bits.len() && bits[idx] {
            window_val = -window_val;
        }
        idx += 1;

        scalar += &window_val * &exp;
        exp <<= WINDOW_SIZE + 1;
    }
    scalar
}

fn generator_point(seg_idx: usize) -> AffinePoint {
    static CACHE: LazyLock<RwLock<HashMap<usize, AffinePoint>>> =
        LazyLock::new(|| RwLock::new(HashMap::new()));

    if let Some(pt) = CACHE.read().expect("pedersen cache read").get(&seg_idx) {
        return *pt;
    }
    let computed = derive_generator_point(seg_idx);
    let mut guard = CACHE.write().expect("pedersen cache write");
    *guard.entry(seg_idx).or_insert(computed)
}

fn derive_generator_point(point_idx: usize) -> AffinePoint {
    let cofactor = BigInt::from(8u8);
    for try_idx in 0usize.. {
        let seed = format!("PedersenGenerator_{point_idx:032}_{try_idx:032}");
        let mut digest = blake256(seed.as_bytes());
        digest[31] &= 0xBF;
        if let Some(pt) = unpack_babyjubjub_point(&digest) {
            let cleared = pt.mul_scalar(&cofactor);
            let check = cleared.mul_scalar(&SUBGROUP_ORDER);
            if check == AffinePoint::identity() {
                return cleared;
            }
        }
    }
    unreachable!()
}

fn unpack_babyjubjub_point(buf: &[u8; 32]) -> Option<AffinePoint> {
    let mut y_bytes = *buf;
    let sign = (y_bytes[31] & 0x80) != 0;
    y_bytes[31] &= 0x7F;

    let y_big = BigInt::from_bytes_le(Sign::Plus, &y_bytes);
    if y_big >= *FIELD_Q {
        return None;
    }

    let y = Fr::from_str(&y_big.to_string()).ok()?;
    let y2 = y.square();
    let denom = Fr::from(A_COEFF) - Fr::from(D_COEFF) * y2;
    let x2 = (Fr::ONE - y2) * denom.inverse()?;
    let mut x = x2.sqrt()?;

    let half_q = &*FIELD_Q / 2u64;
    if fr_to_bigint_unsigned(x) > half_q {
        x = -x;
    }
    if sign {
        x = -x;
    }
    Some(AffinePoint { x, y })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_circomlib_pedersen_vector() {
        let out = pedersen_hash(b"Hello, world!");
        let expected = Fr::from_str(
            "13491600061712299675396441404596955294388976214662355192405913840310160783842",
        )
        .unwrap();
        assert_eq!(out, expected);
    }
}

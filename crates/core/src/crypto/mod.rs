pub mod babyjubjub;
pub mod blake256;
pub mod mimc;
pub mod pedersen;

use alloy_primitives::{B256, U256};
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use num_bigint::{BigInt, Sign};

#[inline]
pub fn test_bit(bytes: &[u8], bit_index: usize) -> bool {
    let byte_pos = bit_index >> 3;
    if byte_pos >= bytes.len() {
        return false;
    }
    let bit_pos = bit_index & 7;
    ((bytes[byte_pos] >> bit_pos) & 1) == 1
}

pub fn fr_to_bigint_unsigned(value: Fr) -> BigInt {
    let le = value.into_bigint().to_bytes_le();
    BigInt::from_bytes_le(Sign::Plus, &le)
}

pub fn fr_to_b256(value: Fr) -> B256 {
    let be = value.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let start = 32usize.saturating_sub(be.len());
    out[start..].copy_from_slice(&be);
    B256::from(out)
}

pub fn b256_to_fr_checked(bytes: B256) -> Option<Fr> {
    let fr = Fr::from_be_bytes_mod_order(bytes.as_slice());
    if fr_to_b256(fr) == bytes {
        Some(fr)
    } else {
        None
    }
}

pub fn fr_to_u256(value: Fr) -> U256 {
    U256::from_be_bytes(fr_to_b256(value).0)
}

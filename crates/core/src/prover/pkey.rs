use crate::error::CoreError;
use crate::prover::verifier::TORNADO_VERIFYING_KEY;
use crate::registry::{verify_sha256, TORNADO_PROVING_KEY_SHA256};
use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{Field, PrimeField};
use num_bigint::BigUint;
use rayon::prelude::*;
use std::str::FromStr;
use std::sync::LazyLock;

const PRIME_Q_DEC: &str =
    "21888242871839275222246405745257275088696311157297823662689037894645226208583";
const SCALAR_R_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

static PRIME_Q_UINT: LazyLock<BigUint> =
    LazyLock::new(|| BigUint::from_str(PRIME_Q_DEC).expect("valid PRIME_Q"));
static SCALAR_R_UINT: LazyLock<BigUint> =
    LazyLock::new(|| BigUint::from_str(SCALAR_R_DEC).expect("valid SCALAR_R"));

static MONT_R_INV_Q: LazyLock<Fq> = LazyLock::new(|| {
    Fq::from(2u64)
        .pow([256u64])
        .inverse()
        .expect("2^256 invertible mod q")
});

static MONT_R_INV_FR: LazyLock<Fr> = LazyLock::new(|| {
    Fr::from(2u64)
        .pow([256u64])
        .inverse()
        .expect("2^256 invertible mod r")
});

pub struct BinaryProvingKey {
    pub n_vars: usize,
    pub n_public: usize,
    pub domain_size: usize,
    pub vk_alpha_g1: G1Affine,
    pub vk_beta_g1: G1Affine,
    pub vk_delta_g1: G1Affine,
    pub vk_beta_g2: G2Affine,
    pub vk_delta_g2: G2Affine,
    pub pols_a: Vec<Vec<(u32, Fr)>>,
    pub pols_b: Vec<Vec<(u32, Fr)>>,
    pub points_a: Vec<G1Affine>,
    pub points_b1: Vec<G1Affine>,
    pub points_b2: Vec<G2Affine>,
    pub points_c_priv: Vec<G1Affine>,
    pub points_h_exps: Vec<G1Affine>,
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, CoreError> {
    let slice = buf
        .get(off..off + 4)
        .ok_or(CoreError::ProvingKeyMalformed)?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_mont_fq(buf: &[u8], off: usize) -> Result<Fq, CoreError> {
    let slice = buf
        .get(off..off + 32)
        .ok_or(CoreError::ProvingKeyMalformed)?;
    if BigUint::from_bytes_le(slice) >= *PRIME_Q_UINT {
        return Err(CoreError::ProvingKeyMalformed);
    }
    Ok(Fq::from_le_bytes_mod_order(slice) * *MONT_R_INV_Q)
}

fn read_mont_fr(buf: &[u8], off: usize) -> Result<Fr, CoreError> {
    let slice = buf
        .get(off..off + 32)
        .ok_or(CoreError::ProvingKeyMalformed)?;
    if BigUint::from_bytes_le(slice) >= *SCALAR_R_UINT {
        return Err(CoreError::ProvingKeyMalformed);
    }
    Ok(Fr::from_le_bytes_mod_order(slice) * *MONT_R_INV_FR)
}

fn read_g1_mont(buf: &[u8], off: usize) -> Result<G1Affine, CoreError> {
    let x = read_mont_fq(buf, off)?;
    let y = read_mont_fq(buf, off + 32)?;
    if x == Fq::from(0u64) && (y == Fq::from(0u64) || y == Fq::from(1u64)) {
        return Ok(G1Affine::identity());
    }
    let pt = G1Affine::new_unchecked(x, y);
    if !pt.is_on_curve() {
        return Err(CoreError::ProvingKeyMalformed);
    }
    Ok(pt)
}

fn read_g2_mont(buf: &[u8], off: usize) -> Result<G2Affine, CoreError> {
    let x0 = read_mont_fq(buf, off)?;
    let x1 = read_mont_fq(buf, off + 32)?;
    let y0 = read_mont_fq(buf, off + 64)?;
    let y1 = read_mont_fq(buf, off + 96)?;
    let zero = Fq::from(0u64);
    let one = Fq::from(1u64);
    if x0 == zero && x1 == zero && (y0 == zero || y0 == one) && y1 == zero {
        return Ok(G2Affine::identity());
    }
    let pt = G2Affine::new_unchecked(Fq2::new(x0, x1), Fq2::new(y0, y1));
    if !pt.is_on_curve() {
        return Err(CoreError::ProvingKeyMalformed);
    }
    Ok(pt)
}

type SparsePolynomialList = Vec<Vec<(u32, Fr)>>;

fn read_pols_section(
    buf: &[u8],
    mut cursor: usize,
    n_vars: usize,
    domain_size: usize,
) -> Result<(SparsePolynomialList, usize), CoreError> {
    let mut pols = Vec::with_capacity(n_vars);
    for _ in 0..n_vars {
        let len = read_u32_le(buf, cursor)? as usize;
        cursor += 4;
        let mut entries = Vec::with_capacity(len);
        for _ in 0..len {
            let constraint_idx = read_u32_le(buf, cursor)?;
            if (constraint_idx as usize) >= domain_size {
                return Err(CoreError::ProvingKeyMalformed);
            }
            let coeff = read_mont_fr(buf, cursor + 4)?;
            cursor += 36;
            entries.push((constraint_idx, coeff));
        }
        pols.push(entries);
    }
    Ok((pols, cursor))
}

fn read_g1_vec_parallel(
    buf: &[u8],
    start: usize,
    count: usize,
) -> Result<Vec<G1Affine>, CoreError> {
    let byte_len = count
        .checked_mul(64)
        .ok_or(CoreError::ProvingKeyMalformed)?;
    let section = buf
        .get(start..start + byte_len)
        .ok_or(CoreError::ProvingKeyMalformed)?;
    section
        .par_chunks_exact(64)
        .map(|chunk| read_g1_mont(chunk, 0))
        .collect()
}

fn read_g2_vec_parallel(
    buf: &[u8],
    start: usize,
    count: usize,
) -> Result<Vec<G2Affine>, CoreError> {
    let byte_len = count
        .checked_mul(128)
        .ok_or(CoreError::ProvingKeyMalformed)?;
    let section = buf
        .get(start..start + byte_len)
        .ok_or(CoreError::ProvingKeyMalformed)?;
    section
        .par_chunks_exact(128)
        .map(|chunk| read_g2_mont(chunk, 0))
        .collect()
}

impl BinaryProvingKey {
    pub fn parse_verified(raw_bytes: &[u8]) -> Result<Self, CoreError> {
        verify_sha256(
            "tornadoProvingKey.bin",
            raw_bytes,
            TORNADO_PROVING_KEY_SHA256,
        )?;

        if raw_bytes.len() < 488 {
            return Err(CoreError::ProvingKeyMalformed);
        }
        let n_vars = read_u32_le(raw_bytes, 0)? as usize;
        let n_public = read_u32_le(raw_bytes, 4)? as usize;
        let domain_size = read_u32_le(raw_bytes, 8)? as usize;

        if n_public != 6
            || n_vars <= n_public + 1
            || !domain_size.is_power_of_two()
            || domain_size < 16
        {
            return Err(CoreError::ProvingKeyMalformed);
        }

        let p_pols_a = read_u32_le(raw_bytes, 12)? as usize;
        let p_pols_b = read_u32_le(raw_bytes, 16)? as usize;
        let p_points_a = read_u32_le(raw_bytes, 20)? as usize;
        let p_points_b1 = read_u32_le(raw_bytes, 24)? as usize;
        let p_points_b2 = read_u32_le(raw_bytes, 28)? as usize;
        let p_points_c = read_u32_le(raw_bytes, 32)? as usize;
        let p_points_h_exps = read_u32_le(raw_bytes, 36)? as usize;

        let vk_alpha_g1 = read_g1_mont(raw_bytes, 40)?;
        let vk_beta_g1 = read_g1_mont(raw_bytes, 104)?;
        let vk_delta_g1 = read_g1_mont(raw_bytes, 168)?;
        let vk_beta_g2 = read_g2_mont(raw_bytes, 232)?;
        let vk_delta_g2 = read_g2_mont(raw_bytes, 360)?;

        let embedded_vk = &*TORNADO_VERIFYING_KEY;
        if vk_alpha_g1 != embedded_vk.alpha_g1
            || vk_beta_g2 != embedded_vk.beta_g2
            || vk_delta_g2 != embedded_vk.delta_g2
        {
            return Err(CoreError::ProvingKeyMalformed);
        }

        let (pols_a, end_a) = read_pols_section(raw_bytes, p_pols_a, n_vars, domain_size)?;
        if end_a != p_pols_b {
            return Err(CoreError::ProvingKeyMalformed);
        }
        let (pols_b, end_b) = read_pols_section(raw_bytes, p_pols_b, n_vars, domain_size)?;
        if end_b != p_points_a {
            return Err(CoreError::ProvingKeyMalformed);
        }

        let c_priv_count = n_vars - n_public - 1;
        let h_exps_count = domain_size - 1;
        let points_a = read_g1_vec_parallel(raw_bytes, p_points_a, n_vars)?;
        let points_b1 = read_g1_vec_parallel(raw_bytes, p_points_b1, n_vars)?;
        let points_b2 = read_g2_vec_parallel(raw_bytes, p_points_b2, n_vars)?;
        let points_c_priv = read_g1_vec_parallel(raw_bytes, p_points_c, c_priv_count)?;
        let points_h_exps = read_g1_vec_parallel(raw_bytes, p_points_h_exps, h_exps_count)?;

        let expected_end = p_points_h_exps
            .checked_add(h_exps_count * 64)
            .ok_or(CoreError::ProvingKeyMalformed)?;
        if expected_end != raw_bytes.len() {
            return Err(CoreError::ProvingKeyMalformed);
        }

        Ok(Self {
            n_vars,
            n_public,
            domain_size,
            vk_alpha_g1,
            vk_beta_g1,
            vk_delta_g1,
            vk_beta_g2,
            vk_delta_g2,
            pols_a,
            pols_b,
            points_a,
            points_b1,
            points_b2,
            points_c_priv,
            points_h_exps,
        })
    }
}

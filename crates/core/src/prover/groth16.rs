#![allow(unexpected_cfgs)]

use crate::error::CoreError;
use crate::prover::pkey::BinaryProvingKey;
use crate::prover::verifier::{verify_groth16_proof, Groth16Proof};
use ark_bn254::{Fr, G1Projective, G2Projective};
use ark_ec::{CurveGroup, VariableBaseMSM};
use ark_ff::fields::{Fp256, MontBackend, MontConfig};
use ark_ff::{Field, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use rand::RngCore;
use zeroize::Zeroizing;

#[derive(MontConfig)]
#[modulus = "21888242871839275222246405745257275088548364400416034343698204186575808495617"]
#[generator = "7"]
pub struct FrDomain7Config;

type FrDomain7 = Fp256<MontBackend<FrDomain7Config, 4>>;

pub fn sample_uniform_fr<R: RngCore + ?Sized>(rng: &mut R) -> Fr {
    loop {
        let mut buf = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *buf);
        buf[31] &= 0x3F;
        if let Some(fr) = Fr::from_random_bytes(&*buf) {
            return fr;
        }
    }
}

pub fn prove_groth16_with_os_blinding<R: RngCore + ?Sized>(
    pk: &BinaryProvingKey,
    witness: &[Fr],
    rng: &mut R,
) -> Result<(Groth16Proof, [Fr; 6]), CoreError> {
    let r = sample_uniform_fr(rng);
    let s = sample_uniform_fr(rng);
    prove_groth16_deterministic(pk, witness, r, s)
}

pub fn prove_groth16_deterministic(
    pk: &BinaryProvingKey,
    witness: &[Fr],
    r: Fr,
    s: Fr,
) -> Result<(Groth16Proof, [Fr; 6]), CoreError> {
    if witness.len() != pk.n_vars {
        return Err(CoreError::WitnessGenerationFailed(format!(
            "witness length {} != n_vars {}",
            witness.len(),
            pk.n_vars
        )));
    }

    let mut proof_a = G1Projective::msm_unchecked(&pk.points_a, witness);
    let mut proof_b_g1 = G1Projective::msm_unchecked(&pk.points_b1, witness);
    let mut proof_b_g2 = G2Projective::msm_unchecked(&pk.points_b2, witness);

    let priv_start = pk.n_public + 1;
    let mut proof_c = G1Projective::msm_unchecked(&pk.points_c_priv, &witness[priv_start..]);

    let h_coeffs = compute_quotient_h(pk, witness)?;
    let proof_c_h =
        G1Projective::msm_unchecked(&pk.points_h_exps, &h_coeffs[..pk.points_h_exps.len()]);

    proof_a += pk.vk_alpha_g1;
    proof_a += pk.vk_delta_g1 * r;

    proof_b_g2 += pk.vk_beta_g2;
    proof_b_g2 += pk.vk_delta_g2 * s;

    proof_b_g1 += pk.vk_beta_g1;
    proof_b_g1 += pk.vk_delta_g1 * s;

    proof_c += proof_c_h;
    proof_c += proof_a * s;
    proof_c += proof_b_g1 * r;
    proof_c -= pk.vk_delta_g1 * (r * s);

    let proof = Groth16Proof {
        a: proof_a.into_affine(),
        b: proof_b_g2.into_affine(),
        c: proof_c.into_affine(),
    };

    let mut pub_inputs = [Fr::from(0u64); 6];
    pub_inputs.copy_from_slice(&witness[1..=6]);

    verify_groth16_proof(&proof, &pub_inputs)?;
    Ok((proof, pub_inputs))
}

fn fr_to_domain7(x: Fr) -> Result<FrDomain7, CoreError> {
    FrDomain7::from_bigint(x.into_bigint())
        .ok_or_else(|| CoreError::WitnessGenerationFailed("field conversion to domain7".into()))
}

fn domain7_to_fr(x: FrDomain7) -> Result<Fr, CoreError> {
    Fr::from_bigint(x.into_bigint())
        .ok_or_else(|| CoreError::WitnessGenerationFailed("field conversion from domain7".into()))
}

fn compute_quotient_h(pk: &BinaryProvingKey, witness: &[Fr]) -> Result<Vec<Fr>, CoreError> {
    let m = pk.domain_size;
    let zero = FrDomain7::from(0u64);
    let mut eval_a = vec![zero; m];
    let mut eval_b = vec![zero; m];

    for (var_idx, &w_fr) in witness.iter().enumerate().take(pk.n_vars) {
        if w_fr == Fr::from(0u64) {
            continue;
        }
        let w_d7 = fr_to_domain7(w_fr)?;
        for &(c_idx, coeff) in &pk.pols_a[var_idx] {
            eval_a[c_idx as usize] += w_d7 * fr_to_domain7(coeff)?;
        }
        for &(c_idx, coeff) in &pk.pols_b[var_idx] {
            eval_b[c_idx as usize] += w_d7 * fr_to_domain7(coeff)?;
        }
    }

    let domain_m =
        Radix2EvaluationDomain::<FrDomain7>::new(m).ok_or(CoreError::ProvingKeyMalformed)?;
    let domain_2m =
        Radix2EvaluationDomain::<FrDomain7>::new(2 * m).ok_or(CoreError::ProvingKeyMalformed)?;
    let coset_m = domain_m
        .get_coset(domain_2m.group_gen())
        .ok_or(CoreError::ProvingKeyMalformed)?;

    let subgroup_a = eval_a.clone();
    let subgroup_b = eval_b.clone();

    let mut coset_a = eval_a;
    let mut coset_b = eval_b;
    domain_m.ifft_in_place(&mut coset_a);
    domain_m.ifft_in_place(&mut coset_b);
    coset_m.fft_in_place(&mut coset_a);
    coset_m.fft_in_place(&mut coset_b);

    let mut prod_2m = vec![zero; 2 * m];
    for i in 0..m {
        prod_2m[2 * i] = subgroup_a[i] * subgroup_b[i];
        prod_2m[2 * i + 1] = coset_a[i] * coset_b[i];
    }

    domain_2m.ifft_in_place(&mut prod_2m);

    prod_2m
        .split_off(m)
        .into_iter()
        .map(domain7_to_fr)
        .collect()
}

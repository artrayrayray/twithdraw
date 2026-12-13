pub mod groth16;
pub mod pkey;
pub mod verifier;

use crate::crypto::{b256_to_fr_checked, fr_to_b256};
use crate::error::CoreError;
use crate::merkle::MerkleProof;
use crate::note::NoteSecrets;
use crate::prover::groth16::prove_groth16_with_os_blinding;
use crate::prover::pkey::BinaryProvingKey;
use crate::prover::verifier::{encode_solidity_proof, Groth16Proof};
use crate::registry::{verify_sha256, TORNADO_CIRCUIT_JSON_SHA256};
use alloy_primitives::{Address, B256, U256};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use flate2::read::GzDecoder;
use rand::RngCore;
use std::collections::HashMap;
use std::io::Read;
use websnark_rs::circuit::{Circuit, Value as CircuitValue};
use zeroize::Zeroizing;

pub struct VerifiedProverArtifacts {
    pub circuit: Circuit,
    pub proving_key: BinaryProvingKey,
}

#[derive(Debug, Clone)]
pub struct VerifiedWithdrawalProof {
    pub proof: Groth16Proof,
    pub solidity_proof: [u8; 256],
    pub root: B256,
    pub nullifier_hash: B256,
    pub recipient: Address,
    pub relayer: Address,
    pub fee: U256,
    pub refund: U256,
}

pub fn maybe_gunzip(raw: &[u8]) -> Result<Vec<u8>, CoreError> {
    if raw.len() >= 2 && raw[0] == 0x1F && raw[1] == 0x8B {
        let mut decoder = GzDecoder::new(raw);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|_| CoreError::ArtifactDecompressFailed)?;
        Ok(out)
    } else {
        Ok(raw.to_vec())
    }
}

impl VerifiedProverArtifacts {
    pub fn from_possibly_compressed_bytes(
        circuit_raw_or_gz: &[u8],
        pkey_raw_or_gz: &[u8],
    ) -> Result<Self, CoreError> {
        let circuit_bytes = maybe_gunzip(circuit_raw_or_gz)?;
        verify_sha256("tornado.json", &circuit_bytes, TORNADO_CIRCUIT_JSON_SHA256)?;

        let pkey_bytes = maybe_gunzip(pkey_raw_or_gz)?;
        let proving_key = BinaryProvingKey::parse_verified(&pkey_bytes)?;

        let circuit: Circuit =
            serde_json::from_slice(&circuit_bytes).map_err(|_| CoreError::CircuitParseFailed)?;
        if circuit.n_vars != proving_key.n_vars {
            return Err(CoreError::ProvingKeyMalformed);
        }

        Ok(Self {
            circuit,
            proving_key,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prove_withdrawal<R: RngCore + ?Sized>(
        &self,
        secrets: &NoteSecrets,
        merkle_proof: &MerkleProof,
        recipient: Address,
        relayer: Address,
        fee: U256,
        refund: U256,
        rng: &mut R,
    ) -> Result<VerifiedWithdrawalProof, CoreError> {
        let commitment_fr = secrets.commitment_fr();
        if !merkle_proof.verify(commitment_fr) {
            return Err(CoreError::MerkleProofMismatch);
        }

        let root_fr = merkle_proof.root;
        let nullifier_hash_fr = secrets.nullifier_hash_fr();
        let recipient_fr = address_to_fr(recipient);
        let relayer_fr = address_to_fr(relayer);
        let fee_fr = u256_to_fr_checked(fee)?;
        let refund_fr = u256_to_fr_checked(refund)?;

        let path_elems: Vec<CircuitValue> = merkle_proof
            .path_elements
            .iter()
            .copied()
            .map(CircuitValue::Fr)
            .collect();
        let path_idxs: Vec<CircuitValue> = merkle_proof
            .path_indices
            .iter()
            .map(|&b| CircuitValue::Fr(Fr::from(u64::from(b))))
            .collect();

        let signals = HashMap::from([
            ("root".to_string(), CircuitValue::Fr(root_fr)),
            (
                "nullifierHash".to_string(),
                CircuitValue::Fr(nullifier_hash_fr),
            ),
            ("recipient".to_string(), CircuitValue::Fr(recipient_fr)),
            ("relayer".to_string(), CircuitValue::Fr(relayer_fr)),
            ("fee".to_string(), CircuitValue::Fr(fee_fr)),
            ("refund".to_string(), CircuitValue::Fr(refund_fr)),
            (
                "nullifier".to_string(),
                CircuitValue::Fr(secrets.nullifier_fr()),
            ),
            ("secret".to_string(), CircuitValue::Fr(secrets.secret_fr())),
            ("pathElements".to_string(), CircuitValue::Array(path_elems)),
            ("pathIndices".to_string(), CircuitValue::Array(path_idxs)),
        ]);

        let witness = self
            .circuit
            .witness(signals)
            .map_err(|e| CoreError::WitnessGenerationFailed(e.to_string()))?;

        let mut witness_vec: Zeroizing<Vec<Fr>> = Zeroizing::new(witness.to_vec());
        let (proof, pub_inputs) =
            prove_groth16_with_os_blinding(&self.proving_key, &witness_vec, rng)?;
        witness_vec.iter_mut().for_each(|x| *x = Fr::from(0u64));

        if pub_inputs[0] != root_fr || pub_inputs[1] != nullifier_hash_fr {
            return Err(CoreError::ProofVerificationFailed);
        }

        let solidity_proof = encode_solidity_proof(&proof);
        Ok(VerifiedWithdrawalProof {
            proof,
            solidity_proof,
            root: fr_to_b256(root_fr),
            nullifier_hash: fr_to_b256(nullifier_hash_fr),
            recipient,
            relayer,
            fee,
            refund,
        })
    }
}

fn address_to_fr(addr: Address) -> Fr {
    let mut be = [0u8; 32];
    be[12..32].copy_from_slice(addr.as_slice());
    Fr::from_be_bytes_mod_order(&be)
}

fn u256_to_fr_checked(val: U256) -> Result<Fr, CoreError> {
    let b256 = B256::from(val.to_be_bytes::<32>());
    b256_to_fr_checked(b256).ok_or(CoreError::PublicInputOutOfField)
}

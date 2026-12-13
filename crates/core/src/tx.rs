use crate::contracts::{ITornadoProxyLight, ITornadoRouter};
use crate::error::CoreError;
use crate::prover::VerifiedWithdrawalProof;
use crate::registry::RouterKind;
use alloy_primitives::{keccak256, Address, Bytes, U256};
use alloy_rlp::{BufMut, Encodable};
use alloy_sol_types::SolCall;
use k256::ecdsa::SigningKey;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct Eip1559TxParams {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: Address,
    pub value: U256,
    pub data: Bytes,
}

pub fn parse_private_key_hex(raw: &str) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.len() != 64 {
        return Err(CoreError::InvalidPrivateKey);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(stripped, &mut *key).map_err(|_| CoreError::InvalidPrivateKey)?;
    SigningKey::from_bytes((&*key).into()).map_err(|_| CoreError::InvalidPrivateKey)?;
    Ok(key)
}

pub fn address_from_private_key(secret_key: &[u8; 32]) -> Result<Address, CoreError> {
    let signing_key =
        SigningKey::from_bytes(secret_key.into()).map_err(|_| CoreError::InvalidPrivateKey)?;
    let verifying_key = signing_key.verifying_key();
    let uncompressed = verifying_key.to_encoded_point(false);
    let pub_bytes = uncompressed.as_bytes();
    let digest = keccak256(&pub_bytes[1..]);
    Ok(Address::from_slice(&digest[12..32]))
}

pub fn sign_eip1559_transaction(
    tx: &Eip1559TxParams,
    secret_key: &[u8; 32],
) -> Result<Vec<u8>, CoreError> {
    let signing_key =
        SigningKey::from_bytes(secret_key.into()).map_err(|_| CoreError::InvalidPrivateKey)?;

    let unsigned_payload = encode_eip1559_fields(tx, None);
    let mut signing_preimage = Vec::with_capacity(1 + unsigned_payload.len());
    signing_preimage.push(0x02);
    signing_preimage.extend_from_slice(&unsigned_payload);

    let sighash = keccak256(&signing_preimage);
    let (sig, recid) = signing_key
        .sign_prehash_recoverable(sighash.as_slice())
        .map_err(|_| CoreError::InvalidPrivateKey)?;

    let sig_bytes = sig.to_bytes();
    let r = U256::from_be_slice(&sig_bytes[0..32]);
    let s = U256::from_be_slice(&sig_bytes[32..64]);
    let y_parity = recid.is_y_odd();

    let signed_payload = encode_eip1559_fields(tx, Some((y_parity, r, s)));
    let mut raw_tx = Vec::with_capacity(1 + signed_payload.len());
    raw_tx.push(0x02);
    raw_tx.extend_from_slice(&signed_payload);
    Ok(raw_tx)
}

fn encode_eip1559_fields(tx: &Eip1559TxParams, sig: Option<(bool, U256, U256)>) -> Vec<u8> {
    let empty_access_list: [&[u8]; 0] = [];
    let mut items = Vec::new();
    tx.chain_id.encode(&mut items);
    tx.nonce.encode(&mut items);
    tx.max_priority_fee_per_gas.encode(&mut items);
    tx.max_fee_per_gas.encode(&mut items);
    tx.gas_limit.encode(&mut items);
    tx.to.as_slice().encode(&mut items);
    tx.value
        .to_be_bytes_trimmed_vec()
        .as_slice()
        .encode(&mut items);
    tx.data.as_ref().encode(&mut items);
    alloy_rlp::encode_list::<_, &[u8]>(&empty_access_list, &mut items);

    if let Some((y_parity, r, s)) = sig {
        let y_val: u8 = u8::from(y_parity);
        y_val.encode(&mut items);
        r.to_be_bytes_trimmed_vec().as_slice().encode(&mut items);
        s.to_be_bytes_trimmed_vec().as_slice().encode(&mut items);
    }

    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: items.len(),
    }
    .encode(&mut out);
    out.put_slice(&items);
    out
}

pub fn encode_router_withdraw_calldata(
    router_kind: RouterKind,
    pool_address: Address,
    verified: &VerifiedWithdrawalProof,
) -> Bytes {
    let proof_bytes = Bytes::copy_from_slice(&verified.solidity_proof);
    match router_kind {
        RouterKind::MainnetRouter => ITornadoRouter::withdrawCall {
            tornado: pool_address,
            proof: proof_bytes,
            root: verified.root,
            nullifierHash: verified.nullifier_hash,
            recipient: verified.recipient,
            relayer: verified.relayer,
            fee: verified.fee,
            refund: verified.refund,
        }
        .abi_encode()
        .into(),
        RouterKind::ProxyLight => ITornadoProxyLight::withdrawCall {
            tornado: pool_address,
            proof: proof_bytes,
            root: verified.root,
            nullifierHash: verified.nullifier_hash,
            recipient: verified.recipient,
            relayer: verified.relayer,
            fee: verified.fee,
            refund: verified.refund,
        }
        .abi_encode()
        .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    #[test]
    fn derives_expected_ethereum_address_and_signs_eip1559_tx() {
        let sk = parse_private_key_hex(
            "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        )
        .unwrap();
        let addr = address_from_private_key(&sk).unwrap();
        assert_eq!(addr, address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266"));

        let params = Eip1559TxParams {
            chain_id: 1,
            nonce: 0,
            max_priority_fee_per_gas: 1_500_000_000,
            max_fee_per_gas: 30_000_000_000,
            gas_limit: 400_000,
            to: address!("d90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b"),
            value: U256::ZERO,
            data: Bytes::from_static(&[0x11, 0x22, 0x33, 0x44]),
        };
        let signed = sign_eip1559_transaction(&params, &sk).unwrap();
        assert_eq!(signed[0], 0x02);
        assert!(signed.len() > 70);
    }
}

use crate::contracts::{IEchoer, IRelayerRegistry, ITornadoInstance, ITornadoRouter};
use crate::error::CoreError;
use alloy_primitives::{Address, Bytes, LogData, B256};
use alloy_sol_types::SolEvent;

pub fn deposit_topic0() -> B256 {
    ITornadoInstance::Deposit::SIGNATURE_HASH
}

pub fn withdrawal_topic0() -> B256 {
    ITornadoInstance::Withdrawal::SIGNATURE_HASH
}

pub fn relayer_registered_topic0() -> B256 {
    IRelayerRegistry::RelayerRegistered::SIGNATURE_HASH
}

pub fn encrypted_note_topic0() -> B256 {
    ITornadoRouter::EncryptedNote::SIGNATURE_HASH
}

pub fn echo_topic0() -> B256 {
    IEchoer::Echo::SIGNATURE_HASH
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedPoolEvent {
    Deposit {
        commitment: B256,
        leaf_index: u32,
        timestamp: u64,
    },
    Withdrawal {
        recipient: Address,
        nullifier_hash: B256,
        relayer: Address,
    },
}

pub fn decode_pool_event(topics: &[B256], data: &Bytes) -> Result<DecodedPoolEvent, CoreError> {
    let first = *topics.first().ok_or(CoreError::EventDecodeFailed)?;
    let log_data =
        LogData::new(topics.to_vec(), data.clone()).ok_or(CoreError::EventDecodeFailed)?;

    if first == deposit_topic0() {
        let decoded = ITornadoInstance::Deposit::decode_raw_log(log_data.topics(), &log_data.data)
            .map_err(|_| CoreError::EventDecodeFailed)?;
        let ts = u64::try_from(decoded.timestamp).unwrap_or(0);
        Ok(DecodedPoolEvent::Deposit {
            commitment: decoded.commitment,
            leaf_index: decoded.leafIndex,
            timestamp: ts,
        })
    } else if first == withdrawal_topic0() {
        let decoded =
            ITornadoInstance::Withdrawal::decode_raw_log(log_data.topics(), &log_data.data)
                .map_err(|_| CoreError::EventDecodeFailed)?;
        Ok(DecodedPoolEvent::Withdrawal {
            recipient: decoded.to,
            nullifier_hash: decoded.nullifierHash,
            relayer: decoded.relayer,
        })
    } else {
        Err(CoreError::EventDecodeFailed)
    }
}

pub fn decode_relayer_registered(
    topics: &[B256],
    data: &Bytes,
) -> Result<(B256, String, Address, String), CoreError> {
    let decoded = IRelayerRegistry::RelayerRegistered::decode_raw_log(topics, data.as_ref())
        .map_err(|_| CoreError::EventDecodeFailed)?;
    Ok((
        decoded.relayer,
        decoded.ensName,
        decoded.relayerAddress,
        format!("{:#x}", decoded.stakedAmount),
    ))
}

pub fn decode_encrypted_note(
    topics: &[B256],
    data: &Bytes,
) -> Result<(Address, Vec<u8>), CoreError> {
    let decoded = ITornadoRouter::EncryptedNote::decode_raw_log(topics, data.as_ref())
        .map_err(|_| CoreError::EventDecodeFailed)?;
    Ok((decoded.sender, decoded.encryptedNote.to_vec()))
}

pub fn decode_echo_event(topics: &[B256], data: &Bytes) -> Result<(Address, Vec<u8>), CoreError> {
    let decoded = IEchoer::Echo::decode_raw_log(topics, data.as_ref())
        .map_err(|_| CoreError::EventDecodeFailed)?;
    Ok((decoded.who, decoded.data.to_vec()))
}

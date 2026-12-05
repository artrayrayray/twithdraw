use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("unsupported chain: {0}")]
    UnsupportedChain(String),
    #[error("unknown canonical pool for chain {chain_id}, currency {currency}, amount {amount}")]
    UnknownPool {
        chain_id: u64,
        currency: String,
        amount: String,
    },
    #[error("unknown canonical pool address {address} on chain {chain_id}")]
    UnknownPoolAddress { chain_id: u64, address: String },
    #[error(
        "artifact integrity check failed for {name}: expected sha256 {expected}, got {actual}"
    )]
    ArtifactHashMismatch {
        name: &'static str,
        expected: &'static str,
        actual: String,
    },
    #[error("invalid secret input")]
    InvalidSecretInput,
}

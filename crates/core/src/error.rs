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
    #[error("invalid Tornado note format")]
    InvalidNoteFormat,
    #[error("commitment exceeds BN254 scalar field modulus")]
    CommitmentOutOfField,
    #[error("Merkle tree capacity exceeded")]
    MerkleTreeFull,
    #[error("Merkle leaf index {leaf_index} out of bounds for tree of size {leaf_count}")]
    LeafIndexOutOfBounds { leaf_index: u32, leaf_count: usize },
    #[error("vault password is incorrect or vault authentication failed")]
    VaultDecryptionFailed,
    #[error("vault file is corrupted or unsupported")]
    VaultCorrupted,
    #[error("pool snapshot is corrupted or unsupported")]
    SnapshotCorrupted,
    #[error("snapshot block order is invalid")]
    SnapshotBlockOrderInvalid,
    #[error("non-contiguous deposit leaf index: expected {expected}, got {actual}")]
    NonContiguousLeafIndex { expected: u32, actual: u32 },
    #[error("failed to decode on-chain event log")]
    EventDecodeFailed,
    #[error("failed to decompress bundled ZK artifact")]
    ArtifactDecompressFailed,
    #[error("failed to parse tornado.json circuit")]
    CircuitParseFailed,
    #[error("malformed or corrupted tornadoProvingKey.bin")]
    ProvingKeyMalformed,
    #[error("Merkle inclusion proof failed local verification for note commitment")]
    MerkleProofMismatch,
    #[error("public withdrawal input exceeds BN254 scalar field")]
    PublicInputOutOfField,
    #[error("witness generation failed: {0}")]
    WitnessGenerationFailed(String),
    #[error("generated Groth16 proof failed local BN254 pairing verification")]
    ProofVerificationFailed,
    #[error("invalid secp256k1 private key")]
    InvalidPrivateKey,
    #[error("invalid relayer status payload: {0}")]
    RelayerInvalidStatus(String),
    #[error("relayer fee {quoted_bps} bps exceeds configured maximum {max_bps} bps")]
    RelayerFeeTooHigh { quoted_bps: u32, max_bps: u32 },
}

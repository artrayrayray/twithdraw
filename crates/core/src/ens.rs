use alloy_primitives::{keccak256, B256};

pub fn ens_namehash(name: &str) -> B256 {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return B256::ZERO;
    }
    let mut node = [0u8; 32];
    for label in trimmed.rsplit('.') {
        let normalized = label.to_ascii_lowercase();
        let label_hash = keccak256(normalized.as_bytes());
        let mut combined = [0u8; 64];
        combined[0..32].copy_from_slice(&node);
        combined[32..64].copy_from_slice(label_hash.as_slice());
        node.copy_from_slice(keccak256(combined).as_slice());
    }
    B256::from(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_eip137_namehash_vectors() {
        assert_eq!(ens_namehash(""), B256::ZERO);
        assert_eq!(
            format!("{:#x}", ens_namehash("eth")),
            "0x93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae"
        );
        assert_eq!(
            format!("{:#x}", ens_namehash("foo.eth")),
            "0xde9b09fd7c5f901e23a3f19fecc54828e9c848539801e86591bd9801b019f84f"
        );
    }
}

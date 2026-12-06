use crate::crypto::mimc::mimc_sponge_two;
use crate::crypto::{b256_to_fr_checked, fr_to_b256};
use crate::error::CoreError;
use alloy_primitives::{keccak256, B256};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use rayon::prelude::*;
use std::sync::LazyLock;

pub const TREE_DEPTH: usize = 20;
pub const MAX_LEAVES: usize = 1 << TREE_DEPTH;

static ZEROS: LazyLock<[Fr; TREE_DEPTH + 1]> = LazyLock::new(|| {
    let mut z = [Fr::from(0u64); TREE_DEPTH + 1];
    let seed_hash = keccak256(b"tornado");
    z[0] = Fr::from_be_bytes_mod_order(seed_hash.as_slice());
    for lvl in 0..TREE_DEPTH {
        z[lvl + 1] = mimc_sponge_two(z[lvl], z[lvl]);
    }
    z
});

pub fn zero_value_at(level: usize) -> Fr {
    ZEROS[level]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub root: Fr,
    pub leaf_index: u32,
    pub path_elements: [Fr; TREE_DEPTH],
    pub path_indices: [u8; TREE_DEPTH],
}

impl MerkleProof {
    pub fn root_b256(&self) -> B256 {
        fr_to_b256(self.root)
    }

    pub fn verify(&self, leaf: Fr) -> bool {
        let mut cur = leaf;
        for lvl in 0..TREE_DEPTH {
            let sibling = self.path_elements[lvl];
            cur = if self.path_indices[lvl] == 0 {
                mimc_sponge_two(cur, sibling)
            } else {
                mimc_sponge_two(sibling, cur)
            };
        }
        cur == self.root
    }
}

#[derive(Debug, Clone)]
pub struct MerkleTree {
    levels: Vec<Vec<Fr>>,
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleTree {
    pub fn new() -> Self {
        let mut levels = Vec::with_capacity(TREE_DEPTH + 1);
        for _ in 0..=TREE_DEPTH {
            levels.push(Vec::new());
        }
        Self { levels }
    }

    pub fn from_leaves_fr(leaves: Vec<Fr>) -> Result<Self, CoreError> {
        if leaves.len() > MAX_LEAVES {
            return Err(CoreError::MerkleTreeFull);
        }
        let mut levels = Vec::with_capacity(TREE_DEPTH + 1);
        levels.push(leaves);

        for lvl in 0..TREE_DEPTH {
            let prev = &levels[lvl];
            if prev.is_empty() {
                levels.push(Vec::new());
                continue;
            }
            let z = ZEROS[lvl];
            let next_len = prev.len().div_ceil(2);
            let next: Vec<Fr> = if next_len >= 128 {
                (0..next_len)
                    .into_par_iter()
                    .map(|pair_idx| {
                        let left = prev[pair_idx * 2];
                        let right = prev.get(pair_idx * 2 + 1).copied().unwrap_or(z);
                        mimc_sponge_two(left, right)
                    })
                    .collect()
            } else {
                (0..next_len)
                    .map(|pair_idx| {
                        let left = prev[pair_idx * 2];
                        let right = prev.get(pair_idx * 2 + 1).copied().unwrap_or(z);
                        mimc_sponge_two(left, right)
                    })
                    .collect()
            };
            levels.push(next);
        }

        Ok(Self { levels })
    }

    pub fn from_commitments(commitments: &[B256]) -> Result<Self, CoreError> {
        let mut leaves = Vec::with_capacity(commitments.len());
        for &c in commitments {
            let fr = b256_to_fr_checked(c).ok_or(CoreError::CommitmentOutOfField)?;
            leaves.push(fr);
        }
        Self::from_leaves_fr(leaves)
    }

    pub fn extend_commitments(&mut self, new_commitments: &[B256]) -> Result<(), CoreError> {
        if new_commitments.is_empty() {
            return Ok(());
        }
        let start_idx = self.leaf_count();
        if start_idx + new_commitments.len() > MAX_LEAVES {
            return Err(CoreError::MerkleTreeFull);
        }
        for &c in new_commitments {
            let fr = b256_to_fr_checked(c).ok_or(CoreError::CommitmentOutOfField)?;
            self.levels[0].push(fr);
        }

        let mut dirty_start = start_idx / 2;
        for lvl in 0..TREE_DEPTH {
            let z = ZEROS[lvl];
            let prev_len = self.levels[lvl].len();
            let next_len = prev_len.div_ceil(2);
            if self.levels[lvl + 1].len() < next_len {
                self.levels[lvl + 1].resize(next_len, ZEROS[lvl + 1]);
            }
            let span = next_len.saturating_sub(dirty_start);
            if span >= 128 {
                let prev = &self.levels[lvl];
                let computed: Vec<Fr> = (dirty_start..next_len)
                    .into_par_iter()
                    .map(|pair_idx| {
                        let left = prev[pair_idx * 2];
                        let right = prev.get(pair_idx * 2 + 1).copied().unwrap_or(z);
                        mimc_sponge_two(left, right)
                    })
                    .collect();
                self.levels[lvl + 1][dirty_start..next_len].copy_from_slice(&computed);
            } else {
                for pair_idx in dirty_start..next_len {
                    let left = self.levels[lvl][pair_idx * 2];
                    let right = self.levels[lvl].get(pair_idx * 2 + 1).copied().unwrap_or(z);
                    self.levels[lvl + 1][pair_idx] = mimc_sponge_two(left, right);
                }
            }
            dirty_start /= 2;
        }
        Ok(())
    }

    pub fn leaf_count(&self) -> usize {
        self.levels[0].len()
    }

    pub fn root(&self) -> Fr {
        self.levels[TREE_DEPTH]
            .first()
            .copied()
            .unwrap_or(ZEROS[TREE_DEPTH])
    }

    pub fn root_b256(&self) -> B256 {
        fr_to_b256(self.root())
    }

    pub fn find_leaf_index(&self, commitment: B256) -> Option<u32> {
        let target = b256_to_fr_checked(commitment)?;
        self.levels[0]
            .iter()
            .position(|&x| x == target)
            .map(|idx| idx as u32)
    }

    pub fn proof_for_index(&self, leaf_index: u32) -> Result<MerkleProof, CoreError> {
        let mut idx = leaf_index as usize;
        if idx >= self.leaf_count() {
            return Err(CoreError::LeafIndexOutOfBounds {
                leaf_index,
                leaf_count: self.leaf_count(),
            });
        }

        let mut path_elements = [Fr::from(0u64); TREE_DEPTH];
        let mut path_indices = [0u8; TREE_DEPTH];

        for lvl in 0..TREE_DEPTH {
            let is_right = (idx & 1) as u8;
            let sibling_idx = idx ^ 1;
            let sibling = self.levels[lvl]
                .get(sibling_idx)
                .copied()
                .unwrap_or(ZEROS[lvl]);
            path_elements[lvl] = sibling;
            path_indices[lvl] = is_right;
            idx >>= 1;
        }

        Ok(MerkleProof {
            root: self.root(),
            leaf_index,
            path_elements,
            path_indices,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::ZERO_LEAF_DECIMAL;
    use std::str::FromStr;

    #[test]
    fn zero_leaf_and_ten_leaf_root_match_mainnet_contract() {
        assert_eq!(zero_value_at(0), Fr::from_str(ZERO_LEAF_DECIMAL).unwrap());

        let leaves: Vec<Fr> = (1u64..=10).map(Fr::from).collect();
        let tree = MerkleTree::from_leaves_fr(leaves.clone()).unwrap();
        let expected_root = Fr::from_str(
            "15200063891796499502721825879098395282261979630510984497744981505913469850275",
        )
        .unwrap();
        assert_eq!(tree.root(), expected_root);

        for (i, &leaf) in leaves.iter().enumerate() {
            let proof = tree.proof_for_index(i as u32).unwrap();
            assert!(proof.verify(leaf));
        }

        let mut incremental = MerkleTree::from_commitments(&[]).unwrap();
        let first_half: Vec<B256> = leaves[..4].iter().copied().map(fr_to_b256).collect();
        let second_half: Vec<B256> = leaves[4..].iter().copied().map(fr_to_b256).collect();
        incremental.extend_commitments(&first_half).unwrap();
        incremental.extend_commitments(&second_half).unwrap();
        assert_eq!(incremental.root(), expected_root);
    }
}

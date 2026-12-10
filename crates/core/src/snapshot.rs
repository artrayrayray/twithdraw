use crate::error::CoreError;
use crate::merkle::MerkleTree;
use crate::vault::{NoteSpentState, StoredNote};
use alloy_primitives::{Address, B256};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};

pub const SNAPSHOT_MAGIC: [u8; 8] = *b"TWSNAP01";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailDeposit {
    pub leaf_index: u32,
    pub commitment: B256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailWithdrawal {
    pub nullifier_hash: B256,
    pub tx_hash: Option<B256>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailBlockEvents {
    pub block_number: u64,
    pub block_hash: Option<B256>,
    pub deposits: Vec<TailDeposit>,
    pub withdrawals: Vec<TailWithdrawal>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSnapshot {
    pub chain_id: u64,
    pub pool_address: Address,
    pub finalized_block: u64,
    pub synced_block: u64,
    pub synced_block_hash: Option<B256>,
    pub finalized_commitments: Vec<B256>,
    pub finalized_deposit_blocks: Vec<u64>,
    pub finalized_spent: Vec<(B256, u64)>,
    pub tail_blocks: Vec<TailBlockEvents>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerRegisteredRecord {
    pub ens_hash: B256,
    pub ens_name: String,
    pub relayer_address: Address,
    pub staked_amount_hex: String,
    pub block_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerRegistrySnapshot {
    pub chain_id: u64,
    pub synced_block: u64,
    pub records: Vec<RelayerRegisteredRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalNoteStatus {
    pub leaf_index: Option<u32>,
    pub deposit_block: Option<u64>,
    pub subsequent_deposits: Option<u32>,
    pub spent_state: NoteSpentState,
    pub confirmations: Option<u64>,
}

impl PoolSnapshot {
    pub fn empty(chain_id: u64, pool_address: Address, deploy_block: u64) -> Self {
        let start = deploy_block.saturating_sub(1);
        Self {
            chain_id,
            pool_address,
            finalized_block: start,
            synced_block: start,
            synced_block_hash: None,
            finalized_commitments: Vec::new(),
            finalized_deposit_blocks: Vec::new(),
            finalized_spent: Vec::new(),
            tail_blocks: Vec::new(),
        }
    }

    pub fn total_leaves(&self) -> usize {
        let tail_count: usize = self.tail_blocks.iter().map(|b| b.deposits.len()).sum();
        self.finalized_commitments.len() + tail_count
    }

    pub fn all_commitments(&self) -> Vec<B256> {
        let mut all = Vec::with_capacity(self.total_leaves());
        all.extend_from_slice(&self.finalized_commitments);
        for blk in &self.tail_blocks {
            for dep in &blk.deposits {
                all.push(dep.commitment);
            }
        }
        all
    }

    pub fn build_merkle_tree(&self) -> Result<MerkleTree, CoreError> {
        let all = self.all_commitments();
        MerkleTree::from_commitments(&all)
    }

    pub fn rollback_unfinalized_tail(&mut self) {
        self.tail_blocks.clear();
        self.synced_block = self.finalized_block;
        self.synced_block_hash = None;
    }

    pub fn apply_tail_and_advance_finality(
        &mut self,
        mut new_blocks: Vec<TailBlockEvents>,
        new_synced_block: u64,
        new_synced_hash: Option<B256>,
        confirmation_depth: u64,
    ) -> Result<(), CoreError> {
        new_blocks.sort_by_key(|b| b.block_number);
        let mut expected_leaf = self.total_leaves() as u32;

        for mut blk in new_blocks {
            if blk.block_number <= self.synced_block {
                return Err(CoreError::SnapshotBlockOrderInvalid);
            }
            blk.deposits.sort_by_key(|d| d.leaf_index);
            for dep in &blk.deposits {
                if dep.leaf_index != expected_leaf {
                    return Err(CoreError::NonContiguousLeafIndex {
                        expected: expected_leaf,
                        actual: dep.leaf_index,
                    });
                }
                expected_leaf = expected_leaf
                    .checked_add(1)
                    .ok_or(CoreError::MerkleTreeFull)?;
            }
            self.tail_blocks.push(blk);
        }

        self.synced_block = new_synced_block;
        self.synced_block_hash = new_synced_hash;

        let target_finalized = new_synced_block.saturating_sub(confirmation_depth);
        if target_finalized > self.finalized_block {
            let mut remaining_tail = Vec::new();
            let mut existing_spent: HashMap<B256, u64> =
                self.finalized_spent.iter().copied().collect();

            for blk in self.tail_blocks.drain(..) {
                if blk.block_number <= target_finalized {
                    for dep in blk.deposits {
                        self.finalized_commitments.push(dep.commitment);
                        self.finalized_deposit_blocks.push(blk.block_number);
                    }
                    for wd in blk.withdrawals {
                        existing_spent
                            .entry(wd.nullifier_hash)
                            .or_insert(blk.block_number);
                    }
                } else {
                    remaining_tail.push(blk);
                }
            }

            let mut spent_vec: Vec<(B256, u64)> = existing_spent.into_iter().collect();
            spent_vec.sort_by_key(|(nh, blk)| (*blk, *nh));
            self.finalized_spent = spent_vec;
            self.tail_blocks = remaining_tail;
            self.finalized_block = target_finalized;
        }

        Ok(())
    }

    pub fn evaluate_note(&self, note: &StoredNote, confirmation_depth: u64) -> LocalNoteStatus {
        let total = self.total_leaves() as u32;
        let mut found_leaf: Option<(u32, u64)> = None;

        if let Some(pos) = self
            .finalized_commitments
            .iter()
            .position(|&c| c == note.commitment)
        {
            let dep_blk = self.finalized_deposit_blocks.get(pos).copied().unwrap_or(0);
            found_leaf = Some((pos as u32, dep_blk));
        } else {
            for blk in &self.tail_blocks {
                if let Some(dep) = blk
                    .deposits
                    .iter()
                    .find(|d| d.commitment == note.commitment)
                {
                    found_leaf = Some((dep.leaf_index, blk.block_number));
                    break;
                }
            }
        }

        let subsequent = found_leaf.map(|(idx, _)| total.saturating_sub(idx + 1));

        if let Some(&(_, wd_block)) = self
            .finalized_spent
            .iter()
            .find(|(nh, _)| *nh == note.nullifier_hash)
        {
            let confs = self.synced_block.saturating_sub(wd_block) + 1;
            return LocalNoteStatus {
                leaf_index: found_leaf.map(|x| x.0),
                deposit_block: found_leaf.map(|x| x.1),
                subsequent_deposits: subsequent,
                spent_state: NoteSpentState::Spent {
                    tx_hash: None,
                    withdrawal_block: wd_block,
                },
                confirmations: Some(confs),
            };
        }

        for blk in &self.tail_blocks {
            if let Some(wd) = blk
                .withdrawals
                .iter()
                .find(|w| w.nullifier_hash == note.nullifier_hash)
            {
                let confs = self.synced_block.saturating_sub(blk.block_number) + 1;
                let state = if confs >= confirmation_depth {
                    NoteSpentState::Spent {
                        tx_hash: wd.tx_hash,
                        withdrawal_block: blk.block_number,
                    }
                } else {
                    NoteSpentState::Confirming {
                        tx_hash: wd.tx_hash,
                        withdrawal_block: blk.block_number,
                    }
                };
                return LocalNoteStatus {
                    leaf_index: found_leaf.map(|x| x.0),
                    deposit_block: found_leaf.map(|x| x.1),
                    subsequent_deposits: subsequent,
                    spent_state: state,
                    confirmations: Some(confs),
                };
            }
        }

        let state = if found_leaf.is_some() {
            NoteSpentState::Unspent
        } else {
            NoteSpentState::Unknown
        };

        LocalNoteStatus {
            leaf_index: found_leaf.map(|x| x.0),
            deposit_block: found_leaf.map(|x| x.1),
            subsequent_deposits: subsequent,
            spent_state: state,
            confirmations: None,
        }
    }

    pub fn recent_withdrawal_blocks(&self, max_count: usize) -> Vec<u64> {
        let mut blocks: Vec<u64> = self.finalized_spent.iter().map(|(_, b)| *b).collect();
        for tb in &self.tail_blocks {
            for _ in &tb.withdrawals {
                blocks.push(tb.block_number);
            }
        }
        blocks.sort_unstable();
        if blocks.len() > max_count {
            blocks.split_off(blocks.len() - max_count)
        } else {
            blocks
        }
    }

    pub fn to_compressed_bytes(&self) -> Result<Vec<u8>, CoreError> {
        if self.finalized_commitments.len() != self.finalized_deposit_blocks.len() {
            return Err(CoreError::SnapshotCorrupted);
        }
        let mut raw = Vec::new();
        raw.extend_from_slice(&SNAPSHOT_MAGIC);
        raw.extend_from_slice(&self.chain_id.to_le_bytes());
        raw.extend_from_slice(self.pool_address.as_slice());
        raw.extend_from_slice(&self.finalized_block.to_le_bytes());
        raw.extend_from_slice(&self.synced_block.to_le_bytes());

        match self.synced_block_hash {
            Some(h) => {
                raw.push(1u8);
                raw.extend_from_slice(h.as_slice());
            }
            None => raw.push(0u8),
        }

        let n_leaves = self.finalized_commitments.len() as u32;
        raw.extend_from_slice(&n_leaves.to_le_bytes());
        for (comm, &blk) in self
            .finalized_commitments
            .iter()
            .zip(self.finalized_deposit_blocks.iter())
        {
            raw.extend_from_slice(comm.as_slice());
            raw.extend_from_slice(&blk.to_le_bytes());
        }

        let n_spent = self.finalized_spent.len() as u32;
        raw.extend_from_slice(&n_spent.to_le_bytes());
        for (nh, blk) in &self.finalized_spent {
            raw.extend_from_slice(nh.as_slice());
            raw.extend_from_slice(&blk.to_le_bytes());
        }

        let tail_json =
            serde_json::to_vec(&self.tail_blocks).map_err(|_| CoreError::SnapshotCorrupted)?;
        let tail_len = tail_json.len() as u32;
        raw.extend_from_slice(&tail_len.to_le_bytes());
        raw.extend_from_slice(&tail_json);

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&raw)
            .map_err(|_| CoreError::SnapshotCorrupted)?;
        encoder.finish().map_err(|_| CoreError::SnapshotCorrupted)
    }

    pub fn from_compressed_bytes(compressed: &[u8]) -> Result<Self, CoreError> {
        let mut decoder = GzDecoder::new(compressed);
        let mut raw = Vec::new();
        decoder
            .read_to_end(&mut raw)
            .map_err(|_| CoreError::SnapshotCorrupted)?;

        if raw.len() < 45 || raw[0..8] != SNAPSHOT_MAGIC {
            return Err(CoreError::SnapshotCorrupted);
        }
        let chain_id = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let pool_address = Address::from_slice(&raw[16..36]);
        let finalized_block = u64::from_le_bytes(raw[36..44].try_into().unwrap());
        if raw.len() < 53 {
            return Err(CoreError::SnapshotCorrupted);
        }
        let synced_block = u64::from_le_bytes(raw[44..52].try_into().unwrap());
        let mut cursor = 52usize;

        let has_hash = *raw.get(cursor).ok_or(CoreError::SnapshotCorrupted)?;
        cursor += 1;
        let synced_block_hash = if has_hash == 1 {
            if cursor + 32 > raw.len() {
                return Err(CoreError::SnapshotCorrupted);
            }
            let h = B256::from_slice(&raw[cursor..cursor + 32]);
            cursor += 32;
            Some(h)
        } else {
            None
        };

        if cursor + 4 > raw.len() {
            return Err(CoreError::SnapshotCorrupted);
        }
        let n_leaves = u32::from_le_bytes(raw[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        let leaves_bytes = n_leaves
            .checked_mul(40)
            .ok_or(CoreError::SnapshotCorrupted)?;
        if cursor + leaves_bytes > raw.len() {
            return Err(CoreError::SnapshotCorrupted);
        }
        let mut finalized_commitments = Vec::with_capacity(n_leaves);
        let mut finalized_deposit_blocks = Vec::with_capacity(n_leaves);
        for _ in 0..n_leaves {
            finalized_commitments.push(B256::from_slice(&raw[cursor..cursor + 32]));
            finalized_deposit_blocks.push(u64::from_le_bytes(
                raw[cursor + 32..cursor + 40].try_into().unwrap(),
            ));
            cursor += 40;
        }

        if cursor + 4 > raw.len() {
            return Err(CoreError::SnapshotCorrupted);
        }
        let n_spent = u32::from_le_bytes(raw[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        let spent_bytes = n_spent
            .checked_mul(40)
            .ok_or(CoreError::SnapshotCorrupted)?;
        if cursor + spent_bytes > raw.len() {
            return Err(CoreError::SnapshotCorrupted);
        }
        let mut finalized_spent = Vec::with_capacity(n_spent);
        for _ in 0..n_spent {
            let nh = B256::from_slice(&raw[cursor..cursor + 32]);
            let blk = u64::from_le_bytes(raw[cursor + 32..cursor + 40].try_into().unwrap());
            finalized_spent.push((nh, blk));
            cursor += 40;
        }

        if cursor + 4 > raw.len() {
            return Err(CoreError::SnapshotCorrupted);
        }
        let tail_len = u32::from_le_bytes(raw[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        if cursor + tail_len != raw.len() {
            return Err(CoreError::SnapshotCorrupted);
        }
        let tail_blocks: Vec<TailBlockEvents> =
            serde_json::from_slice(&raw[cursor..cursor + tail_len])
                .map_err(|_| CoreError::SnapshotCorrupted)?;

        Ok(Self {
            chain_id,
            pool_address,
            finalized_block,
            synced_block,
            synced_block_hash,
            finalized_commitments,
            finalized_deposit_blocks,
            finalized_spent,
            tail_blocks,
        })
    }
}

impl RelayerRegistrySnapshot {
    pub fn to_compressed_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let json = serde_json::to_vec(self).map_err(|_| CoreError::SnapshotCorrupted)?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&json)
            .map_err(|_| CoreError::SnapshotCorrupted)?;
        encoder.finish().map_err(|_| CoreError::SnapshotCorrupted)
    }

    pub fn from_compressed_bytes(compressed: &[u8]) -> Result<Self, CoreError> {
        let mut decoder = GzDecoder::new(compressed);
        let mut json = Vec::new();
        decoder
            .read_to_end(&mut json)
            .map_err(|_| CoreError::SnapshotCorrupted)?;
        serde_json::from_slice(&json).map_err(|_| CoreError::SnapshotCorrupted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note::{NoteSecrets, ParsedNote};
    use crate::registry::find_pool;
    use crate::vault::VaultData;

    #[test]
    fn snapshot_roundtrips_handles_reorg_and_requires_confirmations_for_spent() {
        let pool = find_pool(1, "eth", "0.1").unwrap();
        let note = ParsedNote::from_parts(
            1,
            "eth",
            "0.1",
            NoteSecrets::from_halves([0x42; 31], [0x99; 31]),
        )
        .unwrap();
        let mut vault = VaultData::new();
        vault.import_notes(std::slice::from_ref(&note), 100);
        let stored = &vault.notes[0];

        let mut snap = PoolSnapshot::empty(1, pool.address, pool.deployed_block);
        let dep_blk = TailBlockEvents {
            block_number: 10_000_000,
            block_hash: None,
            deposits: vec![TailDeposit {
                leaf_index: 0,
                commitment: note.commitment,
            }],
            withdrawals: Vec::new(),
        };
        snap.apply_tail_and_advance_finality(vec![dep_blk], 10_000_020, None, 12)
            .unwrap();
        assert_eq!(snap.finalized_commitments.len(), 1);
        assert!(snap.tail_blocks.is_empty());

        let status1 = snap.evaluate_note(stored, 12);
        assert_eq!(status1.leaf_index, Some(0));
        assert_eq!(status1.subsequent_deposits, Some(0));
        assert_eq!(status1.spent_state, NoteSpentState::Unspent);

        let wd_blk = TailBlockEvents {
            block_number: 10_000_025,
            block_hash: Some(B256::repeat_byte(0xAA)),
            deposits: Vec::new(),
            withdrawals: vec![TailWithdrawal {
                nullifier_hash: note.nullifier_hash,
                tx_hash: Some(B256::repeat_byte(0x11)),
            }],
        };
        snap.apply_tail_and_advance_finality(
            vec![wd_blk],
            10_000_028,
            Some(B256::repeat_byte(0xBB)),
            12,
        )
        .unwrap();

        let status_unconfirmed = snap.evaluate_note(stored, 12);
        assert!(matches!(
            status_unconfirmed.spent_state,
            NoteSpentState::Confirming {
                withdrawal_block: 10_000_025,
                ..
            }
        ));

        let compressed = snap.to_compressed_bytes().unwrap();
        let mut restored = PoolSnapshot::from_compressed_bytes(&compressed).unwrap();
        assert_eq!(restored, snap);

        restored.rollback_unfinalized_tail();
        assert_eq!(
            restored.evaluate_note(stored, 12).spent_state,
            NoteSpentState::Unspent
        );

        snap.apply_tail_and_advance_finality(Vec::new(), 10_000_040, None, 12)
            .unwrap();
        let status_confirmed = snap.evaluate_note(stored, 12);
        assert!(matches!(
            status_confirmed.spent_state,
            NoteSpentState::Spent {
                withdrawal_block: 10_000_025,
                ..
            }
        ));
    }

    #[test]
    fn rejects_non_contiguous_leaf_indices() {
        let pool = find_pool(1, "eth", "0.1").unwrap();
        let mut snap = PoolSnapshot::empty(1, pool.address, pool.deployed_block);
        let bad_blk = TailBlockEvents {
            block_number: 10_000_000,
            block_hash: None,
            deposits: vec![TailDeposit {
                leaf_index: 1,
                commitment: B256::repeat_byte(0x01),
            }],
            withdrawals: Vec::new(),
        };
        assert!(matches!(
            snap.apply_tail_and_advance_finality(vec![bad_blk], 10_000_000, None, 12),
            Err(CoreError::NonContiguousLeafIndex {
                expected: 0,
                actual: 1
            })
        ));
    }
}

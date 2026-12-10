use crate::rpc_pool::{RawRpcLog, TorRpcPool};
use crate::{NetError, StreamIsolationKey};
use alloy_primitives::B256;
use alloy_sol_types::SolCall;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use tracing::{info, warn};
use twithdraw_core::contracts::ITornadoInstance;
use twithdraw_core::events::{
    decode_pool_event, deposit_topic0, withdrawal_topic0, DecodedPoolEvent,
};
use twithdraw_core::registry::{PoolSpec, SupportedChain, MIN_ROOT_HISTORY_SIZE};
use twithdraw_core::snapshot::{PoolSnapshot, TailBlockEvents, TailDeposit, TailWithdrawal};

const PUBLIC_RPC_LOG_CHUNK: u64 = 1_000;
const CHECKPOINT_SAVE_SPAN: u64 = 5_000;

#[derive(Debug, Clone)]
pub struct PoolSyncOutcome {
    pub snapshot: PoolSnapshot,
    pub root: B256,
    pub from_block: u64,
    pub to_block: u64,
    pub reorg_rolled_back: bool,
}

pub fn default_bundled_state_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.join("state"));
        }
    }
    dirs.push(PathBuf::from("state"));
    dirs.push(PathBuf::from("../state"));
    dirs.push(PathBuf::from("../../state"));
    let manifest_state = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("state"));
    if let Some(ms) = manifest_state {
        dirs.push(ms);
    }
    dirs
}

pub fn cached_pool_snapshot_path(cache_dir: &Path, pool: &PoolSpec) -> PathBuf {
    cache_dir
        .join("pools")
        .join(pool.chain_id.to_string())
        .join(format!("{}.state.gz", pool.pool_slug()))
}

pub fn load_best_local_snapshot(
    cache_dir: &Path,
    pool: &PoolSpec,
    extra_bundled_dir: Option<&Path>,
) -> Result<Option<PoolSnapshot>, NetError> {
    let cached_path = cached_pool_snapshot_path(cache_dir, pool);
    let cached_snap = if cached_path.is_file() {
        let bytes = std::fs::read(&cached_path).map_err(|e| NetError::CacheIo(e.to_string()))?;
        Some(
            PoolSnapshot::from_compressed_bytes(&bytes)
                .map_err(|e| NetError::SnapshotInvalid(e.to_string()))?,
        )
    } else {
        None
    };

    let mut bundled_candidates = Vec::new();
    if let Some(custom) = extra_bundled_dir {
        bundled_candidates.push(custom.to_path_buf());
    }
    bundled_candidates.extend(default_bundled_state_dirs());

    let mut bundled_snap = None;
    let rel_file =
        PathBuf::from(pool.chain_id.to_string()).join(format!("{}.state.gz", pool.pool_slug()));
    for root in bundled_candidates {
        let candidate = root.join(&rel_file);
        if candidate.is_file() {
            if let Ok(bytes) = std::fs::read(&candidate) {
                if let Ok(parsed) = PoolSnapshot::from_compressed_bytes(&bytes) {
                    if parsed.chain_id == pool.chain_id && parsed.pool_address == pool.address {
                        bundled_snap = Some(parsed);
                        break;
                    }
                }
            }
        }
    }

    match (cached_snap, bundled_snap) {
        (Some(c), Some(b)) => {
            let compatible_prefix = b.finalized_commitments.len() >= c.finalized_commitments.len()
                && b.finalized_commitments[..c.finalized_commitments.len()]
                    == c.finalized_commitments[..];
            if compatible_prefix && b.synced_block > c.synced_block {
                Ok(Some(b))
            } else {
                Ok(Some(c))
            }
        }
        (Some(c), None) => Ok(Some(c)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

pub fn save_cached_snapshot(
    cache_dir: &Path,
    pool: &PoolSpec,
    snap: &PoolSnapshot,
) -> Result<(), NetError> {
    let target = cached_pool_snapshot_path(cache_dir, pool);
    let bytes = snap
        .to_compressed_bytes()
        .map_err(|e| NetError::SnapshotInvalid(e.to_string()))?;
    atomic_write_snapshot(&target, &bytes).map_err(|e| NetError::CacheIo(e.to_string()))
}

fn atomic_write_snapshot(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target).map_err(|e| e.error)?;
    Ok(())
}

pub async fn sync_pool_delta(
    rpc_pool: &TorRpcPool,
    cache_dir: &Path,
    pool: &PoolSpec,
    extra_bundled_dir: Option<&Path>,
) -> Result<PoolSyncOutcome, NetError> {
    let chain = SupportedChain::from_id(pool.chain_id)
        .map_err(|e| NetError::SnapshotInvalid(e.to_string()))?;
    let confirmation_depth = chain.spec().confirmation_depth;
    let iso = StreamIsolationKey::ChainSync {
        chain_id: pool.chain_id,
    };

    let mut snap = load_best_local_snapshot(cache_dir, pool, extra_bundled_dir)?
        .unwrap_or_else(|| PoolSnapshot::empty(pool.chain_id, pool.address, pool.deployed_block));

    let mut head = rpc_pool.block_number(&iso).await?;
    let mut reorg_rolled_back = false;

    if snap.synced_block > snap.finalized_block {
        let reorg_detected = if head < snap.synced_block {
            true
        } else if let Some(expected_hash) = snap.synced_block_hash {
            match rpc_pool
                .get_block_header_lite(&iso, snap.synced_block)
                .await?
            {
                Some(hdr) => hdr.hash != expected_hash,
                None => true,
            }
        } else {
            false
        };

        if reorg_detected {
            warn!(
                "[sync] shallow reorg detected on {} {} at block {}; rolling back to finalized block {}",
                chain.slug(),
                pool.pool_slug(),
                snap.synced_block,
                snap.finalized_block
            );
            snap.rollback_unfinalized_tail();
            reorg_rolled_back = true;
        }
    }

    let start_block = snap.synced_block.saturating_add(1);
    info!(
        "[sync] starting delta sync for {} {} (cached_block={}, head_block={}, leaves={})",
        chain.slug(),
        pool.pool_slug(),
        snap.synced_block,
        head,
        snap.total_leaves()
    );

    let topics = [deposit_topic0(), withdrawal_topic0()];
    let mut cursor = start_block;
    while cursor <= head {
        let step_end = cursor.saturating_add(CHECKPOINT_SAVE_SPAN - 1).min(head);
        let raw_logs = rpc_pool
            .get_logs_adaptive(
                &iso,
                &[pool.address],
                &topics,
                cursor,
                step_end,
                PUBLIC_RPC_LOG_CHUNK,
            )
            .await?;
        let grouped = group_logs_into_tail_blocks(&raw_logs)?;
        let step_hash = if step_end == head {
            rpc_pool
                .get_block_header_lite(&iso, step_end)
                .await
                .ok()
                .flatten()
                .map(|h| h.hash)
        } else {
            None
        };

        snap.apply_tail_and_advance_finality(grouped, step_end, step_hash, confirmation_depth)
            .map_err(|e| NetError::SnapshotInvalid(e.to_string()))?;

        if step_end < head {
            save_cached_snapshot(cache_dir, pool, &snap)?;
        }
        cursor = step_end + 1;
    }

    let mut tree = snap
        .build_merkle_tree()
        .map_err(|e| NetError::SnapshotInvalid(e.to_string()))?;
    let mut root = tree.root_b256();
    let onchain_next = query_onchain_next_index(rpc_pool, &iso, pool).await?;

    if (snap.total_leaves() as u32) < onchain_next {
        let latest_head = rpc_pool.block_number(&iso).await?;
        if latest_head > head {
            let catchup_logs = rpc_pool
                .get_logs_adaptive(
                    &iso,
                    &[pool.address],
                    &topics,
                    head + 1,
                    latest_head,
                    PUBLIC_RPC_LOG_CHUNK,
                )
                .await?;
            let grouped = group_logs_into_tail_blocks(&catchup_logs)?;
            let head_hash = rpc_pool
                .get_block_header_lite(&iso, latest_head)
                .await
                .ok()
                .flatten()
                .map(|h| h.hash);
            snap.apply_tail_and_advance_finality(
                grouped,
                latest_head,
                head_hash,
                confirmation_depth,
            )
            .map_err(|e| NetError::SnapshotInvalid(e.to_string()))?;
            head = latest_head;
            tree = snap
                .build_merkle_tree()
                .map_err(|e| NetError::SnapshotInvalid(e.to_string()))?;
            root = tree.root_b256();
        }
    }

    verify_tree_against_contract(rpc_pool, &iso, pool, snap.total_leaves() as u32, root).await?;
    save_cached_snapshot(cache_dir, pool, &snap)?;

    info!(
        "[sync] verified {} {} at block {} (leaves={}, root={:#x})",
        chain.slug(),
        pool.pool_slug(),
        snap.synced_block,
        snap.total_leaves(),
        root
    );

    Ok(PoolSyncOutcome {
        snapshot: snap,
        root,
        from_block: start_block,
        to_block: head,
        reorg_rolled_back,
    })
}

async fn query_onchain_next_index(
    rpc_pool: &TorRpcPool,
    iso: &StreamIsolationKey,
    pool: &PoolSpec,
) -> Result<u32, NetError> {
    let raw = rpc_pool
        .eth_call_latest(
            iso,
            pool.address,
            ITornadoInstance::nextIndexCall {}.abi_encode().into(),
        )
        .await?;
    ITornadoInstance::nextIndexCall::abi_decode_returns(&raw)
        .map_err(|e| NetError::JsonRpcDecode(format!("nextIndex decode: {e}")))
}

async fn verify_tree_against_contract(
    rpc_pool: &TorRpcPool,
    iso: &StreamIsolationKey,
    pool: &PoolSpec,
    local_leaves: u32,
    computed_root: B256,
) -> Result<(), NetError> {
    let onchain_next = query_onchain_next_index(rpc_pool, iso, pool).await?;
    if local_leaves > onchain_next
        || onchain_next.saturating_sub(local_leaves) >= MIN_ROOT_HISTORY_SIZE
    {
        return Err(NetError::ContractLeafCountMismatch {
            pool: pool.pool_slug(),
            local_leaves,
            onchain_next_index: onchain_next,
        });
    }

    if local_leaves == 0 {
        let last_raw = rpc_pool
            .eth_call_latest(
                iso,
                pool.address,
                ITornadoInstance::getLastRootCall {}.abi_encode().into(),
            )
            .await?;
        let last_root = ITornadoInstance::getLastRootCall::abi_decode_returns(&last_raw)
            .map_err(|e| NetError::JsonRpcDecode(format!("getLastRoot decode: {e}")))?;
        if last_root != computed_root {
            return Err(NetError::RootMismatchAgainstContract {
                pool: pool.pool_slug(),
                computed_root: format!("{computed_root:#x}"),
            });
        }
        return Ok(());
    }

    let known_raw = rpc_pool
        .eth_call_latest(
            iso,
            pool.address,
            ITornadoInstance::isKnownRootCall {
                root: computed_root,
            }
            .abi_encode()
            .into(),
        )
        .await?;
    let is_known = ITornadoInstance::isKnownRootCall::abi_decode_returns(&known_raw)
        .map_err(|e| NetError::JsonRpcDecode(format!("isKnownRoot decode: {e}")))?;
    if !is_known {
        return Err(NetError::RootMismatchAgainstContract {
            pool: pool.pool_slug(),
            computed_root: format!("{computed_root:#x}"),
        });
    }
    Ok(())
}

pub fn group_logs_into_tail_blocks(
    raw_logs: &[RawRpcLog],
) -> Result<Vec<TailBlockEvents>, NetError> {
    let mut by_block: BTreeMap<u64, TailBlockEvents> = BTreeMap::new();

    for log in raw_logs {
        let blk_num = log.block_number_u64()?;
        let entry = by_block.entry(blk_num).or_insert_with(|| TailBlockEvents {
            block_number: blk_num,
            block_hash: log.block_hash,
            deposits: Vec::new(),
            withdrawals: Vec::new(),
        });
        if entry.block_hash.is_none() {
            entry.block_hash = log.block_hash;
        }

        let decoded = decode_pool_event(&log.topics, &log.data)
            .map_err(|e| NetError::SnapshotInvalid(e.to_string()))?;
        match decoded {
            DecodedPoolEvent::Deposit {
                commitment,
                leaf_index,
                ..
            } => {
                entry.deposits.push(TailDeposit {
                    leaf_index,
                    commitment,
                });
            }
            DecodedPoolEvent::Withdrawal { nullifier_hash, .. } => {
                entry.withdrawals.push(TailWithdrawal {
                    nullifier_hash,
                    tx_hash: log.transaction_hash,
                });
            }
        }
    }

    Ok(by_block.into_values().collect())
}

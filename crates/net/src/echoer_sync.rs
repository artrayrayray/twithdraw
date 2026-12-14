use crate::pool_sync::default_bundled_state_dirs;
use crate::rpc_pool::{parse_hex_u64, RawRpcLog, TorRpcPool};
use crate::{NetError, StreamIsolationKey};
use alloy_primitives::Address;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use tracing::{info, warn};
use twithdraw_core::events::{
    decode_echo_event, decode_encrypted_note, echo_topic0, encrypted_note_topic0,
};
use twithdraw_core::recovery::{EncryptedBackupStore, MIN_PACKED_BACKUP_LEN};
use twithdraw_core::registry::SupportedChain;

const BACKUP_RPC_LOG_CHUNK: u64 = 2_000;
const BACKUP_CHECKPOINT_SPAN: u64 = 10_000;

pub fn cached_backup_store_path(cache_dir: &Path, chain_id: u64) -> PathBuf {
    cache_dir.join(format!("encrypted_backups_{chain_id}.state.gz"))
}

pub fn load_encrypted_backup_store(
    cache_dir: &Path,
    chain: SupportedChain,
) -> Option<EncryptedBackupStore> {
    let chain_id = chain.chain_id();
    let cached_path = cached_backup_store_path(cache_dir, chain_id);
    let cached = std::fs::read(&cached_path)
        .ok()
        .and_then(|bytes| EncryptedBackupStore::from_compressed_bytes(&bytes).ok())
        .filter(|store| store.chain_id == chain_id);

    let rel_bundled = PathBuf::from(chain_id.to_string()).join("encrypted_backups.state.gz");
    let mut bundled = None;
    for root in default_bundled_state_dirs() {
        let candidate = root.join(&rel_bundled);
        if let Ok(bytes) = std::fs::read(&candidate) {
            if let Ok(parsed) = EncryptedBackupStore::from_compressed_bytes(&bytes) {
                if parsed.chain_id == chain_id {
                    bundled = Some(parsed);
                    break;
                }
            }
        }
    }

    match (cached, bundled) {
        (Some(c), Some(b)) => {
            if b.synced_block > c.synced_block && b.blobs.len() >= c.blobs.len() {
                Some(b)
            } else {
                Some(c)
            }
        }
        (Some(c), None) => Some(c),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

pub fn save_encrypted_backup_store(
    cache_dir: &Path,
    store: &EncryptedBackupStore,
) -> Result<(), NetError> {
    let target = cached_backup_store_path(cache_dir, store.chain_id);
    let compressed = store
        .to_compressed_bytes()
        .map_err(|e| NetError::SnapshotInvalid(e.to_string()))?;
    atomic_write_backup_store(&target, &compressed).map_err(|e| NetError::CacheIo(e.to_string()))
}

fn atomic_write_backup_store(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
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

pub async fn sync_encrypted_backups(
    rpc_pool: &TorRpcPool,
    cache_dir: &Path,
    chain: SupportedChain,
    from_block_override: Option<u64>,
) -> Result<EncryptedBackupStore, NetError> {
    let spec = chain.spec();
    let chain_id = chain.chain_id();
    let iso = StreamIsolationKey::ChainSync { chain_id };
    let head = rpc_pool.block_number(&iso).await?;

    let default_deploy = spec
        .note_account_deploy_block
        .min(spec.encrypted_notes_deploy_block);

    let loaded = load_encrypted_backup_store(cache_dir, chain);
    let (mut store, start_block) = match (loaded, from_block_override) {
        (Some(existing), Some(override_from)) if existing.synced_block <= head => {
            let next = existing.synced_block.saturating_add(1).max(override_from);
            (existing, next)
        }
        (Some(existing), None) if existing.synced_block <= head => {
            let next = existing.synced_block.saturating_add(1);
            (existing, next)
        }
        (_, Some(override_from)) => (
            EncryptedBackupStore::empty(chain_id, override_from.saturating_sub(1)),
            override_from,
        ),
        (_, None) => (
            EncryptedBackupStore::empty(chain_id, default_deploy.saturating_sub(1)),
            default_deploy,
        ),
    };

    let mut addresses = vec![spec.router_address];
    let mut topics0 = vec![encrypted_note_topic0()];
    if !spec.echoer_address.is_zero() {
        if !addresses.contains(&spec.echoer_address) {
            addresses.push(spec.echoer_address);
        }
        topics0.push(echo_topic0());
    }

    info!(
        "[backup-sync] syncing encrypted backups on {} (from_block={}, head_block={}, cached_blobs={})",
        chain.slug(),
        start_block,
        head,
        store.blobs.len()
    );

    let mut cursor = start_block;
    while cursor <= head {
        let step_end = cursor.saturating_add(BACKUP_CHECKPOINT_SPAN - 1).min(head);
        let raw_logs = rpc_pool
            .get_logs_adaptive(
                &iso,
                &addresses,
                &topics0,
                cursor,
                step_end,
                BACKUP_RPC_LOG_CHUNK,
            )
            .await?;
        append_decoded_backup_logs(
            &raw_logs,
            spec.router_address,
            spec.echoer_address,
            &mut store,
        )?;
        store.synced_block = step_end;
        save_encrypted_backup_store(cache_dir, &store)?;
        match step_end.checked_add(1) {
            Some(next) => cursor = next,
            None => break,
        }
    }

    if !cached_backup_store_path(cache_dir, chain_id).is_file() {
        save_encrypted_backup_store(cache_dir, &store)?;
    }

    info!(
        "[backup-sync] finished {} at block {} (total_blobs={})",
        chain.slug(),
        store.synced_block,
        store.blobs.len()
    );

    Ok(store)
}

fn append_decoded_backup_logs(
    raw_logs: &[RawRpcLog],
    router_address: Address,
    echoer_address: Address,
    store: &mut EncryptedBackupStore,
) -> Result<(), NetError> {
    let mut ordered: Vec<(u64, u64, usize)> = Vec::with_capacity(raw_logs.len());
    for (idx, log) in raw_logs.iter().enumerate() {
        let blk = log.block_number_u64()?;
        let log_idx = log
            .log_index
            .as_deref()
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(idx as u64);
        ordered.push((blk, log_idx, idx));
    }
    ordered.sort_by_key(|&(blk, log_idx, idx)| (blk, log_idx, idx));

    let enc_topic = encrypted_note_topic0();
    let echo_topic = echo_topic0();

    for (_, _, idx) in ordered {
        let log = &raw_logs[idx];
        let Some(&first_topic) = log.topics.first() else {
            continue;
        };

        if first_topic == enc_topic && log.address == router_address {
            match decode_encrypted_note(&log.topics, &log.data) {
                Ok((_, blob)) => {
                    if blob.len() >= MIN_PACKED_BACKUP_LEN {
                        store.blobs.push(blob);
                    }
                }
                Err(err) => {
                    warn!(
                        "[backup-sync] skipping malformed EncryptedNote log at {}: {}",
                        log.block_number, err
                    );
                }
            }
        } else if !echoer_address.is_zero()
            && first_topic == echo_topic
            && log.address == echoer_address
        {
            match decode_echo_event(&log.topics, &log.data) {
                Ok((_, blob)) => {
                    if blob.len() >= MIN_PACKED_BACKUP_LEN {
                        store.blobs.push(blob);
                    }
                }
                Err(err) => {
                    warn!(
                        "[backup-sync] skipping malformed Echo log at {}: {}",
                        log.block_number, err
                    );
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Bytes;
    use alloy_sol_types::SolEvent;
    use tempfile::tempdir;
    use twithdraw_core::contracts::{IEchoer, ITornadoRouter};

    #[test]
    fn saves_loads_and_decodes_router_and_echoer_backup_blobs() {
        let dir = tempdir().unwrap();
        let cache_dir = dir.path();
        let spec = SupportedChain::Mainnet.spec();

        assert_eq!(
            cached_backup_store_path(cache_dir, 1),
            cache_dir.join("encrypted_backups_1.state.gz")
        );

        let router_blob = vec![0x11u8; 88];
        let echo_blob = vec![0x22u8; 72];
        let short_blob = vec![0x33u8; 40];

        let router_ev = ITornadoRouter::EncryptedNote {
            sender: Address::repeat_byte(0xA1),
            encryptedNote: Bytes::from(router_blob.clone()),
        }
        .encode_log_data();

        let echo_ev = IEchoer::Echo {
            who: Address::repeat_byte(0xB2),
            data: Bytes::from(echo_blob.clone()),
        }
        .encode_log_data();

        let short_ev = ITornadoRouter::EncryptedNote {
            sender: Address::repeat_byte(0xC3),
            encryptedNote: Bytes::from(short_blob),
        }
        .encode_log_data();

        let logs = vec![
            RawRpcLog {
                address: spec.echoer_address,
                topics: echo_ev.topics().to_vec(),
                data: echo_ev.data,
                block_number: "0x100".into(),
                block_hash: None,
                transaction_hash: None,
                log_index: Some("0x2".into()),
            },
            RawRpcLog {
                address: spec.router_address,
                topics: router_ev.topics().to_vec(),
                data: router_ev.data,
                block_number: "0x100".into(),
                block_hash: None,
                transaction_hash: None,
                log_index: Some("0x1".into()),
            },
            RawRpcLog {
                address: spec.router_address,
                topics: short_ev.topics().to_vec(),
                data: short_ev.data,
                block_number: "0x101".into(),
                block_hash: None,
                transaction_hash: None,
                log_index: Some("0x0".into()),
            },
        ];

        let mut store = EncryptedBackupStore::empty(1, 0xff);
        append_decoded_backup_logs(&logs, spec.router_address, spec.echoer_address, &mut store)
            .unwrap();
        store.synced_block = 0x101;
        assert_eq!(store.blobs, vec![router_blob, echo_blob]);

        save_encrypted_backup_store(cache_dir, &store).unwrap();
        let loaded = load_encrypted_backup_store(cache_dir, SupportedChain::Mainnet).unwrap();
        assert_eq!(loaded, store);
    }
}

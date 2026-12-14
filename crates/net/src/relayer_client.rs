use crate::pool_sync::default_bundled_state_dirs;
use crate::rpc_pool::TorRpcPool;
use crate::tor_http::TorHttpClient;
use crate::{redact_rpc_url, BroadcastPermit, NetError, StreamIsolationKey};
use alloy_primitives::{B256, U256};
use alloy_sol_types::SolCall;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};
use twithdraw_core::contracts::{IMulticall3, IRelayerAggregator};
use twithdraw_core::ens::ens_namehash;
use twithdraw_core::events::{decode_relayer_registered, relayer_registered_topic0};
use twithdraw_core::prover::VerifiedWithdrawalProof;
use twithdraw_core::registry::{
    PoolSpec, SupportedChain, MAINNET_RELAYER_AGGREGATOR, MAINNET_RELAYER_REGISTRY,
    MAINNET_RELAYER_REGISTRY_DEPLOY_BLOCK, MULTICALL3_ADDRESS,
};
use twithdraw_core::relayer::{
    normalize_relayer_base_url, validate_aggregator_relayer, validate_relayer_status_and_quote,
    QualifiedRegistryRelayer, RelayerStatusPayload, VerifiedRelayerQuote,
};
use twithdraw_core::snapshot::{RelayerRegisteredRecord, RelayerRegistrySnapshot};
use url::Url;

const MAX_RELAYER_BODY_BYTES: usize = 64 * 1024;
const RELAYER_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const AGGREGATOR_BATCH_SIZE: usize = 40;

#[derive(Serialize)]
struct TornadoWithdrawRelayReq {
    contract: String,
    proof: String,
    args: [String; 6],
}

#[derive(Deserialize)]
struct RelayerSubmitResp {
    #[serde(default)]
    id: Option<String>,
    #[serde(rename = "txHash", default)]
    tx_hash: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelayerJobResp {
    #[serde(rename = "txHash", default)]
    pub tx_hash: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub confirmations: Option<u64>,
    #[serde(rename = "failedReason", default)]
    pub failed_reason: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

pub fn load_local_relayer_registry_snapshot(
    cache_dir: &Path,
    extra_bundled_dir: Option<&Path>,
) -> Option<RelayerRegistrySnapshot> {
    let cached_file = cache_dir.join("relayer_registry_1.state.gz");
    let cached = std::fs::read(&cached_file)
        .ok()
        .and_then(|b| RelayerRegistrySnapshot::from_compressed_bytes(&b).ok());

    let mut roots = Vec::new();
    if let Some(custom) = extra_bundled_dir {
        roots.push(custom.to_path_buf());
    }
    roots.extend(default_bundled_state_dirs());

    let mut bundled = None;
    for r in roots {
        let candidate = r.join("1").join("relayer_registry.state.gz");
        if let Ok(bytes) = std::fs::read(&candidate) {
            if let Ok(parsed) = RelayerRegistrySnapshot::from_compressed_bytes(&bytes) {
                bundled = Some(parsed);
                break;
            }
        }
    }

    match (cached, bundled) {
        (Some(c), Some(b)) => {
            if b.synced_block > c.synced_block && b.records.len() >= c.records.len() {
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

pub async fn sync_mainnet_relayer_registry(
    mainnet_rpc: &TorRpcPool,
    cache_dir: &Path,
    extra_bundled_dir: Option<&Path>,
) -> Result<RelayerRegistrySnapshot, NetError> {
    let iso = StreamIsolationKey::RelayerDiscovery;
    let mut snap = load_local_relayer_registry_snapshot(cache_dir, extra_bundled_dir)
        .unwrap_or_else(|| RelayerRegistrySnapshot {
            chain_id: 1,
            synced_block: MAINNET_RELAYER_REGISTRY_DEPLOY_BLOCK.saturating_sub(1),
            records: Vec::new(),
        });

    let head = mainnet_rpc.block_number(&iso).await?;
    let target = head.saturating_sub(SupportedChain::Mainnet.spec().confirmation_depth);
    if target > snap.synced_block {
        let from = snap.synced_block + 1;
        info!(
            "[relayer] delta-syncing Mainnet RelayerRegistry [{}..={}]",
            from, target
        );
        let logs = mainnet_rpc
            .get_logs_adaptive(
                &iso,
                &[MAINNET_RELAYER_REGISTRY],
                &[relayer_registered_topic0()],
                from,
                target,
                2_000,
            )
            .await?;
        for log in &logs {
            let blk = log.block_number_u64()?;
            if let Ok((ens_hash, ens_name, relayer_address, staked_amount_hex)) =
                decode_relayer_registered(&log.topics, &log.data)
            {
                snap.records.push(RelayerRegisteredRecord {
                    ens_hash,
                    ens_name,
                    relayer_address,
                    staked_amount_hex,
                    block_number: blk,
                });
            }
        }
        snap.synced_block = target;
        if let Ok(encoded) = snap.to_compressed_bytes() {
            let _ = std::fs::create_dir_all(cache_dir);
            let _ = std::fs::write(cache_dir.join("relayer_registry_1.state.gz"), encoded);
        }
    }

    Ok(snap)
}

pub async fn query_qualified_onchain_relayers(
    mainnet_rpc: &TorRpcPool,
    cache_dir: &Path,
    extra_bundled_dir: Option<&Path>,
    target_chain: SupportedChain,
) -> Result<Vec<QualifiedRegistryRelayer>, NetError> {
    let reg_snap = sync_mainnet_relayer_registry(mainnet_rpc, cache_dir, extra_bundled_dir).await?;
    let mut unique_candidates = Vec::new();
    let mut seen = HashSet::new();
    for rec in &reg_snap.records {
        let key = (rec.ens_name.to_ascii_lowercase(), rec.relayer_address);
        if !rec.ens_name.trim().is_empty() && seen.insert(key) {
            unique_candidates.push((rec.ens_name.clone(), rec.relayer_address));
        }
    }

    if unique_candidates.is_empty() {
        return Ok(Vec::new());
    }

    let mainnet_sub = SupportedChain::Mainnet.spec().ens_subdomain_key.to_string();
    let (subdomains, sub_idx) = if target_chain == SupportedChain::Mainnet {
        (vec![mainnet_sub], 0usize)
    } else {
        (
            vec![
                mainnet_sub,
                target_chain.spec().ens_subdomain_key.to_string(),
            ],
            1usize,
        )
    };

    let iso = StreamIsolationKey::RelayerDiscovery;
    let mut qualified = Vec::new();

    for batch in unique_candidates.chunks(AGGREGATOR_BATCH_SIZE) {
        let calls: Vec<IMulticall3::Call3> = batch
            .iter()
            .map(|(ens, _)| {
                let single_call = IRelayerAggregator::relayersDataCall {
                    relayers: vec![ens_namehash(ens)],
                    subdomains: subdomains.clone(),
                }
                .abi_encode();
                IMulticall3::Call3 {
                    target: MAINNET_RELAYER_AGGREGATOR,
                    allowFailure: true,
                    callData: single_call.into(),
                }
            })
            .collect();

        let mc_data = IMulticall3::aggregate3Call { calls }.abi_encode();

        let raw = mainnet_rpc
            .eth_call_latest(&iso, MULTICALL3_ADDRESS, mc_data.into())
            .await?;
        let results = IMulticall3::aggregate3Call::abi_decode_returns(&raw)
            .map_err(|e| NetError::JsonRpcDecode(format!("Multicall3 decode: {e}")))?;

        for ((ens_name, reg_addr), res) in batch.iter().zip(results.iter()) {
            if !res.success || res.returnData.is_empty() {
                continue;
            }
            if let Ok(decoded) =
                IRelayerAggregator::relayersDataCall::abi_decode_returns(&res.returnData)
            {
                if let Some(agg_entry) = decoded.first() {
                    if let Some(q) =
                        validate_aggregator_relayer(ens_name, *reg_addr, agg_entry, sub_idx)
                    {
                        qualified.push(q);
                    }
                }
            }
        }
    }

    info!(
        "[relayer] {} of {} registered relayers qualified on-chain for {}",
        qualified.len(),
        unique_candidates.len(),
        target_chain.slug()
    );
    Ok(qualified)
}

#[allow(clippy::too_many_arguments)]
pub async fn probe_relayer_quote(
    tor: &TorHttpClient,
    ens_name: &str,
    raw_base_url: &str,
    expected_chain_id: u64,
    registered_owner: Option<alloy_primitives::Address>,
    stake_balance_wei: U256,
    pool: &PoolSpec,
    gas_price_wei: u128,
    refund_wei: U256,
    max_fee_bps: u32,
) -> Result<VerifiedRelayerQuote, NetError> {
    let base_url = normalize_relayer_base_url(raw_base_url)
        .map_err(|e| NetError::RelayerRejected(e.to_string()))?;
    let parsed_base = Url::parse(&base_url).map_err(|_| NetError::InvalidRpcUrl)?;
    let host_label = parsed_base.host_str().unwrap_or("relayer").to_string();
    let iso = StreamIsolationKey::RelayerStatus {
        host: host_label.clone(),
    };

    let status_paths = ["status", "v1/status"];
    let mut status_payload: Option<RelayerStatusPayload> = None;
    let mut last_err = None;

    for suffix in status_paths {
        let endpoint_url = parsed_base
            .join(suffix)
            .map_err(|_| NetError::InvalidRpcUrl)?;
        match tor
            .get_bytes(
                &iso,
                &endpoint_url,
                RELAYER_HTTP_TIMEOUT,
                MAX_RELAYER_BODY_BYTES,
            )
            .await
        {
            Ok((code, body)) if (200..300).contains(&code) => {
                match serde_json::from_slice::<RelayerStatusPayload>(&body) {
                    Ok(parsed) => {
                        status_payload = Some(parsed);
                        break;
                    }
                    Err(e) => {
                        last_err = Some(NetError::RelayerRejected(format!(
                            "malformed status JSON from {}: {}",
                            redact_rpc_url(&base_url),
                            e
                        )));
                    }
                }
            }
            Ok((404, _)) => continue,
            Ok((code, _)) => {
                last_err = Some(NetError::HttpStatus {
                    endpoint: redact_rpc_url(&base_url),
                    status: code,
                });
            }
            Err(err) => {
                last_err = Some(err);
                break;
            }
        }
    }

    let payload = status_payload.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            NetError::RelayerRejected(format!(
                "no status endpoint on {}",
                redact_rpc_url(&base_url)
            ))
        })
    })?;

    validate_relayer_status_and_quote(
        ens_name,
        &base_url,
        expected_chain_id,
        registered_owner,
        stake_balance_wei,
        &payload,
        pool,
        gas_price_wei,
        refund_wei,
        max_fee_bps,
    )
    .map_err(|e| NetError::RelayerRejected(e.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub async fn discover_and_quote_relayers(
    tor: &TorHttpClient,
    mainnet_rpc: &TorRpcPool,
    target_rpc: &TorRpcPool,
    cache_dir: &Path,
    extra_bundled_dir: Option<&Path>,
    pool: &PoolSpec,
    refund_wei: U256,
    max_fee_bps: u32,
    custom_relayer_url: Option<&str>,
) -> Result<Vec<VerifiedRelayerQuote>, NetError> {
    let chain = SupportedChain::from_id(pool.chain_id)
        .map_err(|e| NetError::SnapshotInvalid(e.to_string()))?;
    let fee_iso = StreamIsolationKey::ChainSync {
        chain_id: pool.chain_id,
    };
    let (gas_price_wei, _) = target_rpc.fee_params(&fee_iso).await?;

    if let Some(custom_url) = custom_relayer_url {
        let quote = probe_relayer_quote(
            tor,
            "custom",
            custom_url,
            pool.chain_id,
            None,
            U256::ZERO,
            pool,
            gas_price_wei,
            refund_wei,
            max_fee_bps,
        )
        .await?;
        return Ok(vec![quote]);
    }

    let qualified =
        query_qualified_onchain_relayers(mainnet_rpc, cache_dir, extra_bundled_dir, chain).await?;
    let mut quotes = Vec::new();

    for rel in &qualified {
        match probe_relayer_quote(
            tor,
            &rel.ens_name,
            &rel.base_url,
            pool.chain_id,
            Some(rel.relayer_address),
            rel.stake_balance_wei,
            pool,
            gas_price_wei,
            refund_wei,
            max_fee_bps,
        )
        .await
        {
            Ok(q) => {
                info!(
                    "[relayer] valid quote from {} ({}): service_fee={:.2}%, effective_bps={}",
                    q.ens_name,
                    redact_rpc_url(&q.base_url),
                    q.service_fee_percent,
                    q.effective_fee_bps
                );
                quotes.push(q);
            }
            Err(err) => {
                warn!(
                    "[relayer] dropped {} ({}): {}",
                    rel.ens_name,
                    redact_rpc_url(&rel.base_url),
                    err
                );
            }
        }
    }

    if quotes.is_empty() {
        return Err(NetError::NoValidRelayers(chain.slug().to_string()));
    }
    Ok(quotes)
}

pub enum RelayerSubmissionOutcome {
    JobQueued { job_id: String },
    ImmediateTx { tx_hash: B256 },
}

pub async fn submit_withdrawal_to_relayer(
    _permit: &BroadcastPermit,
    tor: &TorHttpClient,
    iso: &StreamIsolationKey,
    relayer_base_url: &str,
    pool: &PoolSpec,
    verified: &VerifiedWithdrawalProof,
) -> Result<RelayerSubmissionOutcome, NetError> {
    let base = Url::parse(relayer_base_url).map_err(|_| NetError::InvalidRpcUrl)?;
    let req_payload = TornadoWithdrawRelayReq {
        contract: pool.address.to_checksum(None),
        proof: format!("0x{}", hex::encode(verified.solidity_proof)),
        args: [
            format!("{:#x}", verified.root),
            format!("{:#x}", verified.nullifier_hash),
            verified.recipient.to_checksum(None),
            verified.relayer.to_checksum(None),
            format!("{:#x}", verified.fee),
            format!("{:#x}", verified.refund),
        ],
    };
    let body =
        serde_json::to_vec(&req_payload).map_err(|e| NetError::HttpExchange(e.to_string()))?;

    let endpoints = ["v1/tornadoWithdraw", "tornadoWithdraw"];
    let mut last_err = None;

    for path in endpoints {
        let submit_url = base.join(path).map_err(|_| NetError::InvalidRpcUrl)?;
        match tor
            .post_json_bytes(
                iso,
                &submit_url,
                &body,
                Duration::from_secs(30),
                MAX_RELAYER_BODY_BYTES,
            )
            .await
        {
            Ok((404, _)) => continue,
            Ok((status, resp_bytes)) if (200..300).contains(&status) => {
                let parsed: RelayerSubmitResp = serde_json::from_slice(&resp_bytes)
                    .map_err(|e| NetError::RelayerRejected(format!("invalid submit JSON: {e}")))?;
                if let Some(tx_s) = parsed.tx_hash {
                    let tx_hash = tx_s.trim().parse::<B256>().map_err(|_| {
                        NetError::RelayerRejected("invalid txHash returned by relayer".into())
                    })?;
                    return Ok(RelayerSubmissionOutcome::ImmediateTx { tx_hash });
                }
                if let Some(job_id) = parsed.id {
                    let clean_id = sanitize_job_id(&job_id)?;
                    return Ok(RelayerSubmissionOutcome::JobQueued { job_id: clean_id });
                }
                return Err(NetError::RelayerRejected(
                    "relayer response missing both id and txHash".into(),
                ));
            }
            Ok((status, resp_bytes)) => {
                let reason = serde_json::from_slice::<RelayerSubmitResp>(&resp_bytes)
                    .ok()
                    .and_then(|r| r.error)
                    .unwrap_or_else(|| format!("HTTP {status}"));
                return Err(NetError::RelayerRejected(reason));
            }
            Err(err) => {
                last_err = Some(err);
                break;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| NetError::RelayerRejected("submission endpoint missing".into())))
}

pub async fn poll_relayer_job_for_tx_hash(
    tor: &TorHttpClient,
    iso: &StreamIsolationKey,
    relayer_base_url: &str,
    job_id: &str,
) -> Result<B256, NetError> {
    let clean_id = sanitize_job_id(job_id)?;
    let base = Url::parse(relayer_base_url).map_err(|_| NetError::InvalidRpcUrl)?;
    let job_url = base
        .join(&format!("v1/jobs/{clean_id}"))
        .map_err(|_| NetError::InvalidRpcUrl)?;

    for _ in 0..90 {
        let (status_code, body) = tor
            .get_bytes(
                &iso.clone(),
                &job_url,
                RELAYER_HTTP_TIMEOUT,
                MAX_RELAYER_BODY_BYTES,
            )
            .await?;
        if !(200..300).contains(&status_code) {
            return Err(NetError::HttpStatus {
                endpoint: redact_rpc_url(relayer_base_url),
                status: status_code,
            });
        }
        let job: RelayerJobResp = serde_json::from_slice(&body)
            .map_err(|e| NetError::RelayerRejected(format!("invalid job JSON: {e}")))?;

        if job.status.as_deref() == Some("FAILED") {
            let reason = job
                .failed_reason
                .or(job.error)
                .unwrap_or_else(|| "relayer job failed".into());
            return Err(NetError::RelayerJobFailed(reason));
        }

        if let Some(ref tx_s) = job.tx_hash {
            if !tx_s.trim().is_empty() {
                let tx_hash = tx_s.trim().parse::<B256>().map_err(|_| {
                    NetError::RelayerRejected("invalid txHash in job response".into())
                })?;
                return Ok(tx_hash);
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    Err(NetError::Timeout)
}

fn sanitize_job_id(raw: &str) -> Result<String, NetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(NetError::RelayerRejected("unsafe relayer job id".into()));
    }
    Ok(PathBuf::from(trimmed).to_string_lossy().to_string())
}

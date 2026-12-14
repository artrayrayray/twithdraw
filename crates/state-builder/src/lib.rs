#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_sol_types::SolCall;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::Semaphore;
use twithdraw_core::contracts::{IMulticall3, ITornadoInstance};
use twithdraw_core::events::{
    decode_pool_event, decode_relayer_registered, deposit_topic0, relayer_registered_topic0,
    withdrawal_topic0, DecodedPoolEvent,
};
use twithdraw_core::registry::{
    pools_for_chain, PoolSpec, SupportedChain, MAINNET_RELAYER_REGISTRY,
    MAINNET_RELAYER_REGISTRY_DEPLOY_BLOCK, MULTICALL3_ADDRESS,
};
use twithdraw_core::snapshot::{PoolSnapshot, RelayerRegisteredRecord, RelayerRegistrySnapshot};
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum EnvRpcError {
    #[error("failed to locate workspace .env file")]
    DotenvNotFound,
    #[error("failed to read workspace .env file")]
    DotenvReadError,
    #[error("missing RPC variable {0} in .env")]
    MissingVar(&'static str),
    #[error("HTTP call failed for {env_key}: status {status}")]
    HttpStatus { env_key: &'static str, status: u16 },
    #[error("transport failure for {env_key}")]
    Transport { env_key: &'static str },
    #[error("JSON-RPC error on {env_key}: code {code}, message {message}")]
    RpcError {
        env_key: &'static str,
        code: i64,
        message: String,
    },
    #[error("missing result in JSON-RPC response from {env_key}")]
    MissingResult { env_key: &'static str },
    #[error("invalid hex data returned from {env_key}")]
    InvalidHex { env_key: &'static str },
    #[error("state builder verification error: {0}")]
    Verification(String),
    #[error("state builder I/O error: {0}")]
    Io(String),
}

#[derive(Clone)]
pub struct RedactedRpcUrl {
    env_key: &'static str,
    url: Zeroizing<String>,
}

impl fmt::Debug for RedactedRpcUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<env:{}>", self.env_key)
    }
}

impl fmt::Display for RedactedRpcUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<env:{}>", self.env_key)
    }
}

impl RedactedRpcUrl {
    pub fn env_key(&self) -> &'static str {
        self.env_key
    }

    pub(crate) fn secret_url(&self) -> &str {
        self.url.as_str()
    }
}

pub struct DotenvEndpoints {
    vars: HashMap<String, Zeroizing<String>>,
}

impl DotenvEndpoints {
    pub fn load_default() -> Result<Self, EnvRpcError> {
        let candidates = [
            PathBuf::from("../.env"),
            PathBuf::from("../../.env"),
            PathBuf::from("../../../.env"),
            PathBuf::from(".env"),
        ];
        for candidate in &candidates {
            if candidate.is_file() {
                return Self::load_from_path(candidate);
            }
        }
        Err(EnvRpcError::DotenvNotFound)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, EnvRpcError> {
        let raw = Zeroizing::new(
            std::fs::read_to_string(path).map_err(|_| EnvRpcError::DotenvReadError)?,
        );
        let mut vars = HashMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('\u{0023}') {
                continue;
            }
            if let Some((key, val)) = trimmed.split_once('=') {
                let clean_key = key.trim().to_string();
                let unquoted = val.trim().trim_matches('"').trim_matches('\'');
                if !clean_key.is_empty() && !unquoted.is_empty() {
                    vars.insert(clean_key, Zeroizing::new(unquoted.to_string()));
                }
            }
        }
        Ok(Self { vars })
    }

    pub fn get_chain_rpc(&self, chain: SupportedChain) -> Result<RedactedRpcUrl, EnvRpcError> {
        let env_key = chain.env_rpc_key();
        let value = self
            .vars
            .get(env_key)
            .ok_or(EnvRpcError::MissingVar(env_key))?;
        Ok(RedactedRpcUrl {
            env_key,
            url: value.clone(),
        })
    }

    pub fn spawn_anvil_fork(
        &self,
        chain: SupportedChain,
        port: u16,
        fork_block: Option<u64>,
    ) -> Result<std::process::Child, EnvRpcError> {
        let rpc = self.get_chain_rpc(chain)?;
        let mut cmd = std::process::Command::new("anvil");
        cmd.arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg(port.to_string())
            .arg("--fork-url")
            .arg(rpc.secret_url())
            .arg("--no-rate-limit")
            .arg("--silent")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if let Some(blk) = fork_block {
            cmd.arg("--fork-block-number").arg(blk.to_string());
        }
        cmd.spawn()
            .map_err(|e| EnvRpcError::Io(format!("failed to spawn anvil: {e}")))
    }
}

#[derive(Serialize)]
struct JsonRpcReq<'a, T: Serialize> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: T,
}

#[derive(Deserialize)]
struct JsonRpcResp<R> {
    result: Option<R>,
    error: Option<JsonRpcErrObj>,
}

#[derive(Deserialize)]
struct JsonRpcErrObj {
    code: i64,
    message: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ArchiveRawLog {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
    #[serde(rename = "blockNumber")]
    pub block_number: String,
    #[serde(rename = "logIndex")]
    pub log_index: Option<String>,
}

impl ArchiveRawLog {
    pub fn block_u64(&self, env_key: &'static str) -> Result<u64, EnvRpcError> {
        parse_hex_u64(&self.block_number, env_key)
    }

    pub fn log_idx_u64(&self) -> u64 {
        self.log_index
            .as_deref()
            .and_then(|s| parse_hex_u64(s, "logIndex").ok())
            .unwrap_or(0)
    }
}

#[derive(Clone)]
pub struct ArchiveRpcClient {
    http: Client,
    endpoint: RedactedRpcUrl,
}

impl ArchiveRpcClient {
    pub fn new(endpoint: RedactedRpcUrl) -> Result<Self, EnvRpcError> {
        let env_key = endpoint.env_key();
        let http = Client::builder()
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| EnvRpcError::Transport { env_key })?;
        Ok(Self { http, endpoint })
    }

    pub fn env_key(&self) -> &'static str {
        self.endpoint.env_key()
    }

    pub async fn call_raw<P: Serialize + Clone, R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        params: P,
    ) -> Result<R, EnvRpcError> {
        let env_key = self.endpoint.env_key();
        let mut last_err = EnvRpcError::Transport { env_key };

        for attempt in 0..12u64 {
            if attempt > 0 {
                let shift = attempt.min(6);
                tokio::time::sleep(Duration::from_millis(300 * (1 << shift))).await;
            }
            let payload = JsonRpcReq {
                jsonrpc: "2.0",
                id: 1,
                method,
                params: params.clone(),
            };
            let send_res = self
                .http
                .post(self.endpoint.secret_url())
                .json(&payload)
                .send()
                .await;

            let resp = match send_res {
                Ok(r) => r,
                Err(_) => {
                    last_err = EnvRpcError::Transport { env_key };
                    continue;
                }
            };

            let status = resp.status();
            if status.as_u16() == 429 || status.is_server_error() {
                last_err = EnvRpcError::HttpStatus {
                    env_key,
                    status: status.as_u16(),
                };
                continue;
            }
            if !status.is_success() {
                return Err(EnvRpcError::HttpStatus {
                    env_key,
                    status: status.as_u16(),
                });
            }

            let parsed: JsonRpcResp<R> = match resp.json().await {
                Ok(p) => p,
                Err(_) => {
                    last_err = EnvRpcError::Transport { env_key };
                    continue;
                }
            };

            if let Some(err) = parsed.error {
                let sanitized = sanitize_error_text(&err.message, self.endpoint.secret_url());
                let lower = sanitized.to_ascii_lowercase();
                if lower.contains("rate") || lower.contains("429") || lower.contains("timeout") {
                    last_err = EnvRpcError::RpcError {
                        env_key,
                        code: err.code,
                        message: sanitized,
                    };
                    continue;
                }
                return Err(EnvRpcError::RpcError {
                    env_key,
                    code: err.code,
                    message: sanitized,
                });
            }

            return parsed.result.ok_or(EnvRpcError::MissingResult { env_key });
        }

        Err(last_err)
    }

    pub async fn chain_id(&self) -> Result<u64, EnvRpcError> {
        let hex_str: String = self.call_raw("eth_chainId", serde_json::json!([])).await?;
        parse_hex_u64(&hex_str, self.env_key())
    }

    pub async fn block_number(&self) -> Result<u64, EnvRpcError> {
        let hex_str: String = self
            .call_raw("eth_blockNumber", serde_json::json!([]))
            .await?;
        parse_hex_u64(&hex_str, self.env_key())
    }

    pub async fn eth_call_latest(&self, to: Address, data: Bytes) -> Result<Bytes, EnvRpcError> {
        let env_key = self.endpoint.env_key();
        let call_obj = serde_json::json!({
            "to": format!("{to:#x}"),
            "data": format!("0x{}", hex::encode(data.as_ref())),
        });
        let hex_str: String = self
            .call_raw("eth_call", serde_json::json!([call_obj, "latest"]))
            .await?;
        let stripped = hex_str.strip_prefix("0x").unwrap_or(&hex_str);
        let decoded = hex::decode(stripped).map_err(|_| EnvRpcError::InvalidHex { env_key })?;
        Ok(Bytes::from(decoded))
    }

    pub async fn eth_call_at_block(
        &self,
        to: Address,
        data: Bytes,
        block: u64,
    ) -> Result<Bytes, EnvRpcError> {
        let env_key = self.endpoint.env_key();
        let call_obj = serde_json::json!({
            "to": format!("{to:#x}"),
            "data": format!("0x{}", hex::encode(data.as_ref())),
        });
        let tag = format!("0x{block:x}");
        let hex_str: String = self
            .call_raw("eth_call", serde_json::json!([call_obj, tag]))
            .await?;
        let stripped = hex_str.strip_prefix("0x").unwrap_or(&hex_str);
        let decoded = hex::decode(stripped).map_err(|_| EnvRpcError::InvalidHex { env_key })?;
        Ok(Bytes::from(decoded))
    }

    pub async fn get_logs_range_splitting(
        &self,
        addresses: &[Address],
        topics0: &[B256],
        from_block: u64,
        to_block: u64,
    ) -> Result<Vec<ArchiveRawLog>, EnvRpcError> {
        let mut out = Vec::new();
        let mut stack = vec![(from_block, to_block)];
        let addr_strs: Vec<String> = addresses.iter().map(|a| format!("{a:#x}")).collect();
        let topic_strs: Vec<String> = topics0.iter().map(|t| format!("{t:#x}")).collect();

        while let Some((start, end)) = stack.pop() {
            if start > end {
                continue;
            }
            let mut filter = serde_json::Map::new();
            filter.insert(
                "fromBlock".into(),
                serde_json::Value::String(format!("0x{start:x}")),
            );
            filter.insert(
                "toBlock".into(),
                serde_json::Value::String(format!("0x{end:x}")),
            );
            if !addr_strs.is_empty() {
                filter.insert("address".into(), serde_json::json!(addr_strs));
            }
            if !topic_strs.is_empty() {
                filter.insert("topics".into(), serde_json::json!([topic_strs]));
            }

            match self
                .call_raw::<_, Vec<ArchiveRawLog>>(
                    "eth_getLogs",
                    serde_json::json!([serde_json::Value::Object(filter)]),
                )
                .await
            {
                Ok(mut batch) => out.append(&mut batch),
                Err(err) if start < end && is_splittable_log_error(&err) => {
                    let mid = start + (end - start) / 2;
                    stack.push((mid + 1, end));
                    stack.push((start, mid));
                }
                Err(err) => return Err(err),
            }
        }

        Ok(out)
    }

    pub async fn probe_working_chunk_size(
        &self,
        sample_addr: Address,
        sample_topic: B256,
        head: u64,
    ) -> u64 {
        for candidate in [100_000u64, 49_000, 9_900, 4_900, 1_900, 950] {
            let from = head.saturating_sub(candidate);
            let filter = serde_json::json!([{
                "fromBlock": format!("0x{from:x}"),
                "toBlock": format!("0x{head:x}"),
                "address": [format!("{sample_addr:#x}")],
                "topics": [[format!("{sample_topic:#x}")]],
            }]);
            if self
                .call_raw::<_, Vec<ArchiveRawLog>>("eth_getLogs", filter)
                .await
                .is_ok()
            {
                return candidate;
            }
        }
        500
    }

    pub async fn native_pools_fingerprint_at_block(
        &self,
        pools: &[&'static PoolSpec],
        block: u64,
    ) -> Option<Vec<(u32, U256)>> {
        let mut out = vec![(0u32, U256::ZERO); pools.len()];
        let active: Vec<(usize, &'static PoolSpec)> = pools
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, p)| block >= p.deployed_block)
            .collect();
        if active.is_empty() {
            return Some(out);
        }

        let next_call_bytes: Bytes = ITornadoInstance::nextIndexCall {}.abi_encode().into();
        let mut mc_calls = Vec::with_capacity(active.len() * 2);
        for &(_, p) in &active {
            mc_calls.push(IMulticall3::Call3 {
                target: p.address,
                allowFailure: false,
                callData: next_call_bytes.clone(),
            });
            mc_calls.push(IMulticall3::Call3 {
                target: MULTICALL3_ADDRESS,
                allowFailure: false,
                callData: IMulticall3::getEthBalanceCall { addr: p.address }
                    .abi_encode()
                    .into(),
            });
        }

        let mc_data: Bytes = IMulticall3::aggregate3Call { calls: mc_calls }
            .abi_encode()
            .into();
        if let Ok(raw) = self
            .eth_call_at_block(MULTICALL3_ADDRESS, mc_data, block)
            .await
        {
            if !raw.is_empty() {
                if let Ok(results) = IMulticall3::aggregate3Call::abi_decode_returns(&raw) {
                    if results.len() == active.len() * 2 && results.iter().all(|r| r.success) {
                        let mut ok_all = true;
                        for (k, &(pool_idx, _)) in active.iter().enumerate() {
                            let ni = ITornadoInstance::nextIndexCall::abi_decode_returns(
                                &results[k * 2].returnData,
                            );
                            let bal = IMulticall3::getEthBalanceCall::abi_decode_returns(
                                &results[k * 2 + 1].returnData,
                            );
                            match (ni, bal) {
                                (Ok(n), Ok(b)) => out[pool_idx] = (n, b),
                                _ => {
                                    ok_all = false;
                                    break;
                                }
                            }
                        }
                        if ok_all {
                            return Some(out);
                        }
                    }
                }
            }
        }

        let tag = format!("0x{block:x}");
        for &(pool_idx, p) in &active {
            let ni_raw = self
                .eth_call_at_block(p.address, next_call_bytes.clone(), block)
                .await
                .ok()?;
            let ni = ITornadoInstance::nextIndexCall::abi_decode_returns(&ni_raw).ok()?;
            let bal_hex: String = self
                .call_raw(
                    "eth_getBalance",
                    serde_json::json!([format!("{:#x}", p.address), tag]),
                )
                .await
                .ok()?;
            let bal = U256::from_str_radix(bal_hex.trim_start_matches("0x"), 16).ok()?;
            out[pool_idx] = (ni, bal);
        }
        Some(out)
    }
}

fn is_splittable_log_error(err: &EnvRpcError) -> bool {
    match err {
        EnvRpcError::HttpStatus { status, .. } => {
            *status == 413 || *status == 400 || *status == 504
        }
        EnvRpcError::RpcError { .. } => true,
        EnvRpcError::Transport { .. } => true,
        _ => false,
    }
}

fn parse_hex_u64(raw: &str, env_key: &'static str) -> Result<u64, EnvRpcError> {
    let stripped = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u64::from_str_radix(stripped, 16).map_err(|_| EnvRpcError::InvalidHex { env_key })
}

fn sanitize_error_text(msg: &str, secret_url: &str) -> String {
    if secret_url.is_empty() {
        return msg.to_string();
    }
    msg.replace(secret_url, "<redacted-rpc>")
}

fn dense_windows(min_deploy: u64, target_block: u64, chunk_span: u64) -> Vec<(u64, u64)> {
    let mut windows = Vec::new();
    let mut cur = min_deploy;
    while cur <= target_block {
        let end = cur.saturating_add(chunk_span - 1).min(target_block);
        windows.push((cur, end));
        cur = end + 1;
    }
    windows
}

async fn discover_sparse_native_windows(
    client: &ArchiveRpcClient,
    pools: &[&'static PoolSpec],
    min_deploy: u64,
    target_block: u64,
    chunk_span: u64,
    concurrency: usize,
) -> Option<Vec<(u64, u64)>> {
    let start_fp = client
        .native_pools_fingerprint_at_block(pools, min_deploy.saturating_sub(1))
        .await?;
    let end_fp = client
        .native_pools_fingerprint_at_block(pools, target_block)
        .await?;

    if start_fp == end_fp {
        return Some(Vec::new());
    }

    let pools_vec: Arc<Vec<&'static PoolSpec>> = Arc::new(pools.to_vec());
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut active_intervals = vec![(min_deploy, target_block, start_fp, end_fp)];
    let mut final_leaves = Vec::new();

    while !active_intervals.is_empty() {
        let mut to_split = Vec::new();
        for (s, e, fp_s, fp_e) in active_intervals {
            if fp_s == fp_e {
                continue;
            }
            if e.saturating_sub(s) < chunk_span {
                final_leaves.push((s, e));
            } else {
                to_split.push((s, e, fp_s, fp_e));
            }
        }
        if to_split.is_empty() {
            break;
        }

        let mut handles = Vec::with_capacity(to_split.len());
        for (s, e, fp_s, fp_e) in to_split {
            let mid = s + (e - s) / 2;
            let cli = client.clone();
            let p_ref = Arc::clone(&pools_vec);
            let sem_ref = Arc::clone(&sem);
            handles.push(tokio::spawn(async move {
                let _permit = sem_ref.acquire_owned().await.unwrap();
                let fp_mid = cli.native_pools_fingerprint_at_block(&p_ref, mid).await?;
                Some((s, mid, e, fp_s, fp_mid, fp_e))
            }));
        }

        let mut next_level = Vec::new();
        for h in handles {
            let (s, mid, e, fp_s, fp_mid, fp_e) = h.await.ok()??;
            if fp_s != fp_mid {
                next_level.push((s, mid, fp_s, fp_mid.clone()));
            }
            if fp_mid != fp_e {
                next_level.push((mid + 1, e, fp_mid, fp_e));
            }
        }
        active_intervals = next_level;
    }

    final_leaves.sort_by_key(|(s, _)| *s);
    Some(final_leaves)
}

pub async fn build_chain_snapshots(
    client: &ArchiveRpcClient,
    chain: SupportedChain,
    state_root: &Path,
    eth_only: bool,
    concurrency: usize,
) -> Result<usize, EnvRpcError> {
    let head = client.block_number().await?;
    let target_block = head.saturating_sub(chain.spec().confirmation_depth);

    let all_pools = pools_for_chain(chain.chain_id()).expect("supported chain pools");
    let selected_pools: Vec<&'static PoolSpec> = if eth_only {
        all_pools.into_iter().filter(|p| p.is_native()).collect()
    } else {
        all_pools
    };

    if selected_pools.is_empty() {
        return Ok(0);
    }

    let min_deploy = selected_pools
        .iter()
        .map(|p| p.deployed_block)
        .min()
        .unwrap_or(0);

    let mut target_addrs: Vec<Address> = selected_pools.iter().map(|p| p.address).collect();
    let mut topics = vec![deposit_topic0(), withdrawal_topic0()];

    let include_relayer_registry = chain == SupportedChain::Mainnet;
    if include_relayer_registry {
        target_addrs.push(MAINNET_RELAYER_REGISTRY);
        topics.push(relayer_registered_topic0());
    }

    let chunk_span = client
        .probe_working_chunk_size(selected_pools[0].address, deposit_topic0(), target_block)
        .await;
    println!(
        "[state-builder] {} (chain_id={}): scanning [{}..={}] with chunk_span={} across {} contract(s)",
        chain.slug(),
        chain.chain_id(),
        min_deploy,
        target_block,
        chunk_span,
        target_addrs.len()
    );

    let windows = if !include_relayer_registry && selected_pools.iter().all(|p| p.is_native()) {
        match discover_sparse_native_windows(
            client,
            &selected_pools,
            min_deploy,
            target_block,
            chunk_span,
            concurrency.clamp(1, 5),
        )
        .await
        {
            Some(sparse) => {
                println!(
                    "[state-builder] {}: sparse archive pruning reduced {} total chunks down to {} active chunk(s)",
                    chain.slug(),
                    (target_block - min_deploy) / chunk_span + 1,
                    sparse.len()
                );
                sparse
            }
            None => dense_windows(min_deploy, target_block, chunk_span),
        }
    } else {
        dense_windows(min_deploy, target_block, chunk_span)
    };

    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let addrs_arc = Arc::new(target_addrs);
    let topics_arc = Arc::new(topics);
    let mut handles = Vec::with_capacity(windows.len());

    for (start_b, end_b) in windows {
        let permit_sem = Arc::clone(&sem);
        let cli = client.clone();
        let a_ref = Arc::clone(&addrs_arc);
        let t_ref = Arc::clone(&topics_arc);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.unwrap();
            cli.get_logs_range_splitting(&a_ref, &t_ref, start_b, end_b)
                .await
        }));
    }

    let mut all_logs = Vec::new();
    for handle in handles {
        let mut chunk_logs = handle
            .await
            .map_err(|e| EnvRpcError::Verification(format!("task join error: {e}")))??;
        all_logs.append(&mut chunk_logs);
    }

    let env_key = client.env_key();
    all_logs.sort_by_key(|l| (l.block_u64(env_key).unwrap_or(0), l.log_idx_u64()));

    let mut pool_deposits: HashMap<Address, Vec<(u32, B256, u64)>> = HashMap::new();
    let mut pool_withdrawals: HashMap<Address, HashMap<B256, u64>> = HashMap::new();
    let mut relayer_records: Vec<RelayerRegisteredRecord> = Vec::new();

    for log in &all_logs {
        let blk = log.block_u64(env_key)?;
        if include_relayer_registry
            && log.address == MAINNET_RELAYER_REGISTRY
            && blk >= MAINNET_RELAYER_REGISTRY_DEPLOY_BLOCK
        {
            if let Ok((ens_hash, ens_name, relayer_address, staked_amount_hex)) =
                decode_relayer_registered(&log.topics, &log.data)
            {
                relayer_records.push(RelayerRegisteredRecord {
                    ens_hash,
                    ens_name,
                    relayer_address,
                    staked_amount_hex,
                    block_number: blk,
                });
            }
            continue;
        }

        if let Ok(decoded) = decode_pool_event(&log.topics, &log.data) {
            match decoded {
                DecodedPoolEvent::Deposit {
                    commitment,
                    leaf_index,
                    ..
                } => {
                    pool_deposits
                        .entry(log.address)
                        .or_default()
                        .push((leaf_index, commitment, blk));
                }
                DecodedPoolEvent::Withdrawal { nullifier_hash, .. } => {
                    pool_withdrawals
                        .entry(log.address)
                        .or_default()
                        .entry(nullifier_hash)
                        .or_insert(blk);
                }
            }
        }
    }

    let chain_dir = state_root.join(chain.chain_id().to_string());
    std::fs::create_dir_all(&chain_dir).map_err(|e| EnvRpcError::Io(e.to_string()))?;

    let mut written_pools = 0usize;
    for pool in &selected_pools {
        let mut deps = pool_deposits.remove(&pool.address).unwrap_or_default();
        deps.sort_by_key(|(idx, _, _)| *idx);
        deps.dedup_by_key(|(idx, _, _)| *idx);

        for (expected, (actual, _, _)) in deps.iter().enumerate() {
            if *actual != expected as u32 {
                return Err(EnvRpcError::Verification(format!(
                    "{} {} leaf gap at {}: got {}",
                    chain.slug(),
                    pool.pool_slug(),
                    expected,
                    actual
                )));
            }
        }

        let finalized_commitments: Vec<B256> = deps.iter().map(|(_, c, _)| *c).collect();
        let finalized_deposit_blocks: Vec<u64> = deps.iter().map(|(_, _, b)| *b).collect();
        let mut finalized_spent: Vec<(B256, u64)> = pool_withdrawals
            .remove(&pool.address)
            .unwrap_or_default()
            .into_iter()
            .collect();
        finalized_spent.sort_by_key(|(nh, blk)| (*blk, *nh));

        let snap = PoolSnapshot {
            chain_id: pool.chain_id,
            pool_address: pool.address,
            finalized_block: target_block,
            synced_block: target_block,
            synced_block_hash: None,
            finalized_commitments,
            finalized_deposit_blocks,
            finalized_spent,
            tail_blocks: Vec::new(),
        };

        let tree = snap
            .build_merkle_tree()
            .map_err(|e| EnvRpcError::Verification(e.to_string()))?;
        let computed_root = tree.root_b256();

        if snap.total_leaves() > 0 {
            let known_raw = client
                .eth_call_latest(
                    pool.address,
                    ITornadoInstance::isKnownRootCall {
                        root: computed_root,
                    }
                    .abi_encode()
                    .into(),
                )
                .await?;
            let is_known = ITornadoInstance::isKnownRootCall::abi_decode_returns(&known_raw)
                .map_err(|e| EnvRpcError::Verification(e.to_string()))?;
            if !is_known {
                let hist_raw = client
                    .eth_call_at_block(
                        pool.address,
                        ITornadoInstance::getLastRootCall {}.abi_encode().into(),
                        target_block,
                    )
                    .await?;
                let hist_root = ITornadoInstance::getLastRootCall::abi_decode_returns(&hist_raw)
                    .map_err(|e| EnvRpcError::Verification(e.to_string()))?;
                if hist_root != computed_root {
                    return Err(EnvRpcError::Verification(format!(
                        "{} {} root mismatch: computed {computed_root:#x}, contract {hist_root:#x}",
                        chain.slug(),
                        pool.pool_slug()
                    )));
                }
            }
        }

        let compressed = snap
            .to_compressed_bytes()
            .map_err(|e| EnvRpcError::Verification(e.to_string()))?;
        let out_file = chain_dir.join(format!("{}.state.gz", pool.pool_slug()));
        std::fs::write(&out_file, &compressed).map_err(|e| EnvRpcError::Io(e.to_string()))?;
        println!(
            "[state-builder] saved {} {} -> leaves={} spent={} bytes={} root={:#x}",
            chain.slug(),
            pool.pool_slug(),
            snap.total_leaves(),
            snap.finalized_spent.len(),
            compressed.len(),
            computed_root
        );
        written_pools += 1;
    }

    if include_relayer_registry {
        let reg_snap = RelayerRegistrySnapshot {
            chain_id: 1,
            synced_block: target_block,
            records: relayer_records,
        };
        let reg_bytes = reg_snap
            .to_compressed_bytes()
            .map_err(|e| EnvRpcError::Verification(e.to_string()))?;
        std::fs::write(chain_dir.join("relayer_registry.state.gz"), &reg_bytes)
            .map_err(|e| EnvRpcError::Io(e.to_string()))?;
        println!(
            "[state-builder] saved mainnet relayer_registry -> records={} bytes={}",
            reg_snap.records.len(),
            reg_bytes.len()
        );
    }

    Ok(written_pools)
}

pub async fn build_mainnet_relayer_registry_snapshot(
    client: &ArchiveRpcClient,
    state_root: &Path,
    concurrency: usize,
) -> Result<usize, EnvRpcError> {
    let head = client.block_number().await?;
    let target_block = head.saturating_sub(SupportedChain::Mainnet.spec().confirmation_depth);
    let min_deploy = MAINNET_RELAYER_REGISTRY_DEPLOY_BLOCK;
    let topic = relayer_registered_topic0();
    let chunk_span = client
        .probe_working_chunk_size(MAINNET_RELAYER_REGISTRY, topic, target_block)
        .await;

    let mut windows = Vec::new();
    let mut cur = min_deploy;
    while cur <= target_block {
        let end = cur.saturating_add(chunk_span - 1).min(target_block);
        windows.push((cur, end));
        cur = end + 1;
    }

    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut handles = Vec::with_capacity(windows.len());
    for (s, e) in windows {
        let permit_sem = Arc::clone(&sem);
        let cli = client.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.unwrap();
            cli.get_logs_range_splitting(&[MAINNET_RELAYER_REGISTRY], &[topic], s, e)
                .await
        }));
    }

    let mut all_logs = Vec::new();
    for h in handles {
        let mut batch = h
            .await
            .map_err(|e| EnvRpcError::Verification(format!("join error: {e}")))??;
        all_logs.append(&mut batch);
    }

    let env_key = client.env_key();
    all_logs.sort_by_key(|l| (l.block_u64(env_key).unwrap_or(0), l.log_idx_u64()));

    let mut records = Vec::new();
    for log in &all_logs {
        let blk = log.block_u64(env_key)?;
        let (ens_hash, ens_name, relayer_address, staked_amount_hex) =
            decode_relayer_registered(&log.topics, &log.data)
                .map_err(|e| EnvRpcError::Verification(e.to_string()))?;
        records.push(RelayerRegisteredRecord {
            ens_hash,
            ens_name,
            relayer_address,
            staked_amount_hex,
            block_number: blk,
        });
    }

    let chain_dir = state_root.join("1");
    std::fs::create_dir_all(&chain_dir).map_err(|e| EnvRpcError::Io(e.to_string()))?;
    let snap = RelayerRegistrySnapshot {
        chain_id: 1,
        synced_block: target_block,
        records,
    };
    let bytes = snap
        .to_compressed_bytes()
        .map_err(|e| EnvRpcError::Verification(e.to_string()))?;
    std::fs::write(chain_dir.join("relayer_registry.state.gz"), &bytes)
        .map_err(|e| EnvRpcError::Io(e.to_string()))?;
    println!(
        "[state-builder] saved mainnet relayer_registry -> records={} bytes={}",
        snap.records.len(),
        bytes.len()
    );
    Ok(snap.records.len())
}

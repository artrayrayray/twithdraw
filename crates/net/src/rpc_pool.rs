use crate::chainlist::RpcEndpointEntry;
use crate::tor_http::TorHttpClient;
use crate::{redact_rpc_url, BroadcastPermit, NetError, StreamIsolationKey};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_sol_types::SolCall;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};
use twithdraw_core::contracts::ITornadoInstance;
use twithdraw_core::registry::{pools_for_chain, SupportedChain};
use url::Url;

const MAX_RPC_JSON_BYTES: usize = 16 * 1024 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const CALL_TIMEOUT: Duration = Duration::from_secs(25);
const MIN_LOG_CHUNK: u64 = 25;
const MAX_HEAD_LAG_BLOCKS: u64 = 200;

#[derive(Debug, Clone)]
pub struct RpcProbeReport {
    pub url_redacted: String,
    pub operator: String,
    pub tracking: &'static str,
    pub source: String,
    pub healthy: bool,
    pub chain_id: Option<u64>,
    pub head_block: Option<u64>,
    pub latency_ms: u128,
    pub drop_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawRpcLog {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
    #[serde(rename = "blockNumber")]
    pub block_number: String,
    #[serde(rename = "blockHash")]
    pub block_hash: Option<B256>,
    #[serde(rename = "transactionHash")]
    pub transaction_hash: Option<B256>,
    #[serde(rename = "logIndex")]
    pub log_index: Option<String>,
}

impl RawRpcLog {
    pub fn block_number_u64(&self) -> Result<u64, NetError> {
        parse_hex_u64(&self.block_number)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlockHeaderLite {
    pub number: String,
    pub hash: B256,
    #[serde(rename = "baseFeePerGas")]
    pub base_fee_per_gas: Option<String>,
    pub timestamp: String,
}

impl BlockHeaderLite {
    pub fn number_u64(&self) -> Result<u64, NetError> {
        parse_hex_u64(&self.number)
    }

    pub fn base_fee_u128(&self) -> Option<u128> {
        self.base_fee_per_gas
            .as_deref()
            .and_then(|h| parse_hex_u128(h).ok())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TxReceiptLite {
    #[serde(rename = "transactionHash")]
    pub transaction_hash: B256,
    #[serde(rename = "blockNumber")]
    pub block_number: String,
    pub status: Option<String>,
    pub logs: Vec<RawRpcLog>,
}

impl TxReceiptLite {
    pub fn block_number_u64(&self) -> Result<u64, NetError> {
        parse_hex_u64(&self.block_number)
    }

    pub fn succeeded(&self) -> bool {
        match self.status.as_deref() {
            Some(s) => parse_hex_u64(s).unwrap_or(0) == 1,
            None => true,
        }
    }
}

#[derive(Serialize)]
struct JsonRpcReq<'a, P: Serialize> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: P,
}

#[derive(Deserialize)]
struct JsonRpcResp {
    #[serde(default)]
    result: serde_json::Value,
    error: Option<JsonRpcErrorPayload>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcErrorPayload {
    pub code: i64,
    pub message: String,
}

#[derive(Clone)]
pub struct TorRpcPool {
    tor: TorHttpClient,
    chain: SupportedChain,
    endpoints: Arc<Vec<RpcEndpointEntry>>,
    active_idx: Arc<AtomicUsize>,
    dropped_urls: Arc<Mutex<HashSet<String>>>,
}

impl TorRpcPool {
    pub fn new(
        tor: TorHttpClient,
        chain: SupportedChain,
        endpoints: Vec<RpcEndpointEntry>,
    ) -> Result<Self, NetError> {
        if endpoints.is_empty() {
            return Err(NetError::NoHealthyRpc(chain.slug().to_string()));
        }
        info!(
            "[rpc] initialized pool for {} (chain_id={}) with {} candidate endpoint(s)",
            chain.slug(),
            chain.chain_id(),
            endpoints.len()
        );
        Ok(Self {
            tor,
            chain,
            endpoints: Arc::new(endpoints),
            active_idx: Arc::new(AtomicUsize::new(0)),
            dropped_urls: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    pub fn chain(&self) -> SupportedChain {
        self.chain
    }

    pub fn tor_client(&self) -> &TorHttpClient {
        &self.tor
    }

    pub fn endpoints(&self) -> &[RpcEndpointEntry] {
        &self.endpoints
    }

    pub async fn probe_all(&self) -> Vec<RpcProbeReport> {
        let canary_pool = pools_for_chain(self.chain.chain_id())
            .ok()
            .and_then(|v| v.into_iter().next());
        let total = self.endpoints.len();
        info!(
            "[rpc:probe] starting health & censorship probe across {} endpoint(s) for {} (chain_id={})...",
            total,
            self.chain.slug(),
            self.chain.chain_id()
        );

        let sem = Arc::new(tokio::sync::Semaphore::new(4));
        let mut handles = Vec::with_capacity(total);
        for (slot, ep) in self.endpoints.iter().cloned().enumerate() {
            let sem_ref = Arc::clone(&sem);
            let pool_clone = self.clone();
            let canary = canary_pool.map(|p| (p.address, p.denomination_u256()));
            handles.push(tokio::spawn(async move {
                let _permit = sem_ref.acquire_owned().await.expect("probe semaphore");
                let redacted = redact_rpc_url(&ep.url);
                let iso = StreamIsolationKey::RpcProbe {
                    chain_id: pool_clone.chain.chain_id(),
                    slot,
                };
                info!(
                    "[rpc:probe] [{}/{}] connecting -> {} (operator={}, tracking={}, source={})",
                    slot + 1,
                    total,
                    redacted,
                    ep.operator,
                    ep.tracking.as_str(),
                    ep.source
                );
                let start = Instant::now();
                let report = pool_clone
                    .probe_single_endpoint(&ep, &iso, canary, start, slot + 1, total)
                    .await;
                (ep.url, report)
            }));
        }

        let mut reports = Vec::with_capacity(total);
        let mut best_head = 0u64;
        for handle in handles {
            if let Ok((raw_url, report)) = handle.await {
                if let Some(h) = report.head_block {
                    if report.healthy && h > best_head {
                        best_head = h;
                    }
                }
                reports.push((raw_url, report));
            }
        }

        let mut dropped = self.dropped_urls.lock().expect("dropped mutex");
        let mut first_healthy_idx = None;
        let mut finalized_reports = Vec::with_capacity(reports.len());

        for (idx, (raw_url, mut rep)) in reports.into_iter().enumerate() {
            if rep.healthy {
                if let Some(head) = rep.head_block {
                    if best_head > head.saturating_add(MAX_HEAD_LAG_BLOCKS) {
                        rep.healthy = false;
                        let reason = format!(
                            "head {head} lags best head {best_head} by more than {MAX_HEAD_LAG_BLOCKS} blocks"
                        );
                        warn!("[rpc:probe] dropping {} ({})", rep.url_redacted, reason);
                        rep.drop_reason = Some(reason);
                    }
                }
            }

            if rep.healthy {
                if first_healthy_idx.is_none() {
                    first_healthy_idx = Some(idx);
                }
            } else {
                dropped.insert(raw_url);
            }
            finalized_reports.push(rep);
        }

        if let Some(idx) = first_healthy_idx {
            self.active_idx.store(idx, Ordering::Relaxed);
            info!(
                "[rpc:probe] selected primary healthy RPC {} (head={})",
                finalized_reports[idx].url_redacted,
                finalized_reports[idx].head_block.unwrap_or(0)
            );
        } else {
            warn!(
                "[rpc:probe] 0/{} endpoints passed health & Tornado access checks on {}",
                total,
                self.chain.slug()
            );
        }
        finalized_reports
    }

    async fn probe_single_endpoint(
        &self,
        ep: &RpcEndpointEntry,
        iso: &StreamIsolationKey,
        canary: Option<(Address, U256)>,
        start: Instant,
        idx_1: usize,
        total: usize,
    ) -> RpcProbeReport {
        let redacted = redact_rpc_url(&ep.url);
        let Ok(url) = Url::parse(&ep.url) else {
            return RpcProbeReport {
                url_redacted: redacted,
                operator: ep.operator.clone(),
                tracking: ep.tracking.as_str(),
                source: ep.source.clone(),
                healthy: false,
                chain_id: None,
                head_block: None,
                latency_ms: start.elapsed().as_millis(),
                drop_reason: Some("invalid URL".to_string()),
            };
        };

        let cid_res: Result<String, NetError> = self
            .send_rpc_single(
                &url,
                &redacted,
                iso,
                "eth_chainId",
                serde_json::json!([]),
                PROBE_TIMEOUT,
            )
            .await;
        let cid = match cid_res.and_then(|h| parse_hex_u64(&h)) {
            Ok(id) if id == self.chain.chain_id() => id,
            Ok(wrong) => {
                let reason = format!(
                    "wrong chain_id: expected {}, got {}",
                    self.chain.chain_id(),
                    wrong
                );
                warn!("[rpc] dropping {} ({})", redacted, reason);
                return RpcProbeReport {
                    url_redacted: redacted,
                    operator: ep.operator.clone(),
                    tracking: ep.tracking.as_str(),
                    source: ep.source.clone(),
                    healthy: false,
                    chain_id: Some(wrong),
                    head_block: None,
                    latency_ms: start.elapsed().as_millis(),
                    drop_reason: Some(reason),
                };
            }
            Err(err) => {
                let reason = err.to_string();
                warn!("[rpc] dropping {} ({})", redacted, reason);
                return RpcProbeReport {
                    url_redacted: redacted,
                    operator: ep.operator.clone(),
                    tracking: ep.tracking.as_str(),
                    source: ep.source.clone(),
                    healthy: false,
                    chain_id: None,
                    head_block: None,
                    latency_ms: start.elapsed().as_millis(),
                    drop_reason: Some(reason),
                };
            }
        };

        let head_res: Result<String, NetError> = self
            .send_rpc_single(
                &url,
                &redacted,
                iso,
                "eth_blockNumber",
                serde_json::json!([]),
                PROBE_TIMEOUT,
            )
            .await;
        let head = match head_res.and_then(|h| parse_hex_u64(&h)) {
            Ok(h) if h > 0 => h,
            Ok(_) => {
                let reason = "reported head block 0".to_string();
                warn!("[rpc] dropping {} ({})", redacted, reason);
                return RpcProbeReport {
                    url_redacted: redacted,
                    operator: ep.operator.clone(),
                    tracking: ep.tracking.as_str(),
                    source: ep.source.clone(),
                    healthy: false,
                    chain_id: Some(cid),
                    head_block: Some(0),
                    latency_ms: start.elapsed().as_millis(),
                    drop_reason: Some(reason),
                };
            }
            Err(err) => {
                let reason = err.to_string();
                warn!("[rpc] dropping {} ({})", redacted, reason);
                return RpcProbeReport {
                    url_redacted: redacted,
                    operator: ep.operator.clone(),
                    tracking: ep.tracking.as_str(),
                    source: ep.source.clone(),
                    healthy: false,
                    chain_id: Some(cid),
                    head_block: None,
                    latency_ms: start.elapsed().as_millis(),
                    drop_reason: Some(reason),
                };
            }
        };

        if let Some((pool_addr, expected_denom)) = canary {
            let calldata = ITornadoInstance::denominationCall {}.abi_encode();
            let call_obj = serde_json::json!({
                "to": format!("{pool_addr:#x}"),
                "data": format!("0x{}", hex::encode(&calldata)),
            });
            let tornado_res: Result<String, NetError> = self
                .send_rpc_single(
                    &url,
                    &redacted,
                    iso,
                    "eth_call",
                    serde_json::json!([call_obj, "latest"]),
                    PROBE_TIMEOUT,
                )
                .await;

            match tornado_res {
                Ok(raw_hex) => {
                    let ok_denom = parse_hex_bytes(&raw_hex)
                        .ok()
                        .and_then(|b| {
                            ITornadoInstance::denominationCall::abi_decode_returns(&b).ok()
                        })
                        .map(|d| d == expected_denom)
                        .unwrap_or(false);
                    if !ok_denom {
                        let reason =
                            "Tornado pool denomination call returned invalid data".to_string();
                        warn!("[rpc] dropping {} ({})", redacted, reason);
                        return RpcProbeReport {
                            url_redacted: redacted,
                            operator: ep.operator.clone(),
                            tracking: ep.tracking.as_str(),
                            source: ep.source.clone(),
                            healthy: false,
                            chain_id: Some(cid),
                            head_block: Some(head),
                            latency_ms: start.elapsed().as_millis(),
                            drop_reason: Some(reason),
                        };
                    }
                }
                Err(err) => {
                    let reason = format!("Tornado contract call rejected: {err}");
                    warn!("[rpc] dropping {} ({})", redacted, reason);
                    return RpcProbeReport {
                        url_redacted: redacted,
                        operator: ep.operator.clone(),
                        tracking: ep.tracking.as_str(),
                        source: ep.source.clone(),
                        healthy: false,
                        chain_id: Some(cid),
                        head_block: Some(head),
                        latency_ms: start.elapsed().as_millis(),
                        drop_reason: Some(reason),
                    };
                }
            }
        }

        info!(
            "[rpc:probe] [{}/{}] HEALTHY {} (operator={}, head={}, total_latency={}ms)",
            idx_1,
            total,
            redacted,
            ep.operator,
            head,
            start.elapsed().as_millis()
        );
        RpcProbeReport {
            url_redacted: redacted,
            operator: ep.operator.clone(),
            tracking: ep.tracking.as_str(),
            source: ep.source.clone(),
            healthy: true,
            chain_id: Some(cid),
            head_block: Some(head),
            latency_ms: start.elapsed().as_millis(),
            drop_reason: None,
        }
    }

    async fn send_rpc_single<P: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        url: &Url,
        redacted_label: &str,
        iso: &StreamIsolationKey,
        method: &str,
        params: P,
        timeout: Duration,
    ) -> Result<R, NetError> {
        let req = JsonRpcReq {
            jsonrpc: "2.0",
            id: 1,
            method,
            params,
        };
        let body = serde_json::to_vec(&req).map_err(|e| NetError::HttpExchange(e.to_string()))?;
        let (status, resp_bytes) = self
            .tor
            .post_json_bytes(iso, url, &body, timeout, MAX_RPC_JSON_BYTES)
            .await?;

        if !(200..300).contains(&status) {
            return Err(NetError::HttpStatus {
                endpoint: redacted_label.to_string(),
                status,
            });
        }

        let parsed: JsonRpcResp = serde_json::from_slice(&resp_bytes)
            .map_err(|e| NetError::JsonRpcDecode(format!("{redacted_label}: {e}")))?;

        if let Some(err) = parsed.error {
            return Err(NetError::JsonRpcError {
                endpoint: redacted_label.to_string(),
                code: err.code,
                message: err.message,
            });
        }

        serde_json::from_value(parsed.result)
            .map_err(|e| NetError::JsonRpcDecode(format!("{redacted_label}: {e}")))
    }

    pub async fn call_with_failover<P: Serialize + Clone, R: for<'de> Deserialize<'de>>(
        &self,
        iso: &StreamIsolationKey,
        method: &str,
        params: P,
    ) -> Result<R, NetError> {
        let total = self.endpoints.len();
        let start_idx = self.active_idx.load(Ordering::Relaxed) % total;
        let mut last_err = None;

        for offset in 0..total {
            let idx = (start_idx + offset) % total;
            let ep = &self.endpoints[idx];
            if self
                .dropped_urls
                .lock()
                .expect("dropped mutex")
                .contains(&ep.url)
            {
                continue;
            }
            let Ok(url) = Url::parse(&ep.url) else {
                continue;
            };
            let redacted = redact_rpc_url(&ep.url);
            let started = Instant::now();
            info!(
                "[rpc] calling {} on {} (operator={})",
                method, redacted, ep.operator
            );

            match self
                .send_rpc_single(&url, &redacted, iso, method, params.clone(), CALL_TIMEOUT)
                .await
            {
                Ok(val) => {
                    if idx != start_idx {
                        info!(
                            "[rpc] switched active endpoint to {} (operator={})",
                            redacted, ep.operator
                        );
                    }
                    self.active_idx.store(idx, Ordering::Relaxed);
                    info!(
                        "[rpc] {} via {} (operator={}) succeeded in {}ms",
                        method,
                        redacted,
                        ep.operator,
                        started.elapsed().as_millis()
                    );
                    return Ok(val);
                }
                Err(err) => {
                    if matches!(err, NetError::OfflineMode) {
                        return Err(err);
                    }
                    warn!(
                        "[rpc] {} failed on {} (operator={}, elapsed={}ms): {} -> rotating endpoint",
                        method,
                        redacted,
                        ep.operator,
                        started.elapsed().as_millis(),
                        err
                    );
                    if is_permanent_endpoint_fault(&err) {
                        self.dropped_urls
                            .lock()
                            .expect("dropped mutex")
                            .insert(ep.url.clone());
                    }
                    self.active_idx.store((idx + 1) % total, Ordering::Relaxed);
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| NetError::NoHealthyRpc(self.chain.slug().to_string())))
    }

    pub async fn block_number(&self, iso: &StreamIsolationKey) -> Result<u64, NetError> {
        let raw: String = self
            .call_with_failover(iso, "eth_blockNumber", serde_json::json!([]))
            .await?;
        parse_hex_u64(&raw)
    }

    pub async fn get_block_header_lite(
        &self,
        iso: &StreamIsolationKey,
        block_number: u64,
    ) -> Result<Option<BlockHeaderLite>, NetError> {
        let tag = format!("0x{block_number:x}");
        self.call_with_failover(iso, "eth_getBlockByNumber", serde_json::json!([tag, false]))
            .await
    }

    pub async fn eth_call_latest(
        &self,
        iso: &StreamIsolationKey,
        to: Address,
        data: Bytes,
    ) -> Result<Bytes, NetError> {
        let call_obj = serde_json::json!({
            "to": format!("{to:#x}"),
            "data": format!("0x{}", hex::encode(data.as_ref())),
        });
        let raw: String = self
            .call_with_failover(iso, "eth_call", serde_json::json!([call_obj, "latest"]))
            .await?;
        parse_hex_bytes(&raw)
    }

    pub async fn estimate_gas_latest(
        &self,
        iso: &StreamIsolationKey,
        from: Option<Address>,
        to: Address,
        value: U256,
        data: Bytes,
    ) -> Result<u64, NetError> {
        let mut obj = serde_json::Map::new();
        if let Some(sender) = from {
            obj.insert(
                "from".into(),
                serde_json::Value::String(format!("{sender:#x}")),
            );
        }
        obj.insert("to".into(), serde_json::Value::String(format!("{to:#x}")));
        if !value.is_zero() {
            obj.insert(
                "value".into(),
                serde_json::Value::String(format!("{value:#x}")),
            );
        }
        obj.insert(
            "data".into(),
            serde_json::Value::String(format!("0x{}", hex::encode(data.as_ref()))),
        );
        let raw: String = self
            .call_with_failover(
                iso,
                "eth_estimateGas",
                serde_json::json!([serde_json::Value::Object(obj), "latest"]),
            )
            .await?;
        parse_hex_u64(&raw)
    }

    pub async fn get_balance_latest(
        &self,
        iso: &StreamIsolationKey,
        addr: Address,
    ) -> Result<U256, NetError> {
        let raw: String = self
            .call_with_failover(
                iso,
                "eth_getBalance",
                serde_json::json!([format!("{addr:#x}"), "latest"]),
            )
            .await?;
        parse_hex_u256(&raw)
    }

    pub async fn get_transaction_count_latest(
        &self,
        iso: &StreamIsolationKey,
        addr: Address,
    ) -> Result<u64, NetError> {
        let raw: String = self
            .call_with_failover(
                iso,
                "eth_getTransactionCount",
                serde_json::json!([format!("{addr:#x}"), "latest"]),
            )
            .await?;
        parse_hex_u64(&raw)
    }

    pub async fn eth_get_balance_latest(
        &self,
        iso: &StreamIsolationKey,
        addr: Address,
    ) -> Result<String, NetError> {
        self.call_with_failover(
            iso,
            "eth_getBalance",
            serde_json::json!([format!("{addr:#x}"), "latest"]),
        )
        .await
    }

    pub async fn fee_params(&self, iso: &StreamIsolationKey) -> Result<(u128, u128), NetError> {
        let gas_price_hex: String = self
            .call_with_failover(iso, "eth_gasPrice", serde_json::json!([]))
            .await?;
        let gas_price = parse_hex_u128(&gas_price_hex)?;

        let priority_res: Result<String, NetError> = self
            .call_with_failover(iso, "eth_maxPriorityFeePerGas", serde_json::json!([]))
            .await;
        let priority = priority_res
            .and_then(|h| parse_hex_u128(&h))
            .unwrap_or(1_500_000_000);
        Ok((gas_price, priority))
    }

    pub async fn get_logs_adaptive(
        &self,
        iso: &StreamIsolationKey,
        addresses: &[Address],
        topics0: &[B256],
        from_block: u64,
        to_block: u64,
        initial_chunk: u64,
    ) -> Result<Vec<RawRpcLog>, NetError> {
        if from_block > to_block {
            return Ok(Vec::new());
        }
        let mut cursor = from_block;
        let mut chunk_span = initial_chunk.max(MIN_LOG_CHUNK);
        let mut collected = Vec::new();
        let addr_vals: Vec<String> = addresses.iter().map(|a| format!("{a:#x}")).collect();
        let topic_vals: Vec<String> = topics0.iter().map(|t| format!("{t:#x}")).collect();

        while cursor <= to_block {
            let end = cursor.saturating_add(chunk_span - 1).min(to_block);
            let mut filter = serde_json::Map::new();
            filter.insert(
                "fromBlock".into(),
                serde_json::Value::String(format!("0x{cursor:x}")),
            );
            filter.insert(
                "toBlock".into(),
                serde_json::Value::String(format!("0x{end:x}")),
            );
            if !addr_vals.is_empty() {
                filter.insert("address".into(), serde_json::json!(addr_vals));
            }
            if !topic_vals.is_empty() {
                filter.insert("topics".into(), serde_json::json!([topic_vals]));
            }

            let total = self.endpoints.len();
            let idx = self.active_idx.load(Ordering::Relaxed) % total;
            let ep = &self.endpoints[idx];
            let redacted = redact_rpc_url(&ep.url);
            let Ok(url) = Url::parse(&ep.url) else {
                self.active_idx.store((idx + 1) % total, Ordering::Relaxed);
                continue;
            };

            let started = Instant::now();
            match self
                .send_rpc_single::<_, Vec<RawRpcLog>>(
                    &url,
                    &redacted,
                    iso,
                    "eth_getLogs",
                    serde_json::json!([serde_json::Value::Object(filter.clone())]),
                    CALL_TIMEOUT,
                )
                .await
            {
                Ok(mut batch) => {
                    info!(
                        "[rpc] eth_getLogs [{}..={}] via {} (operator={}) -> {} log(s) in {}ms",
                        cursor,
                        end,
                        redacted,
                        ep.operator,
                        batch.len(),
                        started.elapsed().as_millis()
                    );
                    collected.append(&mut batch);
                    cursor = end + 1;
                }
                Err(err) if is_range_too_large_error(&err) && chunk_span > MIN_LOG_CHUNK => {
                    let next_span = (chunk_span / 2).max(MIN_LOG_CHUNK);
                    warn!(
                        "[rpc] eth_getLogs range [{}..={}] rejected by {} ({}); shrinking chunk {} -> {}",
                        cursor, end, redacted, err, chunk_span, next_span
                    );
                    chunk_span = next_span;
                }
                Err(err) => {
                    warn!(
                        "[rpc] eth_getLogs [{}..={}] failed on {} ({}); failing over across pool",
                        cursor, end, redacted, err
                    );
                    let mut batch: Vec<RawRpcLog> = self
                        .call_with_failover(
                            iso,
                            "eth_getLogs",
                            serde_json::json!([serde_json::Value::Object(filter)]),
                        )
                        .await?;
                    collected.append(&mut batch);
                    cursor = end + 1;
                }
            }
        }

        Ok(collected)
    }

    pub async fn send_raw_transaction(
        &self,
        _permit: &BroadcastPermit,
        iso: &StreamIsolationKey,
        raw_signed_tx: &[u8],
    ) -> Result<B256, NetError> {
        let raw_hex = format!("0x{}", hex::encode(raw_signed_tx));
        let tx_hash_hex: String = self
            .call_with_failover(iso, "eth_sendRawTransaction", serde_json::json!([raw_hex]))
            .await?;
        parse_hex_b256(&tx_hash_hex)
    }

    pub async fn get_transaction_receipt(
        &self,
        iso: &StreamIsolationKey,
        tx_hash: B256,
    ) -> Result<Option<TxReceiptLite>, NetError> {
        self.call_with_failover(
            iso,
            "eth_getTransactionReceipt",
            serde_json::json!([format!("{tx_hash:#x}")]),
        )
        .await
    }
}

fn is_range_too_large_error(err: &NetError) -> bool {
    match err {
        NetError::HttpStatus { status: 413, .. } => true,
        NetError::JsonRpcError { code, message, .. } => {
            let lower = message.to_ascii_lowercase();
            *code == -32005
                || *code == -32602
                || lower.contains("range")
                || lower.contains("limit")
                || lower.contains("exceed")
                || lower.contains("too many")
                || lower.contains("max results")
        }
        _ => false,
    }
}

fn is_permanent_endpoint_fault(err: &NetError) -> bool {
    match err {
        NetError::HttpStatus { status, .. } => *status == 401 || *status == 403 || *status == 404,
        NetError::JsonRpcError { message, .. } => {
            let lower = message.to_ascii_lowercase();
            lower.contains("unauthorized")
                || lower.contains("api key")
                || lower.contains("blocked")
                || lower.contains("sanction")
                || lower.contains("censored")
        }
        _ => false,
    }
}

pub fn parse_hex_u64(raw: &str) -> Result<u64, NetError> {
    let stripped = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u64::from_str_radix(stripped, 16)
        .map_err(|_| NetError::JsonRpcDecode(format!("invalid hex u64 '{raw}'")))
}

pub fn parse_hex_u128(raw: &str) -> Result<u128, NetError> {
    let stripped = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u128::from_str_radix(stripped, 16)
        .map_err(|_| NetError::JsonRpcDecode(format!("invalid hex u128 '{raw}'")))
}

pub fn parse_hex_u256(raw: &str) -> Result<U256, NetError> {
    let stripped = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    U256::from_str_radix(stripped, 16)
        .map_err(|_| NetError::JsonRpcDecode(format!("invalid hex U256 '{raw}'")))
}

pub fn parse_hex_b256(raw: &str) -> Result<B256, NetError> {
    raw.trim()
        .parse::<B256>()
        .map_err(|_| NetError::JsonRpcDecode(format!("invalid B256 '{raw}'")))
}

pub fn parse_hex_bytes(raw: &str) -> Result<Bytes, NetError> {
    let stripped = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    let decoded =
        hex::decode(stripped).map_err(|_| NetError::JsonRpcDecode("invalid hex bytes".into()))?;
    Ok(Bytes::from(decoded))
}

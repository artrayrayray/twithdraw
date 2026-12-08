use crate::tor_http::TorHttpClient;
use crate::{redact_rpc_url, NetError, StreamIsolationKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;
use twithdraw_core::registry::SupportedChain;
use url::Url;

pub const DEFAULT_CHAINLIST_URL: &str = "https://chainlist.org/rpcs.json";
const MAX_CHAINLIST_BYTES: usize = 24 * 1024 * 1024;
const CACHE_FILENAME: &str = "chainlist_filtered.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TrackingPolicy {
    None,
    Unspecified,
    Limited,
}

impl TrackingPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            TrackingPolicy::None => "none",
            TrackingPolicy::Unspecified => "unspecified",
            TrackingPolicy::Limited => "limited",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcEndpointEntry {
    pub url: String,
    pub operator: String,
    pub tracking: TrackingPolicy,
    pub source: String,
}

#[derive(Deserialize)]
struct RawChainEntry {
    #[serde(rename = "chainId")]
    chain_id: Option<u64>,
    #[serde(default)]
    rpc: Vec<RawRpcItem>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawRpcItem {
    Plain(String),
    Detailed {
        url: String,
        #[serde(default)]
        tracking: Option<String>,
    },
}

pub fn embedded_endpoints(chain: SupportedChain) -> Vec<RpcEndpointEntry> {
    let raw_list: &[(&str, TrackingPolicy)] = match chain {
        SupportedChain::Mainnet => &[
            ("https://ethereum-rpc.publicnode.com", TrackingPolicy::None),
            ("https://eth.drpc.org", TrackingPolicy::None),
            ("https://public.1rpc.io/eth", TrackingPolicy::None),
            ("https://eth.meowrpc.com", TrackingPolicy::None),
            ("https://eth.merkle.io", TrackingPolicy::None),
            ("https://eth.api.pocket.network", TrackingPolicy::None),
            ("https://ethereum-json-rpc.stakely.io", TrackingPolicy::None),
            ("https://rpc.nodeflare.app/eth/public", TrackingPolicy::None),
            (
                "https://ethereum.public.blockpi.network/v1/rpc/public",
                TrackingPolicy::Limited,
            ),
            (
                "https://eth-mainnet.public.blastapi.io",
                TrackingPolicy::Limited,
            ),
        ],
        SupportedChain::Optimism => &[
            ("https://optimism-rpc.publicnode.com", TrackingPolicy::None),
            ("https://optimism.drpc.org", TrackingPolicy::None),
            ("https://public.1rpc.io/op", TrackingPolicy::None),
            ("https://op.api.pocket.network", TrackingPolicy::None),
            (
                "https://public-op-mainnet.fastnode.io",
                TrackingPolicy::None,
            ),
            ("https://rpc.nodeflare.app/op/public", TrackingPolicy::None),
            ("https://mainnet.optimism.io", TrackingPolicy::Unspecified),
            (
                "https://optimism-mainnet.public.blastapi.io",
                TrackingPolicy::Limited,
            ),
        ],
        SupportedChain::Bsc => &[
            ("https://bsc-rpc.publicnode.com", TrackingPolicy::None),
            ("https://bsc.drpc.org", TrackingPolicy::None),
            ("https://public.1rpc.io/bnb", TrackingPolicy::None),
            ("https://bsc.meowrpc.com", TrackingPolicy::None),
            ("https://bsc.api.pocket.network", TrackingPolicy::None),
            (
                "https://public-bsc-mainnet.fastnode.io",
                TrackingPolicy::None,
            ),
            (
                "https://bsc-dataseed.bnbchain.org",
                TrackingPolicy::Unspecified,
            ),
            (
                "https://bsc-dataseed1.defibit.io",
                TrackingPolicy::Unspecified,
            ),
        ],
        SupportedChain::Polygon => &[
            (
                "https://polygon-bor-rpc.publicnode.com",
                TrackingPolicy::None,
            ),
            ("https://polygon.drpc.org", TrackingPolicy::None),
            ("https://public.1rpc.io/matic", TrackingPolicy::None),
            ("https://poly.api.pocket.network", TrackingPolicy::None),
            (
                "https://rpc.satelink.network/rpc/polygon",
                TrackingPolicy::None,
            ),
            (
                "https://polygon-mainnet.public.blastapi.io",
                TrackingPolicy::Limited,
            ),
            ("https://polygon-public.nodies.app", TrackingPolicy::Limited),
        ],
        SupportedChain::Arbitrum => &[
            (
                "https://arbitrum-one-rpc.publicnode.com",
                TrackingPolicy::None,
            ),
            ("https://arbitrum.drpc.org", TrackingPolicy::None),
            ("https://public.1rpc.io/arb", TrackingPolicy::None),
            ("https://arbitrum.meowrpc.com", TrackingPolicy::None),
            ("https://arb-one.api.pocket.network", TrackingPolicy::None),
            (
                "https://public-arb-mainnet.fastnode.io",
                TrackingPolicy::None,
            ),
            ("https://arb1.arbitrum.io/rpc", TrackingPolicy::Unspecified),
            (
                "https://arbitrum-one.public.blastapi.io",
                TrackingPolicy::Limited,
            ),
        ],
    };

    raw_list
        .iter()
        .map(|(url, tracking)| RpcEndpointEntry {
            url: (*url).to_string(),
            operator: extract_operator_domain(url),
            tracking: *tracking,
            source: "embedded".to_string(),
        })
        .collect()
}

pub fn parse_and_filter_chainlist_all(
    raw_json: &[u8],
) -> Result<HashMap<u64, Vec<RpcEndpointEntry>>, NetError> {
    let chains: Vec<RawChainEntry> =
        serde_json::from_slice(raw_json).map_err(|e| NetError::ChainlistParse(e.to_string()))?;
    let target_ids: HashSet<u64> = SupportedChain::ALL.iter().map(|c| c.chain_id()).collect();

    let mut out = HashMap::new();
    for entry in chains {
        let Some(cid) = entry.chain_id else { continue };
        if !target_ids.contains(&cid) {
            continue;
        }
        let filtered = filter_raw_rpc_items(&entry.rpc, "chainlist-refresh");
        if !filtered.is_empty() {
            out.insert(cid, filtered);
        }
    }
    Ok(out)
}

fn filter_raw_rpc_items(items: &[RawRpcItem], source: &str) -> Vec<RpcEndpointEntry> {
    let mut seen_urls = HashSet::new();
    let mut kept = Vec::new();

    for item in items {
        let (raw_url, raw_tracking) = match item {
            RawRpcItem::Plain(u) => (u.as_str(), None),
            RawRpcItem::Detailed { url, tracking } => (url.as_str(), tracking.as_deref()),
        };

        let tracking = match raw_tracking.map(|s| s.trim().to_ascii_lowercase()) {
            Some(ref t) if t == "yes" => continue,
            Some(ref t) if t == "none" => TrackingPolicy::None,
            Some(ref t) if t == "limited" => TrackingPolicy::Limited,
            _ => TrackingPolicy::Unspecified,
        };

        if !is_clean_keyless_https_rpc(raw_url) {
            continue;
        }
        let normalized = raw_url.trim().trim_end_matches('/').to_string();
        if !seen_urls.insert(normalized.clone()) {
            continue;
        }

        kept.push(RpcEndpointEntry {
            operator: extract_operator_domain(&normalized),
            url: normalized,
            tracking,
            source: source.to_string(),
        });
    }

    kept.sort_by_key(|e| e.tracking);
    kept
}

fn is_clean_keyless_https_rpc(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.contains("${") || trimmed.contains('}') || trimmed.contains("⟦") {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("/demo")
        || lower.contains("infura.io")
        || lower.contains("alchemy.com")
        || lower.contains("alchemyapi.io")
    {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.query().is_some() {
        return false;
    }
    parsed.host_str().is_some()
}

pub fn extract_operator_domain(raw_url: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url) else {
        return redact_rpc_url(raw_url);
    };
    let Some(host) = parsed.host_str() else {
        return "unknown".to_string();
    };
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        host.to_string()
    }
}

pub fn resolve_chain_endpoints(
    cache_dir: Option<&Path>,
    chain: SupportedChain,
    custom_rpc: Option<&str>,
) -> Result<Vec<RpcEndpointEntry>, NetError> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();

    if let Some(raw_custom) = custom_rpc {
        let parsed = Url::parse(raw_custom.trim()).map_err(|_| NetError::InvalidRpcUrl)?;
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            return Err(NetError::InvalidRpcUrl);
        }
        let clean = parsed.as_str().trim_end_matches('/').to_string();
        seen.insert(clean.clone());
        result.push(RpcEndpointEntry {
            operator: extract_operator_domain(&clean),
            url: clean,
            tracking: TrackingPolicy::None,
            source: "cli-override".to_string(),
        });
    }

    if let Some(dir) = cache_dir {
        let file = dir.join(CACHE_FILENAME);
        if let Ok(bytes) = std::fs::read(&file) {
            if let Ok(cached_map) =
                serde_json::from_slice::<HashMap<u64, Vec<RpcEndpointEntry>>>(&bytes)
            {
                if let Some(cached_list) = cached_map.get(&chain.chain_id()) {
                    for ep in cached_list {
                        if seen.insert(ep.url.clone()) {
                            result.push(ep.clone());
                        }
                    }
                }
            }
        }
    }

    for ep in embedded_endpoints(chain) {
        if seen.insert(ep.url.clone()) {
            result.push(ep);
        }
    }

    Ok(result)
}

pub async fn refresh_chainlist_over_tor(
    tor: &TorHttpClient,
    cache_dir: &Path,
    chainlist_url: &Url,
) -> Result<HashMap<u64, usize>, NetError> {
    let isolation = StreamIsolationKey::ChainSync { chain_id: 0 };
    let (status, body) = tor
        .get_bytes(
            &isolation,
            chainlist_url,
            Duration::from_secs(45),
            MAX_CHAINLIST_BYTES,
        )
        .await?;
    if !(200..300).contains(&status) {
        return Err(NetError::HttpStatus {
            endpoint: redact_rpc_url(chainlist_url.as_str()),
            status,
        });
    }

    let parsed = parse_and_filter_chainlist_all(&body)?;
    std::fs::create_dir_all(cache_dir).map_err(|e| NetError::CacheIo(e.to_string()))?;
    let serialized =
        serde_json::to_vec_pretty(&parsed).map_err(|e| NetError::ChainlistParse(e.to_string()))?;
    std::fs::write(cache_dir.join(CACHE_FILENAME), serialized)
        .map_err(|e| NetError::CacheIo(e.to_string()))?;

    let counts = parsed.into_iter().map(|(k, v)| (k, v.len())).collect();
    Ok(counts)
}

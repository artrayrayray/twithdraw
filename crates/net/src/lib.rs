#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

pub mod chainlist;
pub mod echoer_sync;
pub mod leak_check;
pub mod pool_sync;
pub mod relayer_client;
pub mod rpc_pool;
pub mod tor_http;

use std::path::PathBuf;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum NetError {
    #[error(
        "external Tor proxy URL must use socks5h:// so DNS resolves over Tor, got scheme '{0}'"
    )]
    InvalidTorProxyScheme(String),
    #[error("invalid Tor proxy URL")]
    InvalidTorProxyUrl,
    #[error("Tor proxy URL must include a host and port")]
    MissingTorProxyEndpoint,
    #[error("invalid RPC URL")]
    InvalidRpcUrl,
    #[error("network disabled in offline mode")]
    OfflineMode,
    #[error("Tor transport is unavailable: {0}")]
    TorUnavailable(String),
    #[error("request timed out over Tor")]
    Timeout,
    #[error("HTTP redirect (status {0}) blocked for privacy")]
    RedirectBlocked(u16),
    #[error("response exceeded safety size limit of {0} bytes")]
    ResponseTooLarge(usize),
    #[error("HTTP transport error over Tor: {0}")]
    HttpExchange(String),
    #[error("HTTP status {status} from {endpoint}")]
    HttpStatus { endpoint: String, status: u16 },
    #[error("exit node is not a verified Tor exit")]
    NotTorExit,
    #[error("IP leak check mismatch between echo services: '{0}' vs '{1}'")]
    ExitIpMismatch(String, String),
    #[error("invalid IP echo payload from {0}")]
    InvalidEchoPayload(String),
    #[error("failed to parse Chainlist payload: {0}")]
    ChainlistParse(String),
    #[error("failed to read or write RPC cache: {0}")]
    CacheIo(String),
    #[error("JSON-RPC error from {endpoint} (code {code}): {message}")]
    JsonRpcError {
        endpoint: String,
        code: i64,
        message: String,
    },
    #[error("invalid JSON-RPC response: {0}")]
    JsonRpcDecode(String),
    #[error("no healthy non-censoring RPC endpoints available for chain '{0}'")]
    NoHealthyRpc(String),
    #[error("invalid pool snapshot data: {0}")]
    SnapshotInvalid(String),
    #[error("pool '{pool}' leaf count mismatch: local={local_leaves}, contract nextIndex={onchain_next_index}")]
    ContractLeafCountMismatch {
        pool: String,
        local_leaves: u32,
        onchain_next_index: u32,
    },
    #[error(
        "pool '{pool}' computed Merkle root {computed_root} was rejected by contract isKnownRoot"
    )]
    RootMismatchAgainstContract { pool: String, computed_root: String },
    #[error("relayer rejected or invalid: {0}")]
    RelayerRejected(String),
    #[error("relayer job failed before mining: {0}")]
    RelayerJobFailed(String),
    #[error("no valid staked relayers available within fee limit on chain '{0}'")]
    NoValidRelayers(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorMode {
    EmbeddedArti { state_dir: PathBuf },
    ExternalSocks5h { proxy_url: Url },
}

impl TorMode {
    pub fn external_socks5h(raw_url: &str) -> Result<Self, NetError> {
        let parsed = Url::parse(raw_url.trim()).map_err(|_| NetError::InvalidTorProxyUrl)?;
        if parsed.scheme() != "socks5h" {
            return Err(NetError::InvalidTorProxyScheme(parsed.scheme().to_string()));
        }
        if parsed.host_str().is_none() || parsed.port().is_none() {
            return Err(NetError::MissingTorProxyEndpoint);
        }
        Ok(TorMode::ExternalSocks5h { proxy_url: parsed })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StreamIsolationKey {
    LeakSelfTest { attempt: u64 },
    ChainSync { chain_id: u64 },
    RpcProbe { chain_id: u64, slot: usize },
    RelayerDiscovery,
    RelayerStatus { host: String },
    NoteWithdraw { note_id: String },
}

impl StreamIsolationKey {
    pub fn socks_username(&self) -> String {
        match self {
            StreamIsolationKey::LeakSelfTest { attempt } => format!("tw-leak-{attempt}"),
            StreamIsolationKey::ChainSync { chain_id } => format!("tw-sync-{chain_id}"),
            StreamIsolationKey::RpcProbe { chain_id, slot } => {
                format!("tw-probe-{chain_id}-{slot}")
            }
            StreamIsolationKey::RelayerDiscovery => "tw-relayer-disc".to_string(),
            StreamIsolationKey::RelayerStatus { host } => format!("tw-rstat-{host}"),
            StreamIsolationKey::NoteWithdraw { note_id } => format!("tw-note-{note_id}"),
        }
    }
}

#[derive(Debug)]
pub struct BroadcastPermit {
    exit_ip: String,
    _private: (),
}

impl BroadcastPermit {
    pub fn from_echo_checks(
        primary_ip: &str,
        is_tor_exit: bool,
        secondary_ip: &str,
    ) -> Result<Self, NetError> {
        let a = primary_ip.trim();
        let b = secondary_ip.trim();
        if !is_tor_exit || a.is_empty() {
            return Err(NetError::NotTorExit);
        }
        if a != b {
            return Err(NetError::ExitIpMismatch(a.to_string(), b.to_string()));
        }
        Ok(Self {
            exit_ip: a.to_string(),
            _private: (),
        })
    }

    pub fn exit_ip(&self) -> &str {
        &self.exit_ip
    }
}

pub fn redact_rpc_url(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(parsed) => {
            let scheme = parsed.scheme();
            let host = parsed.host_str().unwrap_or("unknown-host");
            match parsed.port() {
                Some(port) => format!("{scheme}://{host}:{port}"),
                None => format!("{scheme}://{host}"),
            }
        }
        Err(_) => "<redacted-endpoint>".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chainlist::{parse_and_filter_chainlist_all, TrackingPolicy};

    #[test]
    fn rejects_non_socks5h_proxy() {
        let err = TorMode::external_socks5h("socks5://127.0.0.1:9050").unwrap_err();
        assert!(matches!(err, NetError::InvalidTorProxyScheme(s) if s == "socks5"));
        let ok = TorMode::external_socks5h("socks5h://127.0.0.1:9050").unwrap();
        assert!(matches!(ok, TorMode::ExternalSocks5h { .. }));
    }

    #[test]
    fn redacts_path_and_query_from_urls() {
        let redacted = redact_rpc_url("https://example-rpc.io/v3/super-secret-token?key=123");
        assert_eq!(redacted, "https://example-rpc.io");
        assert!(!redacted.contains("super-secret"));
    }

    #[test]
    fn permit_preserves_exit_ip() {
        let permit =
            BroadcastPermit::from_echo_checks("185.220.101.1", true, "185.220.101.1").unwrap();
        assert_eq!(permit.exit_ip(), "185.220.101.1");
        assert!(
            BroadcastPermit::from_echo_checks("185.220.101.1", false, "185.220.101.1").is_err()
        );
        assert!(BroadcastPermit::from_echo_checks("185.220.101.1", true, "185.220.101.2").is_err());
    }

    #[test]
    fn chainlist_parser_drops_tracking_ws_http_and_api_keys() {
        let sample = serde_json::json!([
            {
                "chainId": 1,
                "rpc": [
                    { "url": "https://eth.drpc.org", "tracking": "none" },
                    { "url": "https://eth-mainnet.public.blastapi.io", "tracking": "limited" },
                    { "url": "https://mainnet.gateway.tenderly.co", "tracking": "yes" },
                    { "url": "wss://ethereum-rpc.publicnode.com", "tracking": "none" },
                    { "url": "http://insecure.example.org", "tracking": "none" },
                    { "url": "https://rpc.example.org?api_key=123", "tracking": "none" },
                    "https://rpc.swiftnodes.io/rpc/eth?key=${SWIFTNODES_API_KEY}",
                    "https://eth-mainnet.g.alchemy.com/v2/demo"
                ]
            },
            {
                "chainId": 999999,
                "rpc": [{ "url": "https://ignored.chain.org", "tracking": "none" }]
            }
        ]);
        let map = parse_and_filter_chainlist_all(&serde_json::to_vec(&sample).unwrap()).unwrap();
        assert!(!map.contains_key(&999999));
        let eth = &map[&1];
        assert_eq!(eth.len(), 2);
        assert_eq!(eth[0].url, "https://eth.drpc.org");
        assert_eq!(eth[0].tracking, TrackingPolicy::None);
        assert_eq!(eth[0].operator, "drpc.org");
        assert_eq!(eth[1].url, "https://eth-mainnet.public.blastapi.io");
        assert_eq!(eth[1].tracking, TrackingPolicy::Limited);
    }
}

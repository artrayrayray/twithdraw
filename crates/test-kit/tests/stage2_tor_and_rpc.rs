use alloy_primitives::U256;
use alloy_sol_types::SolValue;
use clap::Parser;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use twithdraw::{run_cli_async_with_kdf, Cli};
use twithdraw_core::registry::SupportedChain;
use twithdraw_core::vault::VaultKdfParams;
use twithdraw_net::chainlist::{RpcEndpointEntry, TrackingPolicy};
use twithdraw_net::leak_check::{verify_tor_exit, LeakCheckConfig};
use twithdraw_net::rpc_pool::TorRpcPool;
use twithdraw_net::tor_http::TorHttpClient;
use twithdraw_net::{NetError, StreamIsolationKey, TorMode};
use twithdraw_test_kit::socks5h_stub::Socks5hStubServer;
use twithdraw_test_kit::{allocate_closed_local_port, MockHttpServer};
use url::Url;

#[tokio::test]
async fn fails_closed_with_zero_packets_when_tor_unavailable_or_offline() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let direct_target = MockHttpServer::start(move |_, _, _| {
        hits_clone.fetch_add(1, Ordering::SeqCst);
        (
            200,
            "application/json".into(),
            br#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#.to_vec(),
        )
    })
    .await;

    let closed_port = allocate_closed_local_port();

    let mode = TorMode::external_socks5h(&format!("socks5h://127.0.0.1:{closed_port}")).unwrap();
    let tor = TorHttpClient::connect(mode).await.unwrap();

    let target_url =
        Url::parse(&format!("http://127.0.0.1:{}", direct_target.addr.port())).unwrap();
    let err = tor
        .get_bytes(
            &StreamIsolationKey::ChainSync { chain_id: 1 },
            &target_url,
            Duration::from_secs(3),
            4096,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, NetError::TorUnavailable(_)));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let offline_client = TorHttpClient::offline();
    let offline_err = offline_client
        .get_bytes(
            &StreamIsolationKey::ChainSync { chain_id: 1 },
            &target_url,
            Duration::from_secs(3),
            4096,
        )
        .await
        .unwrap_err();
    assert!(matches!(offline_err, NetError::OfflineMode));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let dir = tempdir().unwrap();
    let doctor_cli = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--tor-socks",
        &format!("socks5h://127.0.0.1:{closed_port}"),
        "doctor",
    ])
    .unwrap();
    assert!(run_cli_async_with_kdf(
        doctor_cli,
        VaultKdfParams::fast_for_tests(),
        &mut Vec::new(),
        &mut Vec::new()
    )
    .await
    .is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn leak_self_test_enforces_tor_exit_and_isolates_streams_via_socks5h_domains() {
    let tor_check_ok = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"IsTor":true,"IP":"185.220.101.77"}"#.to_vec(),
        )
    })
    .await;
    let tor_check_not_tor = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"IsTor":false,"IP":"203.0.113.9"}"#.to_vec(),
        )
    })
    .await;
    let echo_429 =
        MockHttpServer::start(|_, _, _| (429, "text/plain".into(), b"rate limited".to_vec())).await;
    let echo_ok = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"ip":"185.220.101.77"}"#.to_vec(),
        )
    })
    .await;

    let mut host_map = HashMap::new();
    host_map.insert("check-ok.tor.mock".into(), tor_check_ok.addr);
    host_map.insert("check-bad.tor.mock".into(), tor_check_not_tor.addr);
    host_map.insert("echo1.tor.mock".into(), echo_429.addr);
    host_map.insert("echo2.tor.mock".into(), echo_ok.addr);

    let socks = Socks5hStubServer::start(host_map).await;
    let tor = TorHttpClient::connect(TorMode::external_socks5h(&socks.proxy_url()).unwrap())
        .await
        .unwrap();

    let bad_cfg = LeakCheckConfig {
        primary_tor_check_url: Url::parse("http://check-bad.tor.mock/api/ip").unwrap(),
        secondary_echo_urls: vec![Url::parse("http://echo2.tor.mock/json").unwrap()],
        timeout: Duration::from_secs(5),
    };
    let rejected = verify_tor_exit(
        &tor,
        &StreamIsolationKey::LeakSelfTest { attempt: 1 },
        &bad_cfg,
    )
    .await;
    assert!(matches!(rejected, Err(NetError::NotTorExit)));

    let good_cfg = LeakCheckConfig {
        primary_tor_check_url: Url::parse("http://check-ok.tor.mock/api/ip").unwrap(),
        secondary_echo_urls: vec![
            Url::parse("http://echo1.tor.mock/json").unwrap(),
            Url::parse("http://echo2.tor.mock/json").unwrap(),
        ],
        timeout: Duration::from_secs(5),
    };
    let permit = verify_tor_exit(
        &tor,
        &StreamIsolationKey::NoteWithdraw {
            note_id: "n_01".into(),
        },
        &good_cfg,
    )
    .await
    .unwrap();
    assert_eq!(permit.exit_ip(), "185.220.101.77");

    let records = socks.records();
    assert!(records.len() >= 4);
    assert!(records.iter().all(|r| r.atyp_was_domain));
    assert!(records
        .iter()
        .any(|r| r.username.as_deref() == Some("tw-leak-1")));
    assert!(records
        .iter()
        .any(|r| r.username.as_deref() == Some("tw-note-n_01")));
}

#[tokio::test]
async fn rpc_pool_drops_wrong_chain_and_censoring_nodes_shrinks_log_range_and_rotates() {
    let denom_encoded = U256::from(100_000_000_000_000_000u128).abi_encode();
    let denom_hex = format!("0x{}", hex::encode(&denom_encoded));

    let wrong_chain_srv = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"jsonrpc":"2.0","id":1,"result":"0x38"}"#.to_vec(),
        )
    })
    .await;

    let censor_srv = MockHttpServer::start(|_, _, body| {
        let req: Value = serde_json::from_slice(&body).unwrap();
        let method = req["method"].as_str().unwrap_or("");
        let out = match method {
            "eth_chainId" => serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x1"}),
            "eth_blockNumber" => serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x1400000"}),
            "eth_call" => serde_json::json!({
                "jsonrpc":"2.0",
                "id":1,
                "error":{"code":-32000,"message":"sanctioned address censored"}
            }),
            _ => serde_json::json!({"jsonrpc":"2.0","id":1,"result":null}),
        };
        (
            200,
            "application/json".into(),
            serde_json::to_vec(&out).unwrap(),
        )
    })
    .await;

    let flaky_calls = Arc::new(AtomicUsize::new(0));
    let flaky_calls_ref = Arc::clone(&flaky_calls);
    let denom_hex_flaky = denom_hex.clone();
    let flaky_srv = MockHttpServer::start(move |_, _, body| {
        let count = flaky_calls_ref.fetch_add(1, Ordering::SeqCst);
        let req: Value = serde_json::from_slice(&body).unwrap();
        let method = req["method"].as_str().unwrap_or("");
        if count >= 3 {
            return (429, "application/json".into(), b"rate limited".to_vec());
        }
        let out = match method {
            "eth_chainId" => serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x1"}),
            "eth_blockNumber" => serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x1400010"}),
            "eth_call" => serde_json::json!({"jsonrpc":"2.0","id":1,"result":denom_hex_flaky}),
            _ => serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x0"}),
        };
        (
            200,
            "application/json".into(),
            serde_json::to_vec(&out).unwrap(),
        )
    })
    .await;

    let denom_hex_healthy = denom_hex.clone();
    let healthy_srv = MockHttpServer::start(move |_, _, body| {
        let req: Value = serde_json::from_slice(&body).unwrap();
        let method = req["method"].as_str().unwrap_or("");
        let out = match method {
            "eth_chainId" => serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x1"}),
            "eth_blockNumber" => serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x1400012"}),
            "eth_call" => serde_json::json!({"jsonrpc":"2.0","id":1,"result":denom_hex_healthy}),
            "eth_getLogs" => {
                let filter = &req["params"][0];
                let from_hex = filter["fromBlock"].as_str().unwrap().trim_start_matches("0x");
                let to_hex = filter["toBlock"].as_str().unwrap().trim_start_matches("0x");
                let from_b = u64::from_str_radix(from_hex, 16).unwrap();
                let to_b = u64::from_str_radix(to_hex, 16).unwrap();
                if to_b - from_b >= 500 {
                    serde_json::json!({
                        "jsonrpc":"2.0",
                        "id":1,
                        "error":{"code":-32005,"message":"block range too large (max 500)"}
                    })
                } else {
                    serde_json::json!({
                        "jsonrpc":"2.0",
                        "id":1,
                        "result":[{
                            "address":"0x12D66f87A04A9E220743712cE6d9bB1B5616B8Fc",
                            "topics":["0xa945e51eec50ab98c161376f0db4cf2aeba3ec92755fe2fcd388bdbbb80ff196"],
                            "data":"0x00",
                            "blockNumber": format!("0x{from_b:x}")
                        }]
                    })
                }
            }
            _ => serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x0"}),
        };
        (200, "application/json".into(), serde_json::to_vec(&out).unwrap())
    })
    .await;

    let mut host_map = HashMap::new();
    host_map.insert("wrong.rpc.mock".into(), wrong_chain_srv.addr);
    host_map.insert("censor.rpc.mock".into(), censor_srv.addr);
    host_map.insert("flaky.rpc.mock".into(), flaky_srv.addr);
    host_map.insert("healthy.rpc.mock".into(), healthy_srv.addr);

    let socks = Socks5hStubServer::start(host_map).await;
    let tor = TorHttpClient::connect(TorMode::external_socks5h(&socks.proxy_url()).unwrap())
        .await
        .unwrap();

    let candidates = vec![
        RpcEndpointEntry {
            url: "http://wrong.rpc.mock".into(),
            operator: "wrong.mock".into(),
            tracking: TrackingPolicy::None,
            source: "test".into(),
        },
        RpcEndpointEntry {
            url: "http://censor.rpc.mock".into(),
            operator: "censor.mock".into(),
            tracking: TrackingPolicy::None,
            source: "test".into(),
        },
        RpcEndpointEntry {
            url: "http://flaky.rpc.mock".into(),
            operator: "flaky.mock".into(),
            tracking: TrackingPolicy::None,
            source: "test".into(),
        },
        RpcEndpointEntry {
            url: "http://healthy.rpc.mock".into(),
            operator: "healthy.mock".into(),
            tracking: TrackingPolicy::None,
            source: "test".into(),
        },
    ];

    let pool = TorRpcPool::new(tor, SupportedChain::Mainnet, candidates).unwrap();
    let probe_reports = pool.probe_all().await;
    assert_eq!(probe_reports.len(), 4);
    assert!(!probe_reports[0].healthy);
    assert!(probe_reports[0]
        .drop_reason
        .as_deref()
        .unwrap()
        .contains("wrong chain_id"));
    assert!(!probe_reports[1].healthy);
    assert!(probe_reports[1]
        .drop_reason
        .as_deref()
        .unwrap()
        .contains("Tornado contract call rejected"));
    assert!(probe_reports[2].healthy);
    assert!(probe_reports[3].healthy);

    let iso = StreamIsolationKey::ChainSync { chain_id: 1 };
    let head = pool.block_number(&iso).await.unwrap();
    assert_eq!(head, 0x1400012);

    let logs = pool
        .get_logs_adaptive(&iso, &[], &[], 1_000, 1_899, 1_000)
        .await
        .unwrap();
    assert_eq!(logs.len(), 2);
}

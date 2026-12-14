use alloy_primitives::{address, Address, Bytes, B256, U256};
use alloy_sol_types::SolCall;
use clap::Parser;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use twithdraw::paths::AppPaths;
use twithdraw::withdraw_exec::{execute_withdraw_command, WithdrawCommandEnv, WithdrawCommandReq};
use twithdraw::{run_cli_async_with_kdf, Cli, WithdrawMode};
use twithdraw_core::contracts::ITornadoRouter;
use twithdraw_core::note::{NoteSecrets, ParsedNote};
use twithdraw_core::registry::{find_pool, SupportedChain};
use twithdraw_core::snapshot::PoolSnapshot;
use twithdraw_core::vault::VaultKdfParams;
use twithdraw_net::chainlist::{RpcEndpointEntry, TrackingPolicy};
use twithdraw_net::leak_check::LeakCheckConfig;
use twithdraw_net::relayer_client::query_qualified_onchain_relayers;
use twithdraw_net::rpc_pool::TorRpcPool;
use twithdraw_net::tor_http::TorHttpClient;
use twithdraw_net::TorMode;
use twithdraw_test_kit::anvil_fork::AnvilFork;
use twithdraw_test_kit::socks5h_stub::Socks5hStubServer;
use twithdraw_test_kit::MockHttpServer;
use url::Url;

fn repo_artifacts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("artifacts")
}

fn repo_state_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("state")
}

#[tokio::test]
async fn discovers_onchain_aggregator_relayers_rejects_gougers_and_executes_relayer_withdrawal() {
    let state_dir = repo_state_dir();
    let snap_bytes = std::fs::read(state_dir.join("1").join("eth-1.state.gz")).unwrap();
    let base_snap = PoolSnapshot::from_compressed_bytes(&snap_bytes).unwrap();

    let anvil = AnvilFork::start(SupportedChain::Mainnet, Some(base_snap.synced_block)).await;

    let pool_1eth = find_pool(1, "eth", "1").unwrap();
    let fresh_note = ParsedNote::from_parts(
        1,
        "eth",
        "1",
        NoteSecrets::from_halves([0x51; 31], [0x62; 31]),
    )
    .unwrap();
    anvil
        .deposit_native_on_router(
            SupportedChain::Mainnet,
            pool_1eth,
            fresh_note.commitment,
            Bytes::new(),
        )
        .await;

    let staked_relayer_holder: Arc<Mutex<Address>> = Arc::new(Mutex::new(Address::ZERO));
    let staked_for_gouge = Arc::clone(&staked_relayer_holder);
    let gouging_relayer_srv = MockHttpServer::start(move |_, path, _| {
        if path.starts_with("/status") {
            let reward = *staked_for_gouge.lock().unwrap();
            let status = serde_json::json!({
                "rewardAccount": reward.to_checksum(None),
                "netId": 1,
                "tornadoServiceFee": 8.5,
                "ethPrices": {},
                "currentQueue": 0,
                "version": "5.0.0"
            });
            (
                200,
                "application/json".into(),
                serde_json::to_vec(&status).unwrap(),
            )
        } else {
            (404, "text/plain".into(), b"not found".to_vec())
        }
    })
    .await;

    let jobs_map: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let jobs_ref = Arc::clone(&jobs_map);
    let staked_for_honest = Arc::clone(&staked_relayer_holder);
    let anvil_rpc_url = anvil.rpc_url.clone();

    let honest_relayer_srv = MockHttpServer::start(move |method, path, body| {
        let staked_addr = *staked_for_honest.lock().unwrap();
        if method == "GET" && path == "/status" {
            let status = serde_json::json!({
                "rewardAccount": staked_addr.to_checksum(None),
                "netId": 1,
                "tornadoServiceFee": 0.35,
                "ethPrices": {},
                "currentQueue": 0,
                "version": "5.0.0"
            });
            return (
                200,
                "application/json".into(),
                serde_json::to_vec(&status).unwrap(),
            );
        }

        if method == "POST" && path == "/v1/tornadoWithdraw" {
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            let contract_addr: Address = parsed["contract"].as_str().unwrap().parse().unwrap();
            let proof_hex = parsed["proof"].as_str().unwrap().trim_start_matches("0x");
            let proof_bytes = Bytes::from(hex::decode(proof_hex).unwrap());
            let args = parsed["args"].as_array().unwrap();
            let root: B256 = args[0].as_str().unwrap().parse().unwrap();
            let nh: B256 = args[1].as_str().unwrap().parse().unwrap();
            let rec: Address = args[2].as_str().unwrap().parse().unwrap();
            let rel: Address = args[3].as_str().unwrap().parse().unwrap();
            let fee = U256::from_str_radix(args[4].as_str().unwrap().trim_start_matches("0x"), 16)
                .unwrap();
            let refund =
                U256::from_str_radix(args[5].as_str().unwrap().trim_start_matches("0x"), 16)
                    .unwrap();

            let calldata = ITornadoRouter::withdrawCall {
                tornado: contract_addr,
                proof: proof_bytes,
                root,
                nullifierHash: nh,
                recipient: rec,
                relayer: rel,
                fee,
                refund,
            }
            .abi_encode();

            let tx_hash_str = AnvilFork::send_tx_blocking_on_url(
                &anvil_rpc_url,
                staked_addr,
                SupportedChain::Mainnet.spec().router_address,
                &calldata,
            );

            jobs_ref
                .lock()
                .unwrap()
                .insert("job_01".to_string(), tx_hash_str);
            return (
                200,
                "application/json".into(),
                br#"{"id":"job_01"}"#.to_vec(),
            );
        }

        if method == "GET" && path == "/v1/jobs/job_01" {
            let tx_h = jobs_ref
                .lock()
                .unwrap()
                .get("job_01")
                .cloned()
                .unwrap_or_default();
            let out = serde_json::json!({
                "txHash": tx_h,
                "status": "CONFIRMED",
                "confirmations": 1
            });
            return (
                200,
                "application/json".into(),
                serde_json::to_vec(&out).unwrap(),
            );
        }

        (404, "text/plain".into(), b"not found".to_vec())
    })
    .await;

    let tor_echo_1 = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"IsTor":true,"IP":"185.220.101.88"}"#.to_vec(),
        )
    })
    .await;
    let tor_echo_2 = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"ip":"185.220.101.88"}"#.to_vec(),
        )
    })
    .await;

    let mut host_map = HashMap::new();
    host_map.insert("anvil.mainnet.mock".into(), anvil.addr);
    host_map.insert("gouge.relayer.onion".into(), gouging_relayer_srv.addr);
    host_map.insert("honest.relayer.onion".into(), honest_relayer_srv.addr);
    host_map.insert("echo1.tor.mock".into(), tor_echo_1.addr);
    host_map.insert("echo2.tor.mock".into(), tor_echo_2.addr);
    let socks = Socks5hStubServer::start(host_map).await;

    let dir = tempdir().unwrap();
    let app_dir = dir.path().join("app");
    let paths = AppPaths::resolve(Some(&app_dir)).unwrap();
    paths.ensure_dirs().unwrap();

    let tor = TorHttpClient::connect(TorMode::external_socks5h(&socks.proxy_url()).unwrap())
        .await
        .unwrap();
    let mainnet_rpc = TorRpcPool::new(
        tor,
        SupportedChain::Mainnet,
        vec![RpcEndpointEntry {
            url: "http://anvil.mainnet.mock".into(),
            operator: "anvil.mock".into(),
            tracking: TrackingPolicy::None,
            source: "test".into(),
        }],
    )
    .unwrap();

    let onchain_qualified = query_qualified_onchain_relayers(
        &mainnet_rpc,
        &paths.cache_dir,
        Some(&state_dir),
        SupportedChain::Mainnet,
    )
    .await
    .unwrap();
    assert!(
        !onchain_qualified.is_empty(),
        "expected real staked Mainnet relayers from Aggregator via Multicall3"
    );

    let real_staked_relayer = onchain_qualified[0].relayer_address;
    *staked_relayer_holder.lock().unwrap() = real_staked_relayer;
    anvil.impersonate_account(real_staked_relayer).await;
    anvil
        .set_balance(
            real_staked_relayer,
            U256::from(5_000_000_000_000_000_000u128),
        )
        .await;

    let pw_file = dir.path().join("pw.txt");
    let note_file = dir.path().join("note.txt");
    std::fs::write(&pw_file, "vault-pass\n").unwrap();
    std::fs::write(
        &note_file,
        format!("{}\n", fresh_note.encode_secret_note_string().as_str()),
    )
    .unwrap();

    let import_cli = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        app_dir.to_str().unwrap(),
        "--password-file",
        pw_file.to_str().unwrap(),
        "import",
        "--from-file",
        note_file.to_str().unwrap(),
    ])
    .unwrap();
    run_cli_async_with_kdf(
        import_cli,
        VaultKdfParams::fast_for_tests(),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .await
    .unwrap();

    let leak_cfg = LeakCheckConfig {
        primary_tor_check_url: Url::parse("http://echo1.tor.mock/api/ip").unwrap(),
        secondary_echo_urls: vec![Url::parse("http://echo2.tor.mock/json").unwrap()],
        timeout: Duration::from_secs(5),
    };
    let env = WithdrawCommandEnv {
        paths: &paths,
        artifacts_dir: Some(&repo_artifacts_dir()),
        bundled_state_dir: Some(&state_dir),
        leak_cfg: &leak_cfg,
        tor_mode: TorMode::external_socks5h(&socks.proxy_url()).unwrap(),
        offline: false,
        rpc_override: Some("http://anvil.mainnet.mock"),
        mainnet_rpc_override: Some("http://anvil.mainnet.mock"),
        password_file: Some(&pw_file),
    };

    let fresh_recipient = address!("0000000000000000000000000000000000CAFE02");
    assert_eq!(anvil.get_eth_balance(fresh_recipient).await, U256::ZERO);

    let gouge_req = WithdrawCommandReq {
        note_id: "n_01",
        recipient_str: &fresh_recipient.to_checksum(None),
        mode: WithdrawMode::Relayer,
        relayer_url: Some("gouge.relayer.onion"),
        max_fee_bps: 150,
        refund_str: None,
        key_file: None,
        calldata_out: None,
        auto_confirm: true,
    };
    assert!(
        execute_withdraw_command(&env, &gouge_req, &mut Vec::new(), &mut Vec::new())
            .await
            .is_err()
    );
    assert_eq!(anvil.get_eth_balance(fresh_recipient).await, U256::ZERO);

    let honest_req = WithdrawCommandReq {
        note_id: "n_01",
        recipient_str: &fresh_recipient.to_checksum(None),
        mode: WithdrawMode::Relayer,
        relayer_url: Some("honest.relayer.onion"),
        max_fee_bps: 200,
        refund_str: None,
        key_file: None,
        calldata_out: None,
        auto_confirm: true,
    };
    let mut out = Vec::new();
    execute_withdraw_command(&env, &honest_req, &mut out, &mut Vec::new())
        .await
        .unwrap();
    let out_str = String::from_utf8(out).unwrap();
    assert!(out_str.contains("mode=relayer"));

    let recipient_bal = anvil.get_eth_balance(fresh_recipient).await;
    let denom = pool_1eth.denomination_u256();
    assert!(recipient_bal > (denom * U256::from(9800u64)) / U256::from(10000u64));
    assert!(recipient_bal < denom);

    let socks_records = socks.records();
    assert!(socks_records.iter().all(|r| r.atyp_was_domain));
    assert!(socks_records
        .iter()
        .any(|r| r.target_host == "honest.relayer.onion"));
}

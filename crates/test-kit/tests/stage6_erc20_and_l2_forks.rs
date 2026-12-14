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
use twithdraw_net::leak_check::LeakCheckConfig;
use twithdraw_net::TorMode;
use twithdraw_test_kit::anvil_fork::{
    AnvilFork, ANVIL_SECOND_PRIVATE_KEY_HEX, ANVIL_SECOND_SENDER,
};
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
async fn executes_erc20_dai_relayer_withdrawal_with_eth_refund_on_mainnet_fork() {
    let state_dir = repo_state_dir();
    let snap_bytes = std::fs::read(state_dir.join("1").join("dai-100.state.gz")).unwrap();
    let base_snap = PoolSnapshot::from_compressed_bytes(&snap_bytes).unwrap();

    let anvil = AnvilFork::start(SupportedChain::Mainnet, Some(base_snap.synced_block)).await;

    let pool_dai_100 = find_pool(1, "dai", "100").unwrap();
    let pool_dai_10000 = find_pool(1, "dai", "10000").unwrap();
    let dai_token = pool_dai_100.token_address.unwrap();

    let dai_note = ParsedNote::from_parts(
        1,
        "dai",
        "100",
        NoteSecrets::from_halves([0x91; 31], [0xA2; 31]),
    )
    .unwrap();
    anvil
        .deposit_erc20_on_router(
            SupportedChain::Mainnet,
            pool_dai_100,
            pool_dai_10000.address,
            dai_note.commitment,
            Bytes::new(),
        )
        .await;

    let staked_relayer_holder: Arc<Mutex<Address>> = Arc::new(Mutex::new(Address::ZERO));
    let staked_for_relayer = Arc::clone(&staked_relayer_holder);
    let jobs_map: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let jobs_ref = Arc::clone(&jobs_map);
    let anvil_rpc_url = anvil.rpc_url.clone();

    let relayer_srv = MockHttpServer::start(move |method, path, body| {
        let staked_addr = *staked_for_relayer.lock().unwrap();
        if method == "GET" && path == "/status" {
            let status = serde_json::json!({
                "rewardAccount": staked_addr.to_checksum(None),
                "netId": 1,
                "tornadoServiceFee": 0.35,
                "ethPrices": {
                    "dai": "400000000000000"
                },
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

            let tx_hash_str = AnvilFork::send_tx_with_value_blocking_on_url(
                &anvil_rpc_url,
                staked_addr,
                SupportedChain::Mainnet.spec().router_address,
                refund,
                &calldata,
            );
            jobs_ref
                .lock()
                .unwrap()
                .insert("job_dai".to_string(), tx_hash_str);
            return (
                200,
                "application/json".into(),
                br#"{"id":"job_dai"}"#.to_vec(),
            );
        }

        if method == "GET" && path == "/v1/jobs/job_dai" {
            let tx_h = jobs_ref
                .lock()
                .unwrap()
                .get("job_dai")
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
            br#"{"IsTor":true,"IP":"185.220.101.99"}"#.to_vec(),
        )
    })
    .await;
    let tor_echo_2 = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"ip":"185.220.101.99"}"#.to_vec(),
        )
    })
    .await;

    let mut host_map = HashMap::new();
    host_map.insert("anvil.mainnet.mock".into(), anvil.addr);
    host_map.insert("dai.relayer.onion".into(), relayer_srv.addr);
    host_map.insert("echo1.tor.mock".into(), tor_echo_1.addr);
    host_map.insert("echo2.tor.mock".into(), tor_echo_2.addr);
    let socks = Socks5hStubServer::start(host_map).await;

    let dir = tempdir().unwrap();
    let app_dir = dir.path().join("app");
    let paths = AppPaths::resolve(Some(&app_dir)).unwrap();
    paths.ensure_dirs().unwrap();

    let staked_relayer = anvil.fast_first_staked_mainnet_relayer(&state_dir).await;
    *staked_relayer_holder.lock().unwrap() = staked_relayer;
    anvil.impersonate_account(staked_relayer).await;
    anvil
        .set_balance(staked_relayer, U256::from(5_000_000_000_000_000_000u128))
        .await;

    let pw_file = dir.path().join("pw.txt");
    let note_file = dir.path().join("note.txt");
    std::fs::write(&pw_file, "vault-pass\n").unwrap();
    std::fs::write(
        &note_file,
        format!("{}\n", dai_note.encode_secret_note_string().as_str()),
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

    let fresh_recipient = address!("0000000000000000000000000000000000DA1001");
    assert_eq!(anvil.get_eth_balance(fresh_recipient).await, U256::ZERO);
    assert_eq!(
        anvil.get_erc20_balance(dai_token, fresh_recipient).await,
        U256::ZERO
    );

    let req = WithdrawCommandReq {
        note_id: "n_01",
        recipient_str: &fresh_recipient.to_checksum(None),
        mode: WithdrawMode::Relayer,
        relayer_url: Some("dai.relayer.onion"),
        max_fee_bps: 1500,
        refund_str: Some("0.002"),
        key_file: None,
        calldata_out: None,
        auto_confirm: true,
    };
    execute_withdraw_command(&env, &req, &mut Vec::new(), &mut Vec::new())
        .await
        .unwrap();

    let eth_after = anvil.get_eth_balance(fresh_recipient).await;
    assert_eq!(eth_after, U256::from(2_000_000_000_000_000u128));

    let dai_after = anvil.get_erc20_balance(dai_token, fresh_recipient).await;
    assert!(dai_after > U256::from(85_000_000_000_000_000_000u128));
    assert!(dai_after < pool_dai_100.denomination_u256());
}

#[tokio::test]
async fn executes_l2_proxy_light_withdrawal_on_optimism_fork() {
    let state_dir = repo_state_dir();
    let op_snap_path = state_dir.join("10").join("eth-0.1.state.gz");
    let snap_bytes = std::fs::read(&op_snap_path).unwrap();
    let base_snap = PoolSnapshot::from_compressed_bytes(&snap_bytes).unwrap();

    let anvil = AnvilFork::start(SupportedChain::Optimism, Some(base_snap.synced_block)).await;
    anvil
        .set_balance(
            ANVIL_SECOND_SENDER,
            U256::from(5_000_000_000_000_000_000u128),
        )
        .await;

    let pool_op = find_pool(10, "eth", "0.1").unwrap();
    let op_note = ParsedNote::from_parts(
        10,
        "eth",
        "0.1",
        NoteSecrets::from_halves([0xB4; 31], [0xC5; 31]),
    )
    .unwrap();
    anvil
        .deposit_native_on_router(
            SupportedChain::Optimism,
            pool_op,
            op_note.commitment,
            Bytes::new(),
        )
        .await;

    let tor_echo_1 = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"IsTor":true,"IP":"185.220.101.44"}"#.to_vec(),
        )
    })
    .await;
    let tor_echo_2 = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"ip":"185.220.101.44"}"#.to_vec(),
        )
    })
    .await;

    let mut host_map = HashMap::new();
    host_map.insert("anvil.op.mock".into(), anvil.addr);
    host_map.insert("echo1.tor.mock".into(), tor_echo_1.addr);
    host_map.insert("echo2.tor.mock".into(), tor_echo_2.addr);
    let socks = Socks5hStubServer::start(host_map).await;

    let dir = tempdir().unwrap();
    let app_dir = dir.path().join("app");
    let paths = AppPaths::resolve(Some(&app_dir)).unwrap();
    paths.ensure_dirs().unwrap();

    let pw_file = dir.path().join("pw.txt");
    let key_file = dir.path().join("sk.txt");
    let note_file = dir.path().join("note.txt");
    std::fs::write(&pw_file, "vault-pass\n").unwrap();
    std::fs::write(&key_file, format!("{ANVIL_SECOND_PRIVATE_KEY_HEX}\n")).unwrap();
    std::fs::write(
        &note_file,
        format!("{}\n", op_note.encode_secret_note_string().as_str()),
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
        rpc_override: Some("http://anvil.op.mock"),
        mainnet_rpc_override: None,
        password_file: Some(&pw_file),
    };

    let fresh_recipient = address!("00000000000000000000000000000000000A0010");
    assert_eq!(anvil.get_eth_balance(fresh_recipient).await, U256::ZERO);

    let req = WithdrawCommandReq {
        note_id: "n_01",
        recipient_str: &fresh_recipient.to_checksum(None),
        mode: WithdrawMode::SelfSign,
        relayer_url: None,
        max_fee_bps: 150,
        refund_str: None,
        key_file: Some(&key_file),
        calldata_out: None,
        auto_confirm: true,
    };
    execute_withdraw_command(&env, &req, &mut Vec::new(), &mut Vec::new())
        .await
        .unwrap();

    assert_eq!(
        anvil.get_eth_balance(fresh_recipient).await,
        pool_op.denomination_u256()
    );
}

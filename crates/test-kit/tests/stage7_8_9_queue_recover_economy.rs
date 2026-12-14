use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_sol_types::SolCall;
use clap::Parser;
use rand::rngs::OsRng;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use twithdraw::paths::AppPaths;
use twithdraw::queue_exec::{execute_queue_plan, execute_queue_run, QueuePlanArgs};
use twithdraw::withdraw_exec::WithdrawCommandEnv;
use twithdraw::{run_cli_async_with_kdf, Cli, ScheduleMode, WithdrawMode};
use twithdraw_core::batch::derive_eth_recipients_from_mnemonic;
use twithdraw_core::contracts::ITornadoRouter;
use twithdraw_core::note::{NoteSecrets, ParsedNote};
use twithdraw_core::recovery::{
    encrypt_note_for_backup, encryption_public_key_from_secret, parse_recovery_secret_key,
};
use twithdraw_core::registry::{find_pool, SupportedChain};
use twithdraw_core::snapshot::PoolSnapshot;
use twithdraw_core::vault::{QueueItemState, VaultKdfParams};
use twithdraw_net::leak_check::LeakCheckConfig;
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
async fn recovers_echoer_backups_enforces_batch_schedule_hygiene_and_executes_economy_mode() {
    let state_dir = repo_state_dir();
    let snap_bytes = std::fs::read(state_dir.join("1").join("eth-0.1.state.gz")).unwrap();
    let base_snap = PoolSnapshot::from_compressed_bytes(&snap_bytes).unwrap();

    let anvil = AnvilFork::start(SupportedChain::Mainnet, Some(base_snap.synced_block)).await;
    let start_fork_block = base_snap.synced_block + 1;

    let pool_01 = find_pool(1, "eth", "0.1").unwrap();
    let note_1 = ParsedNote::from_parts(
        1,
        "eth",
        "0.1",
        NoteSecrets::from_halves([0xD1; 31], [0xE1; 31]),
    )
    .unwrap();
    let note_2 = ParsedNote::from_parts(
        1,
        "eth",
        "0.1",
        NoteSecrets::from_halves([0xD2; 31], [0xE2; 31]),
    )
    .unwrap();
    let decoy_note = ParsedNote::from_parts(
        1,
        "eth",
        "0.1",
        NoteSecrets::from_halves([0xD3; 31], [0xE3; 31]),
    )
    .unwrap();

    let user_recovery_key_hex =
        "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
    let other_recovery_key_hex =
        "0x7777777777777777777777777777777777777777777777777777777777777777";
    let user_rec_sk = parse_recovery_secret_key(user_recovery_key_hex).unwrap();
    let other_rec_sk = parse_recovery_secret_key(other_recovery_key_hex).unwrap();
    let user_enc_pk = encryption_public_key_from_secret(&user_rec_sk);
    let other_enc_pk = encryption_public_key_from_secret(&other_rec_sk);

    let enc_blob_1 = encrypt_note_for_backup(
        &user_enc_pk,
        note_1.encode_secret_note_string().as_str(),
        &mut OsRng,
    )
    .unwrap();
    let echoer_style_note_2 = format!(
        "{:#x}-0x{}{}",
        pool_01.address,
        hex::encode(note_2.secrets.nullifier_bytes()),
        hex::encode(note_2.secrets.secret_bytes())
    );
    let enc_blob_2 =
        encrypt_note_for_backup(&user_enc_pk, &echoer_style_note_2, &mut OsRng).unwrap();
    let enc_decoy = encrypt_note_for_backup(
        &other_enc_pk,
        decoy_note.encode_secret_note_string().as_str(),
        &mut OsRng,
    )
    .unwrap();

    anvil
        .deposit_native_on_router(
            SupportedChain::Mainnet,
            pool_01,
            note_1.commitment,
            Bytes::from(enc_blob_1),
        )
        .await;
    anvil
        .deposit_native_on_router(
            SupportedChain::Mainnet,
            pool_01,
            note_2.commitment,
            Bytes::from(enc_blob_2),
        )
        .await;
    anvil
        .deposit_native_on_router(
            SupportedChain::Mainnet,
            pool_01,
            decoy_note.commitment,
            Bytes::from(enc_decoy),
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
                .insert("job_econ".to_string(), tx_hash_str);
            return (
                200,
                "application/json".into(),
                br#"{"id":"job_econ"}"#.to_vec(),
            );
        }

        if method == "GET" && path == "/v1/jobs/job_econ" {
            let tx_h = jobs_ref
                .lock()
                .unwrap()
                .get("job_econ")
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
            br#"{"IsTor":true,"IP":"185.220.101.77"}"#.to_vec(),
        )
    })
    .await;
    let tor_echo_2 = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"ip":"185.220.101.77"}"#.to_vec(),
        )
    })
    .await;

    let mut host_map = HashMap::new();
    host_map.insert("anvil.mainnet.mock".into(), anvil.addr);
    host_map.insert("econ.relayer.onion".into(), relayer_srv.addr);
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
    let rec_key_file = dir.path().join("recovery_key.txt");
    let seed_file = dir.path().join("seed.txt");
    std::fs::write(&pw_file, "vault-pass\n").unwrap();
    std::fs::write(&rec_key_file, format!("{user_recovery_key_hex}\n")).unwrap();
    let test_mnemonic = "velvetorbit7391kestrel9284cipher1102prism8473quartz5519anchor6620";
    let test_mnemonic = format!(
        "{test_mnemonic} alpha1 bravo2 charlie3 delta4 echo5 foxtrot6 golf7 hotel8 india9 juliet10 kilo11"
    );
    std::fs::write(&seed_file, format!("{test_mnemonic}\n")).unwrap();

    let rec_sync_cli = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        app_dir.to_str().unwrap(),
        "--tor-socks",
        &socks.proxy_url(),
        "--rpc",
        "http://anvil.mainnet.mock",
        "recover",
        "sync",
        "--from-block",
        &start_fork_block.to_string(),
    ])
    .unwrap();
    run_cli_async_with_kdf(
        rec_sync_cli,
        VaultKdfParams::fast_for_tests(),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .await
    .unwrap();

    let rec_dec_cli = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--offline",
        "--data-dir",
        app_dir.to_str().unwrap(),
        "--password-file",
        pw_file.to_str().unwrap(),
        "recover",
        "decrypt",
        "--from-wallet-key",
        "--key-file",
        rec_key_file.to_str().unwrap(),
    ])
    .unwrap();
    let mut dec_out = Vec::new();
    run_cli_async_with_kdf(
        rec_dec_cli,
        VaultKdfParams::fast_for_tests(),
        &mut dec_out,
        &mut Vec::new(),
    )
    .await
    .unwrap();
    let dec_str = String::from_utf8(dec_out).unwrap();
    assert!(dec_str.contains("recovered 2 note(s) into vault (2 new"));

    let missing_mode_args = QueuePlanArgs {
        ids_csv: Some("n_01,n_02"),
        all_unspent: false,
        to_csv: None,
        recipients_file: None,
        recipients_from_seed: true,
        seed_file: Some(&seed_file),
        schedule_mode: None,
        via: WithdrawMode::Relayer,
        max_fee_bps: 300,
        economy_relay_then_self: false,
        auto_confirm: true,
    };
    let mut err_explain = Vec::new();
    assert!(execute_queue_plan(
        &paths,
        Some(&state_dir),
        Some(&pw_file),
        &missing_mode_args,
        &mut Vec::new(),
        &mut err_explain,
    )
    .is_err());
    let explain_text = String::from_utf8(err_explain).unwrap();
    assert!(explain_text.contains("fast-session"));
    assert!(explain_text.contains("rare-pool-spread"));

    let dup_args = QueuePlanArgs {
        ids_csv: Some("n_01,n_02"),
        all_unspent: false,
        to_csv: Some(
            "0x0000000000000000000000000000000000009999,0x0000000000000000000000000000000000009999",
        ),
        recipients_file: None,
        recipients_from_seed: false,
        seed_file: None,
        schedule_mode: Some(ScheduleMode::FastSession),
        via: WithdrawMode::Relayer,
        max_fee_bps: 300,
        economy_relay_then_self: false,
        auto_confirm: true,
    };
    assert!(execute_queue_plan(
        &paths,
        Some(&state_dir),
        Some(&pw_file),
        &dup_args,
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .is_err());

    let econ_plan_args = QueuePlanArgs {
        ids_csv: Some("n_01,n_02"),
        all_unspent: false,
        to_csv: None,
        recipients_file: None,
        recipients_from_seed: true,
        seed_file: Some(&seed_file),
        schedule_mode: Some(ScheduleMode::RarePoolSpread),
        via: WithdrawMode::Relayer,
        max_fee_bps: 500,
        economy_relay_then_self: true,
        auto_confirm: true,
    };
    let mut plan_stderr = Vec::new();
    execute_queue_plan(
        &paths,
        Some(&state_dir),
        Some(&pw_file),
        &econ_plan_args,
        &mut Vec::new(),
        &mut plan_stderr,
    )
    .unwrap();
    assert!(String::from_utf8(plan_stderr)
        .unwrap()
        .contains("ECONOMY MODE PRIVACY WARNING"));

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

    let mut early_out = Vec::new();
    execute_queue_run(
        &env,
        Some("econ.relayer.onion"),
        None,
        Some(1),
        &mut early_out,
        &mut Vec::new(),
    )
    .await
    .unwrap();
    assert!(String::from_utf8(early_out)
        .unwrap()
        .contains("executed=0, remaining_scheduled=2"));

    let mut due_out = Vec::new();
    execute_queue_run(
        &env,
        Some("econ.relayer.onion"),
        None,
        Some(u64::MAX / 2),
        &mut due_out,
        &mut Vec::new(),
    )
    .await
    .unwrap();
    let due_str = String::from_utf8(due_out).unwrap();
    assert!(due_str.contains("executed=2, remaining_scheduled=0"));
    assert!(due_str.contains("swept remaining economy gas balance"));

    let expected_recipients =
        derive_eth_recipients_from_mnemonic(&test_mnemonic, "", 0, 2).unwrap();
    let bal_0 = anvil.get_eth_balance(expected_recipients[0]).await;
    let bal_1 = anvil.get_eth_balance(expected_recipients[1]).await;
    assert_eq!(bal_1, pool_01.denomination_u256());
    assert!(bal_0 > U256::from(70_000_000_000_000_000u128));

    let final_sess =
        twithdraw::vault_store::VaultSession::open_existing(&paths.vault_file, Some(&pw_file))
            .unwrap();
    assert!(final_sess
        .data
        .queue
        .iter()
        .all(|q| matches!(q.state, QueueItemState::Completed { .. })
            && q.economy_gas_key_hex.is_none()));
}

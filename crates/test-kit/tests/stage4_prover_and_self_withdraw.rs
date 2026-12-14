use alloy_primitives::{address, Address, Bytes, U256};
use alloy_sol_types::SolCall;
use clap::Parser;
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use tempfile::tempdir;
use twithdraw::artifacts_loader::load_verified_artifacts;
use twithdraw::paths::AppPaths;
use twithdraw::withdraw_exec::{execute_withdraw_command, WithdrawCommandEnv, WithdrawCommandReq};
use twithdraw::{run_cli_async_with_kdf, Cli, WithdrawMode};
use twithdraw_core::contracts::IVerifier;
use twithdraw_core::merkle::MerkleTree;
use twithdraw_core::note::{NoteSecrets, ParsedNote};
use twithdraw_core::prover::VerifiedProverArtifacts;
use twithdraw_core::registry::{find_pool, SupportedChain};
use twithdraw_core::snapshot::PoolSnapshot;
use twithdraw_core::vault::{NoteSpentState, VaultKdfParams};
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

#[test]
fn rejects_single_byte_tampering_in_bundled_artifacts_before_proving() {
    let art_dir = repo_artifacts_dir();
    let mut circuit_gz = std::fs::read(art_dir.join("tornado.json.gz")).unwrap();
    let mut pkey_gz = std::fs::read(art_dir.join("tornadoProvingKey.bin.gz")).unwrap();

    let circuit_raw = twithdraw_core::prover::maybe_gunzip(&circuit_gz).unwrap();
    let pkey_raw = twithdraw_core::prover::maybe_gunzip(&pkey_gz).unwrap();

    let mut tampered_circuit_raw = circuit_raw.clone();
    tampered_circuit_raw[100] ^= 0x01;
    assert!(VerifiedProverArtifacts::from_possibly_compressed_bytes(
        &tampered_circuit_raw,
        &pkey_raw
    )
    .is_err());

    let mut tampered_pkey_raw = pkey_raw.clone();
    tampered_pkey_raw[512] ^= 0x01;
    assert!(VerifiedProverArtifacts::from_possibly_compressed_bytes(
        &circuit_raw,
        &tampered_pkey_raw
    )
    .is_err());

    let mid_c = circuit_gz.len() / 2;
    circuit_gz[mid_c] ^= 0xFF;
    assert!(
        VerifiedProverArtifacts::from_possibly_compressed_bytes(&circuit_gz, &pkey_gz).is_err()
    );

    let mid_p = pkey_gz.len() / 2;
    pkey_gz[mid_p] ^= 0xFF;
    assert!(
        VerifiedProverArtifacts::from_possibly_compressed_bytes(&circuit_raw, &pkey_gz).is_err()
    );
}

#[tokio::test]
async fn proves_and_executes_self_signed_eth_withdrawal_on_live_mainnet_anvil_fork() {
    let state_dir = repo_state_dir();
    let snap_bytes = std::fs::read(state_dir.join("1").join("eth-0.1.state.gz")).unwrap();
    let base_snap = PoolSnapshot::from_compressed_bytes(&snap_bytes).unwrap();

    let anvil = AnvilFork::start(SupportedChain::Mainnet, Some(base_snap.synced_block)).await;
    anvil
        .set_balance(
            ANVIL_SECOND_SENDER,
            U256::from(5_000_000_000_000_000_000u128),
        )
        .await;

    let (_, _, artifacts) =
        load_verified_artifacts(Some(&repo_artifacts_dir()), &state_dir).unwrap();

    for amount in ["0.1", "1", "10", "100"] {
        let pool_check = find_pool(1, "eth", amount).unwrap();
        let note_tmp = ParsedNote::from_parts(
            1,
            "eth",
            amount,
            NoteSecrets::from_halves([0x21; 31], [0x43; 31]),
        )
        .unwrap();
        let tree_tmp = MerkleTree::from_commitments(&[note_tmp.commitment]).unwrap();
        let mproof = tree_tmp.proof_for_index(0).unwrap();
        let recipient_tmp = address!("1111111111111111111111111111111111111111");
        let verified = artifacts
            .prove_withdrawal(
                &note_tmp.secrets,
                &mproof,
                recipient_tmp,
                Address::ZERO,
                U256::ZERO,
                U256::ZERO,
                &mut OsRng,
            )
            .unwrap();

        let verifier_addr: Address = {
            let v_res = anvil
                .rpc_call(
                    "eth_call",
                    serde_json::json!([
                        {
                            "to": format!("{:#x}", pool_check.address),
                            "data": format!("0x{}", hex::encode(twithdraw_core::contracts::ITornadoInstance::verifierCall {}.abi_encode()))
                        },
                        "latest"
                    ]),
                )
                .await
                .unwrap();
            let raw = hex::decode(v_res.as_str().unwrap().trim_start_matches("0x")).unwrap();
            twithdraw_core::contracts::ITornadoInstance::verifierCall::abi_decode_returns(&raw)
                .unwrap()
        };

        let pub_words = [
            U256::from_be_bytes(verified.root.0),
            U256::from_be_bytes(verified.nullifier_hash.0),
            U256::from_be_slice(recipient_tmp.as_slice()),
            U256::ZERO,
            U256::ZERO,
            U256::ZERO,
        ];
        let v_call = IVerifier::verifyProofCall {
            proof: Bytes::copy_from_slice(&verified.solidity_proof),
            input: pub_words,
        }
        .abi_encode();
        let onchain_ok = anvil
            .rpc_call(
                "eth_call",
                serde_json::json!([
                    {
                        "to": format!("{verifier_addr:#x}"),
                        "data": format!("0x{}", hex::encode(v_call)),
                    },
                    "latest"
                ]),
            )
            .await
            .unwrap();
        let ok_bool = IVerifier::verifyProofCall::abi_decode_returns(
            &hex::decode(onchain_ok.as_str().unwrap().trim_start_matches("0x")).unwrap(),
        )
        .unwrap();
        assert!(
            ok_bool,
            "Mainnet Verifier.sol rejected proof for {amount} ETH"
        );
    }

    let pool_01 = find_pool(1, "eth", "0.1").unwrap();
    let fresh_note = ParsedNote::from_parts(
        1,
        "eth",
        "0.1",
        NoteSecrets::from_halves([0x7A; 31], [0x8B; 31]),
    )
    .unwrap();
    anvil
        .deposit_native_on_router(
            SupportedChain::Mainnet,
            pool_01,
            fresh_note.commitment,
            Bytes::new(),
        )
        .await;

    let tor_echo_1 = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"IsTor":true,"IP":"185.220.101.55"}"#.to_vec(),
        )
    })
    .await;
    let tor_echo_2 = MockHttpServer::start(|_, _, _| {
        (
            200,
            "application/json".into(),
            br#"{"ip":"185.220.101.55"}"#.to_vec(),
        )
    })
    .await;

    let mut host_map = HashMap::new();
    host_map.insert("anvil.mainnet.mock".into(), anvil.addr);
    host_map.insert("echo1.tor.mock".into(), tor_echo_1.addr);
    host_map.insert("echo2.tor.mock".into(), tor_echo_2.addr);
    let socks = Socks5hStubServer::start(host_map).await;

    let dir = tempdir().unwrap();
    let app_dir = dir.path().join("app");
    let pw_file = dir.path().join("pw.txt");
    let key_file = dir.path().join("sender_sk.txt");
    let note_file = dir.path().join("note.txt");
    let calldata_file = dir.path().join("calldata.json");

    std::fs::write(&pw_file, "vault-secret-pass\n").unwrap();
    std::fs::write(&key_file, format!("{ANVIL_SECOND_PRIVATE_KEY_HEX}\n")).unwrap();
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

    let recipient = address!("0000000000000000000000000000000000BEEF01");
    let bal_before = anvil.get_eth_balance(recipient).await;
    assert_eq!(bal_before, U256::ZERO);

    let paths = AppPaths::resolve(Some(&app_dir)).unwrap();
    paths.ensure_dirs().unwrap();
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

    let calldata_req = WithdrawCommandReq {
        note_id: "n_01",
        recipient_str: &recipient.to_checksum(None),
        mode: WithdrawMode::Calldata,
        relayer_url: None,
        max_fee_bps: 150,
        refund_str: None,
        key_file: None,
        calldata_out: Some(&calldata_file),
        auto_confirm: true,
    };
    execute_withdraw_command(&env, &calldata_req, &mut Vec::new(), &mut Vec::new())
        .await
        .unwrap();
    assert!(calldata_file.is_file());

    let mut withdraw_out = Vec::new();
    let mut withdraw_err = Vec::new();
    let self_req = WithdrawCommandReq {
        note_id: "n_01",
        recipient_str: &recipient.to_checksum(None),
        mode: WithdrawMode::SelfSign,
        relayer_url: None,
        max_fee_bps: 150,
        refund_str: None,
        key_file: Some(&key_file),
        calldata_out: None,
        auto_confirm: true,
    };
    execute_withdraw_command(&env, &self_req, &mut withdraw_out, &mut withdraw_err)
        .await
        .unwrap();

    let out_str = String::from_utf8(withdraw_out).unwrap();
    assert!(out_str.contains("withdrawn note=n_01 mode=self-sign tx_hash=0x"));

    let bal_after = anvil.get_eth_balance(recipient).await;
    assert_eq!(bal_after, pool_01.denomination_u256());

    anvil.mine_blocks(15).await;

    let sync_cli = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        app_dir.to_str().unwrap(),
        "--password-file",
        pw_file.to_str().unwrap(),
        "--tor-socks",
        &socks.proxy_url(),
        "--rpc",
        "http://anvil.mainnet.mock",
        "sync",
        "--vault-pools",
    ])
    .unwrap();
    run_cli_async_with_kdf(
        sync_cli,
        VaultKdfParams::fast_for_tests(),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .await
    .unwrap();

    let sess =
        twithdraw::vault_store::VaultSession::open_existing(&paths.vault_file, Some(&pw_file))
            .unwrap();
    assert!(matches!(
        sess.data.notes[0].spent_state,
        NoteSpentState::Spent { .. }
    ));

    let socks_records = socks.records();
    assert!(socks_records.iter().all(|r| r.atyp_was_domain));
    assert!(socks_records
        .iter()
        .any(|r| r.username.as_deref() == Some("tw-note-n_01")));
}

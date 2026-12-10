use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use clap::Parser;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use twithdraw::{run_cli_async_with_kdf, Cli};
use twithdraw_core::contracts::ITornadoInstance;
use twithdraw_core::merkle::MerkleTree;
use twithdraw_core::note::{NoteSecrets, ParsedNote};
use twithdraw_core::registry::{find_pool, SupportedChain};
use twithdraw_core::snapshot::PoolSnapshot;
use twithdraw_core::vault::{NoteSpentState, VaultKdfParams};
use twithdraw_net::chainlist::{RpcEndpointEntry, TrackingPolicy};
use twithdraw_net::pool_sync::sync_pool_delta;
use twithdraw_net::rpc_pool::TorRpcPool;
use twithdraw_net::tor_http::TorHttpClient;
use twithdraw_net::{NetError, TorMode};
use twithdraw_test_kit::socks5h_stub::Socks5hStubServer;
use twithdraw_test_kit::MockHttpServer;

fn make_deposit_log_json(
    pool_addr: Address,
    commitment: B256,
    leaf_index: u32,
    block_number: u64,
    block_hash: B256,
) -> Value {
    let data = (leaf_index, U256::from(1_700_000_000u64)).abi_encode_params();
    serde_json::json!({
        "address": format!("{pool_addr:#x}"),
        "topics": [
            format!("{:#x}", ITornadoInstance::Deposit::SIGNATURE_HASH),
            format!("{commitment:#x}")
        ],
        "data": format!("0x{}", hex::encode(data)),
        "blockNumber": format!("0x{block_number:x}"),
        "blockHash": format!("{block_hash:#x}"),
        "transactionHash": format!("{:#x}", B256::repeat_byte(0x55)),
        "logIndex": "0x0"
    })
}

fn make_withdrawal_log_json(
    pool_addr: Address,
    recipient: Address,
    nullifier_hash: B256,
    relayer: Address,
    block_number: u64,
    block_hash: B256,
) -> Value {
    let data = (recipient, nullifier_hash, U256::ZERO).abi_encode_params();
    let mut relayer_topic = [0u8; 32];
    relayer_topic[12..].copy_from_slice(relayer.as_slice());
    serde_json::json!({
        "address": format!("{pool_addr:#x}"),
        "topics": [
            format!("{:#x}", ITornadoInstance::Withdrawal::SIGNATURE_HASH),
            format!("{:#x}", B256::from(relayer_topic))
        ],
        "data": format!("0x{}", hex::encode(data)),
        "blockNumber": format!("0x{block_number:x}"),
        "blockHash": format!("{block_hash:#x}"),
        "transactionHash": format!("{:#x}", B256::repeat_byte(0x77)),
        "logIndex": "0x1"
    })
}

#[tokio::test]
async fn seeds_from_bundled_snapshot_handles_reorg_and_computes_offline_status_with_zero_is_spent()
{
    let pool_spec = find_pool(1, "eth", "0.1").unwrap();
    let note_a = ParsedNote::from_parts(
        1,
        "eth",
        "0.1",
        NoteSecrets::from_halves([0x11; 31], [0x22; 31]),
    )
    .unwrap();
    let note_b = ParsedNote::from_parts(
        1,
        "eth",
        "0.1",
        NoteSecrets::from_halves([0x33; 31], [0x44; 31]),
    )
    .unwrap();

    let dir = tempdir().unwrap();
    let bundled_root = dir.path().join("bundled_state");
    let bundled_chain_dir = bundled_root.join("1");
    std::fs::create_dir_all(&bundled_chain_dir).unwrap();

    let bundled_snap = PoolSnapshot {
        chain_id: 1,
        pool_address: pool_spec.address,
        finalized_block: 10_000_000,
        synced_block: 10_000_000,
        synced_block_hash: None,
        finalized_commitments: vec![note_a.commitment],
        finalized_deposit_blocks: vec![9_500_000],
        finalized_spent: Vec::new(),
        tail_blocks: Vec::new(),
    };
    std::fs::write(
        bundled_chain_dir.join("eth-0.1.state.gz"),
        bundled_snap.to_compressed_bytes().unwrap(),
    )
    .unwrap();

    let tree_two = MerkleTree::from_commitments(&[note_a.commitment, note_b.commitment]).unwrap();
    let valid_root = tree_two.root_b256();

    #[derive(Clone)]
    struct MockChainState {
        head: u64,
        head_hash: B256,
        include_withdrawal: bool,
        forged_leaf: bool,
        known_root: B256,
        next_index: u32,
    }

    let state = Arc::new(Mutex::new(MockChainState {
        head: 10_000_005,
        head_hash: B256::repeat_byte(0xA1),
        include_withdrawal: true,
        forged_leaf: false,
        known_root: valid_root,
        next_index: 2,
    }));
    let is_spent_calls = Arc::new(AtomicUsize::new(0));
    let rpc_hits = Arc::new(AtomicUsize::new(0));

    let st_ref = Arc::clone(&state);
    let spent_ref = Arc::clone(&is_spent_calls);
    let hits_ref = Arc::clone(&rpc_hits);
    let pool_addr = pool_spec.address;
    let comm_b = note_b.commitment;
    let nh_a = note_a.nullifier_hash;

    let rpc_srv = MockHttpServer::start(move |_, _, body| {
        hits_ref.fetch_add(1, Ordering::SeqCst);
        let req: Value = serde_json::from_slice(&body).unwrap();
        let method = req["method"].as_str().unwrap_or("");
        let st = st_ref.lock().unwrap().clone();

        let resp = match method {
            "eth_chainId" => serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x1"}),
            "eth_blockNumber" => {
                serde_json::json!({"jsonrpc":"2.0","id":1,"result": format!("0x{:x}", st.head)})
            }
            "eth_getBlockByNumber" => {
                let blk_hex = req["params"][0].as_str().unwrap_or("0x0");
                serde_json::json!({
                    "jsonrpc":"2.0",
                    "id":1,
                    "result": {
                        "number": blk_hex,
                        "hash": format!("{:#x}", st.head_hash),
                        "timestamp": "0x65000000"
                    }
                })
            }
            "eth_getLogs" => {
                let filter = &req["params"][0];
                let from_b = u64::from_str_radix(
                    filter["fromBlock"].as_str().unwrap().trim_start_matches("0x"),
                    16,
                )
                .unwrap();
                let to_b = u64::from_str_radix(
                    filter["toBlock"].as_str().unwrap().trim_start_matches("0x"),
                    16,
                )
                .unwrap();
                let mut logs = Vec::new();
                if from_b <= 10_000_002 && 10_000_002 <= to_b {
                    let leaf_comm = if st.forged_leaf {
                        B256::repeat_byte(0x07)
                    } else {
                        comm_b
                    };
                    logs.push(make_deposit_log_json(
                        pool_addr,
                        leaf_comm,
                        1,
                        10_000_002,
                        st.head_hash,
                    ));
                }
                if st.include_withdrawal && from_b <= 10_000_004 && 10_000_004 <= to_b {
                    logs.push(make_withdrawal_log_json(
                        pool_addr,
                        Address::repeat_byte(0x99),
                        nh_a,
                        Address::ZERO,
                        10_000_004,
                        st.head_hash,
                    ));
                }
                serde_json::json!({"jsonrpc":"2.0","id":1,"result": logs})
            }
            "eth_call" => {
                let call_data_hex = req["params"][0]["data"].as_str().unwrap_or("");
                if call_data_hex.starts_with("0xe5285dcf") || call_data_hex.starts_with("0x5a129efe") {
                    spent_ref.fetch_add(1, Ordering::SeqCst);
                }
                let next_sel = format!("0x{}", hex::encode(ITornadoInstance::nextIndexCall::SELECTOR));
                let known_sel =
                    format!("0x{}", hex::encode(ITornadoInstance::isKnownRootCall::SELECTOR));
                if call_data_hex.starts_with(&next_sel) {
                    let enc = st.next_index.abi_encode();
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result": format!("0x{}", hex::encode(enc))})
                } else if call_data_hex.starts_with(&known_sel) {
                    let raw = hex::decode(call_data_hex.trim_start_matches("0x")).unwrap();
                    let decoded = ITornadoInstance::isKnownRootCall::abi_decode(&raw).unwrap();
                    let ok = decoded.root == st.known_root;
                    let enc = ok.abi_encode();
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result": format!("0x{}", hex::encode(enc))})
                } else {
                    let enc = pool_spec.denomination_u256().abi_encode();
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result": format!("0x{}", hex::encode(enc))})
                }
            }
            _ => serde_json::json!({"jsonrpc":"2.0","id":1,"result":null}),
        };
        (200, "application/json".into(), serde_json::to_vec(&resp).unwrap())
    })
    .await;

    let mut host_map = HashMap::new();
    host_map.insert("sync.rpc.mock".into(), rpc_srv.addr);
    let socks = Socks5hStubServer::start(host_map).await;
    let tor = TorHttpClient::connect(TorMode::external_socks5h(&socks.proxy_url()).unwrap())
        .await
        .unwrap();
    let rpc_pool = TorRpcPool::new(
        tor,
        SupportedChain::Mainnet,
        vec![RpcEndpointEntry {
            url: "http://sync.rpc.mock".into(),
            operator: "sync.mock".into(),
            tracking: TrackingPolicy::None,
            source: "test".into(),
        }],
    )
    .unwrap();

    let app_dir = dir.path().join("app");
    let cache_dir = app_dir.join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    state.lock().unwrap().forged_leaf = true;
    let forged_res = sync_pool_delta(&rpc_pool, &cache_dir, pool_spec, Some(&bundled_root)).await;
    assert!(matches!(
        forged_res,
        Err(NetError::RootMismatchAgainstContract { .. })
    ));

    state.lock().unwrap().forged_leaf = false;
    let outcome1 = sync_pool_delta(&rpc_pool, &cache_dir, pool_spec, Some(&bundled_root))
        .await
        .unwrap();
    assert_eq!(outcome1.from_block, 10_000_001);
    assert_eq!(outcome1.snapshot.total_leaves(), 2);

    let pw_file = dir.path().join("pw.txt");
    let notes_file = dir.path().join("notes.txt");
    std::fs::write(&pw_file, "test-passphrase\n").unwrap();
    std::fs::write(
        &notes_file,
        format!(
            "{}\n{}\n",
            note_a.encode_secret_note_string().as_str(),
            note_b.encode_secret_note_string().as_str()
        ),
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
        notes_file.to_str().unwrap(),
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

    let hits_before_status = rpc_hits.load(Ordering::SeqCst);
    let status_cli = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--offline",
        "--data-dir",
        app_dir.to_str().unwrap(),
        "--password-file",
        pw_file.to_str().unwrap(),
        "status",
    ])
    .unwrap();
    let mut out = Vec::new();
    run_cli_async_with_kdf(
        status_cli,
        VaultKdfParams::fast_for_tests(),
        &mut out,
        &mut Vec::new(),
    )
    .await
    .unwrap();
    let status_text = String::from_utf8(out).unwrap();
    assert!(status_text.contains("CONFIRMING (block 10000004)"));
    assert!(status_text.contains("UNSPENT"));
    assert_eq!(rpc_hits.load(Ordering::SeqCst), hits_before_status);
    assert_eq!(is_spent_calls.load(Ordering::SeqCst), 0);

    {
        let mut guard = state.lock().unwrap();
        guard.head = 10_000_006;
        guard.head_hash = B256::repeat_byte(0xB2);
        guard.include_withdrawal = false;
    }
    let reorg_outcome = sync_pool_delta(&rpc_pool, &cache_dir, pool_spec, Some(&bundled_root))
        .await
        .unwrap();
    assert!(reorg_outcome.reorg_rolled_back);

    let session_check = twithdraw::vault_store::VaultSession::open_existing(
        &app_dir.join("vault.enc"),
        Some(&pw_file),
    )
    .unwrap();
    let eval_after_reorg = reorg_outcome
        .snapshot
        .evaluate_note(&session_check.data.notes[0], 12);
    assert_eq!(eval_after_reorg.spent_state, NoteSpentState::Unspent);

    {
        let mut guard = state.lock().unwrap();
        guard.head = 10_000_020;
        guard.head_hash = B256::repeat_byte(0xC3);
        guard.include_withdrawal = true;
    }
    {
        let mut guard = state.lock().unwrap();
        guard.head_hash = B256::repeat_byte(0xD4);
    }
    let confirmed_outcome = sync_pool_delta(&rpc_pool, &cache_dir, pool_spec, Some(&bundled_root))
        .await
        .unwrap();
    assert!(confirmed_outcome.reorg_rolled_back);
    let eval_confirmed = confirmed_outcome
        .snapshot
        .evaluate_note(&session_check.data.notes[0], 12);
    assert!(matches!(
        eval_confirmed.spent_state,
        NoteSpentState::Spent {
            withdrawal_block: 10_000_004,
            ..
        }
    ));
    assert_eq!(is_spent_calls.load(Ordering::SeqCst), 0);
}

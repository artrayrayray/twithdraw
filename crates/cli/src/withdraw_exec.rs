use crate::artifacts_loader::load_verified_artifacts;
use crate::paths::{redact_user_path, AppPaths};
use crate::secret_input::{prompt_hidden, read_secret_from_file};
use crate::vault_store::{atomic_write_file, VaultSession};
use crate::{CliError, WithdrawMode};
use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use rand::rngs::OsRng;
use serde::Serialize;
use std::io::{BufRead, Write};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;
use tracing::{info, warn};
use twithdraw_core::batch::compute_blended_gas_profile;
use twithdraw_core::contracts::ITornadoInstance;
use twithdraw_core::events::{decode_pool_event, DecodedPoolEvent};
use twithdraw_core::prover::VerifiedWithdrawalProof;
use twithdraw_core::registry::{find_pool, PoolSpec, SupportedChain};
use twithdraw_core::relayer::pick_weighted_relayer;
use twithdraw_core::tx::{
    address_from_private_key, encode_router_withdraw_calldata, parse_private_key_hex,
    sign_eip1559_transaction, Eip1559TxParams,
};
use twithdraw_core::vault::NoteSpentState;
use twithdraw_net::chainlist::resolve_chain_endpoints;
use twithdraw_net::leak_check::{verify_tor_exit, LeakCheckConfig};
use twithdraw_net::pool_sync::sync_pool_delta;
use twithdraw_net::relayer_client::{
    discover_and_quote_relayers, poll_relayer_job_for_tx_hash, submit_withdrawal_to_relayer,
    RelayerSubmissionOutcome,
};
use twithdraw_net::rpc_pool::TorRpcPool;
use twithdraw_net::tor_http::TorHttpClient;
use twithdraw_net::{redact_rpc_url, StreamIsolationKey, TorMode};

#[derive(Serialize)]
struct CalldataBundle {
    chain_id: u64,
    chain: String,
    pool: String,
    router_to: String,
    value_wei: String,
    calldata: String,
    nullifier_hash: String,
    root: String,
    recipient: String,
}

pub struct WithdrawCommandEnv<'a> {
    pub paths: &'a AppPaths,
    pub artifacts_dir: Option<&'a Path>,
    pub bundled_state_dir: Option<&'a Path>,
    pub leak_cfg: &'a LeakCheckConfig,
    pub tor_mode: TorMode,
    pub offline: bool,
    pub rpc_override: Option<&'a str>,
    pub mainnet_rpc_override: Option<&'a str>,
    pub password_file: Option<&'a Path>,
}

pub struct WithdrawCommandReq<'a> {
    pub note_id: &'a str,
    pub recipient_str: &'a str,
    pub mode: WithdrawMode,
    pub relayer_url: Option<&'a str>,
    pub max_fee_bps: u32,
    pub refund_str: Option<&'a str>,
    pub key_file: Option<&'a Path>,
    pub calldata_out: Option<&'a Path>,
    pub auto_confirm: bool,
}

pub async fn execute_withdraw_command<W: Write, E: Write>(
    env: &WithdrawCommandEnv<'_>,
    req: &WithdrawCommandReq<'_>,
    mut stdout: W,
    mut stderr: E,
) -> Result<(), CliError> {
    let recipient = parse_non_zero_recipient(req.recipient_str)?;
    let mut session = VaultSession::open_existing(&env.paths.vault_file, env.password_file)?;
    let stored = session
        .data
        .find_note(req.note_id)
        .ok_or_else(|| CliError::NoteNotFound(req.note_id.to_string()))?
        .clone();

    if matches!(stored.spent_state, NoteSpentState::Spent { .. }) {
        return Err(CliError::NoteAlreadySpent(req.note_id.to_string()));
    }

    let pool_spec = find_pool(stored.chain_id, &stored.currency, &stored.amount)?;
    let chain = SupportedChain::from_id(pool_spec.chain_id)?;
    if pool_spec.is_frozen {
        writeln!(
            stderr,
            "warning: {} {} holds USDC and may be subject to issuer address freezing",
            pool_spec.amount, pool_spec.symbol
        )?;
    }

    let refund_wei = parse_refund_wei(req.refund_str, pool_spec)?;

    let tor = if env.offline {
        return Err(CliError::Net(twithdraw_net::NetError::OfflineMode));
    } else {
        TorHttpClient::connect(env.tor_mode.clone()).await?
    };

    let endpoints = resolve_chain_endpoints(Some(&env.paths.cache_dir), chain, env.rpc_override)?;
    let rpc_pool = TorRpcPool::new(tor.clone(), chain, endpoints)?;

    let sync_outcome = sync_pool_delta(
        &rpc_pool,
        &env.paths.cache_dir,
        pool_spec,
        env.bundled_state_dir,
    )
    .await?;
    let conf_depth = chain.spec().confirmation_depth;
    let eval = sync_outcome.snapshot.evaluate_note(&stored, conf_depth);

    if matches!(eval.spent_state, NoteSpentState::Spent { .. }) {
        if let Some(n) = session.data.find_note_mut(req.note_id) {
            n.spent_state = eval.spent_state;
            let _ = session.save();
        }
        return Err(CliError::NoteAlreadySpent(req.note_id.to_string()));
    }

    let leaf_index = eval
        .leaf_index
        .ok_or_else(|| CliError::CommitmentNotFoundInPool(req.note_id.to_string()))?;

    let iso = StreamIsolationKey::NoteWithdraw {
        note_id: req.note_id.to_string(),
    };

    verify_pool_verifier_contract(&rpc_pool, &iso, pool_spec).await?;

    let tree = sync_outcome.snapshot.build_merkle_tree()?;
    let merkle_proof = tree.proof_for_index(leaf_index)?;

    let (_, _, artifacts) = load_verified_artifacts(env.artifacts_dir, &env.paths.root_dir)?;
    let parsed_note = stored.to_parsed_note()?;

    match req.mode {
        WithdrawMode::Calldata => {
            let verified = artifacts.prove_withdrawal(
                &parsed_note.secrets,
                &merkle_proof,
                recipient,
                Address::ZERO,
                U256::ZERO,
                refund_wei,
                &mut OsRng,
            )?;
            write_or_print_calldata(chain, pool_spec, &verified, req.calldata_out, &mut stdout)?;
            Ok(())
        }
        WithdrawMode::SelfSign => {
            let raw_key = match req.key_file {
                Some(path) => read_secret_from_file(path)?,
                None => prompt_hidden("Sender private key (0x...): ")?,
            };
            let sk_bytes = parse_private_key_hex(raw_key.as_str())?;
            let sender_addr = address_from_private_key(&sk_bytes)?;

            writeln!(
                stderr,
                "PRIVACY WARNING: direct self-signed withdrawal publicly links gas-payer {} to recipient {} on {}.",
                sender_addr.to_checksum(None),
                recipient.to_checksum(None),
                chain.spec().display_name
            )?;
            if !req.auto_confirm
                && !confirm_interactive("Proceed with self-signed withdrawal? [y/N]: ")?
            {
                return Err(CliError::AbortedByUser);
            }

            let verified = artifacts.prove_withdrawal(
                &parsed_note.secrets,
                &merkle_proof,
                recipient,
                Address::ZERO,
                U256::ZERO,
                refund_wei,
                &mut OsRng,
            )?;

            let router_addr = chain.spec().router_address;
            let calldata = encode_router_withdraw_calldata(
                chain.spec().router_kind,
                pool_spec.address,
                &verified,
            );

            let estimated_gas = rpc_pool
                .estimate_gas_latest(
                    &iso,
                    Some(sender_addr),
                    router_addr,
                    refund_wei,
                    calldata.clone(),
                )
                .await?;
            let (base_or_gas_price, priority_fee) = rpc_pool.fee_params(&iso).await?;
            let blended = compute_blended_gas_profile(
                pool_spec.is_native(),
                estimated_gas,
                base_or_gas_price,
                priority_fee,
                &mut OsRng,
            );
            let nonce = rpc_pool
                .get_transaction_count_latest(&iso, sender_addr)
                .await?;

            let tx_params = Eip1559TxParams {
                chain_id: chain.chain_id(),
                nonce,
                max_priority_fee_per_gas: blended.max_priority_fee_per_gas,
                max_fee_per_gas: blended.max_fee_per_gas,
                gas_limit: blended.gas_limit,
                to: router_addr,
                value: refund_wei,
                data: calldata,
            };

            let signed_tx = sign_eip1559_transaction(&tx_params, &sk_bytes)?;
            drop(sk_bytes);

            let permit = verify_tor_exit(&tor, &iso, env.leak_cfg).await?;
            info!(
                "[withdraw] broadcasting self-signed withdrawal for {} via Tor exit {}",
                req.note_id,
                permit.exit_ip()
            );

            let tx_hash = rpc_pool
                .send_raw_transaction(&permit, &iso, &signed_tx)
                .await?;

            let wd_block = wait_and_verify_withdrawal_receipt(
                &rpc_pool,
                &iso,
                tx_hash,
                pool_spec.address,
                verified.nullifier_hash,
                recipient,
            )
            .await?;

            persist_post_withdrawal_state(
                &mut session,
                req.note_id,
                leaf_index,
                tx_hash,
                wd_block,
                &rpc_pool,
                &iso,
                conf_depth,
            )
            .await?;

            writeln!(
                stdout,
                "withdrawn note={} mode=self-sign tx_hash={:#x} block={}",
                req.note_id, tx_hash, wd_block
            )?;
            Ok(())
        }
        WithdrawMode::Relayer => {
            let mainnet_override =
                env.mainnet_rpc_override
                    .or(if chain == SupportedChain::Mainnet {
                        env.rpc_override
                    } else {
                        None
                    });
            let mainnet_eps = resolve_chain_endpoints(
                Some(&env.paths.cache_dir),
                SupportedChain::Mainnet,
                mainnet_override,
            )?;
            let mainnet_rpc = TorRpcPool::new(tor.clone(), SupportedChain::Mainnet, mainnet_eps)?;

            let mut remaining_quotes = discover_and_quote_relayers(
                &tor,
                &mainnet_rpc,
                &rpc_pool,
                &env.paths.cache_dir,
                env.bundled_state_dir,
                pool_spec,
                refund_wei,
                req.max_fee_bps,
                req.relayer_url,
            )
            .await?;

            let max_attempts = remaining_quotes.len().min(3);
            let mut last_relay_err = None;

            for attempt_idx in 0..max_attempts {
                let chosen = pick_weighted_relayer(&remaining_quotes, chain.chain_id(), &mut OsRng)
                    .expect("non-empty quotes")
                    .clone();
                remaining_quotes.retain(|q| q.base_url != chosen.base_url);

                writeln!(
                    stderr,
                    "Relayer quote [{}]: {} (service_fee={:.2}%, effective={} bps, total_fee_wei={})",
                    chosen.ens_name,
                    redact_rpc_url(&chosen.base_url),
                    chosen.service_fee_percent,
                    chosen.effective_fee_bps,
                    chosen.total_fee_pool_units
                )?;
                if attempt_idx == 0
                    && !req.auto_confirm
                    && !confirm_interactive("Submit withdrawal via selected relayer? [y/N]: ")?
                {
                    return Err(CliError::AbortedByUser);
                }

                let verified = artifacts.prove_withdrawal(
                    &parsed_note.secrets,
                    &merkle_proof,
                    recipient,
                    chosen.reward_account,
                    chosen.total_fee_pool_units,
                    refund_wei,
                    &mut OsRng,
                )?;

                let attempt_iso = StreamIsolationKey::NoteWithdraw {
                    note_id: format!("{}-r{}", req.note_id, attempt_idx),
                };
                let permit = verify_tor_exit(&tor, &attempt_iso, env.leak_cfg).await?;

                let submit_res = submit_withdrawal_to_relayer(
                    &permit,
                    &tor,
                    &attempt_iso,
                    &chosen.base_url,
                    pool_spec,
                    &verified,
                )
                .await;

                let tx_hash_res = match submit_res {
                    Ok(RelayerSubmissionOutcome::ImmediateTx { tx_hash }) => Ok(tx_hash),
                    Ok(RelayerSubmissionOutcome::JobQueued { job_id }) => {
                        poll_relayer_job_for_tx_hash(&tor, &attempt_iso, &chosen.base_url, &job_id)
                            .await
                    }
                    Err(e) => Err(e),
                };

                match tx_hash_res {
                    Ok(tx_hash) => {
                        let wd_block = wait_and_verify_withdrawal_receipt(
                            &rpc_pool,
                            &iso,
                            tx_hash,
                            pool_spec.address,
                            verified.nullifier_hash,
                            recipient,
                        )
                        .await?;

                        persist_post_withdrawal_state(
                            &mut session,
                            req.note_id,
                            leaf_index,
                            tx_hash,
                            wd_block,
                            &rpc_pool,
                            &iso,
                            conf_depth,
                        )
                        .await?;

                        writeln!(
                            stdout,
                            "withdrawn note={} mode=relayer relayer={} tx_hash={:#x} block={}",
                            req.note_id, chosen.ens_name, tx_hash, wd_block
                        )?;
                        return Ok(());
                    }
                    Err(err) => {
                        warn!(
                            "[withdraw] relayer {} failed ({}); trying next candidate if available",
                            chosen.ens_name, err
                        );
                        last_relay_err = Some(err);
                    }
                }
            }

            Err(CliError::Net(last_relay_err.unwrap_or_else(|| {
                twithdraw_net::NetError::NoValidRelayers(chain.slug().to_string())
            })))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn persist_post_withdrawal_state(
    session: &mut VaultSession,
    note_id: &str,
    leaf_index: u32,
    tx_hash: B256,
    wd_block: u64,
    rpc_pool: &TorRpcPool,
    iso: &StreamIsolationKey,
    conf_depth: u64,
) -> Result<(), CliError> {
    let latest_head = rpc_pool.block_number(iso).await.unwrap_or(wd_block);
    let confs = latest_head.saturating_sub(wd_block) + 1;

    if let Some(note_mut) = session.data.find_note_mut(note_id) {
        note_mut.leaf_index = Some(leaf_index);
        note_mut.spent_state = if confs >= conf_depth {
            NoteSpentState::Spent {
                tx_hash: Some(tx_hash),
                withdrawal_block: wd_block,
            }
        } else {
            NoteSpentState::Confirming {
                tx_hash: Some(tx_hash),
                withdrawal_block: wd_block,
            }
        };
    }
    session.save()?;
    Ok(())
}

pub fn parse_non_zero_recipient(raw: &str) -> Result<Address, CliError> {
    let trimmed = raw.trim();
    let addr = Address::from_str(trimmed)
        .map_err(|_| CliError::InvalidRecipientAddress(trimmed.to_string()))?;
    if addr.is_zero() {
        return Err(CliError::InvalidRecipientAddress(trimmed.to_string()));
    }
    if trimmed.starts_with("0x")
        && trimmed.chars().skip(2).any(|c| c.is_ascii_uppercase())
        && trimmed != addr.to_checksum(None)
    {
        return Err(CliError::InvalidRecipientChecksum(trimmed.to_string()));
    }
    Ok(addr)
}

pub fn parse_refund_wei(raw: Option<&str>, pool: &PoolSpec) -> Result<U256, CliError> {
    let Some(s) = raw else {
        return Ok(U256::ZERO);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed == "0" || trimmed == "0.0" {
        return Ok(U256::ZERO);
    }
    if pool.is_native() {
        return Err(CliError::RefundNotAllowedForNativePool);
    }
    parse_decimal_units(trimmed, 18)
        .ok_or_else(|| CliError::InvalidRefundAmount(trimmed.to_string()))
}

pub fn parse_decimal_units(s: &str, decimals: u8) -> Option<U256> {
    let (whole_str, frac_str) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if frac_str.len() > decimals as usize {
        return None;
    }
    let whole: U256 = if whole_str.is_empty() {
        U256::ZERO
    } else {
        whole_str.parse().ok()?
    };
    let scale = U256::from(10u64).pow(U256::from(decimals));
    let mut total = whole.checked_mul(scale)?;
    if !frac_str.is_empty() {
        let padded = format!("{frac_str:0<width$}", width = decimals as usize);
        let frac: U256 = padded.parse().ok()?;
        total = total.checked_add(frac)?;
    }
    Some(total)
}

async fn verify_pool_verifier_contract(
    rpc_pool: &TorRpcPool,
    iso: &StreamIsolationKey,
    pool: &PoolSpec,
) -> Result<(), CliError> {
    let raw = rpc_pool
        .eth_call_latest(
            iso,
            pool.address,
            ITornadoInstance::verifierCall {}.abi_encode().into(),
        )
        .await?;
    let verifier_addr = ITornadoInstance::verifierCall::abi_decode_returns(&raw)
        .map_err(|_| CliError::OnchainVerifierInvalid)?;
    if verifier_addr.is_zero() {
        return Err(CliError::OnchainVerifierInvalid);
    }
    Ok(())
}

async fn wait_and_verify_withdrawal_receipt(
    rpc_pool: &TorRpcPool,
    iso: &StreamIsolationKey,
    tx_hash: B256,
    expected_pool: Address,
    expected_nullifier_hash: B256,
    expected_recipient: Address,
) -> Result<u64, CliError> {
    for _ in 0..90 {
        if let Some(receipt) = rpc_pool.get_transaction_receipt(iso, tx_hash).await? {
            if !receipt.succeeded() {
                return Err(CliError::WithdrawalTransactionReverted(format!(
                    "{tx_hash:#x}"
                )));
            }
            let block_num = receipt.block_number_u64()?;
            let matched = receipt.logs.iter().any(|log| {
                if log.address != expected_pool {
                    return false;
                }
                matches!(
                    decode_pool_event(&log.topics, &log.data),
                    Ok(DecodedPoolEvent::Withdrawal {
                        recipient,
                        nullifier_hash,
                        ..
                    }) if recipient == expected_recipient && nullifier_hash == expected_nullifier_hash
                )
            });
            if !matched {
                return Err(CliError::WithdrawalEventMissing(format!("{tx_hash:#x}")));
            }
            return Ok(block_num);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(CliError::ReceiptTimeout(format!("{tx_hash:#x}")))
}

fn write_or_print_calldata<W: Write>(
    chain: SupportedChain,
    pool: &PoolSpec,
    verified: &VerifiedWithdrawalProof,
    calldata_out: Option<&Path>,
    mut stdout: W,
) -> Result<(), CliError> {
    let calldata =
        encode_router_withdraw_calldata(chain.spec().router_kind, pool.address, verified);
    let bundle = CalldataBundle {
        chain_id: chain.chain_id(),
        chain: chain.slug().to_string(),
        pool: pool.pool_slug(),
        router_to: chain.spec().router_address.to_checksum(None),
        value_wei: verified.refund.to_string(),
        calldata: format!("0x{}", hex::encode(calldata.as_ref())),
        nullifier_hash: format!("{:#x}", verified.nullifier_hash),
        root: format!("{:#x}", verified.root),
        recipient: verified.recipient.to_checksum(None),
    };
    let json_bytes =
        serde_json::to_vec_pretty(&bundle).map_err(|e| std::io::Error::other(e.to_string()))?;

    if let Some(out_path) = calldata_out {
        atomic_write_file(out_path, &json_bytes)?;
        writeln!(
            stdout,
            "saved calldata bundle to {}",
            redact_user_path(out_path)
        )?;
    } else {
        stdout.write_all(&json_bytes)?;
        writeln!(stdout)?;
    }
    Ok(())
}

fn confirm_interactive(prompt: &str) -> Result<bool, std::io::Error> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let ans = line.trim().to_ascii_lowercase();
    Ok(ans == "y" || ans == "yes")
}

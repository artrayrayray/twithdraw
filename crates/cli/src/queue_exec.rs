use crate::paths::AppPaths;
use crate::secret_input::{prompt_hidden, read_multiline_secrets_from_file, read_secret_from_file};
use crate::vault_store::VaultSession;
use crate::withdraw_exec::{
    execute_withdraw_command, parse_non_zero_recipient, WithdrawCommandEnv, WithdrawCommandReq,
};
use crate::{CliError, ScheduleMode, WithdrawMode};
use alloy_primitives::{Address, Bytes, U256};
use rand::rngs::OsRng;
use rand::RngCore;
use std::io::{BufRead, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;
use twithdraw_core::batch::{
    compute_not_before_schedule, derive_eth_recipients_from_mnemonic, explain_schedule_modes,
    validate_batch_recipients, ScheduleStrategy,
};
use twithdraw_core::registry::{find_pool, SupportedChain};
use twithdraw_core::tx::{
    address_from_private_key, parse_private_key_hex, sign_eip1559_transaction, Eip1559TxParams,
};
use twithdraw_core::vault::{NoteSpentState, QueueItemState, QueuedWithdrawal};
use twithdraw_net::chainlist::resolve_chain_endpoints;
use twithdraw_net::leak_check::{verify_tor_exit, LeakCheckConfig};
use twithdraw_net::pool_sync::load_best_local_snapshot;
use twithdraw_net::rpc_pool::TorRpcPool;
use twithdraw_net::tor_http::TorHttpClient;
use twithdraw_net::{StreamIsolationKey, TorMode};
use zeroize::Zeroizing;

pub struct QueuePlanArgs<'a> {
    pub ids_csv: Option<&'a str>,
    pub all_unspent: bool,
    pub to_csv: Option<&'a str>,
    pub recipients_file: Option<&'a Path>,
    pub recipients_from_seed: bool,
    pub seed_file: Option<&'a Path>,
    pub schedule_mode: Option<ScheduleMode>,
    pub via: WithdrawMode,
    pub max_fee_bps: u32,
    pub economy_relay_then_self: bool,
    pub auto_confirm: bool,
}

fn avg_block_time_secs(chain: SupportedChain) -> u64 {
    match chain {
        SupportedChain::Mainnet => 12,
        SupportedChain::Optimism => 2,
        SupportedChain::Bsc => 3,
        SupportedChain::Polygon => 2,
        SupportedChain::Arbitrum => 1,
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn execute_queue_plan<W: Write, E: Write>(
    paths: &AppPaths,
    bundled_state_dir: Option<&Path>,
    password_file: Option<&Path>,
    args: &QueuePlanArgs<'_>,
    mut stdout: W,
    mut stderr: E,
) -> Result<(), CliError> {
    writeln!(stderr, "{}\n", explain_schedule_modes())?;

    let chosen_schedule = match args.schedule_mode {
        Some(m) => m,
        None => {
            return Err(CliError::MissingScheduleMode);
        }
    };
    let strategy = match chosen_schedule {
        ScheduleMode::FastSession => ScheduleStrategy::FastSession,
        ScheduleMode::RarePoolSpread => ScheduleStrategy::RarePoolSpread,
    };

    let mut session = VaultSession::open_existing(&paths.vault_file, password_file)?;

    let selected_ids: Vec<String> = if let Some(csv) = args.ids_csv {
        csv.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    } else if args.all_unspent {
        session
            .data
            .notes
            .iter()
            .filter(|n| !matches!(n.spent_state, NoteSpentState::Spent { .. }))
            .map(|n| n.id.clone())
            .collect()
    } else {
        return Err(CliError::QueueSelectionEmpty);
    };

    if selected_ids.is_empty() {
        return Err(CliError::QueueSelectionEmpty);
    }

    for nid in &selected_ids {
        let note = session
            .data
            .find_note(nid)
            .ok_or_else(|| CliError::NoteNotFound(nid.clone()))?;
        if matches!(note.spent_state, NoteSpentState::Spent { .. }) {
            return Err(CliError::NoteAlreadySpent(nid.clone()));
        }
        if session.data.queue.iter().any(|q| {
            &q.note_id == nid
                && !matches!(
                    q.state,
                    QueueItemState::Cancelled | QueueItemState::Completed { .. }
                )
        }) {
            return Err(CliError::NoteAlreadyQueued(nid.clone()));
        }
    }

    let recipients: Vec<Address> = if args.recipients_from_seed {
        let raw_mnemonic = match args.seed_file {
            Some(p) => read_secret_from_file(p)?,
            None => prompt_hidden("BIP-39 mnemonic phrase: ")?,
        };
        derive_eth_recipients_from_mnemonic(raw_mnemonic.as_str(), "", 0, selected_ids.len())
            .map_err(CliError::BatchHygieneFailed)?
    } else if let Some(rfile) = args.recipients_file {
        let lines = read_multiline_secrets_from_file(rfile)?;
        let mut parsed = Vec::with_capacity(lines.len());
        for line in lines {
            parsed.push(parse_non_zero_recipient(line.as_str())?);
        }
        parsed
    } else if let Some(csv) = args.to_csv {
        let mut parsed = Vec::new();
        for part in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            parsed.push(parse_non_zero_recipient(part)?);
        }
        parsed
    } else {
        return Err(CliError::RecipientCountMismatch {
            notes: selected_ids.len(),
            recipients: 0,
        });
    };

    if recipients.len() != selected_ids.len() {
        return Err(CliError::RecipientCountMismatch {
            notes: selected_ids.len(),
            recipients: recipients.len(),
        });
    }

    validate_batch_recipients(&recipients).map_err(CliError::BatchHygieneFailed)?;

    let mut economy_key_hex: Option<Zeroizing<String>> = None;
    if args.economy_relay_then_self {
        if selected_ids.len() < 2 {
            return Err(CliError::BatchHygieneFailed(
                "economy mode requires at least 2 notes in the batch".into(),
            ));
        }
        let first_note = session.data.find_note(&selected_ids[0]).unwrap();
        let first_pool = find_pool(
            first_note.chain_id,
            &first_note.currency,
            &first_note.amount,
        )?;
        if !first_pool.is_native() {
            return Err(CliError::BatchHygieneFailed(
                "economy mode requires the first note to be in a native gas pool (ETH/BNB/MATIC)"
                    .into(),
            ));
        }
        for nid in &selected_ids[1..] {
            let n = session.data.find_note(nid).unwrap();
            if n.chain_id != first_note.chain_id {
                return Err(CliError::BatchHygieneFailed(
                    "economy mode requires all queued notes to be on the same chain".into(),
                ));
            }
        }

        writeln!(
            stderr,
            "ECONOMY MODE PRIVACY WARNING: Note {} will withdraw via relayer into a fresh ephemeral gas EOA, which then self-signs Notes {}..{} and sweeps remaining native balance to {}. On-chain analysts will link these {} withdrawals as one batch cluster.",
            selected_ids[0],
            selected_ids[1],
            selected_ids[selected_ids.len() - 1],
            recipients[0].to_checksum(None),
            selected_ids.len()
        )?;
        if !args.auto_confirm && !confirm_yes_no("Enable Economy Mode for this batch? [y/N]: ")? {
            return Err(CliError::AbortedByUser);
        }

        let mut sk = Zeroizing::new([0u8; 32]);
        loop {
            OsRng.fill_bytes(&mut *sk);
            if address_from_private_key(&sk).is_ok() {
                break;
            }
        }
        economy_key_hex = Some(Zeroizing::new(format!("0x{}", hex::encode(*sk))));
    }

    let first_note = session.data.find_note(&selected_ids[0]).unwrap();
    let first_chain = SupportedChain::from_id(first_note.chain_id)?;
    let first_pool = find_pool(
        first_note.chain_id,
        &first_note.currency,
        &first_note.amount,
    )?;
    let recent_wd_blocks =
        load_best_local_snapshot(&paths.cache_dir, first_pool, bundled_state_dir)?
            .map(|s| s.recent_withdrawal_blocks(64))
            .unwrap_or_default();

    let now = current_unix_secs();
    let schedule = compute_not_before_schedule(
        strategy,
        selected_ids.len(),
        now,
        &recent_wd_blocks,
        avg_block_time_secs(first_chain),
        &mut OsRng,
    );

    let via_relayer_default = matches!(args.via, WithdrawMode::Relayer);

    for (idx, (nid, &rec)) in selected_ids.iter().zip(recipients.iter()).enumerate() {
        let item_via_relayer = if args.economy_relay_then_self {
            idx == 0
        } else {
            via_relayer_default
        };
        session.data.queue.push(QueuedWithdrawal {
            note_id: nid.clone(),
            recipient: rec,
            via_relayer: item_via_relayer,
            max_fee_bps: args.max_fee_bps,
            not_before_unix: schedule[idx],
            economy_gas_key_hex: economy_key_hex.clone(),
            state: QueueItemState::Planned,
        });
    }

    session.save()?;

    writeln!(
        stdout,
        "planned {} withdrawal(s) using schedule={}:",
        selected_ids.len(),
        strategy.as_str()
    )?;
    for (idx, nid) in selected_ids.iter().enumerate() {
        let delta = schedule[idx].saturating_sub(now);
        writeln!(
            stdout,
            "  {} -> {} (not_before={}, +{}s)",
            nid,
            recipients[idx].to_checksum(None),
            schedule[idx],
            delta
        )?;
    }
    Ok(())
}

pub fn execute_queue_status<W: Write>(
    paths: &AppPaths,
    password_file: Option<&Path>,
    mut stdout: W,
) -> Result<(), CliError> {
    if !paths.vault_file.is_file() {
        writeln!(stdout, "Queue is empty.")?;
        return Ok(());
    }
    let session = VaultSession::open_existing(&paths.vault_file, password_file)?;
    if session.data.queue.is_empty() {
        writeln!(stdout, "Queue is empty.")?;
        return Ok(());
    }

    let now = current_unix_secs();
    writeln!(
        stdout,
        "{:<8} {:<44} {:<12} {:<14} STATE",
        "NOTE", "RECIPIENT", "MODE", "SCHEDULE"
    )?;
    for item in &session.data.queue {
        let mode_label = if item.economy_gas_key_hex.is_some() {
            if item.via_relayer {
                "econ-relay"
            } else {
                "econ-self"
            }
        } else if item.via_relayer {
            "relayer"
        } else {
            "self-sign"
        };
        let sched_label = if item.not_before_unix <= now {
            "due now".to_string()
        } else {
            format!("in {}s", item.not_before_unix - now)
        };
        let state_label = match &item.state {
            QueueItemState::Planned => "PLANNED".to_string(),
            QueueItemState::Submitted { tx_hash, .. } => format!(
                "SUBMITTED ({})",
                tx_hash
                    .map(|h| format!("{h:#x}"))
                    .unwrap_or_else(|| "pending".into())
            ),
            QueueItemState::Confirming {
                withdrawal_block, ..
            } => format!("CONFIRMING (block {withdrawal_block})"),
            QueueItemState::Completed {
                withdrawal_block, ..
            } => format!("COMPLETED (block {withdrawal_block})"),
            QueueItemState::Cancelled => "CANCELLED".to_string(),
        };
        writeln!(
            stdout,
            "{:<8} {:<44} {:<12} {:<14} {}",
            item.note_id,
            item.recipient.to_checksum(None),
            mode_label,
            sched_label,
            state_label
        )?;
    }
    Ok(())
}

pub fn execute_queue_cancel<W: Write>(
    paths: &AppPaths,
    password_file: Option<&Path>,
    note_id: &str,
    mut stdout: W,
) -> Result<(), CliError> {
    let mut session = VaultSession::open_existing(&paths.vault_file, password_file)?;
    let mut cancelled = 0usize;
    for item in &mut session.data.queue {
        if item.note_id == note_id && matches!(item.state, QueueItemState::Planned) {
            item.state = QueueItemState::Cancelled;
            item.economy_gas_key_hex = None;
            cancelled += 1;
        }
    }
    if cancelled == 0 {
        return Err(CliError::NoteNotFound(note_id.to_string()));
    }
    session.save()?;
    writeln!(stdout, "cancelled queued withdrawal for {note_id}")?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_queue_run<W: Write, E: Write>(
    env: &WithdrawCommandEnv<'_>,
    relayer_url: Option<&str>,
    key_file: Option<&Path>,
    now_override: Option<u64>,
    mut stdout: W,
    mut stderr: E,
) -> Result<(), CliError> {
    let now = now_override.unwrap_or_else(current_unix_secs);
    let session = VaultSession::open_existing(&env.paths.vault_file, env.password_file)?;
    let queue_snapshot = session.data.queue.clone();
    drop(session);

    let mut executed = 0usize;
    let mut pending_future = 0usize;
    let mut economy_sweep_info: Option<(Zeroizing<String>, Address, u64)> = None;

    for (idx, item) in queue_snapshot.iter().enumerate() {
        if !matches!(item.state, QueueItemState::Planned) {
            continue;
        }
        if item.not_before_unix > now {
            pending_future += 1;
            continue;
        }

        let is_econ = item.economy_gas_key_hex.is_some();
        let actual_recipient = if is_econ && item.via_relayer {
            let econ_hex = item.economy_gas_key_hex.as_ref().unwrap();
            let sk = parse_private_key_hex(econ_hex.as_str())?;
            let eph_addr = address_from_private_key(&sk)?;
            let note_chain_id = {
                let s = VaultSession::open_existing(&env.paths.vault_file, env.password_file)?;
                s.data
                    .find_note(&item.note_id)
                    .map(|n| n.chain_id)
                    .unwrap_or(1)
            };
            economy_sweep_info = Some((econ_hex.clone(), item.recipient, note_chain_id));
            eph_addr
        } else {
            item.recipient
        };

        let mut temp_key_file: Option<NamedTempFile> = None;
        let effective_key_path = if is_econ && !item.via_relayer {
            let econ_hex = item.economy_gas_key_hex.as_ref().unwrap();
            let mut tf = NamedTempFile::new_in(&env.paths.root_dir)?;
            tf.write_all(econ_hex.as_bytes())?;
            tf.write_all(b"\n")?;
            tf.flush()?;
            temp_key_file = Some(tf);
            temp_key_file.as_ref().map(|f| f.path().to_path_buf())
        } else {
            key_file.map(Path::to_path_buf)
        };

        let mode = if item.via_relayer {
            WithdrawMode::Relayer
        } else {
            WithdrawMode::SelfSign
        };

        let req = WithdrawCommandReq {
            note_id: &item.note_id,
            recipient_str: &actual_recipient.to_checksum(None),
            mode,
            relayer_url,
            max_fee_bps: item.max_fee_bps,
            refund_str: None,
            key_file: effective_key_path.as_deref(),
            calldata_out: None,
            auto_confirm: true,
        };

        execute_withdraw_command(env, &req, &mut stdout, &mut stderr).await?;
        drop(temp_key_file);

        let mut sess_upd = VaultSession::open_existing(&env.paths.vault_file, env.password_file)?;
        let wd_blk = sess_upd
            .data
            .find_note(&item.note_id)
            .and_then(|n| match n.spent_state {
                NoteSpentState::Confirming {
                    withdrawal_block, ..
                }
                | NoteSpentState::Spent {
                    withdrawal_block, ..
                } => Some(withdrawal_block),
                _ => None,
            })
            .unwrap_or(0);
        let wd_tx = sess_upd
            .data
            .find_note(&item.note_id)
            .and_then(|n| match n.spent_state {
                NoteSpentState::Confirming { tx_hash, .. }
                | NoteSpentState::Spent { tx_hash, .. } => tx_hash,
                _ => None,
            });

        if let Some(q_mut) = sess_upd.data.queue.get_mut(idx) {
            q_mut.state = QueueItemState::Completed {
                tx_hash: wd_tx,
                withdrawal_block: wd_blk,
            };
            if is_econ && !item.via_relayer {
                let econ_hex = item.economy_gas_key_hex.as_ref().unwrap().clone();
                let first_rec = sess_upd
                    .data
                    .queue
                    .iter()
                    .find(|q| q.via_relayer && q.economy_gas_key_hex.as_ref() == Some(&econ_hex))
                    .map(|q| q.recipient)
                    .unwrap_or(item.recipient);
                let cid = sess_upd
                    .data
                    .find_note(&item.note_id)
                    .map(|n| n.chain_id)
                    .unwrap_or(1);
                economy_sweep_info = Some((econ_hex, first_rec, cid));
            }
        }
        sess_upd.save()?;
        executed += 1;
    }

    if let Some((econ_key_hex, sweep_recipient, chain_id)) = economy_sweep_info {
        let sess_chk = VaultSession::open_existing(&env.paths.vault_file, env.password_file)?;
        let any_econ_remaining = sess_chk.data.queue.iter().any(|q| {
            q.economy_gas_key_hex.as_ref() == Some(&econ_key_hex)
                && matches!(q.state, QueueItemState::Planned)
        });
        drop(sess_chk);

        if !any_econ_remaining {
            sweep_economy_gas_balance(
                env.tor_mode.clone(),
                env.leak_cfg,
                &env.paths.cache_dir,
                env.rpc_override,
                chain_id,
                econ_key_hex.as_str(),
                sweep_recipient,
            )
            .await?;

            let mut sess_wipe =
                VaultSession::open_existing(&env.paths.vault_file, env.password_file)?;
            for q in &mut sess_wipe.data.queue {
                if q.economy_gas_key_hex.as_ref() == Some(&econ_key_hex) {
                    q.economy_gas_key_hex = None;
                }
            }
            sess_wipe.save()?;
            writeln!(
                stdout,
                "swept remaining economy gas balance to {}",
                sweep_recipient.to_checksum(None)
            )?;
        }
    }

    writeln!(
        stdout,
        "queue run finished: executed={}, remaining_scheduled={}",
        executed, pending_future
    )?;
    Ok(())
}

async fn sweep_economy_gas_balance(
    tor_mode: TorMode,
    leak_cfg: &LeakCheckConfig,
    cache_dir: &Path,
    rpc_override: Option<&str>,
    chain_id: u64,
    econ_key_hex: &str,
    recipient: Address,
) -> Result<(), CliError> {
    let sk = parse_private_key_hex(econ_key_hex)?;
    let sender = address_from_private_key(&sk)?;
    let chain = SupportedChain::from_id(chain_id)?;
    let tor = TorHttpClient::connect(tor_mode).await?;
    let eps = resolve_chain_endpoints(Some(cache_dir), chain, rpc_override)?;
    let rpc_pool = TorRpcPool::new(tor.clone(), chain, eps)?;
    let iso = StreamIsolationKey::NoteWithdraw {
        note_id: "econ-sweep".to_string(),
    };

    let bal_hex: String = rpc_pool.eth_get_balance_latest(&iso, sender).await?;
    let bal = U256::from_str_radix(bal_hex.trim_start_matches("0x"), 16).unwrap_or(U256::ZERO);
    let (base_fee, prio_fee) = rpc_pool.fee_params(&iso).await?;
    let max_fee = base_fee.saturating_mul(2).saturating_add(prio_fee);
    let est_gas = rpc_pool
        .estimate_gas_latest(
            &iso,
            Some(sender),
            recipient,
            U256::from(1u64),
            Bytes::new(),
        )
        .await
        .unwrap_or(21_000)
        .max(21_000);
    let gas_limit = if est_gas > 21_000 {
        est_gas.saturating_mul(120) / 100
    } else {
        21_000
    };
    let gas_cost = U256::from((gas_limit as u128).saturating_mul(max_fee));

    if bal <= gas_cost {
        return Ok(());
    }
    let sweep_val = bal - gas_cost;
    let nonce = rpc_pool.get_transaction_count_latest(&iso, sender).await?;

    let tx = Eip1559TxParams {
        chain_id,
        nonce,
        max_priority_fee_per_gas: prio_fee,
        max_fee_per_gas: max_fee,
        gas_limit,
        to: recipient,
        value: sweep_val,
        data: Bytes::new(),
    };
    let signed = sign_eip1559_transaction(&tx, &sk)?;
    let permit = verify_tor_exit(&tor, &iso, leak_cfg).await?;
    let tx_hash = rpc_pool
        .send_raw_transaction(&permit, &iso, &signed)
        .await?;
    for _ in 0..60 {
        if let Some(rec) = rpc_pool.get_transaction_receipt(&iso, tx_hash).await? {
            if rec.succeeded() {
                return Ok(());
            }
            return Err(CliError::WithdrawalTransactionReverted(format!(
                "{tx_hash:#x}"
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    Ok(())
}

fn confirm_yes_no(prompt: &str) -> Result<bool, std::io::Error> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let ans = line.trim().to_ascii_lowercase();
    Ok(ans == "y" || ans == "yes")
}

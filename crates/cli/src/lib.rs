pub mod artifacts_loader;
pub mod paths;
pub mod queue_exec;
pub mod secret_input;
pub mod vault_store;
pub mod withdraw_exec;

use crate::artifacts_loader::load_verified_artifacts;
use crate::paths::{redact_user_path, AppPaths};
use crate::queue_exec::{
    execute_queue_cancel, execute_queue_plan, execute_queue_run, execute_queue_status,
    QueuePlanArgs,
};
use crate::secret_input::{
    prompt_hidden, prompt_new_password, read_secret_from_file, SecretInputError,
};
use crate::vault_store::{atomic_write_file, VaultSession, VaultStoreError};
use crate::withdraw_exec::{execute_withdraw_command, WithdrawCommandEnv, WithdrawCommandReq};
use alloy_primitives::U256;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use twithdraw_core::advisory::format_startup_banner;
use twithdraw_core::error::CoreError;
use twithdraw_core::note::{extract_notes_from_text, ParsedNote};
use twithdraw_core::recovery::{parse_recovery_secret_key, trial_decrypt_all_blobs};
use twithdraw_core::registry::{
    find_pool, find_pool_by_slug, pools_for_chain, PoolSpec, SupportedChain, CANONICAL_POOLS,
};
use twithdraw_core::vault::{NoteSpentState, StoredNote, VaultKdfParams};
use twithdraw_net::chainlist::{
    refresh_chainlist_over_tor, resolve_chain_endpoints, DEFAULT_CHAINLIST_URL,
};
use twithdraw_net::echoer_sync::{load_encrypted_backup_store, sync_encrypted_backups};
use twithdraw_net::leak_check::{verify_tor_exit, LeakCheckConfig};
use twithdraw_net::pool_sync::{load_best_local_snapshot, sync_pool_delta};
use twithdraw_net::relayer_client::discover_and_quote_relayers;
use twithdraw_net::rpc_pool::TorRpcPool;
use twithdraw_net::tor_http::TorHttpClient;
use twithdraw_net::{redact_rpc_url, NetError, StreamIsolationKey, TorMode};
use url::Url;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum CliError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error(transparent)]
    Net(#[from] NetError),
    #[error(transparent)]
    Paths(#[from] paths::PathError),
    #[error(transparent)]
    SecretInput(#[from] SecretInputError),
    #[error(transparent)]
    Vault(#[from] VaultStoreError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("note '{0}' not found in vault")]
    NoteNotFound(String),
    #[error("note '{0}' is already spent")]
    NoteAlreadySpent(String),
    #[error("note '{0}' commitment was not found in the synced pool Merkle tree")]
    CommitmentNotFoundInPool(String),
    #[error("invalid recipient address '{0}'")]
    InvalidRecipientAddress(String),
    #[error("recipient address '{0}' failed EIP-55 checksum validation")]
    InvalidRecipientChecksum(String),
    #[error("refund must be zero for native currency pools")]
    RefundNotAllowedForNativePool,
    #[error("invalid refund ETH amount '{0}'")]
    InvalidRefundAmount(String),
    #[error("pool on-chain verifier contract check failed")]
    OnchainVerifierInvalid,
    #[error("withdrawal transaction {0} reverted on-chain")]
    WithdrawalTransactionReverted(String),
    #[error("transaction {0} mined without expected Tornado Withdrawal event")]
    WithdrawalEventMissing(String),
    #[error("timed out waiting for receipt of transaction {0}")]
    ReceiptTimeout(String),
    #[error("operation cancelled by user")]
    AbortedByUser,
    #[error("specify --pool <slug> or --vault-pools to select pools to sync")]
    NoPoolsSelectedForSync,
    #[error("choose an explicit schedule mode: --schedule-mode fast-session or --schedule-mode rare-pool-spread")]
    MissingScheduleMode,
    #[error("no notes selected for batch queue")]
    QueueSelectionEmpty,
    #[error("note '{0}' is already in the active withdrawal queue")]
    NoteAlreadyQueued(String),
    #[error("batch recipient count ({recipients}) does not match selected note count ({notes})")]
    RecipientCountMismatch { notes: usize, recipients: usize },
    #[error("batch hygiene check failed: {0}")]
    BatchHygieneFailed(String),
    #[error("no synced encrypted backup blobs found for chain '{0}'; run `twithdraw recover sync` first")]
    NoSyncedBackups(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WithdrawMode {
    Relayer,
    SelfSign,
    Calldata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScheduleMode {
    FastSession,
    RarePoolSpread,
}

#[derive(Debug, Parser)]
#[command(
    name = "twithdraw",
    version,
    about = "Withdraw-only Tornado Cash Classic client over Tor"
)]
pub struct Cli {
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,

    #[arg(long, global = true)]
    pub artifacts_dir: Option<PathBuf>,

    #[arg(long, global = true, default_value = "mainnet")]
    pub chain: String,

    #[arg(long, global = true)]
    pub tor_socks: Option<String>,

    #[arg(long, global = true)]
    pub password_file: Option<PathBuf>,

    #[arg(long, global = true)]
    pub rpc: Option<String>,

    #[arg(long, global = true, default_value_t = false)]
    pub offline: bool,

    #[arg(long, global = true, default_value_t = false)]
    pub quiet_banner: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    Pools {
        #[arg(long, default_value_t = false)]
        all_chains: bool,
    },
    Artifacts {
        #[command(subcommand)]
        action: ArtifactsAction,
    },
    Import {
        #[arg(long, default_value_t = false)]
        stdin: bool,
        #[arg(long)]
        from_file: Option<PathBuf>,
    },
    List,
    #[command(visible_alias = "export")]
    Reveal {
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value_t = false)]
        all: bool,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        include_raw_secrets: bool,
    },
    Passwd {
        #[arg(long)]
        new_password_file: Option<PathBuf>,
    },
    Sync {
        #[arg(long)]
        pool: Option<String>,
        #[arg(long, default_value_t = false)]
        vault_pools: bool,
    },
    Status {
        #[arg(long)]
        id: Option<String>,
    },
    Doctor,
    Rpc {
        #[command(subcommand)]
        action: RpcAction,
    },
    Relayers {
        #[arg(long)]
        pool: Option<String>,
        #[arg(long, default_value_t = 300)]
        max_fee_bps: u32,
    },
    Withdraw {
        #[arg(long)]
        id: String,
        #[arg(long)]
        to: String,
        #[arg(long, value_enum, default_value_t = WithdrawMode::Relayer)]
        via: WithdrawMode,
        #[arg(long)]
        relayer_url: Option<String>,
        #[arg(long, default_value_t = 150)]
        max_fee_bps: u32,
        #[arg(long)]
        refund: Option<String>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        calldata_out: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    Queue {
        #[command(subcommand)]
        action: QueueAction,
    },
    Recover {
        #[command(subcommand)]
        action: RecoverAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum ArtifactsAction {
    Verify,
}

#[derive(Debug, Subcommand)]
pub enum RpcAction {
    List,
    Probe,
    Refresh,
}

#[derive(Debug, Subcommand)]
pub enum QueueAction {
    Plan {
        #[arg(long)]
        ids: Option<String>,
        #[arg(long, default_value_t = false)]
        all_unspent: bool,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        recipients_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        recipients_from_seed: bool,
        #[arg(long)]
        seed_file: Option<PathBuf>,
        #[arg(long, value_enum)]
        schedule_mode: Option<ScheduleMode>,
        #[arg(long, value_enum, default_value_t = WithdrawMode::Relayer)]
        via: WithdrawMode,
        #[arg(long, default_value_t = 150)]
        max_fee_bps: u32,
        #[arg(long, default_value_t = false)]
        economy_relay_then_self: bool,
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    Status,
    Run {
        #[arg(long)]
        relayer_url: Option<String>,
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    Cancel {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum RecoverAction {
    Sync {
        #[arg(long)]
        from_block: Option<u64>,
    },
    Decrypt {
        #[arg(long, default_value_t = false)]
        from_note_account_key: bool,
        #[arg(long, default_value_t = false)]
        from_wallet_key: bool,
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
}

impl Cli {
    pub fn command_definition() -> clap::Command {
        Self::command()
    }
}

pub fn run_cli<W: Write, E: Write>(cli: Cli, stdout: W, stderr: E) -> Result<(), CliError> {
    run_cli_with_kdf(cli, VaultKdfParams::default(), stdout, stderr)
}

pub fn run_cli_with_kdf<W: Write, E: Write>(
    cli: Cli,
    kdf_params: VaultKdfParams,
    stdout: W,
    stderr: E,
) -> Result<(), CliError> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_cli_async_with_kdf(cli, kdf_params, stdout, stderr))
}

pub async fn run_cli_async_with_kdf<W: Write, E: Write>(
    cli: Cli,
    kdf_params: VaultKdfParams,
    mut stdout: W,
    mut stderr: E,
) -> Result<(), CliError> {
    if !cli.quiet_banner {
        writeln!(stderr, "{}\n", format_startup_banner())?;
    }

    let paths = AppPaths::resolve(cli.data_dir.as_deref())?;
    let tor_mode = match cli.tor_socks.as_deref() {
        Some(raw_socks) => TorMode::external_socks5h(raw_socks)?,
        None => TorMode::EmbeddedArti {
            state_dir: paths.tor_dir.clone(),
        },
    };

    let selected_chain = SupportedChain::parse(&cli.chain)?;

    match cli.command {
        Commands::Pools { all_chains } => {
            let pools: Vec<_> = if all_chains {
                CANONICAL_POOLS.iter().collect()
            } else {
                pools_for_chain(selected_chain.chain_id())?
            };
            writeln!(
                stdout,
                "{:<10} {:<8} {:<10} {:<10} {:<44} STATUS",
                "CHAIN", "CHAIN_ID", "SYMBOL", "AMOUNT", "POOL_ADDRESS"
            )?;
            for pool in pools {
                let chain = SupportedChain::from_id(pool.chain_id)?;
                let status = if pool.is_frozen {
                    "FROZEN (Circle blacklist risk)"
                } else {
                    "CANONICAL"
                };
                writeln!(
                    stdout,
                    "{:<10} {:<8} {:<10} {:<10} {:<44} {}",
                    chain.slug(),
                    pool.chain_id,
                    pool.symbol,
                    pool.amount,
                    pool.address.to_checksum(None),
                    status
                )?;
            }
            Ok(())
        }
        Commands::Import { stdin, from_file } => {
            paths.ensure_dirs()?;
            let notes = load_notes_from_input(stdin, from_file.as_deref())?;
            for note in &notes {
                if let Ok(pool) = find_pool(note.chain_id, &note.currency, &note.amount) {
                    if pool.is_frozen {
                        writeln!(
                            stderr,
                            "warning: {} {} pool on chain {} holds USDC, which is subject to Circle token freezing",
                            pool.amount, pool.symbol, pool.chain_id
                        )?;
                    }
                }
            }
            let mut session = VaultSession::open_or_init(
                &paths.vault_file,
                cli.password_file.as_deref(),
                kdf_params,
            )?;
            let now_unix = current_unix_timestamp();
            let outcome = session.data.import_notes(&notes, now_unix);
            session.save()?;

            writeln!(
                stdout,
                "imported={} duplicate={}{}",
                outcome.imported_ids.len(),
                outcome.duplicate_ids.len(),
                if outcome.imported_ids.is_empty() {
                    String::new()
                } else {
                    format!(" ids={}", outcome.imported_ids.join(","))
                }
            )?;
            Ok(())
        }
        Commands::List => {
            if !paths.vault_file.is_file() {
                writeln!(stdout, "No notes imported yet.")?;
                return Ok(());
            }
            let session =
                VaultSession::open_existing(&paths.vault_file, cli.password_file.as_deref())?;
            if session.data.notes.is_empty() {
                writeln!(stdout, "No notes imported yet.")?;
                return Ok(());
            }
            writeln!(
                stdout,
                "{:<8} {:<10} {:<12} {:<14} {:<10} STATUS",
                "ID", "CHAIN", "POOL", "COMMITMENT", "LEAF"
            )?;
            for n in &session.data.notes {
                let chain = SupportedChain::from_id(n.chain_id)?;
                let pool_label = format!("{} {}", n.amount, n.currency.to_ascii_uppercase());
                let comm_hex = format!("{:#x}", n.commitment);
                let short_comm = format!("{}..{}", &comm_hex[..8], &comm_hex[62..]);
                let leaf_str = n
                    .leaf_index
                    .map(|idx| format!("#{idx}"))
                    .unwrap_or_else(|| "-".to_string());
                writeln!(
                    stdout,
                    "{:<8} {:<10} {:<12} {:<14} {:<10} {}",
                    n.id,
                    chain.slug(),
                    pool_label,
                    short_comm,
                    leaf_str,
                    format_spent_state(&n.spent_state)
                )?;
            }
            Ok(())
        }
        Commands::Reveal {
            id,
            all,
            output,
            include_raw_secrets,
        } => {
            let session =
                VaultSession::open_existing(&paths.vault_file, cli.password_file.as_deref())?;
            let selected: Vec<&StoredNote> = match (id.as_deref(), all) {
                (Some(target_id), _) => {
                    let note = session
                        .data
                        .find_note(target_id)
                        .ok_or_else(|| CliError::NoteNotFound(target_id.to_string()))?;
                    vec![note]
                }
                (None, _) => session.data.notes.iter().collect(),
            };

            let mut rendered = Zeroizing::new(String::new());
            for item in selected {
                let full_note = item.encode_secret_note_string()?;
                if include_raw_secrets {
                    rendered.push_str(&format!(
                        "{}\tnote={}\tnullifier=0x{}\tsecret=0x{}\tcommitment={:#x}\tnullifier_hash={:#x}\n",
                        item.id,
                        full_note.as_str(),
                        item.nullifier_hex.as_str(),
                        item.secret_hex.as_str(),
                        item.commitment,
                        item.nullifier_hash
                    ));
                } else {
                    rendered.push_str(full_note.as_str());
                    rendered.push('\n');
                }
            }

            if let Some(out_path) = output {
                atomic_write_file(&out_path, rendered.as_bytes())?;
                writeln!(stdout, "saved secrets to {}", redact_user_path(&out_path))?;
            } else {
                stdout.write_all(rendered.as_bytes())?;
            }
            Ok(())
        }
        Commands::Passwd { new_password_file } => {
            let mut session =
                VaultSession::open_existing(&paths.vault_file, cli.password_file.as_deref())?;
            let next_password = match new_password_file.as_deref() {
                Some(path) => read_secret_from_file(path)?,
                None => prompt_new_password()?,
            };
            session.rotate_password(next_password.as_str(), kdf_params)?;
            writeln!(stdout, "vault password updated")?;
            Ok(())
        }
        Commands::Rpc { action } => match action {
            RpcAction::List => {
                let endpoints = resolve_chain_endpoints(
                    Some(&paths.cache_dir),
                    selected_chain,
                    cli.rpc.as_deref(),
                )?;
                writeln!(
                    stdout,
                    "{:<48} {:<22} {:<12} SOURCE",
                    "ENDPOINT", "OPERATOR", "TRACKING"
                )?;
                for ep in endpoints {
                    writeln!(
                        stdout,
                        "{:<48} {:<22} {:<12} {}",
                        redact_rpc_url(&ep.url),
                        ep.operator,
                        ep.tracking.as_str(),
                        ep.source
                    )?;
                }
                Ok(())
            }
            RpcAction::Probe => {
                paths.ensure_dirs()?;
                let tor = connect_tor(cli.offline, tor_mode).await?;
                let endpoints = resolve_chain_endpoints(
                    Some(&paths.cache_dir),
                    selected_chain,
                    cli.rpc.as_deref(),
                )?;
                let pool = TorRpcPool::new(tor, selected_chain, endpoints)?;
                let reports = pool.probe_all().await;
                let mut healthy_count = 0usize;
                writeln!(
                    stdout,
                    "{:<42} {:<18} {:<10} {:<12} {:<10} STATUS",
                    "ENDPOINT", "OPERATOR", "TRACKING", "HEAD", "LATENCY"
                )?;
                for rep in &reports {
                    if rep.healthy {
                        healthy_count += 1;
                    }
                    let head_str = rep
                        .head_block
                        .map(|h| h.to_string())
                        .unwrap_or_else(|| "-".to_string());
                    let status_str = if rep.healthy {
                        "HEALTHY".to_string()
                    } else {
                        format!(
                            "DROPPED ({})",
                            rep.drop_reason.as_deref().unwrap_or("failed")
                        )
                    };
                    writeln!(
                        stdout,
                        "{:<42} {:<18} {:<10} {:<12} {:<10} {}",
                        rep.url_redacted,
                        rep.operator,
                        rep.tracking,
                        head_str,
                        format!("{}ms", rep.latency_ms),
                        status_str
                    )?;
                }
                if healthy_count == 0 {
                    return Err(CliError::Net(NetError::NoHealthyRpc(
                        selected_chain.slug().to_string(),
                    )));
                }
                Ok(())
            }
            RpcAction::Refresh => {
                paths.ensure_dirs()?;
                let tor = connect_tor(cli.offline, tor_mode).await?;
                let url = Url::parse(DEFAULT_CHAINLIST_URL).expect("valid Chainlist URL");
                let counts = refresh_chainlist_over_tor(&tor, &paths.cache_dir, &url).await?;
                for chain in SupportedChain::ALL {
                    let count = counts.get(&chain.chain_id()).copied().unwrap_or(0);
                    writeln!(
                        stdout,
                        "refreshed {:<10} (chain_id={:<5}) -> {} keyless HTTPS endpoint(s)",
                        chain.slug(),
                        chain.chain_id(),
                        count
                    )?;
                }
                Ok(())
            }
        },
        Commands::Doctor => {
            paths.ensure_dirs()?;
            writeln!(
                stdout,
                "[OK] Registry check: {} canonical pools across 5 chains pinned",
                CANONICAL_POOLS.len()
            )?;
            let tor = connect_tor(cli.offline, tor_mode).await?;
            let leak_iso = StreamIsolationKey::LeakSelfTest { attempt: 1 };
            let permit = verify_tor_exit(&tor, &leak_iso, &LeakCheckConfig::default()).await?;
            writeln!(
                stdout,
                "[OK] Tor exit leak check passed: exit_ip={} (verified Tor exit across 2 echo services)",
                permit.exit_ip()
            )?;

            let endpoints = resolve_chain_endpoints(
                Some(&paths.cache_dir),
                selected_chain,
                cli.rpc.as_deref(),
            )?;
            let pool = TorRpcPool::new(tor, selected_chain, endpoints)?;
            let reports = pool.probe_all().await;
            let healthy: Vec<_> = reports.iter().filter(|r| r.healthy).collect();
            let dropped = reports.len().saturating_sub(healthy.len());
            if healthy.is_empty() {
                return Err(CliError::Net(NetError::NoHealthyRpc(
                    selected_chain.slug().to_string(),
                )));
            }
            writeln!(
                stdout,
                "[OK] RPC pool ({}): {} healthy keyless HTTPS endpoint(s), {} dropped",
                selected_chain.slug(),
                healthy.len(),
                dropped
            )?;
            Ok(())
        }
        Commands::Artifacts { action } => match action {
            ArtifactsAction::Verify => {
                let (c_path, pk_path, verified) =
                    load_verified_artifacts(cli.artifacts_dir.as_deref(), &paths.root_dir)?;
                writeln!(
                    stdout,
                    "[OK] circuit={} (n_vars={}, n_public={})\n[OK] proving_key={} (domain_size={}, sha256 verified)",
                    redact_user_path(&c_path),
                    verified.circuit.n_vars,
                    verified.proving_key.n_public,
                    redact_user_path(&pk_path),
                    verified.proving_key.domain_size
                )?;
                Ok(())
            }
        },
        Commands::Sync { pool, vault_pools } => {
            paths.ensure_dirs()?;
            let mut maybe_session = if vault_pools || (pool.is_none() && paths.vault_file.is_file())
            {
                Some(VaultSession::open_existing(
                    &paths.vault_file,
                    cli.password_file.as_deref(),
                )?)
            } else {
                None
            };

            let mut targets: Vec<&'static PoolSpec> = Vec::new();
            if let Some(ref slug) = pool {
                targets.push(find_pool_by_slug(selected_chain.chain_id(), slug)?);
            }
            if let Some(ref sess) = maybe_session {
                for n in &sess.data.notes {
                    let spec = find_pool(n.chain_id, &n.currency, &n.amount)?;
                    if !targets
                        .iter()
                        .any(|t| t.chain_id == spec.chain_id && t.address == spec.address)
                    {
                        targets.push(spec);
                    }
                }
            }
            if targets.is_empty() {
                return Err(CliError::NoPoolsSelectedForSync);
            }

            let tor = connect_tor(cli.offline, tor_mode).await?;
            for spec in &targets {
                let chain = SupportedChain::from_id(spec.chain_id)?;
                let endpoints =
                    resolve_chain_endpoints(Some(&paths.cache_dir), chain, cli.rpc.as_deref())?;
                let rpc_pool = TorRpcPool::new(tor.clone(), chain, endpoints)?;
                let outcome = sync_pool_delta(&rpc_pool, &paths.cache_dir, spec, None).await?;
                writeln!(
                    stdout,
                    "synced {} {} -> block={} leaves={} spent={} root={:#x}{}",
                    chain.slug(),
                    spec.pool_slug(),
                    outcome.snapshot.synced_block,
                    outcome.snapshot.total_leaves(),
                    outcome.snapshot.finalized_spent.len(),
                    outcome.root,
                    if outcome.reorg_rolled_back {
                        " (reorg-recovered)"
                    } else {
                        ""
                    }
                )?;

                if let Some(ref mut sess) = maybe_session {
                    let conf_depth = chain.spec().confirmation_depth;
                    for note in &mut sess.data.notes {
                        if note.chain_id == spec.chain_id
                            && note.currency == spec.currency
                            && note.amount == spec.amount
                        {
                            let eval = outcome.snapshot.evaluate_note(note, conf_depth);
                            note.leaf_index = eval.leaf_index;
                            note.subsequent_deposits = eval.subsequent_deposits;
                            note.spent_state = eval.spent_state;
                        }
                    }
                }
            }

            if let Some(ref sess) = maybe_session {
                sess.save()?;
            }
            Ok(())
        }
        Commands::Status { id } => {
            if !paths.vault_file.is_file() {
                writeln!(stdout, "No notes imported yet.")?;
                return Ok(());
            }
            let mut session =
                VaultSession::open_existing(&paths.vault_file, cli.password_file.as_deref())?;
            if let Some(ref target_id) = id {
                if session.data.find_note(target_id).is_none() {
                    return Err(CliError::NoteNotFound(target_id.clone()));
                }
            }

            writeln!(
                stdout,
                "{:<8} {:<10} {:<12} {:<10} {:<20} STATUS",
                "ID", "CHAIN", "POOL", "LEAF", "SUBSEQUENT_DEPOSITS"
            )?;

            let mut mutated = false;
            for note in &mut session.data.notes {
                if let Some(ref target_id) = id {
                    if &note.id != target_id {
                        continue;
                    }
                }
                let chain = SupportedChain::from_id(note.chain_id)?;
                let pool_spec = find_pool(note.chain_id, &note.currency, &note.amount)?;
                if let Some(snap) = load_best_local_snapshot(&paths.cache_dir, pool_spec, None)? {
                    let eval = snap.evaluate_note(note, chain.spec().confirmation_depth);
                    if note.leaf_index != eval.leaf_index
                        || note.subsequent_deposits != eval.subsequent_deposits
                        || note.spent_state != eval.spent_state
                    {
                        note.leaf_index = eval.leaf_index;
                        note.subsequent_deposits = eval.subsequent_deposits;
                        note.spent_state = eval.spent_state;
                        mutated = true;
                    }
                }

                let pool_label = format!("{} {}", note.amount, note.currency.to_ascii_uppercase());
                let leaf_str = note
                    .leaf_index
                    .map(|idx| format!("#{idx}"))
                    .unwrap_or_else(|| "-".to_string());
                let sub_str = note
                    .subsequent_deposits
                    .map(|c| format!("+{c} deposits"))
                    .unwrap_or_else(|| "-".to_string());
                writeln!(
                    stdout,
                    "{:<8} {:<10} {:<12} {:<10} {:<20} {}",
                    note.id,
                    chain.slug(),
                    pool_label,
                    leaf_str,
                    sub_str,
                    format_spent_state(&note.spent_state)
                )?;
            }

            if mutated {
                session.save()?;
            }
            Ok(())
        }
        Commands::Relayers { pool, max_fee_bps } => {
            paths.ensure_dirs()?;
            let target_pool = match pool.as_deref() {
                Some(slug) => find_pool_by_slug(selected_chain.chain_id(), slug)?,
                None => pools_for_chain(selected_chain.chain_id())?
                    .into_iter()
                    .next()
                    .expect("chain has canonical pools"),
            };
            let tor = connect_tor(cli.offline, tor_mode).await?;
            let target_eps = resolve_chain_endpoints(
                Some(&paths.cache_dir),
                selected_chain,
                cli.rpc.as_deref(),
            )?;
            let target_rpc = TorRpcPool::new(tor.clone(), selected_chain, target_eps)?;

            let mainnet_override = if selected_chain == SupportedChain::Mainnet {
                cli.rpc.as_deref()
            } else {
                None
            };
            let mainnet_eps = resolve_chain_endpoints(
                Some(&paths.cache_dir),
                SupportedChain::Mainnet,
                mainnet_override,
            )?;
            let mainnet_rpc = TorRpcPool::new(tor.clone(), SupportedChain::Mainnet, mainnet_eps)?;

            let quotes = discover_and_quote_relayers(
                &tor,
                &mainnet_rpc,
                &target_rpc,
                &paths.cache_dir,
                None,
                target_pool,
                U256::ZERO,
                max_fee_bps,
                None,
            )
            .await?;

            writeln!(
                stdout,
                "{:<34} {:<34} {:<12} {:<10} REWARD_ACCOUNT",
                "ENS_NAME", "ENDPOINT", "SERVICE_FEE", "TOTAL_BPS"
            )?;
            for q in quotes {
                writeln!(
                    stdout,
                    "{:<34} {:<34} {:<12} {:<10} {}",
                    q.ens_name,
                    redact_rpc_url(&q.base_url),
                    format!("{:.2}%", q.service_fee_percent),
                    format!("{} bps", q.effective_fee_bps),
                    q.reward_account.to_checksum(None)
                )?;
            }
            Ok(())
        }
        Commands::Withdraw {
            id,
            to,
            via,
            relayer_url,
            max_fee_bps,
            refund,
            key_file,
            calldata_out,
            yes,
        } => {
            paths.ensure_dirs()?;
            let env = WithdrawCommandEnv {
                paths: &paths,
                artifacts_dir: cli.artifacts_dir.as_deref(),
                bundled_state_dir: None,
                leak_cfg: &LeakCheckConfig::default(),
                tor_mode,
                offline: cli.offline,
                rpc_override: cli.rpc.as_deref(),
                mainnet_rpc_override: None,
                password_file: cli.password_file.as_deref(),
            };
            let req = WithdrawCommandReq {
                note_id: &id,
                recipient_str: &to,
                mode: via,
                relayer_url: relayer_url.as_deref(),
                max_fee_bps,
                refund_str: refund.as_deref(),
                key_file: key_file.as_deref(),
                calldata_out: calldata_out.as_deref(),
                auto_confirm: yes,
            };
            execute_withdraw_command(&env, &req, stdout, stderr).await
        }
        Commands::Queue { action } => {
            paths.ensure_dirs()?;
            match action {
                QueueAction::Plan {
                    ids,
                    all_unspent,
                    to,
                    recipients_file,
                    recipients_from_seed,
                    seed_file,
                    schedule_mode,
                    via,
                    max_fee_bps,
                    economy_relay_then_self,
                    yes,
                } => {
                    let plan_args = QueuePlanArgs {
                        ids_csv: ids.as_deref(),
                        all_unspent,
                        to_csv: to.as_deref(),
                        recipients_file: recipients_file.as_deref(),
                        recipients_from_seed,
                        seed_file: seed_file.as_deref(),
                        schedule_mode,
                        via,
                        max_fee_bps,
                        economy_relay_then_self,
                        auto_confirm: yes,
                    };
                    execute_queue_plan(
                        &paths,
                        None,
                        cli.password_file.as_deref(),
                        &plan_args,
                        stdout,
                        stderr,
                    )
                }
                QueueAction::Status => {
                    execute_queue_status(&paths, cli.password_file.as_deref(), stdout)
                }
                QueueAction::Cancel { id } => {
                    execute_queue_cancel(&paths, cli.password_file.as_deref(), &id, stdout)
                }
                QueueAction::Run {
                    relayer_url,
                    key_file,
                } => {
                    let env = WithdrawCommandEnv {
                        paths: &paths,
                        artifacts_dir: cli.artifacts_dir.as_deref(),
                        bundled_state_dir: None,
                        leak_cfg: &LeakCheckConfig::default(),
                        tor_mode,
                        offline: cli.offline,
                        rpc_override: cli.rpc.as_deref(),
                        mainnet_rpc_override: None,
                        password_file: cli.password_file.as_deref(),
                    };
                    execute_queue_run(
                        &env,
                        relayer_url.as_deref(),
                        key_file.as_deref(),
                        None,
                        stdout,
                        stderr,
                    )
                    .await
                }
            }
        }
        Commands::Recover { action } => {
            paths.ensure_dirs()?;
            match action {
                RecoverAction::Sync { from_block } => {
                    let tor = connect_tor(cli.offline, tor_mode).await?;
                    let endpoints = resolve_chain_endpoints(
                        Some(&paths.cache_dir),
                        selected_chain,
                        cli.rpc.as_deref(),
                    )?;
                    let rpc_pool = TorRpcPool::new(tor, selected_chain, endpoints)?;
                    let store = sync_encrypted_backups(
                        &rpc_pool,
                        &paths.cache_dir,
                        selected_chain,
                        from_block,
                    )
                    .await?;
                    writeln!(
                        stdout,
                        "synced encrypted backups on {} -> block={} total_blobs={}",
                        selected_chain.slug(),
                        store.synced_block,
                        store.blobs.len()
                    )?;
                    Ok(())
                }
                RecoverAction::Decrypt {
                    from_note_account_key: _,
                    from_wallet_key: _,
                    key_file,
                } => {
                    let store = load_encrypted_backup_store(&paths.cache_dir, selected_chain)
                        .ok_or_else(|| {
                            CliError::NoSyncedBackups(selected_chain.slug().to_string())
                        })?;
                    let raw_key = match key_file {
                        Some(ref p) => read_secret_from_file(p)?,
                        None => prompt_hidden("Recovery secret key (0x...): ")?,
                    };
                    let secret_32 = parse_recovery_secret_key(raw_key.as_str())?;
                    let recovered_notes = trial_decrypt_all_blobs(
                        selected_chain.chain_id(),
                        &secret_32,
                        &store.blobs,
                    );
                    if recovered_notes.is_empty() {
                        writeln!(
                            stdout,
                            "0 matching notes decrypted from {} cached backup blob(s) on {}.",
                            store.blobs.len(),
                            selected_chain.slug()
                        )?;
                        return Ok(());
                    }

                    let mut session = VaultSession::open_or_init(
                        &paths.vault_file,
                        cli.password_file.as_deref(),
                        kdf_params,
                    )?;
                    let now_unix = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let outcome = session.data.import_notes(&recovered_notes, now_unix);
                    session.save()?;
                    writeln!(
                        stdout,
                        "recovered {} note(s) into vault ({} new, {} already present)",
                        recovered_notes.len(),
                        outcome.imported_ids.len(),
                        outcome.duplicate_ids.len()
                    )?;
                    Ok(())
                }
            }
        }
    }
}

async fn connect_tor(offline: bool, mode: TorMode) -> Result<TorHttpClient, NetError> {
    if offline {
        return Err(NetError::OfflineMode);
    }
    TorHttpClient::connect(mode).await
}

fn load_notes_from_input(
    use_stdin: bool,
    from_file: Option<&std::path::Path>,
) -> Result<Vec<ParsedNote>, CliError> {
    if let Some(path) = from_file {
        let content = Zeroizing::new(std::fs::read_to_string(path)?);
        return Ok(extract_notes_from_text(&content)?);
    }
    if use_stdin {
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut buf)?;
        return Ok(extract_notes_from_text(&buf)?);
    }
    let single = prompt_hidden("Paste Tornado note: ")?;
    Ok(vec![ParsedNote::parse(single.as_str())?])
}

fn format_spent_state(state: &NoteSpentState) -> String {
    match state {
        NoteSpentState::Unknown => "UNSYNCED".to_string(),
        NoteSpentState::Unspent => "UNSPENT".to_string(),
        NoteSpentState::Confirming {
            withdrawal_block, ..
        } => format!("CONFIRMING (block {withdrawal_block})"),
        NoteSpentState::Spent {
            withdrawal_block, ..
        } => format!("SPENT (block {withdrawal_block})"),
    }
}

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

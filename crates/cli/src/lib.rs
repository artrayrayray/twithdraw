pub mod paths;
pub mod secret_input;
pub mod vault_store;

use crate::paths::AppPaths;
use crate::secret_input::{
    prompt_hidden, prompt_new_password, read_secret_from_file, SecretInputError,
};
use crate::vault_store::{atomic_write_file, VaultSession, VaultStoreError};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use twithdraw_core::advisory::format_startup_banner;
use twithdraw_core::error::CoreError;
use twithdraw_core::note::{extract_notes_from_text, ParsedNote};
use twithdraw_core::registry::{find_pool, pools_for_chain, SupportedChain, CANONICAL_POOLS};
use twithdraw_core::vault::{NoteSpentState, StoredNote, VaultKdfParams};
use twithdraw_net::{NetError, TorMode};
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
    #[error("{0} is scheduled for a subsequent stage")]
    NotImplementedYet(&'static str),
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
        #[arg(long, value_enum)]
        schedule_mode: Option<ScheduleMode>,
        #[arg(long, value_enum, default_value_t = WithdrawMode::Relayer)]
        via: WithdrawMode,
        #[arg(long, default_value_t = 150)]
        max_fee_bps: u32,
        #[arg(long, default_value_t = false)]
        economy_relay_then_self: bool,
    },
    Status,
    Run,
    Cancel {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum RecoverAction {
    Sync,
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
    mut stdout: W,
    mut stderr: E,
) -> Result<(), CliError> {
    if !cli.quiet_banner {
        writeln!(stderr, "{}\n", format_startup_banner())?;
    }

    let paths = AppPaths::resolve(cli.data_dir.as_deref())?;
    if let Some(raw_socks) = cli.tor_socks.as_deref() {
        let _validated = TorMode::external_socks5h(raw_socks)?;
    } else {
        let _default_arti = TorMode::EmbeddedArti {
            state_dir: paths.tor_dir.clone(),
        };
    }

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
                writeln!(stdout, "saved secrets to {}", out_path.display())?;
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
        Commands::Artifacts { .. } => Err(CliError::NotImplementedYet("artifacts verify")),
        Commands::Sync { .. } | Commands::Status { .. } => {
            Err(CliError::NotImplementedYet("pool sync and status"))
        }
        Commands::Doctor | Commands::Rpc { .. } => {
            Err(CliError::NotImplementedYet("Tor doctor and RPC commands"))
        }
        Commands::Relayers { .. } => Err(CliError::NotImplementedYet("relayer discovery")),
        Commands::Withdraw { .. } => Err(CliError::NotImplementedYet("withdraw")),
        Commands::Queue { .. } => Err(CliError::NotImplementedYet("batch queue")),
        Commands::Recover { .. } => Err(CliError::NotImplementedYet("on-chain backup recovery")),
    }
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

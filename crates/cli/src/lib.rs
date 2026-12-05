pub mod paths;
pub mod secret_input;

use crate::paths::AppPaths;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use std::io::Write;
use std::path::PathBuf;
use thiserror::Error;
use twithdraw_core::advisory::format_startup_banner;
use twithdraw_core::error::CoreError;
use twithdraw_core::registry::{pools_for_chain, SupportedChain, CANONICAL_POOLS};
use twithdraw_net::{NetError, TorMode};

#[derive(Debug, Error)]
pub enum CliError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error(transparent)]
    Net(#[from] NetError),
    #[error(transparent)]
    Paths(#[from] paths::PathError),
    #[error(transparent)]
    SecretInput(#[from] secret_input::SecretInputError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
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
    Reveal {
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value_t = false)]
        all: bool,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Passwd,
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

pub fn run_cli<W: Write, E: Write>(cli: Cli, mut stdout: W, mut stderr: E) -> Result<(), CliError> {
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
        Commands::Artifacts { .. } => Err(CliError::NotImplementedYet("artifacts verify")),
        Commands::Import { .. } | Commands::List | Commands::Reveal { .. } | Commands::Passwd => {
            Err(CliError::NotImplementedYet("vault commands"))
        }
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
